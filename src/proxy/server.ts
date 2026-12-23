import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, type Socket } from "node:net";
import type { AddressInfo } from "node:net";
import { URL } from "node:url";
import type { AuditStore } from "../audit/store.js";
import { PolicyEngine } from "../policy/engine.js";
import { injectSecrets } from "../secrets/inject.js";
import { redactSecrets, redactString } from "../secrets/redact.js";
import type { SecretStore } from "../secrets/store.js";
import type { Destination, GatewayRoute, TlsInspectionHook } from "../types.js";
import { copyResponseHeaders, filterRequestHeaders, headerValue, readLimited } from "../util/http.js";
import { formatDestination, parseHostPort } from "../util/net.js";

export interface BoundaryProxyOptions {
  policy: PolicyEngine;
  secrets?: SecretStore;
  audit?: AuditStore;
  host?: string;
  port?: number;
  workloadHeader?: string;
  tlsInspection?: TlsInspectionHook;
}

export interface ProxyAddress {
  host: string;
  port: number;
}

interface GatewayListener {
  route: GatewayRoute;
  server: Server;
  address: ProxyAddress;
}

function deny(res: ServerResponse, status: number, reason: string): void {
  const body = JSON.stringify({ error: "denied", reason });
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
    connection: "close",
  });
  res.end(body);
}

export class BoundaryProxy {
  readonly options: BoundaryProxyOptions;
  private server: Server | undefined;
  private address: ProxyAddress | undefined;
  private readonly sockets = new Set<Socket>();
  private readonly gateways: GatewayListener[] = [];
  private closed = false;

  constructor(options: BoundaryProxyOptions) {
    this.options = options;
  }

  getAddress(): ProxyAddress {
    if (!this.address) {
      throw new Error("proxy is not listening");
    }
    return this.address;
  }

  getGatewayAddresses(): Array<ProxyAddress & { id: string }> {
    return this.gateways.map((gateway) => ({ id: gateway.route.id, ...gateway.address }));
  }

  async listen(): Promise<ProxyAddress> {
    const host = this.options.host ?? "127.0.0.1";
    const port = this.options.port ?? 0;
    this.server = createServer((req, res) => {
      void this.handleHttp(req, res, undefined);
    });
    this.server.on("connect", (req, socket, head) => {
      void this.handleConnect(req, socket as Socket, head);
    });
    this.server.on("connection", (socket) => {
      this.trackSocket(socket);
    });
    this.server.on("clientError", (_err, socket) => {
      socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
    });

    await new Promise<void>((resolve, reject) => {
      this.server?.once("error", reject);
      this.server?.listen(port, host, () => resolve());
    });
    const bound = this.server.address() as AddressInfo;
    this.address = { host: bound.address, port: bound.port };

    for (const route of this.options.policy.policy.gateways ?? []) {
      await this.listenGateway(route);
    }
    return this.address;
  }

  async listenGateway(route: GatewayRoute): Promise<ProxyAddress> {
    const host = route.listenHost ?? "127.0.0.1";
    const server = createServer((req, res) => {
      void this.handleHttp(req, res, route);
    });
    server.on("connection", (socket) => {
      this.trackSocket(socket);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(route.listenPort, host, () => resolve());
    });
    const bound = server.address() as AddressInfo;
    const address = { host: bound.address, port: bound.port };
    this.gateways.push({ route, server, address });
    return address;
  }

  async close(): Promise<void> {
    this.closed = true;
    const pending = [...this.sockets].map(
      (socket) =>
        new Promise<void>((resolve) => {
          if (socket.destroyed) {
            resolve();
            return;
          }
          socket.once("close", () => resolve());
          socket.destroy();
        }),
    );
    await Promise.all(pending);
    this.sockets.clear();
    const closers: Promise<void>[] = [];
    if (this.server) {
      closers.push(
        new Promise((resolve) => {
          this.server?.close(() => resolve());
        }),
      );
    }
    for (const gateway of this.gateways) {
      closers.push(
        new Promise((resolve) => {
          gateway.server.close(() => resolve());
        }),
      );
    }
    await Promise.all(closers);
    this.server = undefined;
    this.gateways.length = 0;
  }

  private trackSocket(socket: Socket): void {
    this.sockets.add(socket);
    socket.on("close", () => {
      this.sockets.delete(socket);
    });
  }

  private workloadId(req: IncomingMessage, fallback?: string): string {
    const headerName = (this.options.workloadHeader ?? "x-sandbox-workload").toLowerCase();
    return headerValue(req.headers, headerName) ?? fallback ?? this.options.policy.defaultWorkloadId();
  }

  private audit(event: Parameters<AuditStore["record"]>[0]): void {
    if (!this.options.audit) {
      return;
    }
    const redacted = { ...event };
    if (redacted.destination) {
      redacted.destination = redactString(this.options.secrets, redacted.destination);
    }
    if (redacted.reason) {
      redacted.reason = redactString(this.options.secrets, redacted.reason);
    }
    this.options.audit.record(redacted);
  }

  private async handleHttp(req: IncomingMessage, res: ServerResponse, gateway: GatewayRoute | undefined): Promise<void> {
    const started = Date.now();
    const limits = this.options.policy.limits();
    const workloadId = this.workloadId(req, gateway?.workloadId);
    let destination: Destination | undefined;

    try {
      destination = this.resolveDestination(req, gateway);
      const body = await readLimited(req, limits.maxRequestBytes);
      const decision = await this.options.policy.evaluate(workloadId, destination, body.length);
      const destText = formatDestination(destination.protocol, destination.host, destination.port, destination.path);

      if (!decision.allowed) {
        this.audit({
          workloadId,
          eventType: "http_request",
          method: destination.method,
          destination: destText,
          decision: "deny",
          reason: decision.reason,
          bytesIn: body.length,
          latencyMs: Date.now() - started,
        });
        deny(res, 403, decision.reason);
        return;
      }

      let headers = filterRequestHeaders(req.headers);
      let path = destination.path;
      let outboundBody = body;
      const injectedIds: string[] = [];

      if (this.options.secrets) {
        const injected = injectSecrets({
          store: this.options.secrets,
          host: destination.host,
          pathWithQuery: destination.path,
          headers,
          body,
        });
        if (!injected.allowed) {
          this.audit({
            workloadId,
            eventType: "secret_injection",
            method: destination.method,
            destination: destText,
            decision: "alert",
            reason: injected.reason,
            bytesIn: body.length,
            latencyMs: Date.now() - started,
          });
          deny(res, 403, injected.reason ?? "secret injection refused");
          return;
        }
        headers = injected.headers;
        path = injected.path;
        outboundBody = injected.body;
        injectedIds.push(...injected.injectedIds);
        if (injectedIds.length > 0) {
          this.audit({
            workloadId,
            eventType: "secret_injection",
            method: destination.method,
            destination: destText,
            decision: "allow",
            reason: `injected ${injectedIds.join(",")}`,
            details: { secretIds: injectedIds },
          });
        }
      }

      const targetIp = decision.resolvedAddresses?.[0] ?? destination.host;
      const upstream = await this.forwardHttp({
        protocol: destination.protocol,
        hostHeader: destination.host,
        connectHost: targetIp,
        port: destination.port,
        method: destination.method,
        path,
        headers,
        body: outboundBody,
        timeoutMs: limits.connectTimeoutMs,
        maxResponseBytes: limits.maxResponseBytes,
      });

      const redacted = redactSecrets(this.options.secrets, upstream.body, upstream.headers);
      if (redacted.redactedIds.length > 0) {
        this.audit({
          workloadId,
          eventType: "secret_redaction",
          method: destination.method,
          destination: destText,
          decision: "allow",
          reason: `redacted ${redacted.redactedIds.join(",")}`,
          details: { secretIds: redacted.redactedIds },
        });
      }

      this.audit({
        workloadId,
        eventType: "http_request",
        method: destination.method,
        destination: destText,
        decision: "allow",
        reason: decision.reason,
        bytesIn: outboundBody.length,
        bytesOut: redacted.body.length,
        latencyMs: Date.now() - started,
        details: { ruleId: decision.ruleId, statusCode: upstream.statusCode },
      });

      const responseHeaders = copyResponseHeaders(redacted.headers);
      responseHeaders["content-length"] = String(redacted.body.length);
      res.writeHead(upstream.statusCode, responseHeaders);
      res.end(redacted.body);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const status = message.includes("exceeds limit") ? 413 : 502;
      this.audit({
        workloadId,
        eventType: "http_request",
        method: req.method,
        destination: destination
          ? formatDestination(destination.protocol, destination.host, destination.port, destination.path)
          : req.url,
        decision: "deny",
        reason: message,
        latencyMs: Date.now() - started,
      });
      if (!res.headersSent) {
        deny(res, status, message);
      } else {
        res.end();
      }
    }
  }

  private resolveDestination(req: IncomingMessage, gateway: GatewayRoute | undefined): Destination {
    const method = (req.method ?? "GET").toUpperCase();
    if (gateway) {
      const path = req.url && req.url.startsWith("/") ? req.url : `/${req.url ?? ""}`;
      return {
        protocol: gateway.tls ? "https" : "http",
        host: gateway.upstreamHost,
        port: gateway.upstreamPort,
        path,
        method,
      };
    }

    const rawUrl = req.url ?? "";
    if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
      const parsed = new URL(rawUrl);
      const protocol = parsed.protocol === "https:" ? "https" : "http";
      const port = parsed.port ? Number(parsed.port) : protocol === "https" ? 443 : 80;
      return {
        protocol,
        host: parsed.hostname,
        port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
      };
    }

    throw new Error("forward proxy requires an absolute URL");
  }

  private forwardHttp(options: {
    protocol: "http" | "https";
    hostHeader: string;
    connectHost: string;
    port: number;
    method: string;
    path: string;
    headers: Record<string, string | string[]>;
    body: Buffer;
    timeoutMs: number;
    maxResponseBytes: number;
  }): Promise<{ statusCode: number; headers: IncomingMessage["headers"]; body: Buffer }> {
    const headers: Record<string, string | string[]> = { ...options.headers, host: options.hostHeader };
    delete headers["proxy-connection"];
    delete headers["x-sandbox-workload"];

    const requester = options.protocol === "https" ? httpsRequest : httpRequest;
    return new Promise((resolve, reject) => {
      const req = requester(
        {
          host: options.connectHost,
          port: options.port,
          method: options.method,
          path: options.path,
          headers,
          timeout: options.timeoutMs,
          servername: options.protocol === "https" ? options.hostHeader : undefined,
        },
        (upstreamRes) => {
          const chunks: Buffer[] = [];
          let total = 0;
          upstreamRes.on("data", (chunk: Buffer) => {
            total += chunk.length;
            if (total > options.maxResponseBytes) {
              upstreamRes.destroy();
              reject(new Error(`Payload exceeds limit of ${options.maxResponseBytes} bytes`));
              return;
            }
            chunks.push(chunk);
          });
          upstreamRes.on("end", () => {
            resolve({
              statusCode: upstreamRes.statusCode ?? 502,
              headers: upstreamRes.headers,
              body: Buffer.concat(chunks),
            });
          });
          upstreamRes.on("error", reject);
        },
      );
      req.on("timeout", () => {
        req.destroy(new Error("upstream timeout"));
      });
      req.on("error", reject);
      if (options.body.length > 0) {
        req.write(options.body);
      }
      req.end();
    });
  }

  private async handleConnect(req: IncomingMessage, clientSocket: Socket, head: Buffer): Promise<void> {
    const started = Date.now();
    const limits = this.options.policy.limits();
    const workloadId = this.workloadId(req);
    const target = req.url ?? "";

    try {
      const parsed = parseHostPort(target, 443);
      const destination: Destination = {
        protocol: "https",
        host: parsed.host,
        port: parsed.port,
        path: "/",
        method: "CONNECT",
      };
      const decision = await this.options.policy.evaluate(workloadId, destination, 0);
      const destText = `${parsed.host}:${parsed.port}`;
      if (!decision.allowed) {
        this.audit({
          workloadId,
          eventType: "connect",
          method: "CONNECT",
          destination: destText,
          decision: "deny",
          reason: decision.reason,
          latencyMs: Date.now() - started,
        });
        clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        clientSocket.end();
        return;
      }

      if (this.options.tlsInspection?.inspectConnect) {
        await this.options.tlsInspection.inspectConnect({
          host: parsed.host,
          port: parsed.port,
          workloadId,
        });
      }

      const connectHost = decision.resolvedAddresses?.[0] ?? parsed.host;
      const upstream = netConnect({ host: connectHost, port: parsed.port });
      this.trackSocket(upstream);

      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          upstream.destroy();
          reject(new Error("upstream connect timeout"));
        }, limits.connectTimeoutMs);
        upstream.once("connect", () => {
          clearTimeout(timer);
          resolve();
        });
        upstream.once("error", (error) => {
          clearTimeout(timer);
          reject(error);
        });
      });

      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      this.audit({
        workloadId,
        eventType: "connect",
        method: "CONNECT",
        destination: destText,
        decision: "allow",
        reason: decision.reason,
        latencyMs: Date.now() - started,
      });
      if (head.length > 0) {
        upstream.write(head);
      }

      let bytesIn = 0;
      let bytesOut = 0;
      const maxBytes = limits.maxResponseBytes;

      const onClientData = (chunk: Buffer) => {
        bytesIn += chunk.length;
        if (bytesIn + bytesOut > maxBytes) {
          clientSocket.destroy();
          upstream.destroy();
        }
      };
      const onUpstreamData = (chunk: Buffer) => {
        bytesOut += chunk.length;
        if (bytesIn + bytesOut > maxBytes) {
          clientSocket.destroy();
          upstream.destroy();
        }
      };
      clientSocket.on("data", onClientData);
      upstream.on("data", onUpstreamData);

      clientSocket.pipe(upstream);
      upstream.pipe(clientSocket);

      let closed = false;
      const finish = () => {
        if (closed) {
          return;
        }
        closed = true;
        this.audit({
          workloadId,
          eventType: "connect_close",
          method: "CONNECT",
          destination: destText,
          decision: "allow",
          reason: "tunnel closed",
          bytesIn,
          bytesOut,
          latencyMs: Date.now() - started,
        });
      };
      clientSocket.on("close", finish);
      upstream.on("close", finish);
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
      upstream.setTimeout(limits.idleTimeoutMs, () => {
        upstream.destroy();
        clientSocket.destroy();
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.audit({
        workloadId,
        eventType: "connect",
        method: "CONNECT",
        destination: target,
        decision: "deny",
        reason: message,
        latencyMs: Date.now() - started,
      });
      if (!clientSocket.destroyed) {
        clientSocket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
        clientSocket.end();
      }
    }
  }
}

export async function startProxy(options: BoundaryProxyOptions): Promise<BoundaryProxy> {
  const proxy = new BoundaryProxy(options);
  await proxy.listen();
  return proxy;
}
