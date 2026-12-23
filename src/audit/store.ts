import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { AuditEvent, AuditEventInput, AuditQuery } from "../types.js";
import { openSqlite, type SqliteDatabase } from "./sqlite.js";

interface EventRow {
  id: number;
  ts: string;
  workload_id: string | null;
  event_type: string;
  method: string | null;
  destination: string | null;
  decision: string | null;
  reason: string | null;
  bytes_in: number | null;
  bytes_out: number | null;
  latency_ms: number | null;
  details: string | null;
}

function rowToEvent(row: EventRow): AuditEvent {
  const event: AuditEvent = {
    id: row.id,
    ts: row.ts,
    eventType: row.event_type,
  };
  if (row.workload_id) {
    event.workloadId = row.workload_id;
  }
  if (row.method) {
    event.method = row.method;
  }
  if (row.destination) {
    event.destination = row.destination;
  }
  if (row.decision === "allow" || row.decision === "deny" || row.decision === "alert") {
    event.decision = row.decision;
  }
  if (row.reason) {
    event.reason = row.reason;
  }
  if (row.bytes_in !== null) {
    event.bytesIn = row.bytes_in;
  }
  if (row.bytes_out !== null) {
    event.bytesOut = row.bytes_out;
  }
  if (row.latency_ms !== null) {
    event.latencyMs = row.latency_ms;
  }
  if (row.details) {
    event.details = JSON.parse(row.details) as Record<string, unknown>;
  }
  return event;
}

export class AuditStore {
  readonly path: string;
  private db: SqliteDatabase | undefined;

  constructor(path: string) {
    this.path = path;
  }

  static async open(path: string): Promise<AuditStore> {
    const store = new AuditStore(path);
    await store.init();
    return store;
  }

  async init(): Promise<void> {
    if (this.path !== ":memory:") {
      await mkdir(dirname(this.path), { recursive: true });
    }
    this.db = await openSqlite(this.path);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        workload_id TEXT,
        event_type TEXT NOT NULL,
        method TEXT,
        destination TEXT,
        decision TEXT,
        reason TEXT,
        bytes_in INTEGER,
        bytes_out INTEGER,
        latency_ms INTEGER,
        details TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
      CREATE INDEX IF NOT EXISTS idx_events_workload ON events(workload_id);
      CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
    `);
  }

  record(input: AuditEventInput): AuditEvent {
    if (!this.db) {
      return {
        id: -1,
        ts: new Date().toISOString(),
        ...input,
      };
    }
    const db = this.db;
    const ts = new Date().toISOString();
    const details = input.details ? JSON.stringify(input.details) : null;
    db.prepare(
      `INSERT INTO events (
        ts, workload_id, event_type, method, destination, decision, reason, bytes_in, bytes_out, latency_ms, details
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      ts,
      input.workloadId ?? null,
      input.eventType,
      input.method ?? null,
      input.destination ?? null,
      input.decision ?? null,
      input.reason ?? null,
      input.bytesIn ?? null,
      input.bytesOut ?? null,
      input.latencyMs ?? null,
      details,
    );
    const row = db.prepare("SELECT * FROM events ORDER BY id DESC LIMIT 1").get() as EventRow;
    return rowToEvent(row);
  }

  query(filter: AuditQuery = {}): AuditEvent[] {
    const db = this.requireDb();
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (filter.workloadId) {
      clauses.push("workload_id = ?");
      params.push(filter.workloadId);
    }
    if (filter.eventType) {
      clauses.push("event_type = ?");
      params.push(filter.eventType);
    }
    if (filter.decision) {
      clauses.push("decision = ?");
      params.push(filter.decision);
    }
    if (filter.since) {
      clauses.push("ts >= ?");
      params.push(filter.since);
    }
    if (filter.until) {
      clauses.push("ts <= ?");
      params.push(filter.until);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const limit = filter.limit && filter.limit > 0 ? filter.limit : 1000;
    const rows = db.prepare(`SELECT * FROM events ${where} ORDER BY id ASC LIMIT ?`).all(...params, limit) as EventRow[];
    return rows.map(rowToEvent);
  }

  async exportJsonl(path: string, filter: AuditQuery = {}): Promise<number> {
    const events = this.query({ ...filter, limit: filter.limit ?? 1_000_000 });
    await mkdir(dirname(path), { recursive: true });
    const body = events.map((event) => JSON.stringify(event)).join("\n");
    await writeFile(path, body.length > 0 ? `${body}\n` : "", "utf8");
    return events.length;
  }

  close(): void {
    this.db?.close();
    this.db = undefined;
  }

  private requireDb(): SqliteDatabase {
    if (!this.db) {
      throw new Error("audit store is not open");
    }
    return this.db;
  }
}
