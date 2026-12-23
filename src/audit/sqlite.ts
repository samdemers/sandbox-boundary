import { createRequire } from "node:module";

export interface SqliteStatement {
  run(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
  get(...params: unknown[]): unknown;
}

export interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface NodeSqliteModule {
  DatabaseSync: new (path: string) => SqliteDatabase;
}

interface BetterSqlite3Database {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

type BetterSqlite3Constructor = new (path: string) => BetterSqlite3Database;

let warningFilterInstalled = false;

function suppressSqliteWarning(): void {
  if (warningFilterInstalled) {
    return;
  }
  warningFilterInstalled = true;
  const original = process.emitWarning.bind(process);
  process.emitWarning = ((warning: unknown, ...args: unknown[]) => {
    const message =
      typeof warning === "string"
        ? warning
        : warning instanceof Error
          ? warning.message
          : String(warning);
    if (message.includes("SQLite is an experimental feature")) {
      return;
    }
    return original(warning as never, ...(args as never[]));
  }) as typeof process.emitWarning;
}

function nodeMajor(): number {
  return Number.parseInt(process.versions.node.split(".")[0] ?? "0", 10);
}

async function openNodeSqlite(path: string): Promise<SqliteDatabase | undefined> {
  if (nodeMajor() < 22) {
    return undefined;
  }
  suppressSqliteWarning();
  const sqlite = (await import("node:sqlite")) as NodeSqliteModule;
  return new sqlite.DatabaseSync(path);
}

function openBetterSqlite(path: string): SqliteDatabase {
  const require = createRequire(import.meta.url);
  const BetterSqlite3 = require("better-sqlite3") as BetterSqlite3Constructor;
  return new BetterSqlite3(path);
}

export async function openSqlite(path: string): Promise<SqliteDatabase> {
  try {
    const native = await openNodeSqlite(path);
    if (native) {
      return native;
    }
  } catch {
    // Fall through to better-sqlite3 when the built-in module is unavailable.
  }

  try {
    return openBetterSqlite(path);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Unable to open SQLite audit database. Use Node.js 22+ (built-in node:sqlite) or install a better-sqlite3 build that matches the current Node.js ABI. ${message}`,
    );
  }
}
