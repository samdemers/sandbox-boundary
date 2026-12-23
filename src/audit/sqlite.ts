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

function suppressSqliteWarning(): void {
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
    return original(warning as string, ...(args as []));
  }) as typeof process.emitWarning;
}

export async function openSqlite(path: string): Promise<SqliteDatabase> {
  suppressSqliteWarning();
  try {
    const sqlite = (await import("node:sqlite")) as NodeSqliteModule;
    return new sqlite.DatabaseSync(path);
  } catch {
    // Fall through to better-sqlite3 for Node 20 runtimes.
  }

  try {
    const require = createRequire(import.meta.url);
    const BetterSqlite3 = require("better-sqlite3") as BetterSqlite3Constructor;
    return new BetterSqlite3(path);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Unable to open SQLite audit database. Use Node.js 22+ (built-in node:sqlite) or install better-sqlite3. ${message}`,
    );
  }
}
