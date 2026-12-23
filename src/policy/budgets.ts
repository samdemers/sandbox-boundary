import type { RateBudget } from "../types.js";

interface WindowState {
  windowStart: number;
  requests: number;
  bytes: number;
}

export class BudgetTracker {
  private readonly windows = new Map<string, WindowState>();

  consume(workloadId: string, budget: RateBudget | undefined, bytes: number, now = Date.now()): { allowed: boolean; reason?: string } {
    if (!budget || (budget.requestsPerMinute === undefined && budget.bytesPerMinute === undefined)) {
      return { allowed: true };
    }
    const current = this.windows.get(workloadId);
    const state: WindowState =
      !current || now - current.windowStart >= 60_000
        ? { windowStart: now, requests: 0, bytes: 0 }
        : current;

    if (budget.requestsPerMinute !== undefined && state.requests + 1 > budget.requestsPerMinute) {
      this.windows.set(workloadId, state);
      return { allowed: false, reason: `request budget exceeded (${budget.requestsPerMinute}/min)` };
    }
    if (budget.bytesPerMinute !== undefined && state.bytes + bytes > budget.bytesPerMinute) {
      this.windows.set(workloadId, state);
      return { allowed: false, reason: `byte budget exceeded (${budget.bytesPerMinute} bytes/min)` };
    }

    state.requests += 1;
    state.bytes += bytes;
    this.windows.set(workloadId, state);
    return { allowed: true };
  }

  reset(): void {
    this.windows.clear();
  }
}
