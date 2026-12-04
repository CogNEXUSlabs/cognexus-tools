import { mkdtempSync, statSync } from "node:fs";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { FetchLike } from "./client.js";
import {
  gateToolCall,
  resetEnrollForTests,
  settleEnrollForTests,
  type SkillConfig,
} from "./gate.js";
import {
  ANNOUNCE_TTL_MS,
  announceIsFresh,
  announceScope,
  announceStateKey,
  announcedNames,
  currentCliVersion,
  enrollStateKey,
  readEnrollState,
  recordAnnounces,
  recordDeclaredAgent,
  recordEnroll,
  replaceFile,
  setReplaceForTests,
  setStateDirectoryForTests,
  stateFilePath,
} from "./state.js";

const KEY = "cnx_test_state_key";
const CFG: SkillConfig = {
  apiKey: KEY,
  baseUrl: "https://engine.example",
  agentDid: "research-bot",
  announce: false,
};

function slot(): string {
  return enrollStateKey("https://engine.example", KEY, "research-bot");
}

function allow(): FetchLike {
  return async (url) => {
    const enroll = url.endsWith("/registry/enroll");
    const body = enroll
      ? { ok: true, adapter: { primary: "tool_gate" }, envelope: null }
      : { outcome: "allow", decision_id: "d1", reasons: [] };
    return {
      ok: true,
      status: 200,
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
}

let dir: string;
let enrolls: number;

function countingAllow(): FetchLike {
  return async (url, init) => {
    if (url.endsWith("/registry/enroll")) enrolls += 1;
    return allow()(url, init);
  };
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "grokbot-state-"));
  setStateDirectoryForTests(dir);
  resetEnrollForTests();
  setReplaceForTests(undefined);
  enrolls = 0;
});

afterEach(() => {
  setStateDirectoryForTests(undefined);
  setReplaceForTests(undefined);
  delete process.env.GROKBOT_ENROLL_TTL_HOURS;
});

async function saved() {
  return readEnrollState();
}

describe("enroll state", () => {
  it("enrolls on the first run and writes the record", async () => {
    await gateToolCall(CFG, { toolName: "exec" }, countingAllow());
    await settleEnrollForTests();

    expect(enrolls).toBe(1);
    const state = await saved();
    const row = state?.entries[slot()];
    expect(row?.cli_version).toBe(currentCliVersion());
    expect(row?.last_enroll_at).toBeTruthy();
    const text = await readFile(stateFilePath(), "utf8");
    expect(text).not.toContain(KEY);
    if (process.platform !== "win32") {
      expect(statSync(stateFilePath()).mode & 0o777).toBe(0o600);
    }
  });

  it("skips enroll when the record is fresh", async () => {
    await recordEnroll(slot(), currentCliVersion(), new Date());
    await gateToolCall(CFG, { toolName: "exec" }, countingAllow());
    await settleEnrollForTests();
    expect(enrolls).toBe(0);
  });

  it("enrolls again when the CLI version in the record is not this one", async () => {
    await recordEnroll(slot(), "0.0.1", new Date());
    await gateToolCall(CFG, { toolName: "exec" }, countingAllow());
    await settleEnrollForTests();
    expect(enrolls).toBe(1);
    expect((await saved())?.entries[slot()]?.cli_version).toBe(currentCliVersion());
  });

  it("enrolls again when the record is older than the TTL", async () => {
    process.env.GROKBOT_ENROLL_TTL_HOURS = "1";
    const old = new Date(Date.now() - 2 * 60 * 60 * 1000);
    await recordEnroll(slot(), currentCliVersion(), old);
    await gateToolCall(CFG, { toolName: "exec", agentDid: "research-bot" }, countingAllow());
    await settleEnrollForTests();
    expect(enrolls).toBe(1);
  });

  it("treats corrupt JSON as a reason to enroll and rewrite", async () => {
    await mkdir(dir, { recursive: true });
    await writeFile(stateFilePath(), "{ not json", "utf8");
    await gateToolCall(CFG, { toolName: "exec" }, countingAllow());
    await settleEnrollForTests();
    expect(enrolls).toBe(1);
    const state = await saved();
    expect(state?.entries[slot()]?.cli_version).toBe(currentCliVersion());
  });

  it("keeps both entries when two writers save at once", async () => {
    const a = enrollStateKey("https://engine.example", KEY, "bot-a");
    const b = enrollStateKey("https://engine.example", KEY, "bot-b");
    await Promise.all([
      recordEnroll(a, "0.1.10", new Date("2026-11-01T00:00:00.000Z")),
      recordEnroll(b, "0.1.10", new Date("2026-11-02T00:00:00.000Z")),
    ]);
    const state = await saved();
    expect(state?.entries[a]?.last_enroll_at).toBe("2026-11-01T00:00:00.000Z");
    expect(state?.entries[b]?.last_enroll_at).toBe("2026-11-02T00:00:00.000Z");
  });

  it("retries a rename Windows refuses, and does not retry any other error", async () => {
    const from = join(dir, "new.json");
    const to = join(dir, "state.json");
    await writeFile(from, "{}\n", "utf8");
    let calls = 0;
    setReplaceForTests(async (src, dest) => {
      calls += 1;
      if (calls < 3) {
        const err = new Error("busy") as NodeJS.ErrnoException;
        err.code = "EPERM";
        throw err;
      }
      await rename(src, dest);
    }, 1_000);
    await replaceFile(from, to);
    expect(calls).toBe(3);
    expect(await readFile(to, "utf8")).toBe("{}\n");

    const other = join(dir, "other.json");
    await writeFile(other, "{}\n", "utf8");
    calls = 0;
    setReplaceForTests(async () => {
      calls += 1;
      const err = new Error("no") as NodeJS.ErrnoException;
      err.code = "ENOENT";
      throw err;
    }, 1_000);
    await expect(replaceFile(other, join(dir, "missing.json"))).rejects.toThrow("no");
    expect(calls).toBe(1);
  });

  it("keeps an announce record when it records an enroll, and the reverse", async () => {
    const announceKey = announceStateKey("https://engine.example", KEY, "ops-desk", "research-bot");
    await recordAnnounces([announceKey], new Date("2026-11-03T00:00:00.000Z"));
    await recordEnroll(slot(), currentCliVersion(), new Date("2026-11-04T00:00:00.000Z"));
    const state = await saved();
    expect(state?.announces[announceKey]?.last_announce_at).toBe("2026-11-03T00:00:00.000Z");
    expect(state?.entries[slot()]?.last_enroll_at).toBe("2026-11-04T00:00:00.000Z");
    await recordAnnounces([announceKey], new Date("2026-11-05T00:00:00.000Z"));
    const again = await saved();
    expect(again?.entries[slot()]?.cli_version).toBe(currentCliVersion());
    expect(again?.announces[announceKey]?.last_announce_at).toBe("2026-11-05T00:00:00.000Z");
  });

  it("records the name an announce sent, under the base URL and key it was sent with", async () => {
    const base = "https://engine.example";
    const scope = announceScope(base, KEY);
    const keys = ["research-bot", "ops-bot"].map((agent) => announceStateKey(base, KEY, "ops-desk", agent));
    await recordAnnounces(keys, new Date("2026-11-24T00:00:00.000Z"), {
      scope,
      agents: ["research-bot", "ops-bot"],
    });
    const state = await saved();
    expect(state?.announces[keys[0] ?? ""]).toEqual({
      last_announce_at: "2026-11-24T00:00:00.000Z",
      agent: "research-bot",
      scope,
    });
    expect(announcedNames(state, scope)).toEqual(["ops-bot", "research-bot"]);
    expect(announcedNames(state, announceScope(base, "cnx_another_key"))).toEqual([]);
    expect(scope).not.toContain(KEY);
    expect(await readFile(stateFilePath(), "utf8")).not.toContain(KEY);

    // An enroll written afterwards keeps the names.
    await recordEnroll(slot(), currentCliVersion(), new Date("2026-11-24T01:00:00.000Z"));
    expect(announcedNames(await saved(), scope)).toEqual(["ops-bot", "research-bot"]);
  });

  it("records a name the service allowed as declared, under its scope, apart from any announce", async () => {
    const base = "https://engine.example";
    const scope = announceScope(base, KEY);
    const announced = announceStateKey(base, KEY, "ops-desk", "dr eggbot");
    await recordDeclaredAgent(scope, "dr eggbot", new Date("2026-11-25T00:00:00.000Z"));

    const state = await saved();
    expect(announcedNames(state, scope)).toEqual(["dr eggbot"]);
    expect(announcedNames(state, announceScope(base, "cnx_another_key"))).toEqual([]);
    // It is not an announce: the next announce of that name is not skipped.
    expect(announceIsFresh(state?.announces[announced], Date.parse("2026-11-25T00:00:01.000Z"))).toBe(false);
    expect(await readFile(stateFilePath(), "utf8")).not.toContain(KEY);
  });

  it("does not enroll, and does not write, when enroll is exactly false", async () => {
    await gateToolCall({ ...CFG, enroll: false }, { toolName: "exec" }, countingAllow());
    await settleEnrollForTests();
    expect(enrolls).toBe(0);
    await expect(readFile(stateFilePath(), "utf8")).rejects.toThrow();
  });
});

describe("announce skip window", () => {
  it("is fresh until the window is exactly 24 hours", () => {
    const at = "2026-11-03T00:00:00.000Z";
    const start = Date.parse(at);
    expect(announceIsFresh({ last_announce_at: at }, start + ANNOUNCE_TTL_MS - 1)).toBe(true);
    expect(announceIsFresh({ last_announce_at: at }, start + ANNOUNCE_TTL_MS)).toBe(false);
    expect(announceIsFresh(undefined, start)).toBe(false);
  });
});

/**
 * A writer that finds the lock taken, or its rename refused, waits a few
 * milliseconds and tries again. A command that waits for the write must be
 * kept up by that wait: `grokbot-artzain` has no other work then, and Node
 * ends a process whose only timer does not hold it, with exit code 13 and
 * no verdict (ledger row 288). The enroll record written beside a decision
 * is the one write nothing waits for, and it must not hold the process
 * after the verdict.
 */
describe("a write that waits its turn", () => {
  const LOCK_WAIT_MS = 5;
  const RENAME_WAIT_MS = 2;

  /**
   * Whether each wait of `ms` made during `run` holds the process. `run` is
   * given `waited`, which settles once the first such wait has been made.
   */
  async function waitsHold(ms: number, run: (waited: Promise<void>) => Promise<void>): Promise<boolean[]> {
    const real = globalThis.setTimeout;
    const holds: boolean[] = [];
    let seen = (): void => {};
    const waited = new Promise<void>((resolve) => (seen = resolve));
    const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((fn: () => void, delay?: number) => {
      const timer = real(fn, delay);
      // Read after the writer has had its say about the timer it just set.
      if (delay === ms) {
        queueMicrotask(() => {
          holds.push(timer.hasRef());
          seen();
        });
      }
      return timer;
    }) as typeof setTimeout);
    try {
      await run(waited);
    } finally {
      spy.mockRestore();
    }
    return holds;
  }

  /**
   * The lock is let go by moving the file away, not by removing it: Windows
   * refuses to create a file at the instant it is being removed, with EPERM
   * where a waiter expects EEXIST.
   */
  async function letGo(lock: string): Promise<void> {
    await rename(lock, `${lock}.let-go`).catch(() => {});
  }

  /** The same, for a write that finds the state file's lock taken until it has waited once. */
  async function lockWaitsHold(write: () => Promise<void>): Promise<boolean[]> {
    const lock = join(dir, ".state.lock");
    await writeFile(lock, "", "utf8");
    return waitsHold(LOCK_WAIT_MS, async (waited) => {
      const writing = write();
      await waited;
      await letGo(lock);
      await writing;
    });
  }

  function refuseTwice(): void {
    let calls = 0;
    setReplaceForTests(async (src, dest) => {
      calls += 1;
      if (calls < 3) {
        const err = new Error("busy") as NodeJS.ErrnoException;
        err.code = "EPERM";
        throw err;
      }
      await rename(src, dest);
    }, 1_000);
  }

  const scope = announceScope("https://engine.example", KEY);
  const WAITED_FOR: Array<[string, () => Promise<void>]> = [
    ["a declared agent id", () => recordDeclaredAgent(scope, "dr eggbot", new Date())],
    ["an announce", () => recordAnnounces([announceStateKey("https://engine.example", KEY, "ops-desk", "bot")], new Date())],
    ["an enroll", () => recordEnroll(slot(), currentCliVersion(), new Date())],
  ];

  it.each(WAITED_FOR)("holds the process while %s waits for the lock, and writes it", async (_what, write) => {
    const holds = await lockWaitsHold(write);

    expect(holds.length).toBeGreaterThan(0);
    expect(holds).not.toContain(false);
    expect(await saved()).not.toBeNull();
  });

  it("does not hold the process for an enroll record written beside a decision", async () => {
    const holds = await lockWaitsHold(() =>
      recordEnroll(slot(), currentCliVersion(), new Date(), { background: true }),
    );

    expect(holds.length).toBeGreaterThan(0);
    expect(holds).not.toContain(true);
    // Given the time, it is written all the same.
    expect((await saved())?.entries[slot()]?.cli_version).toBe(currentCliVersion());
  });

  it("holds the process while a refused rename is tried again, unless told nothing waits for it", async () => {
    const to = join(dir, "state.json");
    for (const background of [false, true]) {
      const from = join(dir, `new-${background}.json`);
      await writeFile(from, "{}\n", "utf8");
      refuseTwice();

      const holds = await waitsHold(RENAME_WAIT_MS, () => replaceFile(from, to, { background }));

      expect(holds).toEqual([!background, !background]);
    }
  });

  it("records an enroll the gate made beside a decision without holding the process", async () => {
    await writeFile(join(dir, ".state.lock"), "", "utf8");
    const holds = await waitsHold(LOCK_WAIT_MS, async (waited) => {
      await gateToolCall(CFG, { toolName: "exec" }, countingAllow());
      await waited;
      await letGo(join(dir, ".state.lock"));
      await settleEnrollForTests();
    });

    expect(enrolls).toBe(1);
    expect(holds.length).toBeGreaterThan(0);
    expect(holds).not.toContain(true);
    expect((await saved())?.entries[slot()]?.cli_version).toBe(currentCliVersion());
  });
});
