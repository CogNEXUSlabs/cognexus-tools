/**
 * `decide()` — gate a proposed agent action through the ArtzAIn Decision
 * API (`POST /api/v1/decisions`). Remote-only: unlike the Python SDK there
 * is no offline local-guard fallback — a missing API key throws a clear
 * `DecisionError` instead (documented divergence).
 */

import { resolveCredentials, type ResolvedCredentials } from "./config.js";
import { DecisionError, failureKind } from "./errors.js";

export type PayloadKind =
  | "user_input"
  | "external_content"
  | "tabular"
  | "model_output"
  | "tool_call";

// The lockstep blocks below are copied verbatim into
// sdk/openclaw/src/client.ts and sdk/grokbot/src/client.ts; lockstep.test.ts
// in those packages fails when they drift.
// lockstep:begin decision-types
export type DecisionOutcome = "allow" | "deny" | "review";

/** One enforcer's vote. The Decision API sends every field on every vote. */
export interface AgentVote {
  /** The enforcer, e.g. `"tool-call-contract"`. */
  name: string;
  /**
   * The enforcer's own verdict. A policy bundle's `resolution` can raise the
   * outcome above it, and the vote still reads what its enforcer said.
   */
  verdict: DecisionOutcome;
  /** On the engine's scale: `"none"`, `"low"`, `"medium"`, `"high"`, `"critical"`. */
  severity: string;
  /** Normalised 0–1 risk score; `null` when the enforcer does not score. */
  score: number | null;
  findings: string[];
  /** Set when the enforcer could not vote: its exception, or a code such as `registry_unavailable`. */
  error: string | null;
  /**
   * The guideline limits the vote checked, on `guideline-limit` and
   * `guideline-limit-log`; `null` on every other vote. Engines older than the
   * field omit it.
   */
  limits?: GuidelineLimitRecord[] | null;
  /**
   * On `policy-enforcement`: the SHA-256 of the team's guideline rule set the
   * vote screened on, when its team has one with a rule of its own; `null`
   * otherwise. Engines older than the field omit it.
   */
  rules?: string | null;
}

export type GuidelineLimitSource = "argument" | "declared" | "none";

export type GuidelineLimitResult = "within" | "over" | "no_value";

/** One guideline limit checked on a decision, as sealed on its vote. */
export interface GuidelineLimitRecord {
  /** The limit's id. */
  guideline: string;
  /** The id of the revision checked: the decision id of its change record. */
  revision: string;
  /** The tool-call argument the limit reads. */
  field: string;
  maximum: string;
  /** A label; nothing is converted. */
  unit: string;
  /** The value found as a decimal string, or `null` when none was found. */
  found: string | null;
  /** `declared` is a value the agent declared in `context.facts`, not read from what was sent. */
  source: GuidelineLimitSource;
  result: GuidelineLimitResult;
}

export interface DecisionResponse {
  outcome: DecisionOutcome;
  decision_id: string;
  audit_block_id: string;
  contributing_agents: AgentVote[];
  policy_bundle_version: string;
  resolution_policy: string;
  latency_ms: number;
  /**
   * Summary lines for a non-`allow` outcome, empty on `allow`. A line quotes
   * at most one finding per vote; the votes carry all of them.
   */
  reasons: string[];
  /**
   * Non-fatal advisories, e.g. `{ warning: "idempotent_replay", ... }`. They
   * never change the outcome. Engines older than the field omit it.
   */
  warnings?: Record<string, unknown>[];
}

export type FetchLike = (
  input: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    /**
     * Always `"manual"`. The request carries the API key, and following a
     * redirect sends it again to wherever `Location` points, which may be
     * another host. `fetch` hands back the 3xx instead, and the call treats
     * it as the error status it is. A custom transport must not follow
     * redirects either.
     */
    redirect: "manual";
  },
) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}>;
// lockstep:end decision-types

export interface DecideOptions {
  /** The proposed action verb, e.g. `"send_email"`. */
  action: string;
  /** What the action touches, e.g. `"crm:contact:123"`. */
  target: string;
  /** The content to screen (≤ 256 KiB). */
  payload: string;
  /** How the payload should be screened. Default `"user_input"`. */
  kind?: PayloadKind;
  /** Acting agent identity. Default `"cognexus-sdk-ts"`. */
  agentDid?: string;
  /** Calling surface recorded in the leaf. Default `"sdk"`. */
  surface?: string;
  /** Idempotency key — replays return the original sealed decision. */
  requestId?: string;
  /**
   * The workload this decision belongs to, e.g. `"invoice-approval"`. The
   * Tokens-to-Outcomes page groups by it. Left out of the request when empty.
   */
  workloadId?: string;
  /** The model that produced the payload. Left out of the request when empty. */
  modelId?: string;
  /**
   * Decisions this one follows, by `decision_id`: the decision a retry
   * answers, the one a sub-agent was started from. Empty and repeated ids
   * are dropped and at most 16 are sent. The engine signs them into the
   * decision's record, and a decision trace is drawn from them.
   */
  parentDecisionIds?: string[];
  /** The session or run this decision belongs to (at most 128 characters). */
  sessionId?: string;
  /** Trace id, e.g. the W3C trace id of the request (at most 64 characters). */
  traceId?: string;
  /** Span id within the trace (at most 32 characters). */
  spanId?: string;
  /** The tool call this decision screens (at most 128 characters). */
  toolCallId?: string;
  /** Who the agent acts for, e.g. `"user:ana"` (at most 160 characters). */
  onBehalfOf?: string;
  /** The reviewer, when this decision records an approval (at most 160 characters). */
  approverDid?: string;
  /** FR-11 product identifier (`name@version`). */
  product?: string;
  /** Advisory context recorded alongside the decision. */
  context?: Record<string, unknown>;
  /** Request timeout in milliseconds, reading the response included. Default 10000. */
  timeoutMs?: number;
  /** Test seam / custom transport. Defaults to global `fetch`. */
  fetchImpl?: FetchLike;
}

/**
 * A workload or model id as the server takes it: trimmed, at most 80
 * characters, no control characters. Empty is allowed.
 */
function dimensionId(value: string | undefined): string {
  const text = String(value ?? "").trim();
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(text)) {
    throw new DecisionError(
      "Decision request not sent: workloadId and modelId cannot include control characters.",
    );
  }
  return text.slice(0, 80);
}

/**
 * A lineage string as the server takes it: trimmed and cut to `width`, no
 * control characters. Empty is allowed, and is then left out of the request.
 */
function lineageText(value: unknown, width: number, name: string): string {
  const text = String(value ?? "").trim();
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f]/.test(text)) {
    throw new DecisionError(
      `Decision request not sent: ${name} cannot include control characters.`,
    );
  }
  return text.slice(0, width);
}

/** The lineage fields of the body, as the Python SDK builds them: only the ones given. */
function lineageFields(options: DecideOptions): Record<string, unknown> {
  const fields: Record<string, unknown> = {};
  const parents: string[] = [];
  for (const item of options.parentDecisionIds ?? []) {
    const id = lineageText(item, 64, "parentDecisionIds");
    if (id && !parents.includes(id)) parents.push(id);
    if (parents.length === 16) break;
  }
  if (parents.length) fields.parent_decision_ids = parents;
  const scalars: [string, number, string, unknown][] = [
    ["session_id", 128, "sessionId", options.sessionId],
    ["trace_id", 64, "traceId", options.traceId],
    ["span_id", 32, "spanId", options.spanId],
    ["tool_call_id", 128, "toolCallId", options.toolCallId],
    ["on_behalf_of", 160, "onBehalfOf", options.onBehalfOf],
    ["approver_did", 160, "approverDid", options.approverDid],
  ];
  for (const [key, width, name, raw] of scalars) {
    const text = lineageText(raw, width, name);
    if (text) fields[key] = text;
  }
  return fields;
}

export async function decide(options: DecideOptions): Promise<DecisionResponse> {
  // The key and the host it may go to are decided together; a host that is
  // set but did not issue the key refuses the call before anything is sent.
  let creds: ResolvedCredentials;
  try {
    creds = resolveCredentials();
  } catch (err) {
    throw new DecisionError(`Decision request not sent: ${(err as Error).message}`);
  }
  const apiKey = creds.apiKey;
  if (!apiKey) {
    throw new DecisionError(
      "No API key configured: decisions will not be sealed. " +
        "Set COGNEXUS_API_KEY, call configure({ apiKey }), or run `artzain login` (~15s; " +
        "its ~/.artzain/credentials.toml profile is read on Node 20.16+ / 22.3+). " +
        "(The TypeScript SDK is remote-only; there is no offline guard fallback.) " +
        "Create a free Open account at " +
        "https://app.cognexuslabs.ai/?utm_source=sdk-ts&utm_medium=nokey",
    );
  }
  const fetchImpl: FetchLike =
    options.fetchImpl ?? (globalThis.fetch as unknown as FetchLike);
  if (!fetchImpl) {
    throw new DecisionError("No fetch implementation available (Node >= 18 required).");
  }

  const workload = dimensionId(options.workloadId);
  const model = dimensionId(options.modelId);
  const body: Record<string, unknown> = {
    // Sent only when named, as the Python SDK does: an engine older than the
    // fields never sees them.
    ...(workload ? { workload_id: workload } : {}),
    ...(model ? { model_id: model } : {}),
    ...lineageFields(options),
    agent_did: options.agentDid ?? "cognexus-sdk-ts",
    action: options.action,
    target: options.target,
    payload: options.payload,
    payload_kind: options.kind ?? "user_input",
    surface: options.surface ?? "sdk",
    request_id: options.requestId ?? null,
    product: options.product ?? null,
    context: options.context ?? {},
  };
  // Serialized before the request, so that a context that does not serialize
  // (a BigInt, a cycle) is reported as the caller's data, not as the API.
  // The text describes that data (the SDK puts no setting in the body).
  let requestBody: string;
  try {
    requestBody = JSON.stringify(body);
  } catch (err) {
    throw new DecisionError(
      `Decision request not sent: it does not serialize to JSON: ${(err as Error)?.message ?? failureKind(err)}`,
    );
  }

  // One deadline for the request and for reading the response: the timer is
  // cleared only once the body has been read, so a server that sends its
  // headers and then stalls cannot hang the call.
  const controller = new AbortController();
  const timer = setTimeout(
    () =>
      controller.abort(
        new DOMException("The operation was aborted due to timeout", "TimeoutError"),
      ),
    options.timeoutMs ?? 10_000,
  );
  try {
    let resp: Awaited<ReturnType<FetchLike>>;
    try {
      resp = await fetchImpl(`${creds.baseUrl}/api/v1/decisions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Api-Key": apiKey,
        },
        body: requestBody,
        signal: controller.signal,
        redirect: "manual",
      });
    } catch (err) {
      // The error's text can quote the API key or name the host (see
      // failureKind), so the message names its kind and where the base URL
      // came from, and the error is not kept as a cause, which loggers print.
      throw new DecisionError(
        `Decision API unreachable: ${failureKind(err, controller.signal)} ` +
          `(base URL from ${creds.baseSource})`,
      );
    }

    // lockstep:begin decision-response
    if (resp.status >= 300 && resp.status < 400) {
      // A redirect is not followed (see FetchLike), so the 3xx itself lands
      // here. Its body is the redirecting server's, not an engine refusal,
      // and is left unread: ending the request releases the connection,
      // which a large unread body would hold until garbage collection.
      controller.abort();
      throw new DecisionError(
        `Decision API returned HTTP ${resp.status}, a redirect, which is not followed: ` +
          "check the base URL",
        { status: resp.status },
      );
    }
    if (!resp.ok) {
      let detail: unknown;
      try {
        detail = ((await resp.json()) as { detail?: unknown })?.detail;
      } catch {
        detail = undefined;
      }
      // Typed engine refusals (fail-closed): kill_switch_active / audit_unavailable.
      const detailText =
        typeof detail === "string" ? detail : detail ? JSON.stringify(detail) : "";
      throw new DecisionError(
        `Decision API returned HTTP ${resp.status}${detailText ? `: ${detailText}` : ""}`,
        { status: resp.status, detail },
      );
    }
    let parsed: unknown;
    try {
      parsed = await resp.json();
    } catch (err) {
      // A 2xx that is not JSON (a proxy or captive portal answering HTML)
      // surfaced as a bare SyntaxError, outside the DecisionError contract.
      // A body that could not be read at all (the timeout passed while it
      // was arriving, the connection dropped) is not a JSON problem. Neither
      // message quotes the error: a SyntaxError quotes the body, which can
      // echo the request's headers.
      const kind = failureKind(err, controller.signal);
      throw new DecisionError(
        kind === "SyntaxError"
          ? `Decision API returned HTTP ${resp.status} with a non-JSON body`
          : `Decision API returned HTTP ${resp.status} but its body could not be read: ${kind}`,
        { status: resp.status },
      );
    }
    return parsed as DecisionResponse;
    // lockstep:end decision-response
  } finally {
    clearTimeout(timer);
  }
}
