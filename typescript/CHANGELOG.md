# Changelog

All notable changes to `@cognexuslabs/artzain`. Headings are the bare
version (`## 0.1.5`): the mirror's `publish-npm.yml` cuts the GitHub release
notes for tag `sdk-ts-v<version>` from the matching section.

## 0.1.16

### Changed

- **Docs:** the README names the verdicts `artzain audit verify` prints.
  artzain 0.6.75 no longer prints the label earlier releases gave a bundle
  whose deployment holds no certificate under the CogNEXUS Labs Evidence
  Root. The README now says such a bundle still verifies as intact, with
  every signature checked against the keys it carries, and a test holds
  the page to that. No code changed.

## 0.1.15

### Added

- **A vote carries the guideline limits it checked.** `AgentVote` has an
  optional `limits` field: on the `guideline-limit` and
  `guideline-limit-log` votes, one `GuidelineLimitRecord` per limit checked
  (the limit, the revision, the argument read, the maximum and its unit, the
  value found, where it came from, and whether it was within or over), and
  `null` on every other vote. An engine older than the field omits it, so it
  is typed as optional. Types only: `decide()` sends and reads the same
  request and response as 0.1.14.

## 0.1.14

### Fixed

- **A credentials profile that cannot be read is not treated as no profile.**
  `resolveCredentials` refuses the call before anything is sent, the way the
  Python SDK does. `readProfile` still answers `{}`. A missing file is still
  no profile. The error names the profile, never its path or its contents.

## 0.1.13

### Changed

- Docs: the README says a receipt verifies as attested once its deployment
  holds a certificate under the Evidence Root that artzain 0.6.70 pins, and
  as self-attested without one.
- Docs: the README has a new "Go further with ArtzAIn" section after the
  first sample, pointing at the free Open plan and the pricing page.
- The `DecisionError` thrown when no API key is configured now also names
  the free Open sign-up URL. Only the message text changes: the error type
  and the throw are the same.
- Docs: the README says what the hosted service answers a decision from an
  agent its account has not declared (`deny`, with `agent '<id>' not in
  registry`), and how a key bound to the agent's id declares it.

## 0.1.12

### Added

- **Lineage on `decide()`, as the Python SDK sends it.** `decide()` takes
  `parentDecisionIds` (the decisions this one follows), `sessionId`,
  `traceId`, `spanId`, `toolCallId`, `onBehalfOf` and `approverDid`. The
  engine signs them into the decision's record (leaf version 2), and a
  decision trace is drawn from them. Each is trimmed, cut to the width the
  server keeps and left out of the request when empty; empty and repeated
  parents are dropped and at most 16 are sent. A control character in one is
  a `DecisionError` before anything is sent, naming the option. `context` is
  sent as given.

## 0.1.11

### Added

- **What Tokens-to-Outcomes needs, as the Python SDK sends it.**
  - `decide()` takes `workloadId` and `modelId`, the workload and the model a
    decision belongs to. Both are trimmed, cut to 80 characters and left out
    of the request when empty. A control character in one is a
    `DecisionError` before anything is sent.
  - `postSdkEvent()` takes `tokensIn` and `tokensOut`. They go into the
    payload as `tokens_in` and `tokens_out`, over any the payload holds. It
    also takes `source`, and `level` accepts `"success"`.
  - `postGenerationOutcome()` reports one model call and its token counts.
    Like `postSdkEvent()` it never throws. A `decision_id` passed as
    `requestId` is sent in upper case, the form the server stores, so the
    tokens count on that decision; any other id is sent in lower case.
  - `postDecisionResult()` posts the business result of a sealed decision
    (`POST /api/v1/decisions/{decision_id}/result`). It validates the id and
    the reference before sending, does not follow a redirect, and reports a
    failed request by its kind, as `decide()` does.

## 0.1.10

### Changed

- **The company is CogNEXUS Labs and the product ArtzAIn.** The README and the
  `decide()` doc comment called the Decision API and the engine CogNEXUS's;
  they are ArtzAIn's. The copyright line in `LICENSE` reads "CogNEXUS Labs,
  LLC", the legal name.

## 0.1.9

### Fixed

- **A redirect no longer takes the API key to another host.** `decide()`,
  `fetchApiKeyIdentity()` and `postSdkEvent()` let `fetch` follow redirects,
  and `fetch` sends the request again, key included, to wherever a redirect
  points, another host included (after a 307 or 308, with its body). The
  calls no longer follow one: a 3xx fails the call with its status
  (`DecisionError` with `status` and a message that names the redirect;
  `postSdkEvent()` returns `false`), and nothing is sent anywhere else. A
  base URL the server redirects, `http://` to `https://` say, now fails that
  way: set it to the address the API answers on. With 0.1.8 this completes
  the rule that a key goes only to the host it was issued with.
- **A failed request is reported without its error's text.** When a request
  failed, `decide()` and `fetchApiKeyIdentity()` threw a `DecisionError`
  whose message quoted the error `fetch` rejected with. That text can carry
  what a log must not: `fetch` quotes a header value it refuses, so an API
  key with a line break in it was quoted in full, and it quotes a base URL
  that holds a user name and password. The message now names the error's
  kind and where the base URL came from, as in `Decision API unreachable:
  Error [ECONNREFUSED] (base URL from COGNEXUS_API_BASE_URL)`. For `fetch`'s
  "fetch failed" the kind is its cause's, whose text is left out too: a
  certificate issued for another name puts the host in it. When `timeoutMs`
  passes the kind reads `TimeoutError, aborted when the timeout passed`. The
  error is not kept as the `DecisionError`'s `cause`, which a logger prints
  too, and the SDK has no logger to put its text in: to see it, pass a
  `fetchImpl` that wraps `fetch` and records what it rejects with.
- A 2xx answer that is not JSON is reported as `… returned HTTP 200 with a
  non-JSON body`, without the parser's text, which quotes the body; a body
  that could not be read is named by the error's kind.
- `decide()` serializes the request before sending it, so a `context` that
  does not serialize (a `BigInt`, a cycle) throws `Decision request not sent:
  it does not serialize to JSON: …` where it said `Decision API
  unreachable`.

### Changed

- `FetchLike`, the type of the `fetchImpl` option, now has a required
  `redirect: "manual"` in its request options, which every call passes.
  Code that calls a `FetchLike` itself must pass it too, and a transport you
  pass must not follow redirects.
- `postSdkEvent()` ends the request when the answer is a refusal, whose body
  it never reads, so a large body no longer holds the connection until
  garbage collection.

## 0.1.8

### Fixed

- **An API key goes only to the host it was issued with.** The key and the
  host were resolved independently, so the key from the `artzain login`
  profile could go to a host named by `COGNEXUS_API_BASE_URL` or
  `configure({ baseUrl })`, and an environment key to the profile's host. The
  profile's key (or the same key set another way) now goes to the profile's
  `base_url`; any other key goes to `configure({ baseUrl })`,
  `COGNEXUS_API_BASE_URL` or the default. Same rule as `artzain` 0.6.28.

### Changed

- When a host you set is not the one the profile's key was issued with,
  nothing is sent: `decide()` and `fetchApiKeyIdentity()` throw
  `DecisionError`, and `postSdkEvent()` returns `false`. The message names the
  settings, never their values.

## 0.1.7

### Fixed

- **`decide()` and `fetchApiKeyIdentity()` time out while reading the
  response, not only while waiting for it.** The timer was cleared once the
  response headers arrived, so a server that sent them and then stopped
  mid-body hung the call indefinitely. `timeoutMs` now covers the whole call,
  which fails with `DecisionError`. The error quotes a `TimeoutError`
  ("The operation was aborted due to timeout") where it said "This operation
  was aborted".
- A response whose body could not be read (the timeout passed, the
  connection dropped) says the body "could not be read"; it blamed a
  "non-JSON body". A body that is read and is not JSON still says so.

## 0.1.6

### Fixed

- **`AgentVote` matches the votes the Decision API sends.** It declared
  `agent` and `reason`, which no response carries, and left out `name`,
  `severity`, `findings` and `error`, so a TypeScript caller could not read a
  vote's findings without a cast. `reasons` quotes at most one finding per
  vote, so when a vote has several (one per undeclared tool in a batch of
  calls, say) the rest are only on the vote. The interface is now `name`,
  `verdict`, `severity`, `score`, `findings` and `error`, all present on every
  vote; `verdict` is a `DecisionOutcome`, and `score` and `error` are `null`
  when unset. Code that read `vote.agent` or `vote.reason` always got
  `undefined` and now fails to compile: use `vote.name`, and `vote.findings`
  for the explanation.
- `DecisionResponse` declares `warnings`, the non-fatal advisories (a
  plan-quota over-cap, an `idempotent_replay`) the API returns alongside a
  decision. It is optional because engines older than the field omit it.

## 0.1.5

Published 2026-09-05.

### Fixed

- **A non-JSON 2xx is a `DecisionError` now.** `decide()` and
  `fetchApiKeyIdentity()` returned `await resp.json()` straight from the
  response, so a proxy or captive portal answering `200 text/html` surfaced
  as a bare `SyntaxError` — outside the `DecisionError` contract callers
  filter on. Both now throw `DecisionError` with `status` set to the HTTP
  status (and no `detail`), the same way an error status does.
- `fetchApiKeyIdentity()` no longer sends `body: undefined as unknown as
  string` on its GET; `FetchLike`'s `body` is optional, which is what a GET
  looks like to a custom transport.

### Changed

- `errors.ts` and `decide.ts` carry `lockstep:begin` / `lockstep:end`
  markers around `DecisionError`, the response types and the response
  handling. The OpenClaw plugin ships a verbatim copy of those blocks (it
  has no runtime dependencies on purpose), and its test suite fails when the
  copy drifts from this package.

## 0.1.4

Published 2026-09-05.

### Added

- The `artzain login` profile (`~/.artzain/credentials.toml`, `[default]`
  table; `COGNEXUS_CREDENTIALS_PATH` overrides the path) is read after
  `configure()` and the environment, the way the Python SDK does it — the
  "run `artzain login`" advice in the missing-key error could not work
  before. Read through `process.getBuiltinModule("node:fs")`, so the module
  stays importable on other runtimes; on Node < 20.16 / 22.3 the profile is
  simply absent. `readProfile()` and `credentialsPath()` are exported.

### Fixed

- `postSdkEvent()` and `fetchApiKeyIdentity()` called `fetch` with no
  `AbortSignal`, so a stalled server left the call pending forever. Both
  take an optional `timeoutMs` (default 10 000); `postSdkEvent()` still
  returns `false` on abort and `fetchApiKeyIdentity()` throws
  `DecisionError`.

## 0.1.3

Published 2026-08-25 through npm Trusted Publishing. No API change
recorded — this changelog starts from the tree as imported that day.

## 0.1.2

Published 2026-08-23. First release through npm Trusted Publishing (OIDC,
Sigstore provenance; `npm audit signatures` verifies it). Registry
description cleaned up; no runtime change.

## 0.1.1

Published 2026-08-17. The default base URL moved to the app origin,
`https://app.cognexuslabs.ai`, so a fresh install resolves without
`COGNEXUS_API_BASE_URL`.

## 0.1.0

Published 2026-08-16 from `CogNEXUSlabs/cognexus-tools`. First release:
`configure()`, `decide()` (remote-only — a missing key throws
`DecisionError`, no offline guard), `postSdkEvent()` and
`fetchApiKeyIdentity()`; zero runtime dependencies, Node >= 18.
