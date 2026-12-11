# Changelog

All notable changes to `@cognexuslabs/openclaw-artzain`. Headings are the
bare version (`## 0.2.2`): the mirror's `publish-npm.yml` cuts the GitHub
release notes for tag `openclaw-v<version>` from the matching section.

## 0.2.13

### Changed

- Docs: the README names the Agent registry, which is the panel where a row moves to sanctioned. The plugin's code is unchanged.

## 0.2.12

### Added

- A vote's type carries the optional `limits` field the engine sends on the
  `guideline-limit` and `guideline-limit-log` votes, the same
  `GuidelineLimitRecord` as `@cognexuslabs/artzain` 0.1.15. Types only: the
  plugin's behaviour is unchanged.

## 0.2.11

### Changed

- Docs: the README says what the hosted service answers a gated call from
  an agent its account has not declared (`deny`, with `agent '<id>' not in
  registry`), and the two ways to declare the agent: turn on announce and
  move its row to sanctioned in the Agent Catalog, or use a key bound to its
  id. The plugin's code is unchanged.

## 0.2.10

### Added

- **The gate sends the session a tool call belongs to.** Each decision now
  carries `session_id`: the host's session key, else its session id, else
  the run. It also carries `tool_call_id` when the host names the tool call.
  The engine signs both into the decision's record, and a decision trace
  groups a run's decisions by them. Nothing to configure. A field is left
  out when the host does not give it, or gives a value the server would
  refuse (a control character), so no tool call is blocked over it. The gate
  names no parent decision. `request_id` is unchanged.

## 0.2.9

### Changed

- **The company is CogNEXUS Labs and the product ArtzAIn.** The plugin's
  display name is now "ArtzAIn tool gate" (it was "CogNEXUS tool gate"); its
  id, `artzain-tool-gate`, is unchanged, so an installed plugin and its config
  carry over. The description, README and the ClawHub `SKILL.md` name ArtzAIn
  for the Decision API, the Review Queue and the account. The copyright line
  in `LICENSE` reads "CogNEXUS Labs, LLC", the legal name.

## 0.2.8

### Changed

- **A tool call after a quiet spell no longer opens a new connection.** Node's
  `fetch` keeps an idle connection for 4 s, so a tool call more than 4 s
  after the last one paid for the DNS lookup and the TCP and TLS handshakes
  before its decision: far from the engine, most of the decision's time. The
  plugin now keeps the connection for 60 s, as the Python SDK does, while the
  Gateway runs on Node's own connection settings. A Gateway that set its own,
  a proxy or a certificate authority set in code, keeps them, and the
  requests go out on them as before. `COGNEXUS_KEEP_ALIVE=0` turns it off.

## 0.2.7

### Changed

- A base URL the server redirects, `http://` to `https://` say, now blocks
  every gated tool call, where a 307 or 308 used to be followed once the key
  had gone out in cleartext: set it to the address the API answers on.
- Announce and enroll end the request on a refusal, whose body they do not
  read, so a large body no longer holds the connection until garbage
  collection.

### Fixed

- **A redirect no longer takes the Decision API key to another host.** The
  gate's Decision call, announce and enroll let `fetch` follow redirects,
  and `fetch` sends the request again, key included, to wherever a redirect
  points, another host included (after a 307 or 308, with its body). They
  no longer follow one. A 3xx on the Decision call blocks the tool call
  (fail closed) with a reason that names the status and the redirect;
  announce and enroll log it as a refusal and do not retry until the process
  restarts. Same fix as `@cognexuslabs/artzain` 0.1.9, whose request types
  `client.ts` remains a verbatim copy of.
- **A failed request is reported without its error's text.** The gate's
  block reason, `postDecision()`'s `DecisionError`, and the announce and
  enroll log lines and results quoted the error `fetch` rejected with. That
  text can carry what a log must not: `fetch` quotes a header value it
  refuses, so an API key with a line break in it was quoted in full, and it
  quotes a base URL that holds a user name and password. They now name the
  error's kind (for `fetch`'s "fetch failed", its cause's, whose text is
  left out too: a certificate issued for another name puts the host in it)
  and where the base URL came from (plugin config `baseUrl`,
  `COGNEXUS_API_BASE_URL` or the default), as in `decision unavailable
  (Decision API unreachable: Error [ECONNREFUSED] (base URL from plugin
  config baseUrl)) — failing closed`. A 2xx answer that is not JSON is
  reported without the parser's text, which quotes the body, and a body
  that could not be read by the error's kind. Same fix as
  `@cognexuslabs/artzain` 0.1.9, whose response handling and `failureKind`
  `client.ts` copies verbatim.

## 0.2.6

### Changed

- README: install from npm, `openclaw plugins install
  @cognexuslabs/openclaw-artzain`, as the ClawHub listing already says. It
  said to install from a git checkout until a listing existed; a checkout
  install is now the route for an unreleased change.

### Fixed

- **The gate's Decision API call times out while reading the response, not
  only while waiting for it.** The timer was cleared once the response
  headers arrived, so a server that sent them and then stopped mid-body left
  the tool call waiting indefinitely. The deadline now covers the whole call,
  and a timeout blocks the tool (fail closed) as any other engine error does.
  A body that could not be read says so instead of blaming a "non-JSON
  body". Same fix as `@cognexuslabs/artzain` 0.1.7, whose response handling
  `client.ts` remains a verbatim copy of.

## 0.2.5

### Added

- **Pull enroll** (default on): on the first gated call the plugin POSTs
  identity (announce shape, names only) to `POST /api/v1/registry/enroll`
  with the Decision API key it already holds. The reply names the adapter
  to install and never returns a `cnxe_` unless `enrollToken` is set
  (one-shot grant from Govern / the snippet pack). Fire-and-forget; never
  blocks tool gating. Set `enroll: false` to skip.

## 0.2.4

### Changed

- README: the plugin configuration example's Decision API key sample reads
  `cnx_…`, the prefix every Decision API key has. It said `cgnx_…`. The code
  does not change.

## 0.2.3

### Fixed

- The Decision API types in `client.ts` match what the API sends.
  `AgentVote` is `name`, `verdict` (now a `DecisionOutcome`), `severity`,
  `score`, `findings` and `error`, where it declared `agent` and `reason`,
  which no response carries; `score` and `error` are `null` when unset.
  `DecisionResponse` gains the optional `warnings`. Same fix as
  `@cognexuslabs/artzain` 0.1.6, whose types these remain verbatim copies of.
  The gate's behaviour does not change.

## 0.2.2

Published 2026-09-05.

### Fixed

- **A non-JSON 2xx is a `DecisionError` now.** `postDecision()` returned
  `await resp.json()` straight from the response, so a proxy or captive
  portal answering `200 text/html` surfaced as a bare `SyntaxError`. The
  gate already failed closed on it (it blocks on any error); it now does so
  through the `DecisionError` branch, and the block reason names the HTTP
  status and the non-JSON body.
- The base-URL trailing-slash trim scans instead of using `/\/+$/`, which
  backtracked quadratically on a value made up mostly of slashes (the same
  fix the SDK's `config.ts` carries).

### Changed

- `DecisionResponse` matches the SDK's again (it had drifted to three
  fields; the server's `audit_block_id`, `contributing_agents`,
  `policy_bundle_version`, `resolution_policy` and `latency_ms` are typed
  now), and `FetchLike` gains `text()` with an optional `body`. Custom
  `fetchImpl` fakes in tests need the `text()` method.
- `DecisionError`, the response types and the response handling in
  `client.ts` are verbatim copies of `sdk/typescript/src/{errors,decide}.ts`
  between `lockstep:begin` / `lockstep:end` markers, and `lockstep.test.ts`
  fails when a copy drifts. The plugin deliberately still has no runtime
  dependency on `@cognexuslabs/artzain`: it is installed from a git checkout
  (`openclaw plugins install ./sdk/openclaw`) and loaded from `src/index.ts`
  with no install step, and each package is released from its own tag on the
  mirror with no ordering between them.

## 0.2.1

Published 2026-09-01.

### Fixed

- The announce log line now includes the server's `failed` count (rows that
  hit a server-side write error; a later announce retries them). It was
  built from four hardcoded keys, so an announce that stored nothing printed
  a clean-looking `registered 0, seen 0, blocked 0, deferred 0`. An older
  server without the key prints `failed 0`.

## 0.2.0

Published 2026-08-31.

### Added

- **Opt-in announce** (`announce: true`): the instance self-registers with
  the CogNEXUS Agent registry (`POST /api/v1/registry/announce`) from the
  first gated call, so instances no scanner can reach (laptops, home labs)
  still appear. Identity only — agent ids and skill slugs, never content —
  authenticated with the same Decision API key. Fire-and-forget: gating
  never waits on it and its failure never blocks. Attempt-once for
  successes and 4xx refusals; transient failures (network, 5xx, 429) re-arm
  for a later call. Prefers the hook's `agentId` so the announced identity
  matches the did stamped on decision leaves. Names are truncated on code
  points, not UTF-16 units, so an emoji on the boundary cannot produce the
  lone surrogate the server refuses.

## 0.1.1

Published 2026-08-27. Version-only: the first release through npm Trusted
Publishing (OIDC, Sigstore provenance), which also exercised the
`openclaw-v*` path of the mirror's publish workflow. No code change.

## 0.1.0

Published 2026-08-23 (bootstrap publish by hand; npm binds a trusted
publisher only to a package that already exists). First release: the
`before_tool_call` gate — `allow` runs the tool; `deny`, `review`, a missing
key and engine refusals (HTTP 503 / 401 / 422) return `{ block: true }`.
`review` is never mapped onto OpenClaw `/approve`.
