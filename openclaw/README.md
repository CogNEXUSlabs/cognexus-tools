# `@cognexuslabs/openclaw-artzain`

OpenClaw **plugin** that registers `api.on("before_tool_call", …)` and calls
the ArtzAIn Decision API before a host tool runs. `deny`, `review`, and
engine refusals (HTTP 503 / missing key) return `{ block: true }`.

This is pattern C. Envelope pattern B (model `base_url` swap) is still
[`docs/sdk/recipes/openclaw-provider.json5`](../../docs/sdk/recipes/openclaw-provider.json5).

## What this is not

- Not a Connectors-panel card.
- Not published from the engine repository. Dest
  (`CogNEXUSlabs/cognexus-tools`) publishes the npm package through Trusted
  Publishing, with provenance, on an `openclaw-v*` tag. The ClawHub listing
  ([`clawhub/SKILL.md`](clawhub/SKILL.md)) points at that package; it is not
  a code bundle.
- Not a mapping of ArtzAIn `review` onto OpenClaw `/approve`.

## Install

```bash
openclaw plugins install @cognexuslabs/openclaw-artzain
```

To try a change that is not released yet, install the folder from a
checkout instead, dest or the engine dual-home:

```bash
openclaw plugins install ./openclaw       # CogNEXUSlabs/cognexus-tools
openclaw plugins install ./sdk/openclaw   # the engine repository
```

Set `COGNEXUS_API_KEY` on the Gateway (sandbox key from `/get-a-key`, **not**
a dashboard JWT and **not** an envelope `cnxe_…` key). Optional:
`COGNEXUS_API_BASE_URL`, or plugin config `apiKey` / `baseUrl` / `agentDid`.

On the hosted service the agent id on your decisions has to be one your
account has declared, or every gated call comes back `deny` with
`agent '<id>' not in registry`. Turn on announce (below) and move the
agent's row to **sanctioned** in the Agent registry, or generate the key with
**Bind to agent id** set to that id (dashboard, **API keys**).

```json5
{
  plugins: {
    entries: {
      "artzain-tool-gate": {
        enabled: true,
        config: {
          // apiKey: "cnx_…",    // or COGNEXUS_API_KEY
          // baseUrl: "https://app.cognexuslabs.ai",
        },
      },
    },
  },
}
```

## Contract

| Outcome | Plugin result |
|---|---|
| `allow` | tool runs |
| `deny` | `{ block: true, blockReason }` |
| `review` | `{ block: true }` — human owns it in the ArtzAIn Review Queue |
| HTTP 503 / 401 / 422 / missing key | `{ block: true }` (fail closed) |
| a redirect (HTTP 3xx) | `{ block: true }`: not followed, so the key stays with the configured host |

## Session (v0.2.10)

Each decision carries the session the tool call belongs to as `session_id`:
the host's session key, else its session id, else the run. When the host
names the tool call, its id goes as `tool_call_id`. The engine signs both
into the decision's record, and a decision trace groups a run's decisions by
them. There is nothing to configure. A field is left out when the host does
not give it or gives a value the server would refuse, so a tool call is
never blocked over it. The gate names no parent decision.

## Kept connection (v0.2.8, default on)

The plugin keeps its connection to the Decision API open for 60 s between
gated calls, as the Python SDK does. Node's `fetch` keeps one for 4 s, so a
tool call more than 4 s after the last one paid for a new connection, a DNS
lookup and the TCP and TLS handshakes, before its decision: far from the
engine, most of the decision's time. The timeout, the redirects that are not
followed and the certificate checks are unchanged.

It applies while the Gateway runs on Node's own connection settings. A
Gateway that set its own keeps them, and the plugin's requests use them as
before: a proxy (`NODE_USE_ENV_PROXY`, undici's `ProxyAgent`) or a
certificate authority set in code. `NODE_EXTRA_CA_CERTS` works either way.
Set `COGNEXUS_KEEP_ALIVE=0` on the Gateway to turn it off.

## Instance announce (v0.2, opt-in)

Instances no scanner can reach (laptops, home labs) can self-register with
the ArtzAIn Agent Wrangler:

```json
{
  "announce": true,
  "instance": "jeans-laptop",
  "announceAgents": ["main"],
  "announceSkills": ["artzain"]
}
```

Once per process (on the first gated tool call), the plugin POSTs this
identity — **names only, never content or config** — to
`POST /api/v1/registry/announce` with the same Decision API key it already
holds. Rows land as source `openclaw` behind the standard sealed
registration gate, in the review queue like every other discovery.
`announceAgents` defaults to the hook's `agentId` (the identity on your
decision leaves), then `agentDid`. Pick a stable `instance` name (no `#`) —
changing it re-namespaces the rows. Announce is telemetry, not a gate: it
never blocks or delays tool gating, and its failure never fails closed.
Transient failures (network, 5xx, 429) retry on a later gated call; a 3xx or
4xx refusal means config — fix and restart. The success log line reports the
server's `registered/seen/blocked/deferred/failed` counts; `deferred` rows
are held by capacity and only submitted again on a re-announce, and
`failed` rows hit a server-side write error and were not stored at all —
an announce can be accepted (HTTP 200) and still catalogue nothing, so
read the counts, not the status.

## Pull enroll (v0.2.5, default on)

Agents that already hold a Decision API key pull their adapter:

```json
{
  "enroll": true,
  "instance": "jeans-laptop",
  "enrollToken": "<one-shot token from Govern / the snippet pack>"
}
```

`enrollToken` is optional. Without it the reply is `{ adapter, decision:
{ already_have_key: true }, envelope: null }` — never a `cnxe_`. Set
`enroll: false` to skip. Enroll is telemetry, not a gate: it never blocks
or delays tool gating. Transient failures retry on a later gated call; a
3xx or 4xx means config — fix and restart.
