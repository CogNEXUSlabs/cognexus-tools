# cognexus-tools

Client SDKs for the ArtzAIn decision engine, made by CogNEXUS Labs.

This is the **public home** of every ArtzAIn client package. The decision
engine itself lives in a separate private repository and dual-homes copies
for CI and guard-sync until those jobs move here.

| Package | Install | Latest | What it is |
|---|---|---|---|
| **`artzain`** | `pip install artzain` | [![PyPI version](https://img.shields.io/pypi/v/artzain)](https://pypi.org/project/artzain/) [![PyPI downloads](https://img.shields.io/pypi/dm/artzain)](https://pypi.org/project/artzain/) | Python SDK — local guards, `decide()`, CLI (`login`, `quickstart`, `init`, `audit`, `policy`, `registry`) |
| **`@cognexuslabs/artzain`** | `npm i @cognexuslabs/artzain` | [![npm version](https://img.shields.io/npm/v/@cognexuslabs/artzain)](https://www.npmjs.com/package/@cognexuslabs/artzain) [![npm downloads](https://img.shields.io/npm/dm/@cognexuslabs/artzain)](https://www.npmjs.com/package/@cognexuslabs/artzain) | TypeScript SDK — remote-only Node client (`decide`, events, identity) |
| **`@cognexuslabs/openclaw-artzain`** | `npm i @cognexuslabs/openclaw-artzain` | [![npm version](https://img.shields.io/npm/v/@cognexuslabs/openclaw-artzain)](https://www.npmjs.com/package/@cognexuslabs/openclaw-artzain) | OpenClaw `before_tool_call` plugin (deny / review / errors block; not `/approve`) |
| **`@cognexuslabs/n8n-nodes-artzain`** | `npm i @cognexuslabs/n8n-nodes-artzain` | [![npm version](https://img.shields.io/npm/v/@cognexuslabs/n8n-nodes-artzain)](https://www.npmjs.com/package/@cognexuslabs/n8n-nodes-artzain) | n8n Decision + Envelope nodes (fail closed on HTTP 503; `review` does not Wait) |
| **`@cognexuslabs/grokbot-artzain`** | `npm install -g @cognexuslabs/grokbot-artzain` | [![npm version](https://img.shields.io/npm/v/@cognexuslabs/grokbot-artzain)](https://www.npmjs.com/package/@cognexuslabs/grokbot-artzain) | Grok Bot cooperative Decision skill, opt-in announce, and pull enroll (no host intercept) |
| **`@cognexuslabs/artzain-mcp-gateway`** | `npm install -g @cognexuslabs/artzain-mcp-gateway` | [![npm version](https://img.shields.io/npm/v/@cognexuslabs/artzain-mcp-gateway)](https://www.npmjs.com/package/@cognexuslabs/artzain-mcp-gateway) | MCP server that forwards an upstream tool call only when the Decision API allows it (fails closed) |

All six are Apache-2.0 [![License](https://img.shields.io/pypi/l/artzain)](https://pypi.org/project/artzain/). `artzain` also ships the OpenShell sidecar, as
the `[openshell]` extra, as a signed image on GHCR, and with a one-command
connect script on each release ([OpenShell](#openshell-artzainopenshell)).

Each package is versioned and released on its own. Its release tag publishes
it and creates a GitHub Release carrying that version's changelog section
([python](python/CHANGELOG.md), [typescript](typescript/CHANGELOG.md),
[openclaw](openclaw/CHANGELOG.md), [n8n](n8n/CHANGELOG.md),
[grokbot](grokbot/CHANGELOG.md), [mcp-gateway](mcp-gateway/CHANGELOG.md)). The
Releases box on the repository page shows only the release marked Latest,
which is always `artzain`'s; the five npm packages' releases are in the same
[list](https://github.com/CogNEXUSlabs/cognexus-tools/releases).

Putting `decide()` into an agent's tool loop (OpenAI or Anthropic)? Start at
[Gating tool calls](#gating-tool-calls).

```
python/       # PyPI package artzain (Hatchling src-layout)
typescript/   # npm package @cognexuslabs/artzain
openclaw/     # npm package @cognexuslabs/openclaw-artzain
n8n/          # npm package @cognexuslabs/n8n-nodes-artzain
grokbot/      # npm package @cognexuslabs/grokbot-artzain
mcp-gateway/  # npm package @cognexuslabs/artzain-mcp-gateway
images/       # the OpenShell sidecar image (ghcr.io/cognexuslabs/artzain-openshell-sidecar)
tools/        # standalone scripts: the decide latency benchmark
```

Engine dual-home paths (private repo): `pypi-package/`, `sdk/typescript/`,
`sdk/openclaw/`, `sdk/n8n/`, `sdk/grokbot/`, `sdk/mcp-gateway/`. Seed with `scripts/seed_cognexus_tools.sh` from
the engine tree.

## Go further with ArtzAIn

The local guards in the `artzain` Python package stay free, offline, and
unmetered. A free
[Open](https://app.cognexuslabs.ai/?utm_source=github&utm_medium=readme)
account adds the hosted control plane every client here talks to: each
`decide()` result is sealed as a signed, hash-chained receipt you can export
and check offline. Open needs no card, does not expire, and keeps receipts
for 30 days (10,000 sealed decisions per month, a soft cap that never blocks
a decision).

- Create an Open account, then run `artzain login` to write a key to
  `~/.artzain/credentials.toml`.
- Get `allow`, `deny`, or `review` from the hosted engine, already sealed
  when the answer comes back.
- Open Account, Event Logs in the dashboard, and group work with the
  Tokens-to-Outcomes view.
- Export an evidence bundle with `artzain audit export --profile eu-ai-act`
  and check it with `artzain audit verify` on a machine that never talks to
  the server. From artzain 0.6.70 a bundle whose deployment holds a
  certificate under the CogNEXUS Labs Evidence Root verifies as ATTESTED. A bundle
  without one still verifies as intact, with every signature checked against the keys it carries, and the verifier says so.
- Need a longer retention window, more volume, or the compliance bundles?
  Paid plans start at Build. See
  [pricing](https://cognexuslabs.ai/pricing?utm_source=github&utm_medium=readme).

## Privacy and telemetry

With no API key, the Python SDK sends nothing. `post_sdk_event` returns
immediately.

With a key, the first event in a process is preceded by one `sdk_session`
(`source` `pypi_sdk`). Its payload is `package`, `version`, `python`, and
`platform`. Every event is `POST /api/events` with `event_type`, `source`,
`payload`, `level`, and `title`. A payload may also carry `tokens_in` and
`tokens_out`, and a redacted `user_prompt` when this process has noted one
and the event is not already carrying the screened text as its preview.
Posts are queued on a background thread, at most 1000 waiting. A full queue
drops the new row.

Prompt-defense clean scans are posted whenever a key is set, unless
`COGNEXUS_PROMPT_DEFENSE_CLOUD_PASSES=0`. A `prompt_defense` payload carries
`defense_record_version`, `request_id`, `outcome`, `reason`, `surface`,
`component_source`, `policy`, `latency_ms`, `model_id`, `input_sha256`,
`preview` (96 characters), `kind`, `action`, `threat`, `injection_type`,
`confidence`, `patterns`, `pattern_count`, and `user_id`. The preview masks
SSN, card, IBAN, NINO, and `key=value` secrets. Other text is previewed as
written. A `policy_enforcement` payload adds `violation_count`, `rule_ids`,
and `rules_checked`, and names the policy `ClientPolicy-DocumentDerived`.
A `prompt_static_audit` payload carries `outcome`, `reason`, `grade`,
`score`, `coverage`, `missing`, `context`, and `prompt_hash`. Kill-switch
and destructive-guard events (`agent_kill_switch`,
`destructive_action_guard`) carry `defense_record_version`, `request_id`,
`outcome`, `reason`, `surface` `agent_action`, `component_source`, `policy`
(`Agent-Kill-Switch` or `Destructive-Action-Guard`), `input_sha256`,
`preview`, `run_id`, `user_id`, `agent_id`, `severity`, and `rule_ids`.

The event table and the clean-scan switch are also in the Python package
README (`python/README.md` here, `pypi-package/README.md` in the engine
tree), under "Dashboard event logs".

The TypeScript SDK posts only when the caller invokes `postSdkEvent`:
`event_type`, `title`, `level`, and `payload`, with `X-Api-Key`. Nothing is
sent automatically.

Grok Bot and OpenClaw announce only when `announce` is exactly true. The
post is names only: the instance, agent ids, and skill slugs, capped at 50
agents, 100 skills, 200 characters a name, and 120 characters for the
instance. A longer agent list is several calls of at most 25, under that
name cap and under 25 new rows on one call. `announce` sends the current
profile's agent, and `--all-profiles` sends every profile. An agent
announced within 24 hours is skipped unless `--force`.
`grokbot-artzain coverage --since <ISO time>` lists actions in the shim log,
the gateway log, and the action journal that have no decision id, and posts
one action count per agent. The MCP gateway writes its log from 0.1.2, one
line per call it forwards after an allow; 0.1.1 wrote none.
Enroll is on by default. It posts the same names to
`POST /api/v1/registry/enroll`. A `decide` skips that post when this CLI
version already enrolled for the same base URL, key and Bot within
`GROKBOT_ENROLL_TTL_HOURS` (default 24). Turn it off with
`GROKBOT_ENROLL=false` or `--no-enroll`, or with `enroll: false` in
OpenClaw.

Every request the Python SDK (`artzain`), its CLI and its GUI proxy make
identifies itself as `artzain-python-sdk/<version>`. `COGNEXUS_CLI_USER_AGENT`
replaces that User-Agent for an edge that still challenges it.
(`COGNEXUS_SDK_BROWSER_HEADERS`, the browser-like header switch kept since
0.6.11, was removed in 0.6.65 and has no effect.)

## Python (`artzain`)

```bash
pip install artzain
# optional extras:
pip install "artzain[verify]"   # offline Ed25519 signature verification
pip install "artzain[policy]"   # policy bundle signing (keygen/sign)

export COGNEXUS_API_KEY=cnx_…
artzain login
artzain quickstart

# artzain 0.6.32
artzain init --framework openshell
artzain registry list --source openshell
```

`init --framework openshell` writes `artzain_openshell_policy.yaml`: a
network policy that allows the Decision API and a local inference host
with enforcement on, and skill text that proposes a `policy.local` rule
and waits. The command does not run that file as Python. `registry list`
and `registry export` accept `--source openshell`. Releases through
0.6.31 do not contain either command.

```python
import artzain

d = artzain.decide(
    action="send_email",
    target="crm:contact:123",
    payload=draft_email_text,
    kind="model_output",
)
if d["outcome"] == "allow":
    actually_send()
```

Zero mandatory runtime dependencies. Offline `decide()` runs the same local guards when no API key is set (`offline: true`, no audit seal).

See [`python/README.md`](python/README.md) for guards, CLI, and extras.

## Gating tool calls

`artzain` does not hook your LLM client, and nothing intercepts tool calls
automatically. You place `decide()` in the gap between the model proposing a
tool call and your code executing it. That gap is the control point.

```text
user input ──► screen_user_input() ──► model ──► tool call ──► decide() ──► execute
```

| `decide()` argument | Comes from |
|---|---|
| `action` | the tool name the model chose |
| `target` | the resource the call touches, read out of the arguments |
| `payload` | the whole call as JSON: `{"tool": <name>, "arguments": {…}}` |
| `kind` | `"tool_call"`: shape and contract checks on the engine, plus the destructive-action guard |

Only `allow` runs the tool; `review` means a human decides first. `decide()`
raises `DecisionError` on any non-2xx response or when the engine cannot be
reached. Treat that as `deny`. The destructive-action, injection, policy and
PII screens read the serialized call, and every string in it as the tool
receives them: JSON-decoded, including JSON inside a string such as a
stringified `arguments`. The destructive-action screen reads each string on
its own; the others read the strings together, so one argument can change the
result for another. The conduct rules count a client word in any value of the
call; an argument or tool name counts only when it holds the profanity as
well. The PII screen runs on the engine only. A line of only `---` or three
backticks in an argument comes back `review`; inline base64 or escape
sequences written out as text can come back `deny`. Parse arguments with a
strict JSON parser and send the parsed call, as the examples do. The
destructive-action screen also reads a list of strings joined, as an argv list
runs, but a command a tool assembles from separate fields (a `cmd` beside its
`args`) is not seen whole: screen that command inside the step as well
(`screen_agent_action()`).

**OpenAI-style.** Tool calls arrive as a `tool_calls` array and
`function.arguments` is a JSON string. Append the assistant message before the
tool results that answer it.

```python
import json
import artzain

msg = client.chat.completions.create(model=..., messages=messages, tools=tools).choices[0].message
messages.append(msg)

for tc in msg.tool_calls or []:
    name = tc.function.name
    try:
        args = json.loads(tc.function.arguments)
    except json.JSONDecodeError:
        args = None

    if not isinstance(args, dict):
        d = {"outcome": "deny"}  # unparseable arguments: never run them
    else:
        try:
            d = artzain.decide(
                action=name,
                target=str(args.get("id") or args.get("to") or "unknown")[:300],
                payload=json.dumps({"tool": name, "arguments": args}, ensure_ascii=False),
                kind="tool_call",
            )
        except artzain.DecisionError:
            d = {"outcome": "deny"}  # the engine did not decide: fail closed

    result = dispatch(name, args) if d["outcome"] == "allow" else f"Not run ({d['outcome']})."
    messages.append({"role": "tool", "tool_call_id": tc.id, "content": str(result)})
```

**Anthropic.** Tool calls arrive as `tool_use` content blocks and
`block.input` is already a dict. Answer every block with a `tool_result`,
denied ones included: the API requires the pair, and a model told it was
blocked usually re-plans instead of retrying the same call.

```python
import json
import artzain

resp = client.messages.create(model=..., messages=messages, tools=tools, max_tokens=1024)

results = []
for block in (b for b in resp.content if b.type == "tool_use"):
    try:
        d = artzain.decide(
            action=block.name,
            target=str(block.input.get("id") or block.input.get("to") or "unknown")[:300],
            payload=json.dumps({"tool": block.name, "arguments": block.input}, ensure_ascii=False),
            kind="tool_call",
        )
    except artzain.DecisionError:
        d = {"outcome": "deny"}  # the engine did not decide: fail closed

    allowed = d["outcome"] == "allow"
    results.append({
        "type": "tool_result",
        "tool_use_id": block.id,
        "content": str(dispatch(block.name, block.input)) if allowed else f"Not run ({d['outcome']}).",
        "is_error": d["outcome"] == "deny",
    })

if resp.content:
    messages.append({"role": "assistant", "content": resp.content})
if results:
    messages.append({"role": "user", "content": results})
```

Serialize with `ensure_ascii=False`, as both examples do. Escaped, each
non-ASCII character takes six characters of the payload limit (twelve above
U+FFFF, as for most emoji). Offline screens before artzain 0.6.16, and engines
without this change, read a run of those escapes as an encoding attack; current
screens still do when the escaped characters are invisible.

**Cover every tool, not every call site.** Put `decide()` in the one function
your agent dispatches tools through, so a tool added later is gated by
construction. Then make forgotten tools stop: declare the known ones in your
team's policy bundle and escalate the finding an undeclared tool draws.

```json
"guard_config": {
  "tool_contracts": {
    "send_email": { "required_args": ["to"] },
    "*": { "deny_unknown_tools": true }
  },
  "resolution": { "medium": "review" }
}
```

Without the `resolution` line an undeclared tool is only an advisory finding,
and the line escalates every `medium` vote, not just this one. `reasons` names
the tool and says the bundle escalated the call; a batch's other findings are
on the `tool-call-contract` vote in `contributing_agents`. Contracts are checked
only for `kind="tool_call"`, on a running engine with the bundle active
(`artzain local up` is enough). Offline, with no API key, `decide()` runs the
local guards only: `offline: true`, nothing sealed, no shape check, no bundle.
A call allowed offline can come back `review` or `deny` once you connect.

The full guide covers `decide()` versus `screen_agent_action()`, where
intent-level gating stops, and choosing what to gate:
[cognexuslabs.ai/install#tool-calls](https://cognexuslabs.ai/install#tool-calls).

## TypeScript (`@cognexuslabs/artzain`)

```bash
npm install @cognexuslabs/artzain   # Node >= 18, zero runtime dependencies
```

```ts
import { configure, decide, DecisionError } from "@cognexuslabs/artzain";

configure({ apiKey: process.env.COGNEXUS_API_KEY });

const decision = await decide({
  action: "send_email",
  target: "crm:contact:123",
  payload: draftEmailBody,
});
```

Remote-only: a missing API key throws. Use the Python SDK where offline guard parity matters.

See [`typescript/README.md`](typescript/README.md).

## OpenClaw (`@cognexuslabs/openclaw-artzain`)

```bash
npm i @cognexuslabs/openclaw-artzain
openclaw plugins install ./openclaw
```

The plugin registers `api.on("before_tool_call", …)` and calls
`POST /api/v1/decisions`. `deny`, `review`, and transport errors set
`{ block: true }`. It does **not** map ArtzAIn `review` onto OpenClaw
`/approve`. ClawHub listing is dest Trusted Publishing, not a tag from
the engine repo.

See [`openclaw/README.md`](openclaw/README.md).

## n8n (`@cognexuslabs/n8n-nodes-artzain`)

```bash
npm i @cognexuslabs/n8n-nodes-artzain
```

Two nodes:

- **ArtzAIn Decision** — `POST /api/v1/decisions` with Allow / Review / Deny outputs. HTTP 503 fails closed. `review` is a third output, not an n8n Wait node.
- **ArtzAIn Envelope** — `POST /api/v1/envelope/v1/chat/completions` with an envelope credential (`cnxe_…`). Not the Decision API.

See [`n8n/README.md`](n8n/README.md).

## Grok Bot (`@cognexuslabs/grokbot-artzain`)

```bash
npm install -g @cognexuslabs/grokbot-artzain
grokbot-artzain --version
grokbot-artzain doctor
```

`doctor` checks Node, the command on PATH, this version, the skill text,
the key and the address. It exits 0 when no check failed and 1 when a
check failed. `--json` prints the checks. `--offline` skips the comparison
with the latest version on npm. The key check is an enroll request and
counts against the enroll limit. It sends no decision request. On Windows
the PATH check also looks for `grokbot-artzain.cmd` and the PowerShell
execution policy.

`grokbot-artzain upgrade` prints the install command for this copy and runs
it only with `--yes`. On Windows the command is `npm.cmd`, and the output
says to open a new shell. `--skill` with `--yes` copies the packaged
`SKILL.md` after a one-line summary. A path outside the directory for this
install is refused unless `--force` is set. It does not read or change the key.

Install it with `-g`, where the Bot runs its commands: the skill tells the
Bot to run the `grokbot-artzain` command, and only a global install puts
that on the PATH. Then set `COGNEXUS_API_KEY` (a Decision API key, `cnx_…`). `MYAPP_API_KEY` is not a key. When it is the only name set, this release warns on stderr and the command has no key.
Then add [`grokbot/SKILL.md`](grokbot/SKILL.md) to the Bot as a skill, in
the Grok Bot app. On the ArtzAIn dashboard, API keys has an optional Bind
to agent id field for that Bot's agent id. The account switch
`enforce_grokbot_identity_binding` (default off) refuses a grokbot decide
whose bound key asserts a different agent id, HTTP 422 `identity_binding`,
before the engine. `COGNEXUS_IDENTITY_BINDING` stays the deployment-wide
mode. After an update, `grokbot-artzain skill --check <path>`
compares that saved skill with the package and says current or behind.
`decide --queue` stores a request when the engine cannot be reached and
still exits 2. `queue retry` sends it again with its original request id,
and the outcome is recorded only. An entry older than 48 hours is dropped,
with a note. `--model` and `--workload` are `model_id` and `workload_id`.
`--session`, `--parent` and `--on-behalf-of` are sent in `context`. The
engine seals them on leaf version 2 as `session_id`, `parent_decision_ids`
and `on_behalf_of`. `--cites-review` stays in `context`, and the decision
it names is sealed as a parent too. The rest of
`context` is not in the signed leaf.

Cooperative skill (pattern C): Grok Bot has no host `before_tool_call`
intercept, so the Bot itself runs `grokbot-artzain decide` before a
side-effect. `grokbot-artzain init --bot <name>` saves a profile. `--profile` or `GROKBOT_BOT` selects it. Flag, then environment, then profile, then the default. `COGNEXUS_AGENT_DID` is the agent id when `GROKBOT_AGENT_ID` is unset. A decide with no agent id uses `grokbot-agent` and says so on stderr. `GROKBOT_REQUIRE_IDENTITY=1` exits 2 before any network call. `MYAPP_API_KEY` is not a key. When it is the only name set, this release warns on stderr and the command has no key. `decide` prints one JSON line. `next_step` is `run` on allow,
`wait for review` on review, and `do not run` otherwise. `decision_id` is
its own field when the engine returned a decision. `--payload-file -` reads
the tool-call JSON from standard input; an empty or unreadable standard
input exits 2 and the engine is not asked. `deny`, `review`, and transport
errors fail closed. Every
decide sends `product` as `grokbot-artzain@` the command's version.
`COGNEXUS_GROKBOT_MIN_VERSION` is read on each decide and applies only when
the account switch `enforce_grokbot_min_version` is on (default off). A
`grokbot-artzain` below that version is HTTP 422 `client_too_old`, before
the engine decides, so nothing is sealed and nothing is billed. The command
prints `REFUSED: this grokbot-artzain is older than the minimum this account accepts. Run grokbot-artzain upgrade.`
A decide with no product is not this refusal.
`grokbot-artzain decide --tool <connector tool name>` maps that name onto a
taxonomy action and a target (`slack:channel/C123`,
`github:repo/Quantumskipper/CogNEXUS`). The action is the payload's `tool`
field, which is what policy rules read. A name that is not listed is
`unknown_tool`. `--action` still works and wins when both are given. The
map is `src/taxonomy.json` in this package.
`grokbot-artzain decide --cites-review <decision id>` sends
`context.cites_review`. Context is an idempotency input, so the re-ask is
decided again. `grokbot-artzain review-status <decision id>` reads
`GET /api/v1/decisions/{decision_id}/review` and prints `pending`,
`approved`, or `rejected`. It cannot change the review. The gate
runs on the Grok Bot box, with no `machineId`, even when the action itself
targets a user computer. Decide on the box first, then use the
machine-targeted tool only for the approved action
([Where to run the gate](grokbot/SKILL.md#where-to-run-the-gate)). A message
to another Bot is `send_agent_message`, with the recipient in
`--arg "to=<agent id>"`. `GB-AGENT-MSG` in the recipe is medium and matches
a `to` that is not one of the team's Bot names. That call is not an external
send: `GB-EXT-MSG` does not apply to it. The setup
steps, the Windows notes, opt-in announce and default-on pull enroll are in
[`grokbot/README.md`](grokbot/README.md).

## MCP gateway (`@cognexuslabs/artzain-mcp-gateway`)

```bash
npm install -g @cognexuslabs/artzain-mcp-gateway
artzain-mcp-gateway --config gateway.json
```

An MCP server that proxies the upstream MCP servers in `gateway.json`. It
lists each upstream tool as `<upstream>__<tool>` and forwards a
`tools/call` only when the Decision API returns `allow`. A deny, a review,
and an outage return `isError`, and the upstream is not called. Connectors
that Grok Bot authenticates with its own OAuth may not route through it.
See [`mcp-gateway/README.md`](mcp-gateway/README.md).

## OpenShell (`artzain[openshell]`)

`artzain` carries a sidecar that binds an NVIDIA OpenShell gateway to
ArtzAIn: the gateway calls it before each governed write, and it decides
through the Decision API and fails closed. The `[openshell]` extra adds what
the gateway's gRPC interceptor needs (`grpcio`, `protobuf`,
`cryptography`).

**Connect a gateway with one command.** From 0.6.37, each `python-v<version>`
release here carries `connect-<version>.sh` and its `.sha256`. On the
gateway's host, as the user the gateway runs as, with the enroll token and
configuration digest ArtzAIn issues once the gateway's connect is approved:

```bash
curl -fsSLO https://github.com/CogNEXUSlabs/cognexus-tools/releases/download/python-v0.6.80/connect-0.6.80.sh &&
echo '<the SHA-256 you were shown>  connect-0.6.80.sh' | sha256sum -c - &&
export ARTZAIN_ENROLL_TOKEN='<the token you were given>' &&
sh connect-0.6.80.sh --config-digest <the digest you were shown>
```

Keep the `&&`: a failed download or check then stops the run before the
token is exported or anything runs.

The script checks its own pinned uv by SHA-256, installs artzain and what
it needs into an environment of its own, every wheel checked against the
SHA-256 the script carries, and runs `artzain connect openshell up`, which installs the sidecar as a systemd user service beside
the gateway that OpenShell's deb or rpm package runs (or beside the OpenShell
snap's gateway, as a service of a gateway's Docker Compose project, or, on a
Mac, as a launchd agent beside Homebrew's gateway).
`artzain connect openshell status`, `doctor`, `rotate-key` and `remove` run
from where the script says. Linux on x86_64 or aarch64, or macOS on Apple
silicon (from 0.6.48; check the script with `shasum -a 256 -c -` there).

**Works with NVIDIA OpenShell**, release by release: each row is an `artzain`
release whose sidecar passed conformance against that OpenShell release.

<!-- openshell-compat:begin -->
| artzain | OpenShell | Verified |
|---|---|---|
| 0.6.77 | 0.1.12 | 2026-12-13 |
| 0.6.76 | 0.1.12 | 2026-12-11 |
| 0.6.75 | 0.1.12 | 2026-12-09 |
| 0.6.74 | 0.1.12 | 2026-12-09 |
| 0.6.80 | 0.1.11 | 2026-12-31 |
| 0.6.79 | 0.1.11 | 2026-12-29 |
| 0.6.78 | 0.1.11 | 2026-12-27 |
| 0.6.77 | 0.1.11 | 2026-12-13 |
| 0.6.76 | 0.1.11 | 2026-12-11 |
| 0.6.75 | 0.1.11 | 2026-12-09 |
| 0.6.74 | 0.1.11 | 2026-12-09 |
| 0.6.73 | 0.1.11 | 2026-12-06 |
| 0.6.72 | 0.1.11 | 2026-12-03 |
| 0.6.72 | 0.1.9 | 2026-12-03 |
| 0.6.71 | 0.1.9 | 2026-11-25 |
| 0.6.70 | 0.1.9 | 2026-11-24 |
| 0.6.69 | 0.1.9 | 2026-11-21 |
| 0.6.68 | 0.1.8 | 2026-11-13 |
| 0.6.67 | 0.1.8 | 2026-11-13 |
| 0.6.66 | 0.1.8 | 2026-11-10 |
| 0.6.65 | 0.1.8 | 2026-11-10 |
| 0.6.64 | 0.1.7 | 2026-11-05 |
| 0.6.63 | 0.1.7 | 2026-11-04 |
| 0.6.62 | 0.1.6 | 2026-10-30 |
| 0.6.61 | 0.1.6 | 2026-10-30 |
| 0.6.60 | 0.1.6 | 2026-10-29 |
| 0.6.59 | 0.1.6 | 2026-10-28 |
| 0.6.59 | 0.1.5 | 2026-10-27 |
| 0.6.58 | 0.1.5 | 2026-10-25 |
| 0.6.57 | 0.1.5 | 2026-10-23 |
| 0.6.56 | 0.1.5 | 2026-10-22 |
| 0.6.55 | 0.1.5 | 2026-10-21 |
| 0.6.55 | 0.1.4 | 2026-10-20 |
| 0.6.54 | 0.1.4 | 2026-10-17 |
| 0.6.52 | 0.1.4 | 2026-10-14 |
| 0.6.51 | 0.1.4 | 2026-10-14 |
| 0.6.50 | 0.1.3 | 2026-10-13 |
| 0.6.48 | 0.1.3 | 2026-10-12 |
| 0.6.47 | 0.1.3 | 2026-10-11 |
| 0.6.46 | 0.1.3 | 2026-10-11 |
| 0.6.45 | 0.1.3 | 2026-10-10 |
| 0.6.44 | 0.1.3 | 2026-10-10 |
| 0.6.43 | 0.1.3 | 2026-10-09 |
| 0.6.70 | 0.1.2 | 2026-11-24 |
| 0.6.69 | 0.1.2 | 2026-11-21 |
| 0.6.68 | 0.1.2 | 2026-11-13 |
| 0.6.67 | 0.1.2 | 2026-11-13 |
| 0.6.66 | 0.1.2 | 2026-11-10 |
| 0.6.65 | 0.1.2 | 2026-11-10 |
| 0.6.64 | 0.1.2 | 2026-11-05 |
| 0.6.63 | 0.1.2 | 2026-11-04 |
| 0.6.62 | 0.1.2 | 2026-10-30 |
| 0.6.61 | 0.1.2 | 2026-10-30 |
| 0.6.60 | 0.1.2 | 2026-10-29 |
| 0.6.59 | 0.1.2 | 2026-10-27 |
| 0.6.58 | 0.1.2 | 2026-10-25 |
| 0.6.57 | 0.1.2 | 2026-10-23 |
| 0.6.56 | 0.1.2 | 2026-10-22 |
| 0.6.55 | 0.1.2 | 2026-10-20 |
| 0.6.54 | 0.1.2 | 2026-10-17 |
| 0.6.52 | 0.1.2 | 2026-10-14 |
| 0.6.51 | 0.1.2 | 2026-10-14 |
| 0.6.50 | 0.1.2 | 2026-10-13 |
| 0.6.48 | 0.1.2 | 2026-10-12 |
| 0.6.47 | 0.1.2 | 2026-10-11 |
| 0.6.46 | 0.1.2 | 2026-10-11 |
| 0.6.45 | 0.1.2 | 2026-10-10 |
| 0.6.44 | 0.1.2 | 2026-10-10 |
| 0.6.43 | 0.1.2 | 2026-10-09 |
| 0.6.37 | 0.1.2 | 2026-10-04 |
<!-- openshell-compat:end -->

**The sidecar as an image**, for a gateway that runs in containers:
`ghcr.io/cognexuslabs/artzain-openshell-sidecar:<artzain version>`, built
here from the published wheel for linux/amd64 and linux/arm64, signed and
SBOM-attested keylessly by `sidecar-image.yml` at its `sidecar-v<version>`
tag (see [Releases](#releases)). Run it by digest.

## Measure decide latency yourself

[`tools/bench_decide.py`](tools/bench_decide.py) makes real decisions with
your own API key and prints the median, 95th and 99th percentile of the
round trip from your machine and of the engine's own time. It sends the
same short request as the probes behind the published figures at
[status.cognexuslabs.ai](https://status.cognexuslabs.ai/#latency), so the
two compare like for like. Standard library only, Python 3.10 or later.

```bash
export COGNEXUS_API_KEY=cnx_…
python tools/bench_decide.py                  # 50 requests on one warm connection
python tools/bench_decide.py --cold --json    # and each on a new connection, as JSON
python tools/bench_decide.py --url http://127.0.0.1:8000   # an engine of your own
```

Every request is a real decision: sealed into your audit chain and counted
against your plan, so a plan with a daily cap spends it. A `429` is waited
out for as long as the engine asks. The key is never printed. A long request,
or one that needs the PII screen, takes the engine longer than this one.

The benchmark decides as the agent `bench:latency`. The hosted service
denies an agent your account has not declared, so with an ordinary key each
of these decisions is timed and sealed as a `deny`. To measure an allowed
decision, as the published figures do, use a key bound to that id: in the
dashboard, **API keys**, **Bind to agent id** `bench:latency`.

## Development

Python (3.10 to 3.14):

```bash
cd python
pip install pytest httpx cryptography pyyaml
PYTHONPATH=src pytest tests/ -q
```

TypeScript (Node ≥ 18):

```bash
cd typescript
npm ci
npm run build   # tsc → dist/
npm test        # vitest
```

OpenClaw plugin, n8n nodes, Grok Bot skill, and MCP gateway:

```bash
cd openclaw && npm ci && npm test && npm run build
cd ../n8n && npm ci && npm test && npm run build
cd ../grokbot && npm ci && npm test && npm run build
cd ../mcp-gateway && npm ci && npm test && npm run build
```

## Releases

- Python: push tag `python-v<version>` (must match `__version__` in `python/src/artzain/__init__.py`; `pyproject.toml` reads it from there). Publishes through a PyPI **Trusted Publisher** — no token, and each artifact carries a PEP 740 attestation. Do not add a `password:` to the publish step: an unset secret still takes the OIDC path at the pinned action version, so the line sits harmless until someone sets the secret — and then the release silently becomes a token publish with no attestation.
- TypeScript: push tag `sdk-ts-v<version>` (must match `typescript/package.json`). Publishes through npm **Trusted Publishing** (OIDC) — no token; npm generates the provenance itself, and `npm audit signatures` verifies it.
- OpenClaw plugin: push tag `openclaw-v<version>` (must match `openclaw/package.json`).
- n8n nodes: push tag `n8n-v<version>` (must match `n8n/package.json`).
- Grok Bot skill: push tag `grokbot-v<version>` (must match `grokbot/package.json`).
- MCP gateway: push tag `mcp-gateway-v<version>` (must match `mcp-gateway/package.json`).
- OpenShell sidecar image: push tag `sidecar-v<version>` (must be the `artzain` version `images/openshell-sidecar/artzain.lock` names, which is written after that version is on PyPI). `sidecar-image.yml` builds it from the published wheel for linux/amd64 and linux/arm64, pushes it to `ghcr.io/cognexuslabs/artzain-openshell-sidecar`, runs what it pushed, then signs the digest and attests an SBOM, keyless, as that workflow at that tag.
- All five npm packages publish through the same `publish-npm.yml` (npm **Trusted Publishing**, OIDC, no token) — each package's npmjs.com binding names that one workflow file. The **first** publish of a new package is an owner bootstrap, because npm only binds a trusted publisher to a package that already exists; the steps live in the engine repo's `scripts/cognexus-tools-seed/APPLY.md`. Do not publish from the engine repo, and never use a bare `v*` tag here.

Nothing publishes from a developer machine (WS-8): the tag is the release, and
the workflows here hold the only credentials involved.

## Security

Please see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. Portions of the Python guards are derived from
[microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit)
(MIT); notices are in [NOTICE](NOTICE) and the vendored source files.
