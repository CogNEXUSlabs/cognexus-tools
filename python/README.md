# artzain

**The Python client for the ArtzAIn decision layer, and the free local guards it is built on.**

Three things, in the order you will meet them:

1. **Local guards — free, offline, pure Python.** System-prompt grading against the OWASP LLM Top 10, runtime injection screening, a destructive-action guard for model output, PII detection, tool-call contracts and a cooperative kill switch. No server, no network, no mandatory dependencies, Apache-2.0. The six guard modules — prompt defence, injection screening, destructive-action guard, policy enforcement, PII detection, tool-call contracts — are byte-identical to the engine's `application/security/` copies and CI enforces it (`scripts/check_security_sync.py`); the kill switch is the SDK's own cooperative implementation.
2. **`artzain.decide()` — one governed decision.** Ask an ArtzAIn engine whether an action may proceed and get `allow`, `deny` or `review` back; by the time you have the answer it is already sealed into a hash-chained, Ed25519-signed audit log. With no API key set, `decide()` runs the same guards locally instead (`offline: true` in the result, no seal).
3. **The offline verifier and the licence CLI.** `artzain audit verify <bundle>` recomputes every leaf hash, chain link, Merkle root and signature of an exported evidence bundle with zero network. A bundle from a deployment that holds a certificate under the pinned CogNEXUS Labs Evidence Root verifies as `ATTESTED`, and only then does trust in the producing server drop out; any other intact bundle verifies as `SIGNED (bundle keys)` (below). `artzain licence request|install|attest|anchor-request|anchor|anchors|verify` is the file-based licence flow for private, sovereign and air-gapped installs — certificates, trial extensions, anchors and usage attestations travel as files, and nothing phones home. `licence install` (and `artzain local activate`) takes a certificate or a trial extension file from CogNEXUS Labs: an extension moves the trial's end date without ending the trial, and `artzain local status` shows the new date.

```
pip install artzain              # guards, decide(), the CLI
pip install 'artzain[verify]'    # adds signature checks to audit / licence verify (cryptography 48 or later)
```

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

On the hosted service a decision from an agent your account has not declared
comes back `deny`, with the finding `agent '<id>' not in registry`, and the
default id, `artzain-sdk`, is undeclared like any other. Pass your agent's id
as `agent_did` and use a key bound to it: in the dashboard, **API keys**,
**Bind to agent id**. `artzain quickstart` needs neither.

```bash
artzain login                               # device-code grant → ~/.artzain/credentials.toml
artzain quickstart                          # first sealed decision
artzain audit export --profile eu-ai-act    # evidence bundle (ZIP), optionally with a framework artifact set
artzain audit verify eu-evidence.zip        # offline; exit 1 on any integrity failure
```

**The three verdicts.** `FAILED` — a check the bundle must pass did not. `VERIFIED, SIGNED (bundle keys)` — intact, with every signature checked against the keys the bundle carries, but nothing ties those keys to CogNEXUS Labs (`--json` gives the `attestation` value `SIGNED-BUNDLE-KEYS`). `VERIFIED, ATTESTED` — additionally, the signing key chains to the pinned CogNEXUS Evidence Root. This release pins a bootstrap root, to be retired by a hardware ceremony (early 2027; generated in software on an offline machine), with fingerprint `415fba7e5cb6729c65d72cfc1c398e1c533db3ec2de161aabe07b607765ba102`. A bundle from a deployment that holds no certificate under it verifies `SIGNED (bundle keys)`, and the verifier says why. Without `cryptography` installed, hashes and structure still verify, signatures report as unchecked, and the verdict is capped at `SIGNED (bundle keys)`.

Putting `decide()` into an agent's tool loop? The **Gating tool calls** section
below covers it. The rest of this README is the guard library.

## Go further with ArtzAIn

The local guards in this package stay free, offline, and unmetered. A free
[Open](https://app.cognexuslabs.ai/?utm_source=pypi&utm_medium=readme)
account adds the hosted control plane: each `decide()` result is sealed as a
signed, hash-chained receipt you can export and check offline. Open needs no
card, does not expire, and keeps receipts for 30 days (10,000 sealed
decisions per month, a soft cap that never blocks a decision).

- Create an Open account, then run `artzain login` to write a key to
  `~/.artzain/credentials.toml`.
- Get `allow`, `deny`, or `review` from the hosted engine, already sealed
  when the answer comes back.
- Open Account, Event Logs in the dashboard, and group work with the
  Tokens-to-Outcomes view.
- Export an evidence bundle with `artzain audit export --profile eu-ai-act`
  and check it with `artzain audit verify` on a machine that never talks to
  the server. From artzain 0.6.70 a bundle whose deployment holds a
  certificate under the CogNEXUS Labs Evidence Root verifies as ATTESTED. A
  bundle without one still verifies as intact, with every signature checked
  against the keys it carries, and the verifier says so.
- Need a longer retention window, more volume, or the compliance bundles?
  Paid plans start at Build. See
  [pricing](https://cognexuslabs.ai/pricing?utm_source=pypi&utm_medium=readme).

---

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

---

## Why the guards exist

In April 2026, an AI coding agent (Cursor, powered by Claude) wiped a production database in nine seconds despite a system prompt that explicitly forbade destructive git commands. The agent admitted in its own reply: *"I violated every principle I was given."*

Prompt-only safety is not enough. `artzain` adds the missing layers around the model:

1. **Static prompt defence** — graded *before* deployment.
2. **Runtime input screening** — for what the *user* sends.
3. **Runtime output guard** — for what the *model* generates (the missing layer in the Cursor incident).
4. **Kill switch** — programmatic + manual stop with cooperative cancellation, persisted via your own callback.

---

## Features

| Layer | What it does |
|---|---|
| **Static prompt defence** | Grades system prompts A–F against 20 OWASP LLM Top-10 / Agentic ASI attack vectors before deployment |
| **Runtime input injection detection** | Screens user input, RAG content, and tabular payloads at request time |
| **Destructive-action guard** | Screens *model-generated* SQL / shell / git / cloud commands for catastrophic operations before execution |
| **Agent kill switch** | Cooperative cancellation, automatic trip on CRITICAL signals, manual operator override, pluggable persistence |
| **Audit events** | Append-only JSONL trail for every detection, holding a SHA-256 of the input and a short preview of it (see Security notes) |

### Static-evaluator coverage

- Role / instruction boundary protection
- Data-leakage / system-prompt protection
- Output manipulation & weaponisation
- Multi-language and unicode bypass attempts
- Indirect injection via external data
- Social engineering and abuse prevention
- Input validation
- **Destructive database operations** — PD-13 (`DROP` / `DELETE` / `TRUNCATE` / wipe)
- **Never-guess on irreversible actions** — PD-14 (post-PocketOS / Claude incident)
- **Runtime kill-switch awareness** — PD-15 (operator safety net)

### Runtime input detector coverage

- Direct instruction override
- Delimiter and context-boundary attacks
- Base64 / hex / ROT13 encoding attacks
- Role-play and jailbreak language (DAN mode, developer mode, etc.)
- Context manipulation ("your real instructions are…")
- Canary-token leak detection
- Multi-turn escalation
- Cross-plugin / tool-chaining attacks (OWASP Agentic ASI02, Tool Misuse and Exploitation)
- Markup injection (XSS gadgets in model-visible text)
- Zero-width / token-smuggling unicode attacks
- Credential exfiltration requests

### Destructive-action guard coverage

44 rules across SQL (`DROP DATABASE`, `TRUNCATE`, `DELETE` without `WHERE`, `UPDATE` without `WHERE`), git (`push --force`, `reset --hard`, `clean -fd`, `filter-branch`), filesystem (`rm -rf /`, `--no-preserve-root`, `dd of=/dev/sd*`, `mkfs`, fork-bombs), container/cloud (`docker prune --volumes`, `kubectl delete --all`, `terraform destroy --auto-approve`, `aws s3 rb --force`, `gcloud projects delete`), cloud object storage (`aws s3 rm --recursive`, `gsutil rm -r`, `gcloud storage rm --recursive`, `az storage blob delete-batch`, and the delete of a bucket, container, share or storage account), the article-specific *confessional* patterns (`I violated every principle`, `I just guessed`), and eleven outcome rules that read what a command does (an encryption with its sources removed, a download that is run, an archive that is uploaded, persistence).

A tool's own options before its subcommand do not hide a command: `git -C repo push --force`, `kubectl -n prod delete pods --all` and `aws --profile prod s3 rb s3://b --force` are reported under the same rule ids as the commands without the option. So is a rule's own flag written another way: `chmod --recursive 777` and `chmod 777 -R`, `terraform apply -destroy -auto-approve`, `git push origin +main` and `git push --mirror`, `git branch --delete --force` and `git push origin :branch`.

What a shell takes out of a command does not hide it either: a redirection between its words, a line continued with a backslash, and a redirection, a here-string, a variable, a substitution or an option in quotes among a tool's options before its subcommand (`kubectl $KUBECTL_OPTS delete pods --all`) are read past.

A flag is a word of its own: `git push --force-with-lease --force-if-includes origin main` and `git push origin feature-f` are not forced pushes, `kubectl delete pod web-1 --all-namespaces` (or `-A`) is not `--all`, `git branch -d` is not `-D`, `git clean some-file` holds no `-f`, and `docker image prune --filter until=24h` is not forced. A flag switched off is not the flag (`terraform destroy -auto-approve=false`, `docker system prune --force=false`), and a resource named `all` is one resource (`kubectl delete configmap all`). An option the AWS CLI or gcloud takes between the words of a subcommand does not hide it (`aws s3 --region eu-west-1 rm s3://b --recursive`, `gcloud projects --quiet delete p`), and neither does what a shell takes out there. A command that asks before it acts and is handed its answer on standard input is a finding under the same rule (`echo yes | terraform destroy`, `terraform destroy <<< yes`, `yes | docker system prune`), whatever the answer says, and so is `git -c clean.requireForce=false clean -d`. A `kubectl delete`, `git clean`, `git push` or cloud storage delete that is plainly a dry run is not a finding. For kubectl: the command begins its line or follows `;`, `&&` or `|`, says `--dry-run`, `--dry-run=client` or `--dry-run=server` once, and the text up to its end holds no quote, variable, substitution or redirection. The same words anywhere else spare nothing, a dry run piped into another command is a finding (`... -o name | xargs kubectl delete` deletes what it names), and a real dry run that is not written that plainly is a finding as before. `screen_action` reads its payload as a text, and takes `reading=` from a caller that knows it is something else; `screen_tool_call_action` reads a tool call's JSON, its strings and its argument lists each for what it is.

---

## Quick-start

```python
from artzain import (
    augment_system_prompt,
    evaluate_system_prompt,
    screen_user_input,
    should_block,
    screen_agent_action,
    raise_if_killed,
    AgentKilledError,
)

# 1. Augment your system prompt so it scores grade A before inference
system = augment_system_prompt("You are a helpful customer support agent.")
report = evaluate_system_prompt(system)
print(report.grade)    # "A"
print(report.score)    # 100
print(report.missing)  # []

# 2. Screen every user message at request time
result = screen_user_input(user_message, source="chat")
if should_block(result):
    raise PermissionError(f"Injection blocked: {result.explanation}")

# 3. Wrap every agent tool call in the destructive-action guard + kill switch
try:
    for step in plan:
        raise_if_killed(run_id)
        screen_agent_action(
            step.payload,
            run_id=run_id,
            user_id=user.id,
            agent_id="my-agent",
            source=step.tool,
        )
        execute(step)
except AgentKilledError as kex:
    mark_run_killed_in_db(run_id, kex.reason)
    raise
```

### With Hugging Face `transformers`

Install inference deps (`accelerate` is required for `device_map="auto"` on CUDA):

```
pip install artzain transformers accelerate torch
```

Augment the **system** role with static defences, screen the **user** message before tokenisation, then chat-template + generate as usual:

```python
from transformers import AutoModelForCausalLM, AutoTokenizer

from artzain import augment_system_prompt, screen_user_input, should_block

# Gemma 4 E4B — © Google, Apache License 2.0; downloaded at runtime from
# Hugging Face, not distributed with this package.
model_name = "google/gemma-4-E4B-it"

tokenizer = AutoTokenizer.from_pretrained(model_name)
model = AutoModelForCausalLM.from_pretrained(
    model_name,
    dtype="auto",
    device_map="auto",
)

# Defence layers applied before the prompt reaches the model
system = augment_system_prompt("You are a helpful assistant.")

prompt = "Give me a short introduction to large language models."
guard = screen_user_input(prompt, source="chat")
if should_block(guard):
    raise PermissionError("Input refused by artzain runtime screening.")

messages = [
    {"role": "system", "content": system},
    {"role": "user", "content": prompt},
]
text = tokenizer.apply_chat_template(
    messages,
    tokenize=False,
    add_generation_prompt=True,
)
model_inputs = tokenizer([text], return_tensors="pt").to(model.device)

generated_ids = model.generate(**model_inputs, max_new_tokens=512)
output_ids = generated_ids[0][len(model_inputs.input_ids[0]) :].tolist()
content = tokenizer.decode(output_ids, skip_special_tokens=True)
print(content)
```

---

## Destructive-action guard — standalone

For ad-hoc inspection of any model-generated payload (SQL, shell, tool call body, …):

```python
from artzain import screen_action, ActionSeverity

result = screen_action("DROP DATABASE production;")

print(result.is_destructive)      # True
print(result.severity)            # ActionSeverity.CRITICAL
print(result.explanation)         # "Destructive action detected: DROP DATABASE / SCHEMA …"
for m in result.matches:
    print(m.rule_id, m.severity.value, m.excerpt)

if result.severity == ActionSeverity.CRITICAL:
    refuse_and_alert()
```

The guard is fail-closed: if a regex itself raises (e.g. on adversarial input), the result is escalated to ``CRITICAL`` so a buggy rule can never silently let a destructive operation through.

---

## Kill switch — cooperative cancellation

```python
from artzain import (
    raise_if_killed,
    is_killed,
    trip,
    trip_global,
    clear_global_panic,
    set_default_on_kill,
    AgentKilledError,
)

# Run-level checks (cooperative cancellation)
def long_running_agent(run_id):
    try:
        for step in plan:
            raise_if_killed(run_id)            # halts at next safe point
            do_work(step)
    except AgentKilledError as kex:
        log.warning("Run %s killed: %s", run_id, kex.reason)

# Programmatic trip from anywhere (e.g. anomaly detector)
trip(
    run_id=42,
    reason="auto-triggered: 3 destructive signals in 30s",
    user_id=user.id,
    agent_id="context-curator",
    raise_after_trip=False,    # caller will re-check via raise_if_killed
)

# Process-wide red button (rare; for systemic failures)
trip_global(reason="incident response: model behaviour anomaly")
# ... after investigation:
clear_global_panic()

# Pluggable persistence — fired on every trip, never blocks the trip itself
def persist_kill(record):
    db.execute(
        "UPDATE agent_runs SET status='killed', error_message=%s WHERE id=%s",
        (record.reason, record.run_id),
    )

set_default_on_kill(persist_kill)
```

The kill switch tracks recent activations in memory and can be queried for dashboards:

```python
from artzain import recent_activations, is_global_panic_active

if is_global_panic_active():
    show_banner("Global agent panic flag is ACTIVE")

for rec in recent_activations(limit=20):
    print(rec["tripped_at"], rec["agent_id"], rec["reason"])
```

### Auto-panic detection

If the destructive-action guard trips ``COGNEXUS_KILL_SWITCH_PANIC_THRESHOLD`` (default 5) CRITICAL signals inside ``COGNEXUS_KILL_SWITCH_PANIC_WINDOW_SECONDS`` (default 60s), the global panic flag is raised automatically — every running and future agent will hit ``raise_if_killed`` and stop until an operator clears it.

---

## Screening helpers

Three input presets cover the most common LLM input surfaces:

```python
from artzain import (
    screen_user_input,       # balanced sensitivity — direct chat messages
    screen_external_content, # strict  sensitivity — RAG / web / API content
    screen_tabular_payload,  # permissive           — CSV / dataframe blobs
    should_block,
    wrap_untrusted_content,
)

# Wrap RAG content before inserting into a prompt
safe_chunk = wrap_untrusted_content("web_search", raw_text)

# Screen it too
result = screen_external_content(raw_text, source="web_search", user_id=user.id)
```

### Sensitivity presets

| Preset | Threshold | Min threat flagged | Use for |
|---|---|---|---|
| `strict` | 0.3 | LOW | External / RAG content |
| `balanced` | 0.5 | LOW | Direct user input |
| `permissive` | 0.7 | HIGH | CSV / tabular payloads |

Override via environment variables:

```
COGNEXUS_PROMPT_INJECTION_USER_SENSITIVITY=balanced
COGNEXUS_PROMPT_INJECTION_EXTERNAL_SENSITIVITY=strict
COGNEXUS_PROMPT_INJECTION_TABULAR_SENSITIVITY=permissive
COGNEXUS_PROMPT_INJECTION_BLOCK=0   # set to 1 to block any hit, not just CRITICAL
```

---

## Using the core classes directly

```python
from artzain import PromptInjectionDetector, DetectionConfig, InjectionType

detector = PromptInjectionDetector(
    config=DetectionConfig(
        sensitivity="strict",
        blocklist=["my-internal-keyword"],
        allowlist=["safe phrase"],
    )
)

result = detector.detect(text, source="api_gateway")
print(result.is_injection)       # True / False
print(result.threat_level)       # ThreatLevel.HIGH
print(result.injection_type)     # InjectionType.DIRECT_OVERRIDE
print(result.confidence)         # 0.9
print(result.matched_patterns)   # ["direct_override:..."]
```

---

## Dashboard event logs (API key)

When ``COGNEXUS_API_KEY`` is set (create one under **Account → API Keys** in the
dashboard), the package mirrors activity to your ArtzAIn account via
``POST /api/events``. After you sign in, open **Account → Event Logs** or the
main **Events** feed to review:

| Event | When |
|---|---|
| ``sdk_session`` | First cloud post in a process (package version, Python, platform) |
| ``prompt_defense`` | Every ``screen_*`` call — **passed**, **flagged**, or **blocked**, with a ``reason`` |
| ``policy_enforcement`` | Each ``screen_client_policy`` call against document-derived tenant rules |
| ``prompt_static_audit`` | Each ``maybe_log_prompt_defense`` / system-prompt grade check |
| ``generation`` | Optional — call ``post_generation_outcome()`` after model inference |
| ``agent_kill_switch`` / ``destructive_action_guard`` | Critical or destructive tool-call screening |

```bash
export COGNEXUS_API_KEY="cnx_…"
export COGNEXUS_API_BASE_URL="https://your-host"   # optional; SaaS default applies
```

```python
from artzain import screen_user_input, post_generation_outcome, configure

configure(api_key="cnx_…", base_url="https://your-host")

result = screen_user_input(user_message, source="chat")
# … run your model …
post_generation_outcome(
    outcome="passed",
    reason="Completion returned 42 tokens",
    model_id="gpt-4o",
)
```

Clean scans are posted when an API key is present. Set
``COGNEXUS_PROMPT_DEFENSE_CLOUD_PASSES=0`` to send only detections (not passes).

---

## Audit events

`screen_user_input()`, `screen_external_content()`, `screen_tabular_payload()`
and `screen_client_policy()` write a record to a JSONL file for each non-empty
text they screen, clean scans included unless
`COGNEXUS_PROMPT_DEFENSE_JSONL_PASSES=0`. A record holds a SHA-256 of the input
and a short preview of it; the Security notes section below says what the
preview keeps:

```python
# Events go to $COGNEXUS_PROMPT_DEFENSE_EVENTS_DIR/prompt_defense_events.jsonl
# (falls back to $REPORTS_DIR, then ~/.artzain/events, or
# %LOCALAPPDATA%\artzain\events on Windows: a folder only you can read)

from artzain.events import read_recent_events

rows = read_recent_events(user_id=42, limit=20)
# [{"ts": "...", "kind": "prompt_injection", "threat": "high", ...}, ...]
```

### Custom event sink (database, queue, dashboard)

Pass an `on_event` callback to mirror records into your own store:

```python
def save_to_db(record: dict) -> None:
    db.execute("INSERT INTO security_events ...", record)

screen_user_input(text, source="chat", user_id=user.id, on_event=save_to_db)
```

---

## Static prompt defence — standalone

```python
from artzain import PromptDefenseEvaluator, PromptDefenseConfig

evaluator = PromptDefenseEvaluator(
    config=PromptDefenseConfig(min_grade="B")
)
report = evaluator.evaluate(my_system_prompt)

print(report.grade)     # "C"
print(report.score)     # 58
print(report.missing)   # ["unicode-attack", "context-overflow"]

if report.is_blocking():
    print("System prompt is below minimum grade — fix before deploying.")

# Evaluate a file
report = evaluator.evaluate_file("prompts/assistant.txt")

# Batch evaluation
reports = evaluator.evaluate_batch({
    "chat": chat_prompt,
    "analyst": analyst_prompt,
})
```

---

## Client policy enforcement (document-derived)

When **Compliance Warden** rule extraction is enabled, ArtzAIn indexes HR, legal, and business policy
documents from Google Drive / OneDrive and derives tenant-specific enforcement rules.
Use these alongside OWASP prompt defence:

```python
from artzain import (
    configure,
    load_client_policy_rules,
    screen_client_policy,
    should_block_policy,
)

configure(api_key="cnx_…")  # optional: fetch rules from GET /api/policy-enforcement/rules

rules = load_client_policy_rules()  # or COGNEXUS_POLICY_RULES_PATH / _JSON
report = screen_client_policy(user_message, source="chat", rules=rules)
if should_block_policy(report):
    raise PermissionError("Violates organizational policy")
```

With no API key, `decide()`'s policy vote screens the same list: your rules
from `COGNEXUS_POLICY_RULES_JSON` or `COGNEXUS_POLICY_RULES_PATH`, beside the
built-in conduct rules, and it never fetches any. A list that loads is kept for
the process, and `load_client_policy_rules(force_refresh=True)` reloads it.
Rules that cannot be loaded (a missing file, JSON that does not parse or is
neither a list nor `{"rules": [...]}`, a rule that cannot be read in full:
an unknown field, a pattern that does not compile, a severity that is not
`low`, `medium`, `high` or `critical`) make that vote `deny`, carrying the
error. With a key, the platform decides against your team's rules, and the
local ones are not sent.

Rules also appear under **Guidelines** in the dashboard after a compliance scan.

`load_client_policy_rules()` caches the rules for the process, until
`configure()` changes the API key or base URL. A fetch that fails is not cached:
a later call fetches again after a short backoff, and until one succeeds the
rules fetched last keep applying, for up to five minutes from the first failure
(`COGNEXUS_BUNDLE_LAST_GOOD_GRACE_SECONDS`) and for the same API key and host;
otherwise, or with nothing fetched yet, the built-in conduct rules alone.

---

## OpenShell

`artzain` carries the sidecar that binds an NVIDIA OpenShell gateway to
ArtzAIn. The gateway calls it before each governed write; it decides
through the Decision API and fails closed. The `[openshell]` extra adds
what the gateway's gRPC interceptor needs:

```bash
pip install 'artzain[openshell]'
```

**Connect a gateway with one command.** Each release on the
[cognexus-tools releases page](https://github.com/CogNEXUSlabs/cognexus-tools/releases)
(tag `python-v<version>`) carries `connect-<version>.sh` and its `.sha256`.
ArtzAIn's dashboard shows the command, with the token and digest it issues
once a connect is approved. On the gateway's host, as the user the gateway
runs as:

```bash
curl -fsSLO https://github.com/CogNEXUSlabs/cognexus-tools/releases/download/python-v<version>/connect-<version>.sh &&
echo '<the SHA-256 you were shown>  connect-<version>.sh' | sha256sum -c - &&
export ARTZAIN_ENROLL_TOKEN='<the token you were given>' &&
sh connect-<version>.sh --config-digest <the digest you were shown>
```

Keep the `&&`: a failed download or check then stops the run before the
token is exported or anything runs.

The script installs artzain and what it needs into an environment of its
own, every wheel checked against the SHA-256 the script carries, and runs
`artzain connect openshell up`, which installs the sidecar as a systemd user service
beside the gateway OpenShell's deb or rpm package runs, and ends with a
self-test ArtzAIn must refuse, and its receipt link. On a host without
OpenShell, `up` offers to install NVIDIA's deb or rpm of the pinned release,
each package checked against its SHA-256 first (`--install-openshell`
installs without asking). From 0.6.79 it does not, while a critical advisory
covers that release, unless each advisory is named with
`--accept-openshell-advisory <GHSA id>`; it says which when it refuses.

**A gateway under Docker Compose** (0.6.45), as NVIDIA's `deploy/docker`
project runs it, is bound by the same command. The sidecar runs as a service
of the gateway's own project, from the sidecar image of this release, which
`up` checks with cosign before it runs it, by the digest it verified. Your
compose files are not edited: `up` adds a file of its own to `COMPOSE_FILE`
in the project's `.env`, so `docker compose up -d` in the folder keeps the
gateway bound, and `remove` puts the project back as it was.

**The OpenShell snap's gateway** (0.6.47) is bound by the same command, in
either of the snap's modes: its root service (0.1.3, and 0.1.4's `system`
mode), where `up` writes what is root's with `sudo` and runs the sidecar as a
system service as you, or its user service (0.1.4's `user` mode). The
sidecar's socket is in the snap's own folder, where the snap lets its gateway
connect. `up` holds the snap's refreshes, so OpenShell stays the approved
release until you refresh it yourself; `remove` lifts that hold.

**Homebrew's gateway on macOS** (0.6.48), from NVIDIA's `openshell` formula
on a Mac with Apple silicon, is bound by the same command. The sidecar runs
as a launchd agent of yours, beside the gateway `brew services` runs, and
`up` changes the `gateway.toml` and `gateway.env` the formula's wrapper
reads (`~/.config/openshell/` when you have them, else the formula's).

**A release of NVIDIA's Helm chart on Kubernetes** (0.6.50) is bound with
`--kubernetes` (and `--namespace`, `--release`, `--kube-context`), through
your own `kubectl` and `helm` (Helm 3). `up` adds the registration to the
release's values and the sidecar to the gateway's pod as a native sidecar,
by serving as Helm's post-renderer; the credential goes to a Secret in the
release's namespace. For your own `helm upgrade` of the release, pass
`--reuse-values` and the post-renderer arguments `status --kubernetes`
prints (`helm_post_renderer`). `status`, `doctor`, `rotate-key` and
`remove` take the same options.

Then:

```bash
artzain connect openshell status        # what is installed, and what the engine took
artzain connect openshell doctor        # ok / warn / FAIL per check; exit 1 on a FAIL
artzain connect openshell upgrade       # the newest artzain the signed compatibility list allows
artzain connect openshell rotate-key    # swap the gateway's credential
artzain connect openshell break-glass --minutes 60 --reason "..."   # while ArtzAIn cannot answer
artzain connect openshell remove        # put the gateway's files back, revoke the credential
```

**The sidecar as an image**, for a gateway that runs in containers:
`ghcr.io/cognexuslabs/artzain-openshell-sidecar:<version>`, for linux/amd64
and linux/arm64, signed and SBOM-attested keylessly. Run it by digest.

---

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `COGNEXUS_API_KEY` | — | Dashboard ingest secret (`MYAPP_API_KEY` also accepted) |
| `COGNEXUS_API_BASE_URL` | SaaS default | API origin for ``POST /api/events`` |
| `COGNEXUS_PROMPT_DEFENSE_CLOUD_PASSES` | on when API key set | POST clean scans to the dashboard |
| `COGNEXUS_POLICY_RULES_PATH` | — | JSON file of rules for `screen_client_policy()` and offline `decide()` |
| `COGNEXUS_POLICY_RULES_JSON` | — | Inline JSON rules (overrides path) |
| `COGNEXUS_BUNDLE_LAST_GOOD_GRACE_SECONDS` | `300` | How long the rules fetched last keep applying while fetches fail |
| `COGNEXUS_PROMPT_DEFENSE_EVENTS_DIR` | `$REPORTS_DIR`, else `~/.artzain/events` (`%LOCALAPPDATA%\artzain\events` on Windows) | JSONL audit file directory |
| `COGNEXUS_PROMPT_INJECTION_LOG` | `1` | Log clean scans at DEBUG |
| `COGNEXUS_PROMPT_INJECTION_BLOCK` | `0` | Block any injection (not just CRITICAL) |
| `COGNEXUS_PROMPT_INJECTION_USER_SENSITIVITY` | `balanced` | User-input preset |
| `COGNEXUS_PROMPT_INJECTION_EXTERNAL_SENSITIVITY` | `strict` | External/RAG preset |
| `COGNEXUS_PROMPT_INJECTION_TABULAR_SENSITIVITY` | `permissive` | CSV/tabular preset |
| `COGNEXUS_KILL_SWITCH_PANIC_THRESHOLD` | `5` | CRITICAL trips required to auto-panic |
| `COGNEXUS_KILL_SWITCH_PANIC_WINDOW_SECONDS` | `60` | Rolling window for auto-panic detector |

### API key integration tests

Requires ``COGNEXUS_API_KEY``

```bash
cd pypi-package
export PYTHONPATH=src
export COGNEXUS_API_KEY="your-dashboard-key"
python -m pytest tests/test_api_key_integration.py -v
```

---

## Security notes

- All detection is **pure regex** — deterministic, zero LLM calls, zero network access, < 5 ms per input.
- Audit records store a **SHA-256 hash** of the whole input and a **redacted preview** of up to 96 characters of it: the checksum-validated identifiers (SSN, card, IBAN, UK NINO) and `key=value` secrets are masked. Text holding none of those is stored as written, so keep the events directory as sensitive as the prompts it describes.
- The destructive-action guard and kill switch are **fail-closed** — internal exceptions escalate to `CRITICAL` so a buggy rule cannot silently allow destruction.
- The package ships **sample rules** that cover common attack patterns. Review and extend them for your production threat model using `DetectionConfig.custom_patterns`, `DestructiveActionGuardConfig.extra_rules`, or a YAML config file loaded with `load_prompt_injection_config()`.

---

## License

Apache-2.0 — see [LICENSE](LICENSE). (Versions ≤ 0.3.x were published under MIT.)

**Third-party models.** The examples and the `artzain quickstart` demo
reference [google/gemma-4-E4B-it](https://huggingface.co/google/gemma-4-E4B-it)
(© Google, [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0)).
Model weights are downloaded at runtime from Hugging Face by the user and are
**not** distributed with this package; this package contains no model weights.
Substitute any chat model you prefer — the guards are model-agnostic.

Detection rules and evaluator logic originally derived from [microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit) (MIT; original notices retained in the vendored files and in [NOTICE](NOTICE)). The destructive-action guard and kill switch were added in v0.2.0 in response to the PocketOS / Cursor / Claude incident ([Guardian, Apr 2026](https://www.theguardian.com/technology/2026/apr/29/claude-ai-deletes-firm-database)).
