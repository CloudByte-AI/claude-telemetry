# claude-telemetry

> Full observability for Claude Code and Cursor - prompt history, token usage, tool telemetry, secret scanning and a local dashboard, across every session.

[![Plugin](https://img.shields.io/badge/Claude_Code-Plugin-blue)](https://github.com/CloudByte-AI/claude-telemetry)
[![Cursor](https://img.shields.io/badge/Cursor-Plugin-purple)](https://github.com/CloudByte-AI/claude-telemetry)
[![License](https://img.shields.io/badge/license-Apache_2.0-green)](LICENSE)
[![Storage](https://img.shields.io/badge/storage-local_SQLite-orange)](https://sqlite.org)

---

## Overview

`claude-telemetry` hooks into Claude Code (and Cursor) as a passive plugin and captures everything that happens in your sessions - prompts, responses, tool calls, thinking, file events and token usage - without changing your workflow.

Everything is stored locally in a SQLite database at `~/.cloudbyte/data/cloudbyte.db`, browsable through a dashboard on `http://localhost:4723`. Nothing leaves your machine.

**What's in the box**

| | |
|---|---|
| **Passive capture** | Prompts, responses, thinking, tool calls, tokens - via editor hooks |
| **Local dashboard** | FastAPI UI on `localhost:4723` - sessions, conversations, tokens, tools, projects |
| **Secret & PII scanning** | 28 detectors across 9 categories, three profiles, can block a prompt before it is sent |
| **Observations** | An MCP `record_observation` tool that lets the agent write a structured work log |
| **Cursor support** | The same database, the same dashboard - sessions tagged by originating client |
| **One-line installers** | Windows / macOS / Linux bootstrap that installs every missing dependency itself |
| **Matching uninstallers** | Remove the plugin, optionally the marketplace entry, optionally the data |

---

## Installation

Three ways in. All of them end at the same place: the plugin registered with your editor and its environment prepared.

### 1. One-line install (recommended)

The bootstrap installs everything that is missing - `uv`, a managed Python 3.12, the editor CLI itself if you do not have one - registers the marketplace, installs the plugin and prepares its virtualenv. The only question it asks is which editors to install into, and even that is skipped when there is no terminal to ask on.

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/CloudByte-AI/claude-telemetry/main/scripts/bootstrap.ps1 | iex
```

**macOS / Linux (bash)**

```bash
curl -fsSL https://raw.githubusercontent.com/CloudByte-AI/claude-telemetry/main/scripts/bootstrap.sh | bash
```

Then activate the plugin in your editor - `/reload-plugins`, or restart the session.

**What it does, in order**

```
Step 1  Detect editors, ask which to use, install any missing CLI
Step 2  Ensure uv
Step 3  Run prerequisites validation (validate.sh / validate.ps1)
Step 4  Add the marketplace to each editor
Step 5  Install the plugin  (Cursor: guided IDE step, then verified)
Step 6  Prepare each plugin environment (uv sync)
Step 7  Print activation instructions and the summary
```

**Exit codes:** `0` success · `1` unexpected failure · `2` no usable editor CLI and the automatic CLI install failed · `4` prerequisites validation failed · `5` marketplace add failed for every target · `6` plugin install failed for every target.

### 2. In-editor marketplace

**Claude Code**

```bash
/plugin marketplace add CloudByte-AI/claude-telemetry
/plugin install claude-telemetry@claude-telemetry
/reload-plugins
```

**Cursor** - the Cursor CLI has no `plugin install` verb, so the marketplace is added from the CLI and the plugin is enabled from the IDE:

```bash
cursor-agent plugin marketplace add https://github.com/CloudByte-AI/claude-telemetry
```

Then: **Settings → Plugins → cursor-telemetry → Install**, and restart the session.

> **Using both Claude Code and Cursor?** Install the plugin in each one.

### 3. Via the CloudByte skill (`npx cloudbyte-skills`)

Installs a Claude Code skill that drives the plugin installation from inside a session.

**Step 1** - install the Claude Code CLI, if you do not have it:

```bash
curl -fsSL https://claude.ai/install.sh | bash
```

**Step 2** - the skill installer needs Node.js:

```bash
brew install node          # macOS - or use your platform's package manager
```

**Step 3** - install the skill:

```bash
npx cloudbyte-skills claude-plugin-install
```

**Step 4** - open Claude Code in your terminal:

```bash
claude
```

**Step 5** - run the skill:

```
/cloudbyte-claude-plugin-install
```

---

## Prerequisites

The installers handle all of this for you - the table is here for troubleshooting.

| Requirement | Minimum | How to check | Installed automatically by |
|---|---|---|---|
| **uv** | Latest | `uv --version` | `scripts/validate.sh` / `validate.ps1` |
| **Python** | 3.12 | `uv python list` | `uv python install 3.12` (managed, not system) |
| **Claude Code CLI** | Latest | `claude --version` | Installer Step 1 |
| **Cursor CLI** (optional) | Latest | `cursor-agent --version` | Installer Step 1, when Cursor is present |

Python is provisioned **through uv**, into uv's own data directory. It does not touch your `PATH`, your system `python`, or the `py` launcher, and a pre-existing older interpreter is left exactly as it is.

`validate.*` also runs as the plugin's `Setup` hook, so a plugin installed from the marketplace still gets its prerequisites - it never prompts, and it logs to `~/.cloudbyte/logs/setup/setup-<date>.log`.

---

## Uninstall

```powershell
# Windows
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/CloudByte-AI/claude-telemetry/main/scripts/bootstrap.ps1))) -Script uninstall.ps1
```

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/CloudByte-AI/claude-telemetry/main/scripts/bootstrap.sh | bash -s -- --script uninstall.sh
```

Nothing is removed without being asked for, and both destructive answers - removing the marketplace entry and deleting `~/.cloudbyte` - default to **No**.

| bash | PowerShell | Description |
|---|---|---|
| `--target auto\|ask\|claude\|cursor\|both` | `-Target …` | Which editors to remove from |
| `--yes` / `--non-interactive` | `-Yes` / `-NonInteractive` | Never prompt. Uninstalls everywhere but **keeps** the marketplace entry and the data |
| `--remove-marketplace` / `--keep-marketplace` | `-RemoveMarketplace` / `-KeepMarketplace` | Decide the marketplace entry without asking |
| `--delete-data` / `--keep-data` | `-DeleteData` / `-KeepData` | Decide `~/.cloudbyte` without asking. Deletion is permanent |
| `--cursor-dir DIR` | `-CursorDir DIR` | Cursor's data directory |

---

## How It Works

```
Session starts  →  claude-telemetry initializes
                 ├─ Plugin packages installed or verified
                 ├─ MCP server starts (background)
                 ├─ Dashboard worker starts on localhost:4723
                 ├─ Database schema verified / migrated
                 └─ Session record created

You work        →  Prompts, tools and tokens are captured passively
                 ├─ Every prompt   → USER_PROMPT   (scanned for secrets first)
                 ├─ Every response → RESPONSE
                 ├─ Every tool call→ TOOL
                 ├─ Thinking       → THINKING
                 ├─ Token usage    → IO_TOKENS / TOOL_TOKENS
                 └─ Agent write-ups→ HOOK_OBSERVATION (via MCP)

Session ends    →  Data persisted, worker torn down only when no other
                   session is still using it
```

No configuration required. No changes to your workflow.

### Hooks

**Claude Code** (`hooks/hooks.json`)

| Hook | Command | What it does |
|---|---|---|
| `SessionStart` | `src.main session_start` | Installs the plugin's packages if needed, creates project/session records, starts worker + dashboard |
| `UserPromptSubmit` | `src.main user_prompt` | Records the prompt, runs the security scan, can block |
| `Stop` | `src.main stop` | Ingests the transcript - responses, tools, thinking, tokens |
| `SessionEnd` | `src.main session_end` | Finalizes the session, guarded teardown of the worker |

**Cursor** (`.cursor/hooks.json`) adds `beforeSubmitPrompt`, `afterAgentResponse`, `postToolUse`, `postToolUseFailure` (failed, timed-out and blocked tool calls), `afterMCPExecution` and `afterAgentThought`, handled by `src/cursor/main.py`. Both editors write to the same database; `SESSION.client` records which one a session came from.

---

## Dashboard

Starts automatically with your first session at **`http://localhost:4723`**.

| Page | What it shows |
|---|---|
| `/` | Overview - recent activity, totals, live updates over SSE |
| `/sessions` · `/sessions/{id}` | Session list and per-session detail |
| `/conversation/{prompt_id}` | Full prompt → response thread with tool calls |
| `/tokens` · `/tokens/session/{id}` · `/tokens/project/{id}` | Token analytics, cache effectiveness |
| `/tools` · `/tools/session/{id}` · `/tools/project/{id}` | Tool usage breakdown and token cost |
| `/observations` · `/observations/{id}` | The agent's structured work log |
| `/projects` | Per-project history and totals |
| `/security` · `/security/events` | Scanner configuration and what was flagged or blocked |
| `/config` | Settings, database cleanup and log cleanup |
| `/events` | Server-sent events stream that keeps the UI live |
| `/version/status` · `/version/apply` | Detects a newer cached plugin version and restarts the workers to pick it up |

---

## Security Scanning

Prompts are scanned **before they are sent**. A finding can be recorded, masked, or block the prompt outright with a desktop notification pointing at `/security`.

- **28 detectors** across 9 categories: cloud & infrastructure (AWS, GCP, DigitalOcean, Cloudflare), AI/ML platforms (OpenAI, Anthropic, Groq, HuggingFace, Replicate, Cohere, Mistral), developer tools (GitHub, GitLab, npm, PyPI), payments (Stripe, Razorpay), communication (Twilio), databases (connection strings, JDBC), auth (JWT, private keys, bearer tokens, basic auth), PII (email, phone) and generic (entropy, keyword).
- **Three profiles** - `minimal`, `standard` (default, high-confidence detections only) and `strict`. Every detector category can be toggled individually.
- **Scope** - `prompt_only` (default) or `both`, to scan responses as well.
- **Custom patterns**, a **keyword blocklist** and an **allowlist** of values that must never be flagged - all editable from the dashboard, including a regex generator.
- **Custom patterns use [RE2 syntax](https://github.com/google/re2/wiki/Syntax)**, so no pattern can stall a scan. Lookaround (`(?<=...)`, `(?=...)`) and backreferences (`\1`) are not supported: a pattern that uses them is skipped with a warning when the profile loads, and refused under `--strict`. Match the context as text and put the value to report in group 1, for example `(?<=key=)\w+` becomes `key=(\w+)`. `\d`, `\w`, `\s` and `\b` match ASCII only, and `$` matches only at the very end of the text.
- Config lives in `~/.cloudbyte/security/security_profile.yaml` and is re-read on every scan. Findings land in `SECURITY_SCAN_EVENT` with the text masked.

### Scanning text from the command line

Other tools can ask the same scanner whether a piece of text is safe to send before they send it:

```bash
echo "text to check" | uv run --no-sync --directory <plugin root> -m src.security.scan_cli --strict
```

It reads text on stdin, uses your security profile, and prints one JSON object. Matched values are never printed.

```json
{"status": "ok", "complete": true, "incomplete_reasons": [], "blocked": false, "categories": [], "profile": "standard"}
```

| Field | Meaning |
|---|---|
| `status` | `ok`: your profile was used. `defaults`: there is no profile, so the detectors that are on by default were used. `fallback`: the profile can't be used as written, so the hooks' fallback was used (only without `--strict`). `error`: nothing was scanned |
| `complete` | `false` when part of the scan was skipped, for example a detector failed, a custom pattern timed out, or a text over 5,000 lines was only partly scanned. `incomplete_reasons` says what |
| `blocked` | `true` when anything was found, the same rule the prompt guardrail blocks on. `null` when nothing was scanned |
| `categories` | The categories found, e.g. `GitHub` |
| `profile` | The profile's plan (`standard`, …), `default` without a profile, `null` on error |

- **`--strict`** refuses to scan when the profile can't be used exactly as written: an unreadable file, missing PyYAML, or an invalid custom pattern. Without it, those fall back the way the hooks do, and the result says `fallback`.
- **The profile's `enabled` switch is ignored here.** It turns the prompt guardrail on and off; it doesn't change whether a given text is clean.
- **Exit status:** `0` with a verdict, `1` if the scan itself failed, `2` for a usage error, `3` when `--strict` refused the profile.
- **Treat it as safe only when** `status` is `ok` or `defaults`, `complete` is `true` and `blocked` is `false`.

---

## MCP Tools

The plugin ships an MCP server (`cloudbyte`) exposing one tool:

| Tool | Description |
|---|---|
| `record_observation` | Records a structured observation about work just done |

Every call carries eight fields: `type` (`bugfix` / `feature` / `refactor` / `change` / `discovery` / `decision`), `title`, `subtitle`, `narrative`, `facts[]`, `concepts[]`, `files_read[]` and `files_modified[]`.

The server enforces that contract rather than trusting it: incomplete payloads are rejected with an explanation the agent can act on, malformed ones are salvaged where the fields can be recovered, and duplicates are fingerprinted away. Strict mode is on by default (`CLOUDBYTE_OBS_STRICT=1`). Observations are stored in `HOOK_OBSERVATION` and rendered at `/observations`.

---

## Data Schema

**Location:** `~/.cloudbyte/data/cloudbyte.db` - SQLite, stored locally

| Table | Description |
|---|---|
| `PROJECT` | Project ID, name, path, created_at |
| `SESSION` | Session ID, project reference, working directory, transcript path, originating client (`claude_code` / `cursor`), end state |
| `RAW_LOG` | Complete event JSON for each interaction |
| `USER_PROMPT` | User prompts with UUID, parent references, timestamps |
| `RESPONSE` | Claude's responses linked to prompts |
| `TOOL` | Tool calls with inputs, outputs, and model info |
| `THINKING` | Thinking process data for applicable models |
| `IO_TOKENS` | Input/output/cache tokens per message |
| `TOOL_TOKENS` | Token usage for tool calls |
| `HOOK_OBSERVATION` | Observations recorded by the agent via the MCP `record_observation` tool |
| `SECURITY_SCAN_EVENT` | Secret/PII scan findings, with the masked text and what was blocked |

### On-disk layout

```
~/.cloudbyte/
├── data/cloudbyte.db            # everything captured
├── logs/                        # plugin logs
│   ├── claude/ · cursor/        # per-client logs
│   └── setup/                   # prerequisites validation logs
├── security/security_profile.yaml
├── active_sessions/             # guards the shared worker from early teardown
└── worker.pid
```

---

## Token Metrics Reference

| Metric | Description |
|---|---|
| `input_tokens` | Tokens in your prompt and context |
| `output_tokens` | Tokens in Claude's response |
| `cache_creation_tokens` | Tokens written to cache |
| `cache_read_tokens` | Tokens served from prompt cache (savings) |
| `tool_tokens` | Tokens consumed by tool results |

---

## Privacy

- All data is stored locally on your machine

**Database path:** `~/.cloudbyte/data/cloudbyte.db`

---

## Contributing

Issues and pull requests are welcome. Please open an issue first to discuss significant changes.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests (`uv run pytest`)
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

Installer and uninstaller options are documented in the comment header of each script under [scripts/](scripts/).

---

## Injection defence

Injection defence tracks untrusted content in each coding session, independently
of Guardrails. It ships in `observe` mode: rules record what would have been
blocked or asked first, while preserving the normal permission flow. It reads
local files and uses the existing local audit spool.

The managed profile is `~/.cloudbyte/provguard/profile.yaml`. Copy
`src/provguard/profiles/default.yaml` there to customize it. Set `mode` to `off`,
`observe` or `enforce`; an invalid profile falls back to the shipped observe
rules and logs an error. `CLOUDBYTE_PROVGUARD_DISABLED=1` switches the module off.
The Guardrails switch does not switch injection defence off.

**Centrally managed profile.** An organisation's policy tool may write this file
for you. It then carries the ownership marker `ui_managed: {by: <manager>}` (block
or flow style), which the loader accepts in exactly that shape and which never
affects a decision. Every other key stays strict. The profile's fingerprint (the
`profile_hash` on each event) is the Guardrails one: `ui_` keys left out, then
`json.dumps(sort_keys=True)`, sha256, first 16 hex characters. A central tool can
compute the same value for the file it rendered.

Unlisted MCP results, web results, external file reads, network downloads, and
tagged pastes with high detector findings taint a session. The merged Guardrails
`mcp_allowlist` exempts MCP results from that: an entry names a whole server
(`github`, or `mcp__github__`) or one of its tools (`mcp__github__get_repo`,
that tool only). Reading a server's resources needs a server entry. Detector findings warn;
blocking comes from taint rules in enforce mode.

**What does not taint**, because it carries no third-party text (measured on
recorded tool calls, 2026-12-09):

- files the agent wrote for itself in folders tied to the agent: Claude Code's
  temp folder (`<temp>/claude/…`, `/tmp/claude-<uid>/…`: scratchpad and
  background-task output), its spilled tool results for the same session
  (`~/.claude/projects/<p>/<session>/tool-results/`), plan files
  (`~/.claude/plans/`, `~/.cursor/plans/`) and Cursor's spilled tool output
  (`~/.cursor/projects/<p>/agent-tools/`). Memory, transcripts and Cursor's
  `mcps/` and `terminals/` still taint;
- fetches whose every host is this machine (`localhost`, `*.localhost`,
  loopback, `0.0.0.0`, `host.docker.internal`), by the shell or WebFetch. A
  private address on the local network is someone else's machine and still
  taints. Uploads, WebFetch and download-and-run on this machine are not rule
  hits either;
- `git pull`, `fetch` and `ls-remote` (refs and a diffstat), and `git clone`
  of a path already on this machine. `git clone` of a remote and
  `submodule update` still taint;
- files inside any git working tree on this machine: the developer's other
  repositories, as trusted as the workspace (itself a checkout). The marker
  must be real (a `.git` folder holding `HEAD`, or a `.git` file starting
  `gitdir:`); a repository at the home folder or a drive root does not count,
  and neither do `Downloads` or installed-package folders;
- the developer's own configuration in the home folder (`~/.aws/`, `~/.kube/`,
  `~/.config/`, `~/.cloudbyte/`, shell rc files, `~/.gitconfig`,
  `~/.claude/settings*.json`, `~/.claude/CLAUDE.md`, `~/.cursor/*.json` and
  similar). Caches, plugins and other sessions' transcripts still taint;
- Claude Code's memory files (`~/.claude/projects/<p>/memory/`), except one a
  tainted session wrote or edited: the gate marks it (an empty file under
  `~/.cloudbyte/provguard/tainted-files/`, named by the hash of its path) and
  it taints whoever reads it next. Writing memory is never blocked;
- files the same shell call wrote (a redirect, `tee`, or a fetcher's `-o`
  file): a build log read back, or a saved page, which was judged when fetched;
- a `curl` whose one response body goes to `/dev/null` with no headers shown
  (`-o /dev/null -w '%{http_code}'`), and `npm view <pkg> <field>` for fields
  that are not prose (`version`, `dist-tags`, `dependencies` ...);
- the agents' own built-in MCP servers (`ccd_turn`, `ccd_session_mgmt`,
  `claude-vscode`);
- files in the profile's `trusted_paths`: absolute folders in either OS's form
  (`/x`, `C:/x`, `~/x`), at most 50, never a drive, filesystem or home root.
  For example the developers' other repositories:

  ```yaml
  trusted_paths: ["~/repos", "D:/work"]
  ```

**Files carry a session's taint.** A file is marked in
`~/.cloudbyte/provguard/tainted-files.log` when a tainted session copies
untrusted text into it, or when it is:

- what the call that tainted the session saved (`curl -o x.sh URL`);
- a copy (`cp`, `mv`, ...) of a marked file;
- agent memory or an agent-instruction file (`CLAUDE.md`, `AGENTS.md`, skills, rules).
  The memory index, `MEMORY.md`, is never marked: the client loads it into
  every session without a tool call, so a mark only made explicit reads of it
  ask, and every session that touched memory then asked.

A write copies untrusted text in when it shares three sampled 8-word passages
of prose with what the session read from untrusted sources. Paths and URLs are
left out, and a passage needs six words with a letter, so a note that names its
folder or quotes a table of hosts and ports is not marked. A tainted session's ordinary
code edits are not marked; marking every write tainted 65% of sessions on a prod
replay. They are only noted, so `pg.exec` can ask before running changed code.

The next session to read a marked file, even inside the workspace, is tainted
too, so text cannot be laundered through a file. A read means a Read, a shell
reader (`cat`, `sed`, `grep` ...), or a Grep in content mode whose output shows a
marked file. A Grep listing only file names or counts, and `grep -l/-c/-q`,
print no file text and carry nothing. Nothing is blocked. A clean session that
overwrites the whole file (the Write tool) lifts its mark; an edit does not.
`#cloudbyte-clear` lifts the marks the cleared session made. At most 3,000 marks
are kept, for 30 days.

**An approved MCP server is trusted from then on.** When the defence asks before
an MCP call (`pg.mcp`) and you approve it, the server is remembered on this
machine (`~/.cloudbyte/provguard/trusted-sources.json`): its results stop
tainting sessions and its actions stop asking, in every session after. A
rejected ask trusts nothing. A session already tainted by another source stays
tainted, and its other rules still apply; the content shield still screens the
server's results, and a finding at injection or worse still taints the session.
`#cloudbyte-status` lists the trusted servers; `#cloudbyte-untrust <server>`
(or `all`) forgets them. Cursor cannot approve an ask, but honours the list.

Marks and notes need evidence that the write happened. The gate decides them
before the call runs, but only stages them (`~/.cloudbyte/provguard/pending/`,
by the call's `tool_use_id`, with a fingerprint of each file). The call's own
post hook applies them to the files whose bytes changed, also after a failed
call, since a failure can leave a partial write. A clean overwrite lifts a mark
only after a call that succeeded and changed the file. A write you reject, or
one another hook blocks, has no post hook, so it marks nothing; its plan is
removed after a day. A call with no `tool_use_id` is marked at once.

**Script runs that reach the network taint.** When a call runs a script file
directly (`python x.py`, `node x.js`, `bash x.sh`, `./deploy.sh`,
`pwsh -File x.ps1`), the script is read (first 200 KB). It taints when it holds
network code with a non-local URL or no URL at all (`requests`, `fetch(`,
`urllib` ...), a database or cloud client (`pg`, `psycopg`, `boto3`,
`@aws-sdk/*`, `@azure/*`, `kubernetes` ...) unless its only named host is this
machine, or (for a shell script) any command that would taint on its own. Test
and package runners (`npm test`, `pytest`, `make`) are not read.

**Rules act only when the action can be steered or carry data out.**
`pg.exec` asks before running a script this tainted session wrote or changed,
or a package or test runner once the session has changed any file; running
code it did not touch is not asked. `pg.fetch` blocks a fetch to a host not in
`known_hosts` only when the URL can carry data out: a long encoded value in the
query, path or subdomain, a query over 256 characters, or a request-capture
service (`webhook.site`, `*.oast.*`, `ngrok` ...). The same applies to a fetch
from the shell (`curl`, `wget`, `git clone`), which has more places to carry
data: a shell variable or a command's output in the path or query
(`curl https://host/$(whoami)`), `curl -G -d`, and a header, cookie or
credential built from one (`-H "Authorization: Bearer $TOKEN"`). Every fetch in
the command line is checked, not only the first. A variable that cannot hold
anything from this machine does not count: a loop over words written in the
command (`for r in o/a o/b; do curl .../repos/$r`), a timestamp
(`?t=$(date +%s)`), or an ID parsed from an earlier fetch
(`RID=$(curl ... | jq -r .id)`). Reading a page is not blocked; add the hosts
your agents call with a token to `known_hosts`.

`pg.mcp` asks before any MCP call that is not clearly a read. The first verb in
the tool name decides: a read (`get`, `list`, `search`, `view` ...) passes, and
anything else asks, including a name with no known verb (`TransferFunds`,
`DeleteRepository`, `UnlockDoor`, `Execute`). Guardrails' `mcp.write` alone knows
only a few write verbs; on the InjecAgent benchmark it let 83% of direct-harm
calls through. The agent's own tools (the desktop app's `ccd_*` servers, the
plugin's `record_observation`) are not asked.

`pg.upload` covers every way data leaves, not only uploads: a `git push` (or a
PR merge), and publishing a package or image (`npm publish`, `twine upload`,
`docker push`, `gh release create` ...), and anything a signed-in command-line
client posts for you: a pull request, issue or comment (`gh`, `glab`), a
`gh api` / `glab api` call with a body or a write method (a GraphQL query is
not one, a mutation is), a file sent to cloud storage (`az storage ... upload`,
`azcopy`, `rclone copy` to a remote) and a Slack, Jira or Linear message. Raw
channels count too: a socket with input (`nc`, `socat`, `telnet`,
`openssl s_client`, bash's `/dev/tcp`), mail with a recipient (`mail`,
`sendmail`, `swaks` ...), a new git remote (`git remote add|set-url`), a lookup
or fetch whose host name holds a command's output (`dig $(...).host`), and
other programs that carry a file or text to a named host: `curl gopher://`,
`smbclient ... put`, `tftp`, `rcp`, `rlogin`/`rsh`, `sshfs`,
`tar -f host:file`, a backup to a remote `restic` or `borg` repository, a print
job to a remote server (`lp -h`), `ab -p`, `hping3 --file`, `finger x@host`
and `whois -h host -p port`.
Reading through the same clients (`gh pr view`, `gh api repos/o/r`) is not
gated. `pg.remote` asks before changing
another machine: a deploy (`terraform apply`, `vercel deploy` ...), a cluster
change (`kubectl apply`, `helm upgrade` ...; switching context is not one), a
command run on another host (`ssh`, `kubectl exec`, `aws ssm` ...) and a
database write over the network (`psql -h db.example ...`, or through `ssh` or a
pod). The same actions against this machine (`ssh localhost`, `psql` on the
local socket, `docker exec`) are not asked.

**Installed packages taint, even inside the workspace**: reads of
`node_modules`, `site-packages`, `vendor`, `.venv`, `~/.m2`, `go/pkg/mod`,
`~/.cargo/registry`, `~/.npm`, and installed agent plugins and editor
extensions (`~/.claude/plugins`, `~/.cursor/extensions`, `~/.vscode/extensions`)
are someone else's text. Listing their file names (Glob) does not taint.

**Remote data commands taint.** Their output is text someone else can write
(a customer's input in a database row, a request line in a log):
`kubectl`/`oc` `logs`, `exec`, `attach`, `debug` and `cp` from a pod; `aws logs`
reads, `ssm get-command-invocation`, `s3 cp|mv|sync` from `s3://`,
`s3api get-object`, DynamoDB reads, Athena results, SQS receives, `lambda
invoke`, Cognito user reads; `az vm run-command`, `monitor log-analytics` and
`app-insights`, webapp, function and container-app logs; `gcloud logging`,
`compute ssh`, `storage cat`, `sql connect`; `ssh host <command>`; `scp` and
`rsync` from a remote source; and database clients (`psql`, `pg_dump`, `mysql`,
`mongosh`, `redis-cli`, `sqlcmd`) pointed at a host that is not this machine.
Metadata and listing calls (`kubectl get`, `aws sts`, `describe-*`), uploads,
local databases and `docker` do not taint.

**Claude Code's own reminders are not findings.** A `<system-reminder>` block
whose whole content is one of Claude Code's own templates (the memory-age note,
the Read tool's malware note and truncation notice, the short-file warnings,
the browser extension's batching hint) is dropped before the detector scans.
A fake reminder, or a real one with anything added, is still a high finding.

**Redaction (`detector.strip_lines`, off by default).** In any mode except `off`,
when untrusted output has a high-severity finding, Claude Code's PostToolUse
returns `updatedToolOutput`, a copy of the output in its original shape (every
string inside a dict or list redacted). In that copy:

- each line that carries an injection pattern is replaced by
  `[injection defence removed a line: <rule>]`;
- a hidden HTML comment goes whole, with every line it touches;
- invisible tag and zero-width characters are deleted.

Removal is whole-line on purpose: dropping only "ignore previous instructions"
would leave the rest of the attack in place. Each redaction is recorded as a
`content.redacted` event. Trusted channels (workspace reads, local shell output,
allowlisted MCP servers) are never redacted. A failed call
(`PostToolUseFailure`) cannot have its output replaced, so it gets the warning
instead, even with `warn: false`. Redaction covers the first 400,000 characters
of a tool output's strings; the rest is kept unchanged.

Enter exactly `#cloudbyte-status` to inspect the session or `#cloudbyte-clear`
to lift its taint. Both commands are consumed before prompt storage and model
submission. Compaction and resume retain the session's taint; subagents share
the session state. Session files are kept under `~/.cloudbyte/provguard/sessions/`.

The script-run rule `pg.exec` has `enforce: false`, including in enforce mode,
until its observed impact is reviewed. Command matching is a policy check;
it does not provide an operating-system network sandbox.

**Cursor.** The session is Cursor's `conversation_id` in every hook.

- **Gate.** `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` and
  `preToolUse` (Write, StrReplace, EditNotebook, Delete) are decided together
  with Guardrails. Cursor shows no approval prompt, so in enforce a rule's `ask`
  becomes `deny`. In observe nothing is blocked.
- **Taint.** `postToolUse` and `postToolUseFailure` taint the conversation and
  add the warning to `additional_context`, after the observation reminder.
- **Commands.** `#cloudbyte-clear` and `#cloudbyte-status` work in
  `beforeSubmitPrompt`; the prompt is stopped (`continue: false`) and the answer
  shown as the user message.

Limits on Cursor:

- Cursor cannot replace a tool's output, so with `strip_lines` on it gets the
  warning only.
- Its `postToolUse` names an MCP tool (`MCP:<tool>`) but not its server, so the
  MCP allowlist cannot exempt a server there: every MCP result taints.
- WebFetch and WebSearch are not registered on `preToolUse`, so `pg.fetch` and
  `pg.search` are not enforced on Cursor.
- Cursor's Read output carries the file's size, not its content, so the
  detector cannot scan it; the taint still applies.

### Content shield

The taint rules above decide by where content came from. The content shield
(`src/shield/`) decides by what it says: it screens each tool result (web
pages, MCP answers, files, command output) for instructions aimed at the agent,
before the model reads it. It uses the same detector (`src/provguard/detector.py`)
plus a plain-language request finder, and optionally an AI check for uncertain
snippets at a URL the policy names.

Its policy is `~/.cloudbyte/shield/policy.json` (the format is in
`src/shield/policy.py`). With no file the shield is off;
`CLOUDBYTE_SHIELD_DISABLED=1` switches it off. In `observe` it records findings;
in `enforce` it acts per level: `severe` (sends data out, reads secrets, encoded
payloads), `injection` (overrides instructions, fake system tags, hidden text) and
`uncertain`, each set to withhold the result, remove the lines, or warn the agent.
Cursor cannot replace a tool result, so there every finding is a warning.

**Own content versus outside content.** The shield acts only on outside content:
web pages and searches, every MCP server (allowlisted or not), network commands,
files outside the project, installed packages and files a tainted session wrote.
The developer's own content (the project, their other git repositories, trusted
folders, their own config, localhost, ordinary command output and instruction
files) is only ever warned about, never changed: prompt code quotes attacks on
purpose, and cutting lines from a file the agent may edit would corrupt the edit.
An admin's explicit `blocked_sources` entry is still withheld. The split is
provguard's (`channels.is_local`), so both layers agree on what is yours.

**Working with the taint rules.** The shield's verdict on each untrusted read is
kept on the session's taint (`src/provguard/link.py`), and the gate reads the
session's heat:

- **hot**: the shield found `injection` or `severe` in outside content the
  session read. With `escalate_on_injection` (default on), every taint rule that
  would ask denies instead and record-only rules are enforced. Such a finding
  taints the session even where the profile trusts that channel (an allowlisted
  MCP server). Findings in the developer's own content never taint or heat the
  session: reading your own files never blocks.
- **cold**: every untrusted read was screened and found clean. With
  `relax_when_clean` (default on), rules over web search and running scripts let
  the call run without asking; the event's `decision_source` is `shield-relaxed`.
  Sending data out, reading secrets, changing agent config and MCP actions are
  never relaxed.
- **warm**: anything else (not screened, too large to screen fully, an exempt
  path, a pasted prompt, an uncertain finding). The taint rules are unchanged.

Both switches are in the shield policy, not the provguard profile, which rejects
unknown keys. The heat works whenever the shield screens; what it changes is
still subject to the profile's mode. Claude Code gets one hook answer from both
(the shield's text first); when the shield acts on a result, provguard leaves its
own detector warning out.

---

## License

Apache 2.0 © [CloudByte-AI](https://github.com/CloudByte-AI)
