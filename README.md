# Pi Leash

Security hooks for Pi to reduce accidental destructive actions and secret-file access.

Forked from [`@aliou/pi-guardrails`](https://github.com/aliou/pi-guardrails) (MIT) with added **sudo mode** for secure password handling and an opt-in in-memory password cache. See [Credits & Attribution](#credits--attribution) below for details.

## Install

```bash
pi install npm:@ssweens/pi-leash
```

Or from git:

```bash
pi install git:github.com/ssweens/pi-leash
```

## What it does

- **policies**: named file-protection rules with per-rule protection levels.
- **permission-gate**: detects dangerous bash commands and asks for confirmation.
- **auto mode** (opt-in): sends dangerous Bash actions through a dedicated, fail-closed classifier before deciding to allow, prompt, or deny.
- **path-access** (opt-in): restricts tool access to the current working directory with allow/ask/block modes.
- **prompt timeout** (opt-in): dismisses an unanswered permission or path-access prompt and auto-allows it once or auto-denies it, then tells the agent which happened.
- **optional command explainer**: can call a small LLM to explain a dangerous command inline in the confirmation dialog.
- **sudo mode** (opt-in): securely handles sudo commands by prompting for passwords and executing with `sudo -S`.

## Configuration

Pi Leash reads from:

**`~/.pi/agent/settings/pi-leash.json`**

Create this file to customize settings. All fields are optional — sensible defaults are used when not specified.

### Example config

```json
{
  "enabled": true,
  "features": {
    "policies": true,
    "permissionGate": true,
    "pathAccess": true
  },
  "pathAccess": {
    "mode": "ask",
    "allowedPaths": ["~/shared-libs/"]
  },
  "permissionGate": {
    "sudoMode": {
      "enabled": true,
      "timeout": 30000,
      "preserveEnv": false
    }
  },
  "promptTimeout": {
    "enabled": false,
    "timeoutMs": 30000,
    "action": "deny"
  }
}
```

## Current schema

```json
{
  "enabled": true,
  "features": {
    "policies": true,
    "permissionGate": true,
    "pathAccess": false
  },
  "policies": {
    "rules": [
      {
        "id": "secret-files",
        "description": "Files containing secrets",
        "patterns": [
          { "pattern": ".env" },
          { "pattern": ".env.local" },
          { "pattern": ".env.production" },
          { "pattern": ".env.prod" },
          { "pattern": ".dev.vars" }
        ],
        "allowedPatterns": [
          { "pattern": ".env.example" },
          { "pattern": ".env.sample" },
          { "pattern": ".env.test" },
          { "pattern": "*.example.env" },
          { "pattern": "*.sample.env" },
          { "pattern": "*.test.env" }
        ],
        "protection": "noAccess",
        "onlyIfExists": true
      }
    ]
  },
  "pathAccess": {
    "mode": "ask",
    "allowedPaths": []
  },
  "permissionGate": {
    "patterns": [
      { "pattern": "rm -rf", "description": "recursive force delete" },
      { "pattern": "sudo", "description": "superuser command" },
      { "pattern": "git checkout", "description": "branch switch or discard uncommitted changes" }
    ],
    "requireConfirmation": true,
    "allowedPatterns": [],
    "autoDenyPatterns": [],
    "explainCommands": false,
    "explainModel": null,
    "explainTimeout": 5000,
    "autoMode": {
      "enabled": false,
      "model": null,
      "fallbackModel": null,
      "timeout": 10000,
      "environment": [],
      "allow": [],
      "softDeny": [],
      "hardDeny": []
    },
    "sudoMode": {
      "enabled": false,
      "timeout": 30000,
      "preserveEnv": false,
      "cacheTtlOptions": [
        { "label": "5 min", "ttlMs": 300000 },
        { "label": "8 hours", "ttlMs": 28800000 },
        { "label": "Session", "ttlMs": 9007199254740991 }
      ]
    }
  },
  "promptTimeout": {
    "enabled": false,
    "timeoutMs": 30000,
    "action": "deny"
  }
}
```

All fields optional. Missing fields use defaults.

## Policies

Each rule has:

- `id`: stable identifier
- `patterns`: files to match (glob by default, regex if `regex: true`). Patterns with `/` match full path; patterns without `/` match basename only.
- `allowedPatterns`: exceptions
- `protection`:
  - `noAccess`: block `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`
  - `readOnly`: block `write`, `edit`, `bash`
  - `none`: no protection
- `onlyIfExists` (default true)
- `blockMessage` with `{file}` placeholder
- `enabled` (default true)

When multiple rules match, strongest protection wins: `noAccess > readOnly > none`.

## Permission gate

Detects dangerous bash commands and prompts user confirmation.

Built-in dangerous patterns are matched structurally (AST-based):

- `rm -rf` (recursive force delete)
- `sudo`, `doas`, `pkexec` (privilege escalation)
- `dd of=` (disk write operation)
- `mkfs`, `mkfs.*` (filesystem format)
- `shred` (secure file overwrite)
- `wipefs` (filesystem signature wipe)
- `blkdiscard` (block device discard)
- `fdisk`, `sfdisk`, `cfdisk`, `parted`, `sgdisk` (disk partitioning)
- `chmod -R 777` / `0777` / `a+rwx` / `ugo+rwx` (insecure recursive permissions)
- `chown -R` (recursive ownership change)
- `docker`/`podman run --privileged`, `--pid=host`, socket mounts, root mounts (container escapes)
- `git checkout` (branch switch or discard uncommitted changes)

You can add custom dangerous patterns via `permissionGate.patterns`.

When prompted, you can choose:
- **Allow** (`y` / Enter) — allow this command now
- **Allow for session** (`a`) — allow this exact command string for the current session
- **Allow cwd file ops this session** (`c`) — shown only for cwd-scoped, allowlisted file operations; allows future dangerous file-based commands in the current `cwd` for this session
- **Allow _[displayed reason]_ for 5 min** (`w`) — temporarily auto-accept future commands matching only that displayed **Reason**
- **Allow _[displayed reason]_ for session** (`s`) — same scope, until session end
- **View full command** (`v`) — opens a stable-height, scrollable full-command view so you can inspect the entire dangerous command before deciding
- **Deny** (`n` / Esc)

`w` and `s` are reason-scoped: approving **recursive force delete**, for example, never approves **superuser command**, filesystem tools, container flags, custom patterns, or any other reason. A command matching multiple reasons still prompts until every one of its reasons has an active grant.

`c` remains intentionally restricted to non-evil, cwd-scoped file operations only:
- `rm -rf`
- `chmod -R ...` (world-writable patterns)
- `chown -R ...`

Danger detection and cwd-scope checks parse full shell structure (AST), including pipelines and shell heredoc payloads (e.g. `bash <<'EOF' ... EOF`).

The approval prompt now shows:
- **Reason** (danger category)
- **Source** (`built-in structural`, `custom pattern`, or `fallback substring (parse failed)`)
- **Trigger** (exact token/pattern that matched, e.g. `rm -rf`)

For very long commands or explanations, the inline prompt clamps itself to a stable height so it stays within the terminal. The compact view may elide the middle of the preview, but the action choices remain visible and `v` opens a scrollable full-command view.

### Runtime switch

`/leash off` disables all Pi Leash guards for subsequent tool calls in the current Pi runtime. `/leash on` restores the configured guards. This switch is temporary and does not modify `pi-leash.json`. Pi's own tool permissions are unaffected.

Use `/leash status` to see the runtime switch and auto-mode state. `/leash auto` and `/leash manual` control only auto mode; `Ctrl+Alt+L` and `/leash toggle` also toggle only auto mode.

### Auto mode (opt-in)

Auto mode replaces only Pi Leash's dangerous-Bash confirmation path with a **separate classifier model**. It does not bypass Pi's own tool permissions, Leash policies, path-access checks, or `autoDenyPatterns`.

Enable it per session with either:

- `Ctrl+Alt+L` — toggle auto mode
- `/leash auto` — enable auto mode
- `/leash manual` — disable auto mode
- `/leash toggle` — toggle auto mode

`/leash settings` picks models with Pi's built-in `/model` selector, which here also lists the available decision models. Changes apply to the active session immediately and persist in `~/.pi/agent/settings/pi-leash.json`:

- `permissionGate.autoMode.enabled` — changes auto mode now and establishes the next session's initial state
- `permissionGate.autoMode.model` — classifier `provider/model-id`; `null` follows Pi's active session model and remains the default until a classifier model is selected
- `permissionGate.autoMode.fallbackModel` — used while `model` is signed out or out of credits; `null` uses Pi's active session model

These settings are global. Every running session rereads the file before each check, so a model, fallback, timeout, or policy change in one session (or in an editor) applies to all of them. `enabled` is the exception: running sessions keep their own on/off state.

#### Decision models

The classifier can be a chat model or a decision model (Pi's `classifier` model type), such as `local-llm/nvidia/NVIDIA-Nemotron-3.5-Decision-8B-NVFP4`. A decision model receives the same instructions, policy, and evidence as a chat model, and answers with probabilities for `allow`, `ask`, and `deny`. Leash follows the top choice, but asks you when `allow` is below 60% or `deny` is below 50%. Decision models give no written reason, so Leash shows the probabilities. If a provider lists one ID as both a chat and a decision model, Leash uses the chat model.

The classifier receives the proposed action, direct user requests, and prior agent Bash **source** from the current session. It never receives tool output as safety evidence. It must return `allow`, `ask`, or `deny`.

When the classifier's sign-in has expired or its credits or usage limit have run out, Leash says so once, uses the fallback model, and skips the failed model for five minutes. `/leash auto` retries it immediately. If the fallback is out too, Leash asks for manual approval. Leash recognizes these failures from the provider's error text.

On any other failure (timeout, unknown model, provider error, or invalid response), Leash warns with the classifier model and credential-redacted cause and asks for manual approval of that action. Auto mode stays on, and the next action tries the classifier again.

While a check is pending, the `⏵` markers rotate theme colors and a separate footer status shows the classifier model, elapsed seconds, and timeout. After five seconds (or half the timeout, if shorter), Leash warns once that tool execution is waiting for the classifier. Pending feedback clears when the check finishes. Successful checks briefly show `⏵⏵ leash allow|ask|deny [source] · reason`. `/leash status` reports session counts and the last verdict, including verdicts restored after reload or resume.

`sudo` is a soft gate: an auto `allow` skips the generic dangerous-command prompt but still enters Leash's dedicated sudo password flow. Unclear sudo intent returns `ask`.

Like Claude Code, the default classifier hard-deny tier is data exfiltration across the trusted Environment boundary. Local destruction, recursive deletion, privileged host operations, and runtime-computed targets are soft gates: direct, exact user intent can clear them; otherwise the classifier returns `ask`. Only explicit `autoDenyPatterns` block before classification. The classifier does not guess runtime variable values. A visible `mktemp` → exact cleanup relationship is classifier evidence, not a fabricated path resolution.

Classifier policy fields under `permissionGate.autoMode` are natural-language rule lists:

- `environment`: trusted systems and project facts
- `allow`: narrow exceptions to soft-deny rules
- `softDeny`: destructive actions that need direct, exact user intent
- `hardDeny`: unconditional boundaries

`hardDeny` always wins. In auto mode, legacy command/reason/cwd session bypasses do not bypass the classifier; a classifier `ask` prompt offers only one-time allow or deny.

Leash records the last 20 interactive dangerous-command approvals or denials in the active session branch. They survive Pi session resume, but are not shared with a new session or another project. The classifier receives each decision’s command, danger category, outcome, and prior classifier reason as historical evidence only; it must not treat it as a standing approval or extend it to a broader target.

### Explain commands (opt-in)

If enabled, guardrails calls an LLM before showing the confirmation dialog and displays a short explanation.

Config fields:

- `permissionGate.explainCommands` (boolean)
- `permissionGate.explainModel` (`provider/model-id`)
- `permissionGate.explainTimeout` (ms)

Failures/timeouts degrade gracefully: dialog still shows without explanation.

### Sudo mode (opt-in)

When enabled, sudo commands prompt for the sudo password and execute securely using `sudo -S`. The password is masked during input and cleared from memory immediately after execution. Long sudo commands use the same stable-height inline dialog behavior as the dangerous-command prompt.

Config fields:

- `permissionGate.sudoMode.enabled` (boolean) - Enable sudo mode
- `permissionGate.sudoMode.timeout` (number, ms) - Command timeout (default: 30000)
- `permissionGate.sudoMode.preserveEnv` (boolean) - Preserve environment with `sudo -E` (default: false)
- `permissionGate.sudoMode.maxRetries` (number) - Maximum password attempts before failing (default: 3). Mirrors real `sudo` behavior — on a mistyped password the dialog re-appears with an error message and remaining-attempt count.

**Example config:**
```json
{
  "permissionGate": {
    "sudoMode": {
      "enabled": true,
      "timeout": 60000,
      "preserveEnv": false
    }
  }
}
```

**Security notes:**
- Passwords are never logged or stored to disk
- Password input is masked (••••)
- Password buffer is overwritten with asterisks after use
- Uses `sudo -S` for secure stdin-based password delivery
- Failed authentication re-prompts up to `maxRetries` times before failing

## Path access (opt-in)

Restricts tool access to the current working directory. When enabled, any tool call targeting a path outside `cwd` is checked against the configured mode:

- **allow**: no restrictions
- **ask**: prompt with options to grant access (file or directory, for session or always)
- **block**: deny all outside access

```json
{
  "features": { "pathAccess": true },
  "pathAccess": {
    "mode": "ask",
    "allowedPaths": ["~/code/shared-libs/", "~/.config/myapp"]
  }
}
```

When prompted, the user can choose:
- **Allow once** — this invocation only
- **Allow file/dir this session** — in-memory, gone on restart
- **Allow file/dir always** — persisted to `pi-leash.json`

Entries in `allowedPaths` use trailing `/` for directory grants and exact paths for file grants.

**Limitations:**
- Symlinks are not resolved (lexical path comparison only).
- Bash path extraction is best-effort (AST-based heuristics).
- In non-interactive mode, `ask` mode degrades to `block`.

## Prompt timeout (opt-in)

Unanswered Leash prompts otherwise wait until someone answers. `promptTimeout` dismisses them.

```json
{
  "promptTimeout": {
    "enabled": true,
    "timeoutMs": 30000,
    "action": "deny"
  }
}
```

- `enabled` (default `false`) — off until set.
- `timeoutMs` (default `30000`) — how long the prompt stays open. Values under `1000` are raised to `1000`.
- `action` — `deny` (default) or `allow`.

`/leash settings` edits the same three fields. Enter toggles the timeout, cycles the action between auto-deny and auto-allow once, and cycles the deadline through 15s, 30s, 1m, 5m, 15m, 30m, 60m, and 120m. The change applies to the current session immediately and is written to `pi-leash.json`.

The dialog counts down. When it hits zero:

- **Dangerous commands** and **outside-workspace access** take `action`. `allow` is once: it does not create a session grant, a reason trust window, or a persisted path grant. The same prompt appears again next time.
- The agent is told in the tool block reason (on deny) and in a Leash message (either way) that the decision was automatic, not a manual approval or denial.
- **Sudo password prompts** always deny on timeout. A password cannot be auto-accepted, even when `action` is `allow`. The dangerous-command dialog can still time out into the password prompt; the password prompt then has its own deadline.
- `/leash settings` and the classifier model picker are not timed. Those are opened by the person, not by the agent.

On hosts that cannot show Leash's terminal dialog, the plain `select` / `input` fallback also receives the deadline. That fallback reports cancel and timeout the same way, so Leash will not auto-allow there: a closed prompt with no explicit allow is denied, and the agent is told why.

## Events

Pi Leash emits events for other extensions:

### `leash:blocked`

```ts
interface LeashBlockedEvent {
  feature: "policies" | "permissionGate" | "pathAccess";
  toolName: string;
  input: Record<string, unknown>;
  reason: string;
  userDenied?: boolean;
}
```

### `leash:prompt`

Emitted when an interactive Leash prompt opens and resolves. Pi Leash emits this event only; **it does not write OSC 7501 to the terminal**. A host adapter must translate `opened` to OSC 7501 `state=blocked` and `resolved` to its active/working state. Messages are generic and omit commands, paths, and credentials.

```ts
interface LeashPromptEvent {
  phase: "opened" | "resolved";
  feature: "permissionGate" | "pathAccess";
  kind: "permission" | "auth";
  message: string;
}
```

`permission` covers dangerous-command approval and outside-workspace access. `auth` covers sudo password entry. Policy denials and other non-interactive blocks do not emit this event.

### `leash:dangerous`

```ts
interface LeashDangerousEvent {
  command: string;
  description: string;
  pattern: string;
}
```

## Credits & Attribution

Pi Leash is a fork of [`@aliou/pi-guardrails`](https://github.com/aliou/pi-guardrails) by [@aliou](https://github.com/aliou), used under the terms of the MIT License. The original package provided the file-protection policy engine, the dangerous-command permission gate, and the optional command-explainer integration that this fork inherits.

This fork adds:
- **Path access control**: opt-in CWD boundary enforcement with allow/ask/block modes and session or persistent grants.
- **Expanded dangerous command matchers**: `shred`, `doas`, `pkexec`, `wipefs`, `blkdiscard`, `fdisk`/`sfdisk`/`cfdisk`, `parted`/`sgdisk`, and Docker/Podman container escape detection.
- **Secure sudo mode** with masked password input and `sudo -S` execution.
- **Opt-in in-memory sudo password caching** with a per-prompt `Remember for N min` toggle.
- Self-contained shell parser: the `@aliou/sh` parser used by structural command matching is vendored into `src/vendor/aliou-sh` (also MIT, see [`NOTICE.md`](src/vendor/aliou-sh/NOTICE.md)) so local path installs do not depend on external module resolution.
- **Comprehensive test suite** for dangerous command matchers, path utilities, path access decisions, command argument classification, and bash path extraction.
- Various stability fixes to the sudo approval flow, dialog key handling, and dangerous-pattern detection.

Both pi-leash and the upstream `@aliou/pi-guardrails` are MIT-licensed. See [`LICENSE`](LICENSE) for the full text.
