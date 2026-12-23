# Test coverage

## Permission gate

`src/hooks/permission-gate.test.ts` verifies:

- five-minute dangerous-command trust applies only to its granted reason;
- a command that matches multiple reasons still requires every reason to be trusted;
- the registered Pi `tool_call` hook routes the five-minute selection through the RPC fallback, bypasses a later same-reason command, and prompts for a different or additional reason;
- the real inline dialog component renders the concrete reason label (for example, `w: allow recursive force delete for 5 min`);
- timed grants expire after five minutes, and explicitly clearing trust revokes session grants;
- dangerous command parsing, cwd scope detection, and inline-dialog height helpers continue to work.
- an enabled prompt timeout auto-denies or auto-allows a dangerous command once, auto-denies a sudo password prompt, and does not treat a plain select dismissal as an auto-allow.

`src/hooks/path-access.test.ts` verifies outside-workspace prompts auto-deny or auto-allow once, and that an auto-allow asks again for the same path.

`src/prompt-timeout.test.ts` verifies config normalization, agent-facing timeout messages, and that the dialog timer fires once unless disposed.

## Auto-mode failures and feedback

- `src/hooks/auto-mode.test.ts` verifies pending footer feedback, one slow-response warning, short timeout warnings, and cleared timers/status after completion.
- The controller tests verify that a classifier failure asks for that action only, leaves auto mode on, and does not write configuration; that outage notices name the failed model and its replacement; and that `/leash settings` saves chat and decision models.
- `src/config.test.ts` verifies that a session picks up auto-mode models saved elsewhere, keeps its own on/off state, and ignores an unreadable file.
- `src/lib/auto-mode-classifier.test.ts` verifies sanitized returned and thrown provider failures, configured timeout reporting, rejection of a verdict returned after the deadline, decision-model answers, sign-in and credit error detection, and fallback, retry, and recovery.
- `src/lib/executor.test.ts` verifies propagation of error and abort messages when the SDK resolves the prompt without throwing, plus unchanged successful completion and resource disposal.

## Validation

Run from `pi-leash/`:

```bash
pnpm test
pnpm typecheck
pnpm lint
```
