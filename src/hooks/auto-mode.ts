import {
  type ExtensionAPI,
  type ExtensionContext,
  ModelSelectorComponent,
} from "@earendil-works/pi-coding-agent";
import { Key, matchesKey, truncateToWidth } from "@earendil-works/pi-tui";
import {
  type ResolvedConfig,
  syncAutoModeConfig,
  updateAutoModeConfig,
  updatePromptTimeoutConfig,
} from "../config";
import {
  AUTO_MODE_OUTAGE_RETRY_MS,
  AUTO_MODE_USER_DECISION_ENTRY_TYPE,
  type AutoModeAction,
  type AutoModeOutage,
  type AutoModeOutages,
  type AutoModeUserDecision,
  type AutoModeVerdict,
  classifyAutoModeAction,
  getAutoModeModelLabel,
} from "../lib/auto-mode-classifier";
import { getModelRuntime, type ModelRuntimeLike } from "../lib/model-resolver";
import type { ResolvedPromptTimeout } from "../prompt-timeout";
import type { LeashRuntimeState } from "./runtime";

const SESSION_ENTRY_TYPE = "leash-auto-mode";
const VERDICT_ENTRY_TYPE = "leash-auto-verdict";
const VERDICT_STATUS_KEY = "leash-auto-verdict";
const VERDICT_STATUS_TIMEOUT_MS = 8_000;
const CLASSIFIER_STATUS_KEY = "leash-auto-pending";
const CLASSIFIER_SLOW_WARNING_MS = 5_000;
const AUTO_BUSY_FRAME_INTERVAL_MS = 180;
const AUTO_BUSY_COLORS = ["accent", "warning", "success"] as const;

type SettingsAction =
  | "toggle"
  | "select-model"
  | "select-fallback-model"
  | "toggle-prompt-timeout"
  | "cycle-prompt-action"
  | "cycle-prompt-duration"
  | "close";

const PROMPT_TIMEOUT_PRESETS_MS = [
  15_000, 30_000, 60_000, 300_000, 900_000, 1_800_000, 3_600_000, 7_200_000,
] as const;

function formatPromptTimeout(timeoutMs: number): string {
  if (timeoutMs % 60_000 === 0) return `${timeoutMs / 60_000}m`;
  if (timeoutMs % 1_000 === 0) return `${timeoutMs / 1_000}s`;
  return `${timeoutMs}ms`;
}

function nextPromptTimeoutMs(current: number): number {
  return (
    PROMPT_TIMEOUT_PRESETS_MS.find((preset) => preset > current) ??
    PROMPT_TIMEOUT_PRESETS_MS[0]
  );
}

function promptTimeoutActionLabel(
  action: ResolvedPromptTimeout["action"],
): string {
  return action === "allow" ? "auto-allow once" : "auto-deny";
}

type RecordedVerdict = AutoModeVerdict & { timestamp: number };

interface AutoModeAudit {
  allow: number;
  ask: number;
  deny: number;
  last?: RecordedVerdict;
}

export interface AutoModeController {
  isEnabled(): boolean;
  classify(
    action: AutoModeAction,
    ctx: ExtensionContext,
  ): Promise<AutoModeVerdict>;
  recordVerdict(verdict: AutoModeVerdict, ctx: ExtensionContext): void;
  recordUserDecision?(
    decision: Omit<AutoModeUserDecision, "timestamp">,
    ctx: ExtensionContext,
  ): void;
}

function createAutoModeAudit(): AutoModeAudit {
  return { allow: 0, ask: 0, deny: 0 };
}

function readRecordedVerdict(data: unknown): RecordedVerdict | undefined {
  if (!data || typeof data !== "object") return undefined;
  const record = data as {
    decision?: unknown;
    reason?: unknown;
    source?: unknown;
    timestamp?: unknown;
  };
  if (
    (record.decision !== "allow" &&
      record.decision !== "ask" &&
      record.decision !== "deny") ||
    typeof record.reason !== "string" ||
    (record.source !== "classifier" &&
      record.source !== "safety" &&
      record.source !== "fallback") ||
    typeof record.timestamp !== "number"
  ) {
    return undefined;
  }
  return {
    decision: record.decision,
    reason: record.reason,
    source: record.source,
    timestamp: record.timestamp,
  };
}

function compactVerdictReason(reason: string): string {
  return reason.replace(/\s+/g, " ").trim().slice(0, 120);
}

function formatAuditStatus(audit: AutoModeAudit): string {
  const counts = `allow ${audit.allow} · ask ${audit.ask} · deny ${audit.deny}`;
  if (!audit.last)
    return `Leash auto decisions: ${counts}. No gated actions yet.`;
  return `Leash auto decisions: ${counts}. Last: ${audit.last.decision} [${audit.last.source}] — ${compactVerdictReason(audit.last.reason)}`;
}

function configuredClassifierModel(
  ctx: ExtensionContext,
  configured: string | null,
) {
  if (!configured) return ctx.model;

  const separator = configured.indexOf("/");
  if (separator <= 0 || separator === configured.length - 1) {
    return ctx.model;
  }
  const provider = configured.slice(0, separator);
  const id = configured.slice(separator + 1);
  return (
    ctx.modelRegistry.find(provider, id) ??
    ctx.modelRegistry.findOfType("classifier", provider, id) ??
    ctx.model
  );
}

/**
 * Pi's selector lists only chat models. Give it a runtime that also lists the
 * available decision models. An ID that is also a chat model stays a chat model.
 */
async function withDecisionModels(
  ctx: ExtensionContext,
  runtime: ModelRuntimeLike,
): Promise<ModelRuntimeLike> {
  const decisionModels = (
    await ctx.modelRegistry.getAvailableOfType("classifier")
  )
    .filter((model) => !ctx.modelRegistry.find(model.provider, model.id))
    .map((model) => ({ ...model, name: `${model.name} · decision model` }));

  return new Proxy(runtime, {
    get(target, property) {
      if (property === "getAvailableSnapshot") {
        return () => [
          ...(target.getAvailableSnapshot() as readonly unknown[]),
          ...decisionModels,
        ];
      }
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function describeOutage(
  { model, kind, detail }: AutoModeOutage,
  next: string | undefined,
): string {
  const problem = kind === "auth" ? "needs sign-in" : "is out of credits";
  const action = next
    ? `Using ${next}; retrying in ${AUTO_MODE_OUTAGE_RETRY_MS / 60_000}m or on /leash auto.`
    : "No other classifier can take over, so this action needs manual approval. Change models in /leash settings.";
  return `Leash auto: ${model} ${problem} (${detail}). ${action}`;
}

/**
 * Pi exports its own `/model` selector but does not expose an extension UI
 * method for opening it. Reuse that exported component rather than maintain a
 * near-copy. Its constructor signature changed across Pi versions:
 *
 * - Pi >= 0.8x: `(tui, model, modelRuntime, scopedModels, onSelect, onCancel)`
 *   — the runtime lives behind `modelRegistry.runtime`, and persisting the
 *   picked model as Pi's default is a separate optional callback we never pass.
 * - Older Pi: `(tui, model, settingsManager, modelRegistry, scopedModels,
 *   onSelect, onCancel)` — selecting persists through `settingsManager`, so an
 *   inert stub keeps the pick scoped to Leash's own config.
 *
 * Detect by capability (`getAvailableSnapshot` on the runtime facade) instead of
 * by version string, so either layout works without a hard Pi dependency.
 */
async function pickClassifierModel(
  ctx: ExtensionContext,
  current: string | null,
): Promise<string | undefined> {
  const hostRuntime = getModelRuntime(ctx);
  const runtime = hostRuntime && (await withDecisionModels(ctx, hostRuntime));
  const scopedModels =
    (ctx as ExtensionContext & { scopedModels?: readonly unknown[] })
      .scopedModels ?? [];

  return ctx.ui.custom<string | undefined>(
    (tui, _theme, _keybindings, done) => {
      const SelectorCtor = ModelSelectorComponent as unknown as new (
        ...args: readonly unknown[]
      ) => ModelSelectorComponent;
      const currentModel = configuredClassifierModel(ctx, current);
      const onSelect = (model: { provider: string; id: string }) =>
        done(`${model.provider}/${model.id}`);
      const onCancel = () => done(undefined);

      const selector = runtime
        ? new SelectorCtor(
            tui,
            currentModel,
            runtime,
            scopedModels,
            onSelect,
            onCancel,
          )
        : new SelectorCtor(
            tui,
            currentModel,
            // The legacy selector persists Pi's active model by default.
            // Selecting a classifier model must only update Leash's config, so
            // keep that callback intentionally inert and persist after `done`.
            { setDefaultModelAndProvider() {} },
            ctx.modelRegistry,
            scopedModels,
            onSelect,
            onCancel,
          );
      selector.focused = true;
      return selector;
    },
  );
}

async function showSettingsMenu(
  ctx: ExtensionContext,
  enabled: boolean,
  { model, fallbackModel }: ResolvedConfig["permissionGate"]["autoMode"],
  promptTimeout: ResolvedPromptTimeout,
): Promise<SettingsAction> {
  return (
    (await ctx.ui.custom<SettingsAction | undefined>(
      (tui, theme, _kb, done) => {
        const entries: { label: string; action: SettingsAction }[] = [
          {
            label: `Auto mode: ${enabled ? "on" : "off"}`,
            action: "toggle",
          },
          {
            label: `Classifier model: ${model ?? "current Pi model"}`,
            action: "select-model",
          },
          {
            label: `If signed out or out of credits: ${fallbackModel ?? "current Pi model"}`,
            action: "select-fallback-model",
          },
          {
            label: `Prompt timeout: ${promptTimeout.enabled ? "on" : "off"}`,
            action: "toggle-prompt-timeout",
          },
          {
            label: `Timeout action: ${promptTimeoutActionLabel(promptTimeout.action)}`,
            action: "cycle-prompt-action",
          },
          {
            label: `Timeout: ${formatPromptTimeout(promptTimeout.timeoutMs)}`,
            action: "cycle-prompt-duration",
          },
          { label: "Close", action: "close" },
        ];
        let selected = 0;

        const render = (width: number) => {
          const lines = [
            theme.fg("accent", theme.bold("Pi Leash settings")),
            "",
            theme.fg("dim", "↑↓ select · enter change · esc close"),
            "",
            ...entries.map((entry, index) => {
              const marker =
                index === selected ? theme.fg("accent", "› ") : "  ";
              const text =
                index === selected
                  ? theme.fg("accent", entry.label)
                  : entry.label;
              return truncateToWidth(`${marker}${text}`, width);
            }),
          ];
          return lines;
        };

        return {
          render,
          invalidate() {},
          handleInput(data: string) {
            if (matchesKey(data, Key.up)) {
              selected = (selected + entries.length - 1) % entries.length;
            } else if (matchesKey(data, Key.down)) {
              selected = (selected + 1) % entries.length;
            } else if (
              matchesKey(data, Key.escape) ||
              matchesKey(data, Key.ctrl("c"))
            ) {
              done("close");
            } else if (matchesKey(data, Key.enter)) {
              done(entries[selected]?.action ?? "close");
            }
            tui.requestRender();
          },
        };
      },
    )) ?? "close"
  );
}

async function showAutoModeSettings(
  config: ResolvedConfig,
  ctx: ExtensionContext,
  isEnabled: () => boolean,
  setEnabled: (next: boolean) => boolean,
  updateStatus: () => void,
): Promise<void> {
  if (!ctx.hasUI) {
    ctx.ui.notify("/leash settings requires Pi's interactive UI.", "warning");
    return;
  }

  let enabled = isEnabled();
  // A save that fails (an unreadable config file) is reported; the menu stays open.
  const save = (write: () => void): void => {
    try {
      write();
    } catch (error) {
      ctx.ui.notify(
        `Leash setting not saved: ${error instanceof Error ? error.message : String(error)}`,
        "error",
      );
    }
  };

  while (true) {
    syncAutoModeConfig(config);
    const action = await showSettingsMenu(
      ctx,
      enabled,
      config.permissionGate.autoMode,
      config.promptTimeout,
    );
    if (action === "close") return;
    if (action === "toggle") {
      const next = !enabled;
      if (!setEnabled(next)) continue;
      save(() => updateAutoModeConfig({ enabled: next }));
      config.permissionGate.autoMode.enabled = next;
      enabled = next;
      continue;
    }
    if (action === "toggle-prompt-timeout") {
      const next = !config.promptTimeout.enabled;
      config.promptTimeout.enabled = next;
      save(() => updatePromptTimeoutConfig({ enabled: next }));
      ctx.ui.notify(`Leash prompt timeout: ${next ? "on" : "off"}.`, "info");
      continue;
    }
    if (action === "cycle-prompt-action") {
      const next = config.promptTimeout.action === "allow" ? "deny" : "allow";
      config.promptTimeout.action = next;
      save(() => updatePromptTimeoutConfig({ action: next }));
      ctx.ui.notify(
        `Leash prompt timeout action: ${promptTimeoutActionLabel(next)}.`,
        "info",
      );
      continue;
    }
    if (action === "cycle-prompt-duration") {
      const next = nextPromptTimeoutMs(config.promptTimeout.timeoutMs);
      config.promptTimeout.timeoutMs = next;
      save(() => updatePromptTimeoutConfig({ timeoutMs: next }));
      ctx.ui.notify(
        `Leash prompt timeout: ${formatPromptTimeout(next)}.`,
        "info",
      );
      continue;
    }

    const key = action === "select-model" ? "model" : "fallbackModel";
    const picked = await pickClassifierModel(
      ctx,
      config.permissionGate.autoMode[key],
    );
    if (!picked) continue;

    save(() => updateAutoModeConfig({ [key]: picked }));
    config.permissionGate.autoMode[key] = picked;
    updateStatus();
    ctx.ui.notify(
      `Leash ${key === "model" ? "classifier" : "fallback"} model: ${picked}.`,
      "info",
    );
  }
}

export function setupAutoMode(
  pi: ExtensionAPI,
  config: ResolvedConfig,
  runtime: LeashRuntimeState = { enabled: true },
): AutoModeController {
  let enabled = config.permissionGate.autoMode.enabled;
  let audit = createAutoModeAudit();
  let verdictTimer: ReturnType<typeof setTimeout> | undefined;
  let classifierRequests = 0;
  let classifierFrame = 0;
  let classifierTimer: ReturnType<typeof setInterval> | undefined;
  let classifierStartedAt = 0;
  let classifierModelLabel = "";
  let classifierTimeoutMs = 10_000;
  let classifierWarned = false;
  const outages: AutoModeOutages = new Map();

  const clearVerdictStatus = (ctx: ExtensionContext) => {
    if (verdictTimer) clearTimeout(verdictTimer);
    verdictTimer = undefined;
    ctx.ui.setStatus(VERDICT_STATUS_KEY, undefined);
  };

  const showVerdictStatus = (
    verdict: RecordedVerdict,
    ctx: ExtensionContext,
  ) => {
    if (!enabled || !runtime.enabled) return;
    if (verdictTimer) clearTimeout(verdictTimer);

    const color =
      verdict.decision === "allow"
        ? "success"
        : verdict.decision === "ask"
          ? "warning"
          : "error";
    ctx.ui.setStatus(
      VERDICT_STATUS_KEY,
      ctx.ui.theme.fg(
        color,
        `⏵⏵ leash ${verdict.decision} [${verdict.source}] · ${compactVerdictReason(verdict.reason)}`,
      ),
    );
    verdictTimer = setTimeout(
      () => ctx.ui.setStatus(VERDICT_STATUS_KEY, undefined),
      VERDICT_STATUS_TIMEOUT_MS,
    );
    verdictTimer.unref?.();
  };

  const recordVerdict = (verdict: AutoModeVerdict, ctx: ExtensionContext) => {
    const recorded: RecordedVerdict = { ...verdict, timestamp: Date.now() };
    if (recorded.decision === "allow") audit.allow += 1;
    if (recorded.decision === "ask") audit.ask += 1;
    if (recorded.decision === "deny") audit.deny += 1;
    audit.last = recorded;
    pi.appendEntry(VERDICT_ENTRY_TYPE, recorded);
    showVerdictStatus(recorded, ctx);
  };

  const recordUserDecision = (
    decision: Omit<AutoModeUserDecision, "timestamp">,
    _ctx: ExtensionContext,
  ) => {
    pi.appendEntry(AUTO_MODE_USER_DECISION_ENTRY_TYPE, {
      ...decision,
      timestamp: Date.now(),
    });
  };

  const renderAutoStatus = (ctx: ExtensionContext) => {
    if (!enabled || !runtime.enabled) {
      ctx.ui.setStatus("leash-auto", undefined);
      ctx.ui.setStatus(CLASSIFIER_STATUS_KEY, undefined);
      return;
    }

    if (classifierRequests === 0) {
      ctx.ui.setStatus(CLASSIFIER_STATUS_KEY, undefined);
      ctx.ui.setStatus(
        "leash-auto",
        ctx.ui.theme.fg("accent", "⏵⏵ leash auto"),
      );
      return;
    }

    const elapsedMs = Date.now() - classifierStartedAt;
    ctx.ui.setStatus(
      CLASSIFIER_STATUS_KEY,
      ctx.ui.theme.fg(
        classifierWarned ? "warning" : "dim",
        `leash waiting for ${classifierModelLabel} · ${Math.floor(elapsedMs / 1000)}s/${classifierTimeoutMs / 1000}s`,
      ),
    );
    const first = AUTO_BUSY_COLORS[classifierFrame % AUTO_BUSY_COLORS.length];
    const second =
      AUTO_BUSY_COLORS[(classifierFrame + 1) % AUTO_BUSY_COLORS.length];
    const marker = `${ctx.ui.theme.fg(first, "⏵")}${ctx.ui.theme.fg(second, "⏵")}`;
    ctx.ui.setStatus(
      "leash-auto",
      `${marker} ${ctx.ui.theme.fg("accent", "leash auto")}`,
    );
  };

  const clearClassifierAnimation = () => {
    if (classifierTimer) clearInterval(classifierTimer);
    classifierTimer = undefined;
    classifierFrame = 0;
  };

  const ensureClassifierAnimation = (ctx: ExtensionContext) => {
    if (classifierRequests === 0 || classifierTimer) return;
    classifierTimer = setInterval(() => {
      classifierFrame = (classifierFrame + 1) % AUTO_BUSY_COLORS.length;
      if (
        !classifierWarned &&
        Date.now() - classifierStartedAt >=
          Math.min(CLASSIFIER_SLOW_WARNING_MS, classifierTimeoutMs / 2)
      ) {
        classifierWarned = true;
        ctx.ui.notify(
          `Leash auto is still waiting for ${classifierModelLabel}. Tool execution is paused; the check times out after ${classifierTimeoutMs / 1000}s and switches to manual approval.`,
          "warning",
        );
      }
      renderAutoStatus(ctx);
    }, AUTO_BUSY_FRAME_INTERVAL_MS);
    classifierTimer.unref?.();
  };

  const startClassifierAnimation = (ctx: ExtensionContext) => {
    if (classifierRequests === 0) {
      classifierStartedAt = Date.now();
      classifierModelLabel = getAutoModeModelLabel(
        config.permissionGate.autoMode,
        ctx,
      );
      classifierTimeoutMs = config.permissionGate.autoMode.timeout;
      classifierWarned = false;
      clearVerdictStatus(ctx);
    }
    classifierRequests += 1;
    classifierFrame = 0;
    renderAutoStatus(ctx);
    ensureClassifierAnimation(ctx);
  };

  const stopClassifierAnimation = (ctx: ExtensionContext) => {
    classifierRequests = Math.max(0, classifierRequests - 1);
    if (classifierRequests === 0) clearClassifierAnimation();
    renderAutoStatus(ctx);
  };

  const updateStatus = (ctx: ExtensionContext) => {
    if (!enabled || !runtime.enabled) {
      clearClassifierAnimation();
      ctx.ui.setStatus("leash-auto", undefined);
      ctx.ui.setStatus(CLASSIFIER_STATUS_KEY, undefined);
      clearVerdictStatus(ctx);
      return;
    }
    renderAutoStatus(ctx);
    ensureClassifierAnimation(ctx);
  };

  const setEnabled = (
    next: boolean,
    ctx: ExtensionContext,
    notify = true,
  ): boolean => {
    if (next && !config.permissionGate.autoMode.model && !ctx.model) {
      ctx.ui.notify(
        "Leash auto mode needs an active Pi model or a configured classifier model.",
        "warning",
      );
      return false;
    }
    enabled = next;
    if (next) outages.clear();
    pi.appendEntry(SESSION_ENTRY_TYPE, { enabled });
    updateStatus(ctx);
    if (notify) {
      ctx.ui.notify(
        enabled
          ? "Leash auto mode enabled. Dangerous Bash actions are classifier-gated."
          : "Leash auto mode disabled. Dangerous Bash actions prompt normally.",
        "info",
      );
    }
    return true;
  };

  const setRuntimeEnabled = (next: boolean, ctx: ExtensionContext) => {
    runtime.enabled = next;
    updateStatus(ctx);
    ctx.ui.notify(
      `Pi Leash ${next ? "enabled" : "disabled"} for this runtime. Auto mode is ${enabled ? "on" : "off"}.`,
      "info",
    );
  };

  pi.registerShortcut(Key.ctrlAlt("l"), {
    description: "Toggle Leash auto mode",
    handler: async (ctx) => {
      setEnabled(!enabled, ctx);
    },
  });

  pi.registerCommand("leash", {
    description: "Manage Leash runtime and auto mode",
    getArgumentCompletions(prefix) {
      return ["on", "off", "auto", "manual", "settings", "status", "toggle"]
        .filter((value) => value.startsWith(prefix.trim().toLowerCase()))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const command = args.trim().toLowerCase();
      if (command === "on") {
        setRuntimeEnabled(true, ctx);
        return;
      }
      if (command === "off") {
        setRuntimeEnabled(false, ctx);
        return;
      }
      if (command === "auto") {
        setEnabled(true, ctx);
        return;
      }
      if (command === "manual") {
        setEnabled(false, ctx);
        return;
      }
      if (command === "toggle") {
        setEnabled(!enabled, ctx);
        return;
      }
      if (command === "settings") {
        await showAutoModeSettings(
          config,
          ctx,
          () => enabled,
          (next) => setEnabled(next, ctx),
          () => updateStatus(ctx),
        );
        return;
      }
      if (command === "" || command === "status") {
        syncAutoModeConfig(config);
        ctx.ui.notify(
          `Pi Leash: ${runtime.enabled ? "on" : "off"}; auto mode: ${enabled ? "on" : "off"}; classifier: ${getAutoModeModelLabel(config.permissionGate.autoMode, ctx)}; fallback: ${getAutoModeModelLabel({ model: config.permissionGate.autoMode.fallbackModel }, ctx)}.\nPrompt timeout: ${config.promptTimeout.enabled ? "on" : "off"}, ${promptTimeoutActionLabel(config.promptTimeout.action)} after ${formatPromptTimeout(config.promptTimeout.timeoutMs)}.\n${formatAuditStatus(audit)}\n/leash on|off controls all Leash hooks for this runtime. /leash auto|manual and Ctrl+Alt+L control classifier mode.`,
          "info",
        );
        return;
      }
      ctx.ui.notify(
        "Usage: /leash [on|off|auto|manual|toggle|settings|status]",
        "warning",
      );
    },
  });

  pi.on("session_start", async (_event, ctx) => {
    enabled = config.permissionGate.autoMode.enabled;
    audit = createAutoModeAudit();
    for (const entry of ctx.sessionManager.getBranch()) {
      if (entry.type !== "custom") continue;

      if (entry.customType === SESSION_ENTRY_TYPE) {
        const state = entry.data as { enabled?: unknown } | undefined;
        if (typeof state?.enabled === "boolean") enabled = state.enabled;
        continue;
      }

      if (entry.customType !== VERDICT_ENTRY_TYPE) continue;
      const verdict = readRecordedVerdict(entry.data);
      if (!verdict) continue;
      if (verdict.decision === "allow") audit.allow += 1;
      if (verdict.decision === "ask") audit.ask += 1;
      if (verdict.decision === "deny") audit.deny += 1;
      audit.last = verdict;
    }
    updateStatus(ctx);
  });

  pi.on("session_shutdown", async (_event, ctx) => {
    classifierRequests = 0;
    clearClassifierAnimation();
    ctx.ui.setStatus("leash-auto", undefined);
    ctx.ui.setStatus(CLASSIFIER_STATUS_KEY, undefined);
    clearVerdictStatus(ctx);
  });

  return {
    isEnabled: () => enabled,
    classify: async (action, ctx) => {
      const manualVerdict: AutoModeVerdict = {
        decision: "ask",
        reason: "Leash auto mode is disabled; manual approval is required.",
        source: "fallback",
      };
      if (!enabled) return manualVerdict;
      syncAutoModeConfig(config);
      let modelLabel = "";
      let outageReported = false;
      const signal = ctx.signal;
      startClassifierAnimation(ctx);
      try {
        const verdict = await classifyAutoModeAction(
          action,
          config.permissionGate.autoMode,
          ctx,
          outages,
          {
            attempt(model) {
              modelLabel = model;
              classifierModelLabel = model;
              classifierStartedAt = Date.now();
              renderAutoStatus(ctx);
            },
            outage(outage, next) {
              outageReported = !next;
              ctx.ui.notify(describeOutage(outage, next), "warning");
            },
          },
        );
        if (signal?.aborted) return verdict;
        if (!runtime.enabled) return manualVerdict;
        // A sibling request may have failed while this one was pending.
        if (!enabled && verdict.decision === "allow") return manualVerdict;
        if (verdict.source === "fallback" && enabled && !outageReported) {
          ctx.ui.notify(
            `Leash auto (${modelLabel}): ${verdict.reason} Falling back to manual approval for this action.`,
            "warning",
          );
        }
        return verdict;
      } finally {
        stopClassifierAnimation(ctx);
      }
    },
    recordVerdict,
    recordUserDecision,
  };
}
