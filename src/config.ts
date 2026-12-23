/**
 * Configuration schema for the Pi Leash extension.
 *
 * Reads from ~/.pi/agent/settings/pi-leash.json (if present).
 * All fields are optional — sensible defaults are used when not specified.
 *
 * Example config:
 * {
 *   "enabled": true,
 *   "features": {
 *     "policies": true,
 *     "permissionGate": true
 *   },
 *   "permissionGate": {
 *     "sudoMode": {
 *       "enabled": true,
 *       "timeout": 30000
 *     }
 *   },
 *   "promptTimeout": {
 *     "enabled": false,
 *     "timeoutMs": 30000,
 *     "action": "deny"
 *   }
 * }
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import {
  type PromptTimeoutConfig,
  type ResolvedPromptTimeout,
  resolvePromptTimeout,
} from "./prompt-timeout";

export function getConfigPath(): string {
  return join(getAgentDir(), "settings", "pi-leash.json");
}

/**
 * A pattern with explicit matching mode.
 * Default: glob for files, substring for commands.
 * regex: true means full regex matching.
 */
export interface PatternConfig {
  pattern: string;
  regex?: boolean;
}

/**
 * Permission gate pattern. When regex is false (default), the pattern
 * is matched as substring against the raw command string.
 * When regex is true, uses full regex against the raw string.
 */
export interface DangerousPattern extends PatternConfig {
  description: string;
}

/**
 * Protection level for a policy rule.
 */
export type Protection = "none" | "readOnly" | "noAccess";

/**
 * Path access mode for restricting tool access to the working directory.
 */
export type PathAccessMode = "allow" | "ask" | "block";

/**
 * A named policy rule. Matches files by patterns and enforces a protection level.
 */
export interface PolicyRule {
  /** Stable identifier used for deduplication across scopes. */
  id: string;
  /** Optional display name for settings/UI. */
  name?: string;
  /** Human-readable description. */
  description?: string;
  /** File patterns to protect. */
  patterns: PatternConfig[];
  /** Optional exceptions. */
  allowedPatterns?: PatternConfig[];
  /** Protection level. */
  protection: Protection;
  /** Block only when file exists on disk. Default true. */
  onlyIfExists?: boolean;
  /** Message shown when blocked; supports {file} placeholder. */
  blockMessage?: string;
  /** Per-rule toggle. Default true. */
  enabled?: boolean;
}

/** A cache TTL option for the sudo password dialog. */
export interface CacheTtlOption {
  /** Display label shown in the selector (e.g. "5 min", "8 hours", "Session"). */
  label: string;
  /** Duration in milliseconds. Use Number.MAX_SAFE_INTEGER for session-scoped. */
  ttlMs: number;
}

export interface AutoModeConfig {
  /** Auto-mode setting. Changes via /leash settings apply immediately; new sessions initialize from it. */
  enabled?: boolean;
  /** Classifier model in `provider/model-id` form. Null uses Pi's active model. */
  model?: string | null;
  /**
   * Classifier used while `model` is signed out or out of credits, in
   * `provider/model-id` form. Null uses Pi's active model.
   */
  fallbackModel?: string | null;
  /** Classifier deadline in milliseconds. Default: 10000. */
  timeout?: number;
  /** Trusted-environment facts for the classifier. */
  environment?: string[];
  /** Natural-language exceptions to soft-deny rules. */
  allow?: string[];
  /** Natural-language destructive actions that need explicit user intent. */
  softDeny?: string[];
  /** Natural-language boundaries the classifier must always deny. */
  hardDeny?: string[];
}

/**
 * User-facing guardrails configuration.
 * All fields are optional - defaults are applied.
 */
export interface GuardrailsConfig {
  /** Enable/disable guardrails entirely. Default: true */
  enabled?: boolean;
  /** Feature toggles */
  features?: {
    /** Enable file protection policies. Default: true */
    policies?: boolean;
    /** Enable permission gate for dangerous commands. Default: true */
    permissionGate?: boolean;
    /** Enable path access restrictions. Default: false */
    pathAccess?: boolean;
  };
  /** File protection policies */
  policies?: {
    /** Custom rules to add to the default secret-files rule */
    rules?: PolicyRule[];
  };
  /** Path access configuration */
  pathAccess?: {
    /** Access mode: allow (no restrictions), ask (prompt), block (deny). Default: ask */
    mode?: PathAccessMode;
    /** Paths outside cwd that are always allowed. Trailing / = directory grant. */
    allowedPaths?: string[];
  };
  /**
   * Dismiss unanswered permission and path-access prompts.
   * Disabled by default. See ResolvedConfig.promptTimeout.
   */
  promptTimeout?: PromptTimeoutConfig;
  /** Permission gate configuration */
  permissionGate?: {
    /** Additional dangerous patterns to watch for */
    patterns?: DangerousPattern[];
    /** Require confirmation before executing dangerous commands. Default: true */
    requireConfirmation?: boolean;
    /** Patterns that bypass the permission gate */
    allowedPatterns?: PatternConfig[];
    /** Patterns that are automatically denied */
    autoDenyPatterns?: PatternConfig[];
    /** Use LLM to explain commands before confirmation. Default: false */
    explainCommands?: boolean;
    /** Model to use for explanations (format: provider/model-id) */
    explainModel?: string;
    /** Timeout for explanation requests. Default: 5000 */
    explainTimeout?: number;
    /** Classifier-backed automatic permission decisions. Default: disabled. */
    autoMode?: AutoModeConfig;
    /** Sudo mode configuration */
    sudoMode?: {
      /** Enable sudo password prompts and execution. Default: false */
      enabled?: boolean;
      /** Command timeout in milliseconds. Default: 30000 */
      timeout?: number;
      /** Preserve environment with sudo -E. Default: false */
      preserveEnv?: boolean;
      /**
       * Show a "Remember password" selector in the sudo password dialog with
       * configurable duration options. When the user opts in, the password is
       * cached in-memory only (never written to disk) for the selected duration
       * so subsequent sudo prompts skip the password step. The approval dialog
       * still runs every time. Default: true.
       */
      cacheEnabled?: boolean;
      /**
       * Cache duration options shown in the selector. Defaults to:
       * [{ label: "5 min", ttlMs: 300000 }, { label: "8 hours", ttlMs: 28800000 }, { label: "Session", ttlMs: <MAX_SAFE_INTEGER> }]
       * Set to an empty array to hide the selector (equivalent to cacheEnabled: false).
       * A single number is also accepted for backward compatibility (wraps as [{ label: "N min", ttlMs: <number> }]).
       */
      cacheTtlOptions?: (CacheTtlOption | number)[];
      /**
       * Maximum number of password attempts before giving up.
       * Mirrors real sudo behavior. Default: 3.
       */
      maxRetries?: number;
    };
  };
}

/**
 * Resolved configuration with all defaults applied.
 */
export interface ResolvedConfig {
  enabled: boolean;
  features: {
    policies: boolean;
    permissionGate: boolean;
    pathAccess: boolean;
  };
  policies: {
    rules: PolicyRule[];
  };
  pathAccess: {
    mode: PathAccessMode;
    allowedPaths: string[];
  };
  permissionGate: {
    patterns: DangerousPattern[];
    useBuiltinMatchers: boolean;
    requireConfirmation: boolean;
    allowedPatterns: PatternConfig[];
    autoDenyPatterns: PatternConfig[];
    explainCommands: boolean;
    explainModel: string | null;
    explainTimeout: number;
    autoMode: Required<AutoModeConfig>;
    sudoMode: {
      enabled: boolean;
      timeout: number;
      preserveEnv: boolean;
      cacheEnabled: boolean;
      cacheTtlOptions: CacheTtlOption[];
      maxRetries: number;
    };
  };
  /**
   * Unanswered Leash prompts. When enabled, dangerous-command and
   * outside-workspace dialogs dismiss after timeoutMs and apply action.
   * "allow" is once only. Sudo password prompts always deny on timeout.
   */
  promptTimeout: ResolvedPromptTimeout;
}

const DEFAULT_SECRET_FILES_RULE: PolicyRule = {
  id: "secret-files",
  description: "Files containing secrets",
  patterns: [
    { pattern: ".env" },
    { pattern: ".env.*" },
    { pattern: ".env.local" },
    { pattern: ".env.production" },
    { pattern: ".env.prod" },
    { pattern: ".dev.vars" },
  ],
  allowedPatterns: [
    { pattern: "*.example.env" },
    { pattern: "*.sample.env" },
    { pattern: "*.test.env" },
    { pattern: ".env.example" },
    { pattern: ".env.sample" },
    { pattern: ".env.test" },
  ],
  protection: "readOnly",
  onlyIfExists: true,
  blockMessage:
    "Accessing {file} is not allowed. This file contains secrets. " +
    "Explain to the user why you want to access this file, and if changes are needed ask the user to make them.",
  enabled: true,
};

const DEFAULT_DANGEROUS_PATTERNS: DangerousPattern[] = [
  { pattern: "rm -rf", description: "recursive force delete" },
  { pattern: "sudo", description: "superuser command" },
  { pattern: "dd of=", description: "disk write operation" },
  { pattern: "mkfs.", description: "filesystem format" },
  { pattern: "chmod -R 777", description: "insecure recursive permissions" },
  { pattern: "chown -R", description: "recursive ownership change" },
  {
    pattern: "git checkout",
    description: "branch switch or discard uncommitted changes",
  },
];

function mergeConfig(userConfig: GuardrailsConfig): ResolvedConfig {
  // Build policies: default secret-files rule + user rules
  const policies: ResolvedConfig["policies"] = {
    rules: [DEFAULT_SECRET_FILES_RULE, ...(userConfig.policies?.rules ?? [])],
  };

  // Build permission gate settings
  const pg = userConfig.permissionGate ?? {};
  const permissionGate: ResolvedConfig["permissionGate"] = {
    patterns: [...DEFAULT_DANGEROUS_PATTERNS, ...(pg.patterns ?? [])],
    useBuiltinMatchers: true,
    requireConfirmation: pg.requireConfirmation ?? true,
    allowedPatterns: pg.allowedPatterns ?? [],
    autoDenyPatterns: pg.autoDenyPatterns ?? [],
    explainCommands: pg.explainCommands ?? false,
    explainModel: pg.explainModel ?? null,
    explainTimeout: pg.explainTimeout ?? 5000,
    autoMode: {
      enabled: pg.autoMode?.enabled ?? true,
      model: pg.autoMode?.model?.trim() || null,
      fallbackModel: pg.autoMode?.fallbackModel?.trim() || null,
      timeout: Math.max(1000, pg.autoMode?.timeout ?? 10000),
      environment: (pg.autoMode?.environment ?? []).filter(
        (rule) => rule.trim().length > 0,
      ),
      allow: (pg.autoMode?.allow ?? []).filter(
        (rule) => rule.trim().length > 0,
      ),
      softDeny: (pg.autoMode?.softDeny ?? []).filter(
        (rule) => rule.trim().length > 0,
      ),
      hardDeny: (pg.autoMode?.hardDeny ?? []).filter(
        (rule) => rule.trim().length > 0,
      ),
    },
    sudoMode: {
      enabled: pg.sudoMode?.enabled ?? true,
      timeout: pg.sudoMode?.timeout ?? 30000,
      preserveEnv: pg.sudoMode?.preserveEnv ?? false,
      cacheEnabled: pg.sudoMode?.cacheEnabled ?? true,
      cacheTtlOptions:
        pg.sudoMode?.cacheTtlOptions !== undefined
          ? pg.sudoMode.cacheTtlOptions.map((opt) =>
              typeof opt === "number"
                ? {
                    label: `${Math.max(1, Math.round(opt / 60000))} min`,
                    ttlMs: opt,
                  }
                : opt,
            )
          : [
              { label: "5 min", ttlMs: 300_000 },
              { label: "8 hours", ttlMs: 28_800_000 },
              { label: "Session", ttlMs: Number.MAX_SAFE_INTEGER },
            ],
      maxRetries: pg.sudoMode?.maxRetries ?? 3,
    },
  };

  // Build path access settings
  const pathAccess: ResolvedConfig["pathAccess"] = {
    mode: userConfig.pathAccess?.mode ?? "ask",
    allowedPaths: userConfig.pathAccess?.allowedPaths ?? [],
  };

  return {
    enabled: userConfig.enabled ?? true,
    features: {
      policies: userConfig.features?.policies ?? true,
      permissionGate: userConfig.features?.permissionGate ?? true,
      pathAccess: userConfig.features?.pathAccess ?? false,
    },
    policies,
    pathAccess,
    permissionGate,
    promptTimeout: resolvePromptTimeout(userConfig.promptTimeout),
  };
}

let _cachedConfig: ResolvedConfig | null = null;

/**
 * Load and merge configuration from global settings.
 * Caches the result for the session.
 */
export function loadConfig(): ResolvedConfig {
  if (_cachedConfig !== null) {
    return _cachedConfig;
  }

  const configPath = getConfigPath();
  let userConfig: GuardrailsConfig = {};

  if (existsSync(configPath)) {
    try {
      userConfig = JSON.parse(
        readFileSync(configPath, "utf-8"),
      ) as GuardrailsConfig;
    } catch (err) {
      console.warn(`[pi-leash] Failed to parse ${configPath}: ${err}`);
    }
  }

  _cachedConfig = mergeConfig(userConfig);
  return _cachedConfig;
}

/**
 * Clear the cached configuration.
 * Call this if the config file changes during a session.
 */
export function clearConfigCache(): void {
  _cachedConfig = null;
}

/**
 * The config file's JSON as written, for a scoped save. Missing: empty. A file that exists but is not a JSON
 * object throws, so a save never replaces settings it could not read.
 */
function readConfigForWrite(configPath: string): Record<string, unknown> {
  if (!existsSync(configPath)) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(configPath, "utf-8"));
  } catch (error) {
    throw new Error(
      `${configPath} is not valid JSON (${(error as Error).message}); fix or remove it, it was not overwritten`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `${configPath} does not hold a JSON object; fix or remove it, it was not overwritten`,
    );
  }
  return parsed as Record<string, unknown>;
}

/**
 * Pick up auto-mode settings another Pi session saved, in place. `enabled` is
 * not synced: each session turns auto mode on or off for itself. A missing or
 * unreadable file (e.g. caught mid-write) keeps the settings already loaded.
 */
export function syncAutoModeConfig(config: ResolvedConfig): void {
  let userConfig: GuardrailsConfig;
  try {
    userConfig = readConfigForWrite(getConfigPath()) as GuardrailsConfig;
  } catch {
    return;
  }
  const { enabled } = config.permissionGate.autoMode;
  config.permissionGate.autoMode = {
    ...mergeConfig(userConfig).permissionGate.autoMode,
    enabled,
  };
}

/**
 * Persist only the supplied auto-mode fields without discarding unrelated
 * Leash settings or future config keys.
 */
export function updateAutoModeConfig(patch: Partial<AutoModeConfig>): void {
  const configPath = getConfigPath();
  const raw = readConfigForWrite(configPath);

  const permissionGate = (raw.permissionGate ?? {}) as Record<string, unknown>;
  const autoMode = {
    ...((permissionGate.autoMode ?? {}) as Record<string, unknown>),
    ...patch,
  };
  raw.permissionGate = { ...permissionGate, autoMode };

  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(configPath, JSON.stringify(raw, null, 2), { mode: 0o600 });
  clearConfigCache();
}

/**
 * Persist only the supplied prompt-timeout fields without discarding unrelated
 * Leash settings or future config keys.
 */
export function updatePromptTimeoutConfig(
  patch: Partial<PromptTimeoutConfig>,
): void {
  const configPath = getConfigPath();
  const raw = readConfigForWrite(configPath);

  raw.promptTimeout = {
    ...((raw.promptTimeout ?? {}) as Record<string, unknown>),
    ...patch,
  };

  mkdirSync(dirname(configPath), { recursive: true });
  writeFileSync(configPath, JSON.stringify(raw, null, 2), { mode: 0o600 });
  clearConfigCache();
}

/**
 * Get the current configuration (cached).
 * Same as loadConfig() but semantically clearer when you know it's already loaded.
 */
export function getConfig(): ResolvedConfig {
  return loadConfig();
}
