import { stat } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { PolicyRule, Protection, ResolvedConfig } from "../config";
import { emitBlocked } from "../utils/events";
import { expandGlob, hasGlobChars } from "../utils/glob-expander";
import {
  type CompiledPattern,
  compileFilePatterns,
  normalizeFilePath,
} from "../utils/matching";
import { walkCommands, wordToString } from "../utils/shell-utils";
import { parse } from "../vendor/aliou-sh/index";
import type { AutoModeController } from "./auto-mode";
import { execSegments, stripCommandWords } from "./dangerous-commands";
import type { LeashRuntimeState } from "./runtime";

const DEFAULT_BLOCK_MESSAGES: Record<Protection, string> = {
  noAccess:
    "Accessing {file} is not allowed. This file is protected. Ask the user if changes are needed.",
  readOnly:
    "Writing to {file} is not allowed. This file is read-only. Use the read tool to inspect it instead of bash commands like cat or ls.",
  none: "",
};

const BLOCKED_TOOLS: Record<Protection, Set<string>> = {
  noAccess: new Set(["read", "write", "edit", "bash", "grep", "find", "ls"]),
  readOnly: new Set(["write", "edit", "bash"]),
  none: new Set(),
};

interface CompiledRule {
  id: string;
  protection: Protection;
  patterns: CompiledPattern[];
  allowedPatterns: CompiledPattern[];
  onlyIfExists: boolean;
  blockMessage: string;
  enabled: boolean;
}

async function fileExists(cwd: string, filePath: string): Promise<boolean> {
  try {
    await stat(resolve(cwd, filePath));
    return true;
  } catch {
    return false;
  }
}

function protectionRank(protection: Protection): number {
  switch (protection) {
    case "none":
      return 0;
    case "readOnly":
      return 1;
    case "noAccess":
      return 2;
  }
}

function compileRules(rules: PolicyRule[]): CompiledRule[] {
  const compiled: CompiledRule[] = [];

  for (const rule of rules) {
    const id = rule.id?.trim();
    if (!id) {
      console.warn("[pi-leash] Skipping policy rule without id.");
      continue;
    }

    if (
      rule.protection !== "none" &&
      rule.protection !== "readOnly" &&
      rule.protection !== "noAccess"
    ) {
      console.warn(
        `[pi-leash] Skipping policy rule "${id}": invalid protection.`,
      );
      continue;
    }

    const normalizedPatterns = (rule.patterns ?? []).filter(
      (pattern) => pattern.pattern.trim().length > 0,
    );
    if (normalizedPatterns.length === 0) {
      console.warn(
        `[pi-leash] Skipping policy rule "${id}": missing non-empty patterns.`,
      );
      continue;
    }

    const normalizedAllowedPatterns = (rule.allowedPatterns ?? []).filter(
      (pattern) => pattern.pattern.trim().length > 0,
    );

    compiled.push({
      id,
      protection: rule.protection,
      patterns: compileFilePatterns(normalizedPatterns),
      allowedPatterns: compileFilePatterns(normalizedAllowedPatterns),
      onlyIfExists: rule.onlyIfExists ?? true,
      blockMessage:
        rule.blockMessage ?? DEFAULT_BLOCK_MESSAGES[rule.protection] ?? "",
      enabled: rule.enabled ?? true,
    });
  }

  return compiled;
}

function maybePathLike(token: string): boolean {
  return (
    token.includes("/") ||
    token.includes(".") ||
    token.startsWith("~") ||
    token.startsWith("./") ||
    token.startsWith("../")
  );
}

function normalizeTargetForPolicy(filePath: string, cwd: string): string {
  const absolute = resolve(cwd, filePath);
  const rel = relative(cwd, absolute);

  const candidate =
    rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : absolute;

  return normalizeFilePath(candidate);
}

function matchesAnyPolicyPattern(
  filePath: string,
  rules: CompiledRule[],
): boolean {
  return rules.some(
    (rule) =>
      rule.enabled && rule.patterns.some((pattern) => pattern.test(filePath)),
  );
}

async function expandCandidate(candidate: string): Promise<string[]> {
  if (!hasGlobChars(candidate)) return [candidate];

  const matches = await expandGlob(candidate);
  if (matches.length > 0) return matches;

  return [candidate];
}

const READ_ONLY_BASH = new Set([
  "echo",
  "printf",
  "ls",
  "rg",
  "grep",
  "egrep",
  "fgrep",
  "head",
  "tail",
  "wc",
  "stat",
  "file",
  "diff",
  "md5",
  "shasum",
  "sha256sum",
  "git",
]);

function isReadOnlyBashCommand(rawWords: string[]): boolean {
  const w = stripCommandWords(rawWords);
  const cmd = w[0] ?? "";
  if (READ_ONLY_BASH.has(cmd)) return true;
  if (cmd === "sed" || cmd === "awk" || cmd === "gawk") {
    return !w.some(
      (x) =>
        x === "--in-place" ||
        x.startsWith("--in-place=") ||
        /^-[A-Za-z]*i/.test(x),
    );
  }
  if (cmd === "find") {
    return (
      !w.includes("-delete") &&
      !execSegments(w).some((seg) =>
        ["rm", "shred", "mv", "cp", "tee"].includes(seg[0] ?? ""),
      )
    );
  }
  return false;
}

async function extractBashFileTargets(
  command: string,
  rules: CompiledRule[],
  cwd: string,
): Promise<{ path: string; isWrite: boolean }[]> {
  const targets = new Map<string, boolean>();

  const maybeAddTarget = async (
    candidate: string,
    isWrite: boolean,
  ): Promise<void> => {
    if (!candidate || candidate.startsWith("-") || /\.$/.test(candidate))
      return;

    const expanded = await expandCandidate(candidate);
    for (const file of expanded) {
      const normalized = normalizeTargetForPolicy(file, cwd);
      if (matchesAnyPolicyPattern(normalized, rules)) {
        targets.set(normalized, (targets.get(normalized) ?? false) || isWrite);
      }
    }
  };

  try {
    const { ast } = parse(command);
    const pending: Promise<void>[] = [];

    walkCommands(ast, (cmd) => {
      const words = (cmd.words ?? []).map(wordToString);
      const argsWrite = !isReadOnlyBashCommand(words);
      for (let i = 1; i < words.length; i++) {
        const arg = words[i] as string;
        pending.push(maybeAddTarget(arg, argsWrite));
      }

      for (const redir of cmd.redirects ?? []) {
        if (redir.op === "<<" || redir.op === "<<-") continue;
        const target = wordToString(redir.target);
        pending.push(maybeAddTarget(target, redir.op.includes(">")));
      }

      return false;
    });

    await Promise.all(pending);

    return [...targets.entries()].map(([path, isWrite]) => ({ path, isWrite }));
  } catch {
    const tokenRegex = /"([^"]+)"|'([^']+)'|`([^`]+)`|([^\s"'`<|;&]+)/g;

    for (const match of command.matchAll(tokenRegex)) {
      const token = match[1] ?? match[2] ?? match[3] ?? match[4] ?? "";
      if (
        !token ||
        token.startsWith("-") ||
        /\.$/.test(token) ||
        !maybePathLike(token)
      ) {
        continue;
      }

      const expanded = await expandCandidate(token);
      for (const file of expanded) {
        const normalized = normalizeTargetForPolicy(file, cwd);
        if (matchesAnyPolicyPattern(normalized, rules)) {
          targets.set(normalized, true);
        }
      }
    }

    return [...targets.entries()].map(([path, isWrite]) => ({ path, isWrite }));
  }
}

async function getEffectiveProtection(
  filePath: string,
  compiledRules: CompiledRule[],
  cwd: string,
): Promise<{
  protection: Protection;
  blockMessage: string;
  ruleId: string;
} | null> {
  let bestMatch: {
    protection: Protection;
    blockMessage: string;
    ruleId: string;
    rank: number;
  } | null = null;

  for (const rule of compiledRules) {
    if (!rule.enabled) continue;

    const matched = rule.patterns.some((pattern) => pattern.test(filePath));
    if (!matched) continue;

    const allowed = rule.allowedPatterns.some((pattern) =>
      pattern.test(filePath),
    );
    if (allowed) continue;

    if (rule.onlyIfExists && !(await fileExists(cwd, filePath))) continue;

    const rank = protectionRank(rule.protection);
    if (!bestMatch || rank > bestMatch.rank) {
      bestMatch = {
        protection: rule.protection,
        blockMessage: rule.blockMessage,
        ruleId: rule.id,
        rank,
      };
    }
  }

  if (!bestMatch || bestMatch.protection === "none") return null;

  return {
    protection: bestMatch.protection,
    blockMessage: bestMatch.blockMessage,
    ruleId: bestMatch.ruleId,
  };
}

function extractPathTarget(input: Record<string, unknown>): string[] {
  const target = String(input.file_path ?? input.path ?? "").trim();
  return target ? [target] : [];
}

export function setupPoliciesHook(
  pi: ExtensionAPI,
  config: ResolvedConfig,
  runtime: LeashRuntimeState = { enabled: true },
  autoMode?: AutoModeController,
) {
  if (!config.features.policies) return;

  const compiledRules = compileRules(config.policies.rules);

  pi.on("tool_call", async (event, ctx) => {
    if (!runtime.enabled) return;

    const toolName = event.toolName;
    let targets: { path: string; isWrite: boolean }[] = [];

    if (["read", "write", "edit", "grep", "find", "ls"].includes(toolName)) {
      const isWrite = toolName === "write" || toolName === "edit";
      targets = extractPathTarget(event.input).map((path) => ({
        path,
        isWrite,
      }));
    } else if (toolName === "bash") {
      const command = String(event.input.command ?? "");
      targets = await extractBashFileTargets(command, compiledRules, ctx.cwd);
      if (!runtime.enabled) return;
    } else {
      return;
    }

    for (const { path: target, isWrite } of targets) {
      const normalizedTarget = normalizeTargetForPolicy(target, ctx.cwd);

      const effective = await getEffectiveProtection(
        normalizedTarget,
        compiledRules,
        ctx.cwd,
      );
      if (!runtime.enabled) return;
      if (!effective) continue;

      const blockedTools = BLOCKED_TOOLS[effective.protection];
      if (!blockedTools.has(toolName)) continue;
      if (
        effective.protection === "readOnly" &&
        toolName === "bash" &&
        !isWrite
      ) {
        continue;
      }

      if (
        effective.protection === "readOnly" &&
        toolName === "bash" &&
        autoMode?.isEnabled()
      ) {
        const command = String(event.input.command ?? "");
        const runSignal = ctx.signal;
        const verdict = await autoMode.classify(
          {
            toolName,
            input: event.input as Record<string, unknown>,
            command,
            description: `command touches a protected path (${normalizedTarget})`,
            pattern: `path:${effective.ruleId}`,
          },
          ctx,
        );
        if (runSignal?.aborted)
          return { block: true, reason: "Permission check canceled." };
        if (!runtime.enabled) return;
        autoMode.recordVerdict(verdict, ctx);
        if (verdict.decision === "allow") continue;
      }

      ctx.ui.notify(
        `Blocked ${toolName} on protected file: ${normalizedTarget} (${effective.ruleId})`,
        "warning",
      );

      const reason = effective.blockMessage.replace("{file}", normalizedTarget);

      emitBlocked(pi, {
        feature: "policies",
        toolName,
        input: event.input,
        reason,
      });

      return { block: true, reason };
    }

    return;
  });
}
