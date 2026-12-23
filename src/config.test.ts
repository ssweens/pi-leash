import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  clearConfigCache,
  getConfigPath,
  loadConfig,
  syncAutoModeConfig,
  updateAutoModeConfig,
  updatePromptTimeoutConfig,
} from "./config";

const realAgentDir = process.env.PI_CODING_AGENT_DIR;
let agentDir = "";

// Every test gets its own agent dir and refuses to run unless the config path resolves into it.
beforeEach(() => {
  agentDir = mkdtempSync(join(tmpdir(), "pi-leash-agent-"));
  process.env.PI_CODING_AGENT_DIR = agentDir;
  if (!getConfigPath().startsWith(agentDir)) {
    throw new Error(`refusing to run: config resolves to ${getConfigPath()}`);
  }
  mkdirSync(dirname(getConfigPath()), { recursive: true });
});
afterEach(() => {
  if (realAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR;
  else process.env.PI_CODING_AGENT_DIR = realAgentDir;
  rmSync(agentDir, { recursive: true, force: true });
});

describe("scoped config saves", () => {
  it("change only their fields and keep every other key", () => {
    writeFileSync(
      getConfigPath(),
      JSON.stringify({
        features: { a: true },
        permissionGate: { patterns: ["x"] },
        laterKey: 1,
      }),
    );
    updateAutoModeConfig({ enabled: true });
    updatePromptTimeoutConfig({ timeoutMs: 5000 });
    expect(JSON.parse(readFileSync(getConfigPath(), "utf-8"))).toEqual({
      features: { a: true },
      permissionGate: { patterns: ["x"], autoMode: { enabled: true } },
      laterKey: 1,
      promptTimeout: { timeoutMs: 5000 },
    });
  });

  it("refuse a file that cannot be read and leave it untouched", () => {
    for (const text of ['{"features": ', "[1]"]) {
      writeFileSync(getConfigPath(), text);
      expect(() => updateAutoModeConfig({ enabled: false })).toThrow(
        /it was not overwritten/,
      );
      expect(() => updatePromptTimeoutConfig({ enabled: false })).toThrow(
        /it was not overwritten/,
      );
      expect(readFileSync(getConfigPath(), "utf-8")).toBe(text);
    }
  });
});

describe("syncAutoModeConfig", () => {
  it("applies models another session saved but leaves this session's on/off alone", () => {
    clearConfigCache();
    const config = loadConfig();
    config.permissionGate.autoMode.enabled = false;
    updateAutoModeConfig({
      enabled: true,
      model: "lan/decider",
      fallbackModel: "plan/haiku",
    });
    syncAutoModeConfig(config);
    expect(config.permissionGate.autoMode).toMatchObject({
      enabled: false,
      model: "lan/decider",
      fallbackModel: "plan/haiku",
    });

    writeFileSync(getConfigPath(), '{"permissionGate": ');
    syncAutoModeConfig(config);
    expect(config.permissionGate.autoMode.model).toBe("lan/decider");
  });
});
