// Antigravity PreToolUse hook entrypoint for the 1Password plugin.
// Reads hook JSON from stdin and emits `deny` or `force_ask` JSON, or empty stdout to abstain.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluatePreToolUse } from "./guard-logic.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REGISTRY_PATH = process.env.PLUGIN_DATA
  ? path.join(path.resolve(process.env.PLUGIN_DATA), "injected-files.json")
  : path.resolve(__dirname, "..", ".state", "injected-files.json");

function loadActiveInjectedFiles() {
  try {
    if (!fs.existsSync(REGISTRY_PATH)) {
      return [];
    }
    const raw = fs.readFileSync(REGISTRY_PATH, "utf8");
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed?.files)) {
      return [];
    }
    return parsed.files.filter((entry) => entry?.path && fs.existsSync(entry.path));
  } catch {
    return [];
  }
}

let stdinData = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  stdinData += chunk;
});
process.stdin.on("end", () => {
  try {
    const payload = stdinData.trim() ? JSON.parse(stdinData) : {};
    const injectedFiles = loadActiveInjectedFiles();
    const result = evaluatePreToolUse(payload, injectedFiles);
    if (result && result.decision) {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
  } catch {
    // Emit nothing on unexpected parse failure.
  }
});
