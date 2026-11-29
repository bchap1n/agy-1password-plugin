// Serialized 1Password CLI runner and out-of-band Windows secret helpers.
// Keeps every `op.exe` call sequential so Windows Hello prompts do not collide.

import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scrubSecretsFromText } from "./sanitize.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PLUGIN_ROOT = path.resolve(__dirname, "..");
export const STATE_DIR = process.env.PLUGIN_DATA
  ? path.resolve(process.env.PLUGIN_DATA)
  : path.join(PLUGIN_ROOT, ".state");
export const INJECTED_REGISTRY_PATH = path.join(STATE_DIR, "injected-files.json");
const PROMPT_SCRIPT_PATH = path.join(__dirname, "prompt-secret.ps1");

const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_FIELD_FILE_BYTES = 1024 * 1024;

let queueTail = Promise.resolve();

/**
 * Run an async task inside a strict FIFO queue.
 */
export function runSerialized(fn) {
  const next = queueTail.then(fn, fn);
  queueTail = next.catch(() => {});
  return next;
}

/**
 * Resolve the 1Password CLI binary path.
 */
export function resolveOpBinary() {
  if (process.env.OP_BIN && process.env.OP_BIN.trim()) {
    return process.env.OP_BIN.trim();
  }
  const wingetDefault = path.join(
    process.env.LOCALAPPDATA || "",
    "Microsoft",
    "WinGet",
    "Packages",
    "AgileBits.1Password.CLI_Microsoft.Winget.Source_8wekyb3d8bbwe",
    "op.exe",
  );
  if (process.env.LOCALAPPDATA && existsSync(wingetDefault)) {
    return wingetDefault;
  }
  return "op.exe";
}

/**
 * Resolve PowerShell 7 (`pwsh.exe`).
 */
export function resolvePwshBinary() {
  if (process.env.PWSH_BIN && process.env.PWSH_BIN.trim()) {
    return process.env.PWSH_BIN.trim();
  }
  const standard = "C:\\Program Files\\PowerShell\\7\\pwsh.exe";
  if (existsSync(standard)) {
    return standard;
  }
  return "pwsh.exe";
}

/**
 * Run a child process directly without a shell and return stdout, stderr, and exit code.
 */
export function spawnCapture(command, args, options = {}) {
  const {
    stdin = null,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    cwd = undefined,
    env = undefined,
    secretsToScrub = [],
  } = options;

  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      shell: false,
      windowsHide: false,
      cwd,
      env: env ? { ...process.env, ...env } : process.env,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        child.kill();
      } catch {
        // Ignore cleanup errors.
      }
      reject(
        new Error(
          `Command timed out after ${Math.round(timeoutMs / 1000)}s. Confirm 1Password Desktop is open and respond to any Windows Hello prompt.`,
        ),
      );
    }, timeoutMs);

    child.stdout.on("data", (chunk) => stdoutChunks.push(chunk));
    child.stderr.on("data", (chunk) => stderrChunks.push(chunk));

    child.on("error", (err) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      reject(new Error(scrubSecretsFromText(err.message, secretsToScrub)));
    });

    child.on("close", (code) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      const stderr = scrubSecretsFromText(
        Buffer.concat(stderrChunks).toString("utf8"),
        secretsToScrub,
      );
      resolve({ code: code ?? 1, stdout, stderr });
    });

    if (stdin !== null && stdin !== undefined) {
      child.stdin.write(stdin, "utf8");
    }
    child.stdin.end();
  });
}

function formatOpFailure(stderr, code) {
  const cleaned = (stderr || "").trim();
  if (/authorization timeout|canceled|cancelled/i.test(cleaned)) {
    return `1Password authorization did not complete (${cleaned}). Unlock 1Password Desktop and approve the Windows Hello prompt.`;
  }
  if (/cannot connect to 1Password app|app integration|not signed in/i.test(cleaned)) {
    return `Cannot connect to 1Password Desktop (${cleaned}). Open 1Password Desktop and check Settings > Developer > Integrate with 1Password CLI.`;
  }
  return cleaned || `1Password CLI exited with code ${code}.`;
}

/**
 * Run `op.exe` inside the serialized queue.
 */
export function execOp(args, options = {}) {
  return runSerialized(async () => {
    const opBin = resolveOpBinary();
    const res = await spawnCapture(opBin, args, options);
    if (res.code !== 0) {
      throw new Error(formatOpFailure(res.stderr, res.code));
    }
    return res.stdout;
  });
}

/**
 * Run `op.exe` and parse JSON output.
 */
export async function execOpJson(args, options = {}) {
  const stdout = await execOp(args, options);
  const trimmed = stdout.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    throw new Error("1Password CLI returned output that is not valid JSON.");
  }
}

/**
 * Prompt the user out-of-band with a native Windows masked WPF dialog.
 * Return a map of `{ [key]: value }` in memory only.
 */
export async function promptUserSecrets(dialogSpec) {
  const pwsh = resolvePwshBinary();
  const payload = JSON.stringify(dialogSpec);
  const res = await spawnCapture(
    pwsh,
    ["-NoProfile", "-NonInteractive", "-STA", "-File", PROMPT_SCRIPT_PATH],
    {
      stdin: payload,
      timeoutMs: 300_000,
    },
  );
  if (res.code === 2) {
    throw new Error("User canceled the 1Password secret input dialog.");
  }
  if (res.code !== 0) {
    throw new Error(
      `Secret input dialog failed (code ${res.code}): ${res.stderr.trim() || "unknown error"}`,
    );
  }
  try {
    const parsed = JSON.parse(res.stdout.trim());
    if (!parsed || typeof parsed !== "object") {
      throw new Error("Empty dialog response.");
    }
    return parsed;
  } catch (err) {
    throw new Error(`Secret input dialog returned data that is not correct: ${err.message}`);
  }
}

/**
 * Read a secret string directly from the Windows clipboard.
 */
export async function readClipboardSecret() {
  const pwsh = resolvePwshBinary();
  const res = await spawnCapture(
    pwsh,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "$v = Get-Clipboard -Raw; if ($null -ne $v) { [Console]::Out.Write($v) }",
    ],
    { timeoutMs: 15_000 },
  );
  if (res.code !== 0) {
    throw new Error(`Cannot read Windows clipboard: ${res.stderr.trim()}`);
  }
  const value = res.stdout.replace(/\r?\n$/, "");
  if (!value) {
    throw new Error("Windows clipboard is empty. Copy the secret first and try again.");
  }
  return value;
}

/**
 * Clear the Windows clipboard.
 */
export async function clearClipboard() {
  const pwsh = resolvePwshBinary();
  await spawnCapture(
    pwsh,
    ["-NoProfile", "-NonInteractive", "-Command", "Set-Clipboard -Value ''"],
    { timeoutMs: 15_000 },
  );
}

/**
 * Read a secret string directly from a local UTF-8 file.
 */
export async function readFileSecret(filePath) {
  const resolved = path.resolve(filePath);
  const stat = await fs.stat(resolved);
  if (!stat.isFile()) {
    throw new Error(`Path is not a file: ${resolved}`);
  }
  if (stat.size > MAX_FIELD_FILE_BYTES) {
    throw new Error(
      `File exceeds ${MAX_FIELD_FILE_BYTES} bytes. Use op_create_document for large files.`,
    );
  }
  const content = await fs.readFile(resolved, "utf8");
  return content.replace(/\r?\n$/, "");
}

/**
 * Read a secret from the current process environment or Windows User environment.
 */
export async function readEnvSecret(envVarName) {
  if (process.env[envVarName] && process.env[envVarName].length > 0) {
    return process.env[envVarName];
  }
  const pwsh = resolvePwshBinary();
  const res = await spawnCapture(
    pwsh,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "$n = [Console]::In.ReadToEnd().Trim(); $v = [Environment]::GetEnvironmentVariable($n, 'User'); if ($null -ne $v) { [Console]::Out.Write($v) }",
    ],
    { stdin: envVarName, timeoutMs: 15_000 },
  );
  if (res.code !== 0 || !res.stdout) {
    throw new Error(`Environment variable \`${envVarName}\` is not set or is empty.`);
  }
  return res.stdout;
}

/**
 * Set a persistent Windows User environment variable without passing the secret in argv.
 */
export async function setWindowsUserEnvVar(envName, secretValue) {
  const pwsh = resolvePwshBinary();
  const payload = JSON.stringify({ name: envName, value: secretValue });
  const res = await spawnCapture(
    pwsh,
    [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "$d = [Console]::In.ReadToEnd() | ConvertFrom-Json; [Environment]::SetEnvironmentVariable($d.name, $d.value, 'User')",
    ],
    {
      stdin: payload,
      timeoutMs: 20_000,
      secretsToScrub: [secretValue],
    },
  );
  if (res.code !== 0) {
    throw new Error(`Cannot set User environment variable \`${envName}\`: ${res.stderr.trim()}`);
  }
}

/**
 * Check whether a target path sits inside a Git repository and is not ignored by Git.
 */
export async function checkGitSafetyForOutputFile(targetPath) {
  const resolved = path.resolve(targetPath);
  const parentDir = path.dirname(resolved);
  let cursor = parentDir;
  let gitRoot = null;
  while (true) {
    if (existsSync(path.join(cursor, ".git"))) {
      gitRoot = cursor;
      break;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      break;
    }
    cursor = parent;
  }
  if (!gitRoot) {
    return { inGitRepo: false, ignored: true };
  }
  const rel = path.relative(gitRoot, resolved);
  const res = await spawnCapture("git", ["-C", gitRoot, "check-ignore", "-q", "--", rel], {
    timeoutMs: 10_000,
  });
  return { inGitRepo: true, gitRoot, ignored: res.code === 0 };
}

function normalizeWinPath(p) {
  return path.resolve(p).toLowerCase();
}

export async function readInjectedRegistry() {
  try {
    const raw = await fs.readFile(INJECTED_REGISTRY_PATH, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed?.files) ? parsed.files : [];
  } catch {
    return [];
  }
}

async function writeInjectedRegistry(files) {
  await fs.mkdir(STATE_DIR, { recursive: true });
  await fs.writeFile(
    INJECTED_REGISTRY_PATH,
    JSON.stringify({ files }, null, 2) + "\n",
    "utf8",
  );
}

/**
 * Record an injected secret file path so the PreToolUse hook blocks reading it.
 */
export async function registerInjectedFile(filePath) {
  const norm = normalizeWinPath(filePath);
  const existing = await readInjectedRegistry();
  const filtered = existing.filter((entry) => entry.normalized !== norm);
  filtered.push({
    path: path.resolve(filePath),
    normalized: norm,
    created_at: new Date().toISOString(),
  });
  await writeInjectedRegistry(filtered);
}

/**
 * Remove a tracked injected secret file from disk and from the read-guard registry.
 */
export async function deleteRegisteredInjectedFile(filePath) {
  const norm = normalizeWinPath(filePath);
  const existing = await readInjectedRegistry();
  const match = existing.find((entry) => entry.normalized === norm);
  if (!match) {
    throw new Error(
      `Path is not registered as an op_inject_file output: ${path.resolve(filePath)}`,
    );
  }
  try {
    await fs.unlink(match.path);
  } catch (err) {
    if (err.code !== "ENOENT") {
      throw err;
    }
  }
  const remaining = existing.filter((entry) => entry.normalized !== norm);
  await writeInjectedRegistry(remaining);
  return match.path;
}
