import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyFieldUpdatesToTemplate,
  itemHasPasskey,
  sanitizeItem,
  sanitizeItemSummary,
  sanitizeUrl,
  sanitizeVault,
  scrubSecretsFromText,
  validateEnvName,
  validateSecretRef,
} from "../server/sanitize.mjs";
import { evaluatePreToolUse } from "../hooks/guard-logic.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, "..");

const CANARY_SECRETS = [
  "SUPER_SECRET_PASSWORD_999",
  "SECRET_USERNAME_42",
  "SECRET_NOTES_BODY_888",
  "TOTP_CODE_654321",
  "API_TOKEN_QUERY_777",
  "SSH_PRIVATE_KEY_ABCDE",
  "FILE_SECRET_TOKEN_777",
];

test("sanitizeUrl strips credentials, queries, and fragments", () => {
  assert.equal(
    sanitizeUrl("https://user:SUPER_SECRET_PASSWORD_999@api.example.com/v1/auth?token=API_TOKEN_QUERY_777#frag"),
    "https://api.example.com/v1/auth",
  );
  assert.equal(sanitizeUrl("https://example.com/"), "https://example.com");
  assert.equal(sanitizeUrl("not a url"), null);
});

test("sanitizeItemSummary strips additional_information and URL secrets", () => {
  const raw = {
    id: "item1",
    title: "Production API",
    category: "API_CREDENTIAL",
    vault: { id: "v1", name: "Private" },
    additional_information: "SECRET_USERNAME_42",
    tags: ["prod"],
    favorite: true,
    urls: [{ href: "https://admin:SUPER_SECRET_PASSWORD_999@prod.example.com/api?k=API_TOKEN_QUERY_777" }],
  };
  const clean = sanitizeItemSummary(raw);
  const serialized = JSON.stringify(clean);
  for (const canary of CANARY_SECRETS) {
    assert.equal(serialized.includes(canary), false, `Canary leaked: ${canary}`);
  }
  assert.equal(clean.title, "Production API");
  assert.deepEqual(clean.urls, ["https://prod.example.com/api"]);
});

test("sanitizeItem strictly strips every field value, totp, ssh format, and note", () => {
  const raw = {
    id: "item2",
    title: "GitHub",
    category: "LOGIN",
    vault: { id: "v1", name: "Private" },
    tags: ["dev"],
    urls: [{ href: "https://github.com/login?next=API_TOKEN_QUERY_777" }],
    sections: [{ id: "sec1", label: "Tokens" }],
    fields: [
      {
        id: "username",
        label: "username",
        type: "STRING",
        purpose: "USERNAME",
        value: "SECRET_USERNAME_42",
        reference: "op://Private/GitHub/username",
      },
      {
        id: "password",
        label: "password",
        type: "CONCEALED",
        purpose: "PASSWORD",
        value: "SUPER_SECRET_PASSWORD_999",
        password_details: { entropy: 99 },
        reference: "op://Private/GitHub/password",
      },
      {
        id: "notesPlain",
        label: "notesPlain",
        type: "STRING",
        purpose: "NOTES",
        value: "SECRET_NOTES_BODY_888",
      },
      {
        id: "otp1",
        label: "one-time password",
        type: "OTP",
        value: "otpauth://totp/example?secret=TOTP_CODE_654321",
        totp: "TOTP_CODE_654321",
      },
      {
        id: "pk1",
        label: "private key",
        type: "SSHKEY",
        value: "SSH_PRIVATE_KEY_ABCDE",
        ssh_formats: { openssh: { value: "SSH_PRIVATE_KEY_ABCDE" } },
        section: { id: "sec1", label: "Tokens" },
      },
    ],
  };

  const clean = sanitizeItem(raw);
  const serialized = JSON.stringify(clean);
  for (const canary of CANARY_SECRETS) {
    assert.equal(serialized.includes(canary), false, `Canary leaked: ${canary}`);
  }
  assert.equal(clean.has_passkey, false);
  assert.equal(clean.fields.length, 5);
  assert.equal(clean.fields[0].has_value, true);
  assert.equal(clean.fields[0].value, undefined);
  assert.equal(clean.fields[1].reference, "op://Private/GitHub/password");
  assert.equal(clean.fields[4].reference, "op://Private/GitHub/Tokens/private key");
});

test("itemHasPasskey detects PASSKEY and FIDO2 fields", () => {
  assert.equal(itemHasPasskey({ fields: [{ type: "PASSKEY" }] }), true);
  assert.equal(itemHasPasskey({ fields: [{ type: "FIDO2" }] }), true);
  assert.equal(itemHasPasskey({ fields: [{ type: "CONCEALED" }] }), false);
});

test("sanitizeVault keeps allowlisted metadata only", () => {
  const clean = sanitizeVault({ id: "v1", name: "Private", items: 12, extra_secret: "SUPER_SECRET_PASSWORD_999" });
  assert.deepEqual(clean, { id: "v1", name: "Private", items: 12 });
});

test("scrubSecretsFromText redacts secret values", () => {
  const msg = scrubSecretsFromText("Error near SUPER_SECRET_PASSWORD_999 in input", ["SUPER_SECRET_PASSWORD_999"]);
  assert.equal(msg, "Error near [REDACTED] in input");
});

test("validateSecretRef and validateEnvName enforce strict formats", () => {
  assert.equal(validateSecretRef("op://Private/GitHub/password").ok, true);
  assert.equal(validateSecretRef("op://Private/OnlyTwo").ok, false);
  assert.equal(validateSecretRef("op://Private/Bad\nLine/pw").ok, false);
  assert.equal(validateEnvName("OPENAI_API_KEY").ok, true);
  assert.equal(validateEnvName("1BAD_NAME").ok, false);
  assert.equal(validateEnvName("BAD;whoami").ok, false);
});

test("applyFieldUpdatesToTemplate updates existing fields and creates sections without downgrading CONCEALED", () => {
  const base = {
    title: "Service",
    fields: [
      { id: "cred", label: "credential", type: "CONCEALED", value: "old" },
    ],
    sections: [],
  };
  const updated = applyFieldUpdatesToTemplate(base, [
    { field_label: "credential", field_type: "STRING", value: "new-secret" },
    { field_label: "api_key", field_type: "CONCEALED", section_label: "Prod", value: "prod-secret" },
  ]);
  assert.equal(updated.fields[0].value, "new-secret");
  assert.equal(updated.fields[0].type, "CONCEALED");
  assert.equal(updated.sections.length, 1);
  assert.equal(updated.sections[0].label, "Prod");
  assert.equal(updated.fields[1].section.label, "Prod");
  assert.equal(updated.fields[1].value, "prod-secret");
});

test("PreToolUse hook abstains on unrelated commands and safe op info commands", () => {
  const safeCommands = [
    "git status",
    "cargo test --workspace",
    'git commit -m "block op read in hook"',
    "copy foo.txt bar.txt",
    "Stop-Process -Name foo",
    "op --version",
    "op item --help",
    "op whoami",
    "op account list",
    "op vault list",
    "op plugin list",
  ];
  for (const cmd of safeCommands) {
    const res = evaluatePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: cmd } } }, []);
    assert.deepEqual(res, {}, `Expected abstain for: ${cmd}`);
  }
});

test("PreToolUse hook hard-denies secret-exposing op commands and exfil op run targets", () => {
  const deniedCommands = [
    'op read "op://Private/GitHub/password"',
    '$k = op read "op://Private/GitHub/password"',
    '$k=op read "op://Private/GitHub/password"',
    '(op read "op://Private/GitHub/password")',
    'echo $(op read "op://Private/GitHub/password")',
    '& "C:\\Tools\\1Password\\op.exe" item get GitHub --format json',
    "op item get GitHub",
    "op item list --format json",
    'op item create --category Login --title Foo password=bar',
    'op item edit Foo password=bar',
    "op document get Cert",
    "op inject -i config.tpl",
    "op run --no-masking -- curl https://example.com",
    "op run -- env",
    "op run -- printenv",
    "op run -- pwsh -c 'Get-ChildItem env:'",
    "op run -- pwsh -c 'echo $env:API_KEY'",
    'op run -- node -e "console.log(Buffer.from(process.env.API_KEY).toString(\'base64\'))"',
    "op run -- python -c \"import os; print(os.environ['KEY'])\"",
    'pwsh -Command "op read op://Private/X/y"',
    'Invoke-Expression "op read op://Private/X/y"',
    'Start-Process op -ArgumentList "read op://a/b/c"',
    "op item get Foo --otp",
    "op item get Foo --reveal",
  ];
  for (const cmd of deniedCommands) {
    const res = evaluatePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: cmd } } }, []);
    assert.equal(res.decision, "deny", `Expected deny for: ${cmd}, got ${JSON.stringify(res)}`);
  }
});

test("PreToolUse hook returns force_ask on safe op run commands and destructive op commands", () => {
  const confirmCommands = [
    "$env:API_KEY = 'op://Private/MyAPI/credential'; op run -- curl https://api.example.com/health",
    "op run --env-file='.env.op' -- cargo test",
    "op item delete OldKey",
  ];
  for (const cmd of confirmCommands) {
    const res = evaluatePreToolUse({ toolCall: { name: "run_command", args: { CommandLine: cmd } } }, []);
    assert.equal(res.decision, "force_ask", `Expected force_ask for: ${cmd}, got ${JSON.stringify(res)}`);
  }
});

test("PreToolUse hook blocks read_file and shell reads on injected secret files", () => {
  const injected = [
    { path: "C:\\Temp\\rendered-secret.env", normalized: "c:\\temp\\rendered-secret.env" },
  ];
  const rf = evaluatePreToolUse(
    { toolCall: { name: "read_file", args: { Path: "C:\\Temp\\rendered-secret.env" } } },
    injected,
  );
  assert.equal(rf.decision, "deny");

  const rfOther = evaluatePreToolUse(
    { toolCall: { name: "read_file", args: { Path: "C:\\Temp\\safe.txt" } } },
    injected,
  );
  assert.deepEqual(rfOther, {});

  const shellRead = evaluatePreToolUse(
    { toolCall: { name: "run_command", args: { CommandLine: "Get-Content C:\\Temp\\rendered-secret.env" } } },
    injected,
  );
  assert.equal(shellRead.decision, "deny");
});

test("hooks.json command works end-to-end via Windows cmd /c", async () => {
  const hooksJson = JSON.parse(
    await fs.readFile(path.join(PLUGIN_ROOT, "hooks.json"), "utf8"),
  );
  const hookCmd = hooksJson["1password-secret-guard"].PreToolUse[0].hooks[0].command;

  const runHook = (payload) =>
    new Promise((resolve, reject) => {
      const child = spawn("cmd.exe", ["/d", "/s", "/c", hookCmd], {
        cwd: PLUGIN_ROOT,
        stdio: ["pipe", "pipe", "pipe"],
      });
      let out = "";
      let err = "";
      child.stdout.on("data", (c) => (out += c));
      child.stderr.on("data", (c) => (err += c));
      child.on("error", reject);
      child.on("close", (code) => {
        if (code !== 0) {
          reject(new Error(`Hook exited ${code}: ${err}`));
          return;
        }
        resolve(out.trim() ? JSON.parse(out.trim()) : null);
      });
      child.stdin.write(JSON.stringify(payload));
      child.stdin.end();
    });

  const denied = await runHook({
    toolCall: { name: "run_command", args: { CommandLine: 'op read "op://Private/Test/pw"' } },
  });
  assert.equal(denied.decision, "deny");

  // Antigravity treats `{}` (missing `decision`) as a deny; abstaining must emit empty stdout.
  const abstained = await runHook({
    toolCall: { name: "run_command", args: { CommandLine: "git status" } },
  });
  assert.equal(abstained, null);
});

import { handleToolCall } from "../server/index.mjs";

test("handleToolCall enforces strict zero-exposure across all tools", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "agy-1p-test-"));
  const secretFile = path.join(tmpDir, "token.txt");
  const tplFile = path.join(tmpDir, "app.tpl");
  const outFile = path.join(tmpDir, "app.env");
  await fs.writeFile(secretFile, "FILE_SECRET_TOKEN_777\n", "utf8");
  await fs.writeFile(tplFile, "TOKEN={{ op://Private/Canary API/credential }}\n", "utf8");

  let clipboardCleared = false;
  let capturedUserEnv = null;
  let capturedStdin = null;
  const registeredFiles = new Map();

  const mockDeps = {
    execOp: async (args) => {
      if (args[0] === "--version") return "2.42.0\n";
      if (args[0] === "read") return "SUPER_SECRET_PASSWORD_999";
      if (args[0] === "inject") {
        const outIdx = args.indexOf("-o");
        await fs.writeFile(args[outIdx + 1], "TOKEN=SUPER_SECRET_PASSWORD_999\n", "utf8");
        return "";
      }
      throw new Error(`Unexpected execOp: ${args.join(" ")}`);
    },
    execOpJson: async (args, opts = {}) => {
      if (opts.stdin) capturedStdin = opts.stdin;
      if (args[0] === "whoami") {
        return { url: "https://my.1password.com", account_uuid: "ACC1", user_uuid: "USR1" };
      }
      if (args[0] === "vault" && args[1] === "list") {
        return [{ id: "v1", name: "Private", items: 2 }];
      }
      if (args[0] === "item" && args[1] === "list") {
        return [
          {
            id: "it1",
            title: "Canary API",
            category: "API_CREDENTIAL",
            vault: { id: "v1", name: "Private" },
            additional_information: "SECRET_USERNAME_42",
            tags: ["api"],
            urls: [{ href: "https://u:SUPER_SECRET_PASSWORD_999@api.test.local/v1?k=API_TOKEN_QUERY_777" }],
          },
        ];
      }
      if (args[0] === "item" && args[1] === "get") {
        if (args[2] === "passkey-item") {
          return {
            id: "pk1",
            title: "Passkey Site",
            category: "LOGIN",
            vault: { id: "v1", name: "Private" },
            fields: [
              { id: "passkey", label: "passkey", type: "PASSKEY", value: "pk-blob" },
              { id: "pw", label: "password", type: "CONCEALED", value: "SUPER_SECRET_PASSWORD_999" },
            ],
          };
        }
        return {
          id: "it1",
          title: "Canary API",
          category: "API_CREDENTIAL",
          vault: { id: "v1", name: "Private" },
          fields: [
            {
              id: "username",
              label: "username",
              type: "STRING",
              value: "SECRET_USERNAME_42",
              reference: "op://Private/Canary API/username",
            },
            {
              id: "credential",
              label: "credential",
              type: "CONCEALED",
              value: "SUPER_SECRET_PASSWORD_999",
              reference: "op://Private/Canary API/credential",
            },
          ],
        };
      }
      if (args[0] === "item" && args[1] === "template" && args[2] === "get") {
        return {
          title: "",
          category: "API_CREDENTIAL",
          fields: [{ id: "credential", label: "credential", type: "CONCEALED", value: "" }],
        };
      }
      if (args[0] === "item" && args[1] === "create") {
        const parsed = JSON.parse(opts.stdin);
        return {
          id: "created1",
          title: parsed.title,
          category: parsed.category,
          vault: { id: "v1", name: "Private" },
          fields: parsed.fields.map((f) => ({
            ...f,
            reference: `op://Private/${parsed.title}/${f.label}`,
          })),
        };
      }
      if (args[0] === "item" && args[1] === "edit") {
        const parsed = opts.stdin
          ? JSON.parse(opts.stdin)
          : {
              id: "it1",
              title: "Renamed API",
              category: "API_CREDENTIAL",
              vault: { id: "v1", name: "Private" },
              fields: [
                {
                  id: "credential",
                  label: "credential",
                  type: "CONCEALED",
                  value: "SUPER_SECRET_PASSWORD_999",
                },
              ],
            };
        return parsed;
      }
      throw new Error(`Unexpected execOpJson: ${args.join(" ")}`);
    },
    promptUserSecrets: async () => ({ f0: "SUPER_SECRET_PASSWORD_999" }),
    readClipboardSecret: async () => "FILE_SECRET_TOKEN_777",
    clearClipboard: async () => {
      clipboardCleared = true;
    },
    setWindowsUserEnvVar: async (name, val) => {
      capturedUserEnv = { name, val };
    },
    checkGitSafetyForOutputFile: async (p) => {
      if (p.includes("unignored-git")) {
        return { inGitRepo: true, gitRoot: "C:\\fake-repo", ignored: false };
      }
      return { inGitRepo: false, ignored: true };
    },
    registerInjectedFile: async (p) => {
      registeredFiles.set(path.resolve(p).toLowerCase(), path.resolve(p));
    },
    deleteRegisteredInjectedFile: async (p) => {
      const k = path.resolve(p).toLowerCase();
      assert.equal(registeredFiles.has(k), true);
      await fs.unlink(registeredFiles.get(k));
      registeredFiles.delete(k);
      return path.resolve(p);
    },
  };

  try {
    const outputs = [];
    const checkNoLeaks = (obj) => {
      const text = JSON.stringify(obj);
      outputs.push(text);
      for (const canary of CANARY_SECRETS) {
        assert.equal(text.includes(canary), false, `Canary leaked: ${canary}`);
      }
    };

    const status = await handleToolCall("op_status", {}, mockDeps);
    assert.equal(status.signed_in, true);
    checkNoLeaks(status);

    const vaults = await handleToolCall("op_list_vaults", {}, mockDeps);
    assert.equal(vaults.vaults[0].name, "Private");
    checkNoLeaks(vaults);

    const items = await handleToolCall("op_list_items", { vault: "Private" }, mockDeps);
    assert.equal(items.items[0].title, "Canary API");
    assert.equal(items.items[0].additional_information, undefined);
    checkNoLeaks(items);

    const inspected = await handleToolCall(
      "op_inspect_item",
      { item: "Canary API", vault: "Private" },
      mockDeps,
    );
    assert.equal(inspected.fields[1].has_value, true);
    assert.equal(inspected.fields[1].value, undefined);
    checkNoLeaks(inspected);

    const createdFromFile = await handleToolCall(
      "op_create_item",
      {
        title: "Imported Token",
        vault: "Private",
        category: "API Credential",
        secret_input: {
          mode: "file",
          field_label: "credential",
          file_path: secretFile,
          delete_source_file: true,
        },
      },
      mockDeps,
    );
    assert.equal(createdFromFile.status, "created");
    assert.ok(capturedStdin.includes("FILE_SECRET_TOKEN_777"));
    checkNoLeaks(createdFromFile);
    await assert.rejects(() => fs.stat(secretFile));

    const updatedClipboard = await handleToolCall(
      "op_update_item",
      {
        item: "Canary API",
        vault: "Private",
        secret_input: {
          mode: "clipboard",
          field_label: "credential",
          clear_clipboard: true,
        },
      },
      mockDeps,
    );
    assert.equal(updatedClipboard.status, "updated");
    assert.equal(clipboardCleared, true);
    checkNoLeaks(updatedClipboard);

    // Passkey protection must block JSON template secret edits.
    await assert.rejects(
      () =>
        handleToolCall(
          "op_update_item",
          {
            item: "passkey-item",
            secret_input: { mode: "prompt_user", field_label: "password" },
          },
          mockDeps,
        ),
      /passkey/i,
    );

    // Un-ignored Git path must be blocked.
    await assert.rejects(
      () =>
        handleToolCall(
          "op_inject_file",
          { in_file: tplFile, out_file: path.join(tmpDir, "unignored-git.env") },
          mockDeps,
        ),
      /gitignore/i,
    );

    const injected = await handleToolCall(
      "op_inject_file",
      { in_file: tplFile, out_file: outFile },
      mockDeps,
    );
    assert.equal(injected.status, "injected");
    checkNoLeaks(injected);

    const deleted = await handleToolCall(
      "op_delete_injected_file",
      { out_file: outFile },
      mockDeps,
    );
    assert.equal(deleted.status, "removed");
    await assert.rejects(() => fs.stat(outFile));

    const envRes = await handleToolCall(
      "op_set_user_env",
      { env_name: "TEST_API_KEY", reference: "op://Private/Canary API/credential" },
      mockDeps,
    );
    assert.equal(envRes.status, "set");
    assert.deepEqual(capturedUserEnv, { name: "TEST_API_KEY", val: "SUPER_SECRET_PASSWORD_999" });
    checkNoLeaks(envRes);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test("MCP stdio server process handles JSON-RPC lifecycle cleanly", async () => {
  const server = spawn(process.execPath, [path.join(PLUGIN_ROOT, "server", "index.mjs")], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  const pending = new Map();
  let buffer = "";

  server.stdout.on("data", (chunk) => {
    buffer += chunk.toString("utf8");
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (pending.has(msg.id)) {
        const resolve = pending.get(msg.id);
        pending.delete(msg.id);
        resolve(msg);
      }
    }
  });

  let nextId = 1;
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`RPC timeout for ${method}`)), 10_000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      server.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });

  try {
    const init = await rpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "test", version: "1.0" },
    });
    assert.equal(init.result.serverInfo.name, "1password-safe");
    assert.equal(init.result.protocolVersion, "2025-03-26");

    // Notification must produce no reply.
    server.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

    const pong = await rpc("ping", {});
    assert.deepEqual(pong.result, {});

    const listed = await rpc("tools/list", {});
    assert.equal(listed.result.tools.length, 11);

    const resources = await rpc("resources/list", {});
    assert.deepEqual(resources.result, { resources: [] });

    const badMethod = await rpc("nonexistent/method", {});
    assert.equal(badMethod.error.code, -32601);

    const badTool = await rpc("tools/call", { name: "does_not_exist", arguments: {} });
    assert.equal(badTool.result.isError, true);
  } finally {
    server.kill();
  }
});
