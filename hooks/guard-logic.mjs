// Pure PreToolUse decision logic for blocking secret-exposing 1Password CLI usage
// and blocking reads of files rendered by `op_inject_file`.

import path from "node:path";

const SHELL_WRAPPERS = new Set([
  "pwsh",
  "powershell",
  "cmd",
  "sh",
  "bash",
  "zsh",
  "start-process",
  "start",
]);

const SAFE_READONLY_OP_SUBCOMMANDS = new Set([
  "whoami",
  "version",
]);

const ALWAYS_DENY_FLAGS = ["--reveal", "--no-masking", "--otp"];

const FILE_READ_COMMANDS = new Set([
  "cat",
  "type",
  "more",
  "less",
  "head",
  "tail",
  "get-content",
  "gc",
  "select-string",
  "sls",
  "findstr",
  "grep",
  "rg",
  "bat",
  "strings",
]);

function normalizePathKey(p) {
  if (typeof p !== "string" || !p.trim()) {
    return "";
  }
  return path.resolve(p.trim().replace(/^['"]|['"]$/g, "")).toLowerCase();
}

/**
 * Split a command string into top-level pipeline/chain segments outside quotes.
 */
function splitCommandSegments(cmd) {
  const segments = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    const next = cmd[i + 1] || "";

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      const prev = i > 0 ? cmd[i - 1] : "";
      if (prev !== "\\" && prev !== "`") {
        inDouble = !inDouble;
      }
      current += ch;
      continue;
    }

    if (!inSingle && !inDouble) {
      if (ch === "\n" || ch === "\r" || ch === ";") {
        if (current.trim()) {
          segments.push(current.trim());
        }
        current = "";
        continue;
      }
      if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
        if (current.trim()) {
          segments.push(current.trim());
        }
        current = "";
        i++;
        continue;
      }
      if (ch === "|") {
        if (current.trim()) {
          segments.push(current.trim());
        }
        current = "";
        continue;
      }
    }
    current += ch;
  }

  if (current.trim()) {
    segments.push(current.trim());
  }
  return segments;
}

/**
 * Tokenize a single command segment respecting single and double quotes.
 */
function tokenizeSegment(segment) {
  const tokens = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      const prev = i > 0 ? segment[i - 1] : "";
      if (prev !== "\\" && prev !== "`") {
        inDouble = !inDouble;
        continue;
      }
    }
    if (!inSingle && !inDouble && /\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * Extract `$(...)` and backtick command substitutions that could run `op`.
 */
function extractCommandSubstitutions(cmd) {
  const results = [];
  let inSingle = false;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    const next = cmd[i + 1] || "";

    if (ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (inSingle) {
      continue;
    }

    if (ch === "$" && next === "(") {
      let depth = 1;
      let j = i + 2;
      while (j < cmd.length && depth > 0) {
        if (cmd[j] === "(") {
          depth++;
        } else if (cmd[j] === ")") {
          depth--;
        }
        j++;
      }
      if (depth === 0) {
        const inner = cmd.slice(i + 2, j - 1).trim();
        if (inner) {
          results.push(inner);
        }
        i = j - 1;
      }
    }
  }
  return results;
}

function getExecutableBasename(token) {
  if (!token) {
    return "";
  }
  const clean = token.replace(/^['"]|['"]$/g, "");
  const base = clean.split(/[\\/]/).pop() || "";
  return base.replace(/\.exe$/i, "").toLowerCase();
}

function stripLeadingAssignmentsAndCallOp(rawTokens) {
  const tokens = rawTokens.map((t, i) => {
    let val = t;
    if (i === 0) {
      val = val.replace(/^\(+/, "");
    }
    if (i === rawTokens.length - 1) {
      val = val.replace(/\)+$/, "");
    }
    return val;
  }).filter(Boolean);

  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    const next = tokens[idx + 1] || "";
    if (tok === "&" || tok === "." || tok === "call" || tok.toLowerCase() === "return") {
      idx++;
      continue;
    }
    // Bash-style `VAR=val` prefix.
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++;
      continue;
    }
    // PowerShell `$var = <cmd>`, `$env:VAR = <cmd>`, or `[type]$var = <cmd>`.
    if (
      /^(?:\[[^\]]+\])?\$[A-Za-z0-9_:]+$/.test(tok) &&
      (next === "=" || next === "+=")
    ) {
      idx += 2;
      continue;
    }
    // PowerShell `$var=<cmd>` with no spaces around `=`.
    const compactAssign = tok.match(/^(?:\[[^\]]+\])?\$[A-Za-z0-9_:]+\+?=(.+)$/);
    if (compactAssign) {
      return [compactAssign[1].replace(/^\(+/, ""), ...tokens.slice(idx + 1)];
    }
    break;
  }
  return tokens.slice(idx);
}

function isHelpInvocation(opArgs) {
  return opArgs.some((a) => a === "-h" || a === "--help" || a === "-v" || a === "--version");
}

function isExfiltratingOpRunTarget(targetTokens, rawTarget) {
  if (targetTokens.length === 0) {
    return { blocked: true, reason: "`op run` requires an explicit target command." };
  }

  const head = getExecutableBasename(targetTokens[0]);
  const joined = rawTarget.toLowerCase();

  // Direct environment dumpers.
  if (head === "env" || head === "printenv" || head === "set" || head === "export") {
    return {
      blocked: true,
      reason: "Blocked: `op run` must not run environment-dumping commands (`env`, `printenv`, `set`, `export`).",
    };
  }

  // PowerShell environment provider reads.
  if (
    /\b(get-childitem|gci|dir|ls|get-item|gi|get-variable|gv)\b[^|;]*\benv:/i.test(joined) ||
    /\[(?:system\.)?environment\]::getenvironmentvariable/i.test(joined)
  ) {
    return {
      blocked: true,
      reason: "Blocked: `op run` must not dump environment variables to output.",
    };
  }

  // Direct print/echo/write of environment variables or encoded forms.
  const referencesEnv =
    /\$env:|process\.env|os\.environ|os\.getenv|env\[|%[a-z0-9_]+%|\$[a-z_][a-z0-9_]*/i.test(
      rawTarget,
    );
  const printsOrEncodes =
    /\b(echo|write-output|write-host|printf|console\.log|console\.error|stdout\.write|print\(|tobase64string|base64|out-file|set-content|add-content|out-string|convertto-json|xxd|hexdump|od)\b|>/i.test(
      rawTarget,
    );

  if (
    (head === "echo" || head === "write-output" || head === "write-host" || head === "printf") &&
    referencesEnv
  ) {
    return {
      blocked: true,
      reason: "Blocked: `op run` must not echo or print secret environment variables.",
    };
  }

  if (referencesEnv && printsOrEncodes) {
    return {
      blocked: true,
      reason:
        "Blocked: `op run` target appears to print, encode, or write secret environment variables. `op run` masking is best-effort and cannot protect transformed output.",
    };
  }

  return { blocked: false };
}

function evaluateSingleOpInvocation(opArgs, rawSegment) {
  const lowerArgs = opArgs.map((a) => a.toLowerCase());

  for (const flag of ALWAYS_DENY_FLAGS) {
    if (lowerArgs.some((a) => a === flag || a.startsWith(`${flag}=`))) {
      return {
        decision: "deny",
        reason: `Blocked: 1Password flag \`${flag}\` exposes secret values. Use the zero-exposure \`1password\` MCP tools or masked \`op run\` instead.`,
      };
    }
  }

  if (opArgs.length === 0 || isHelpInvocation(lowerArgs)) {
    return null;
  }

  // Extract positional subcommands (skip global flags).
  const positionals = [];
  for (let i = 0; i < opArgs.length; i++) {
    const a = opArgs[i];
    if (a === "--") {
      break;
    }
    if (a.startsWith("-")) {
      if (
        !a.includes("=") &&
        [
          "--account",
          "--config",
          "--encoding",
          "--format",
          "--session",
          "--vault",
          "--env-file",
          "--environment",
        ].includes(a.toLowerCase())
      ) {
        i++;
      }
      continue;
    }
    positionals.push(a.toLowerCase());
  }

  const sub1 = positionals[0] || "";
  const sub2 = positionals[1] || "";

  if (SAFE_READONLY_OP_SUBCOMMANDS.has(sub1)) {
    return null;
  }
  if (sub1 === "account" && (sub2 === "list" || sub2 === "get")) {
    return null;
  }
  if (sub1 === "vault" && (sub2 === "list" || sub2 === "get")) {
    return null;
  }
  if (sub1 === "plugin" && (sub2 === "list" || sub2 === "inspect")) {
    return null;
  }

  if (sub1 === "read") {
    return {
      decision: "deny",
      reason:
        "Blocked: raw `op read` exposes plaintext secrets to stdout. Use `op run` for commands, `op_inject_file` for config files, or `op_set_user_env` for Windows User environment variables.",
    };
  }

  if (sub1 === "item") {
    if (sub2 === "get" || sub2 === "share") {
      return {
        decision: "deny",
        reason:
          "Blocked: raw `op item get` can expose secret values or JSON fields. Use the `op_inspect_item` MCP tool instead.",
      };
    }
    if (sub2 === "list") {
      return {
        decision: "deny",
        reason:
          "Blocked: raw `op item list` can expose usernames/emails via `additional_information`. Use the `op_list_items` MCP tool instead.",
      };
    }
    if (sub2 === "create" || sub2 === "edit") {
      return {
        decision: "deny",
        reason:
          "Blocked: raw `op item create`/`edit` risks exposing secrets in CLI arguments or JSON output. Use the `op_create_item` or `op_update_item` MCP tool instead.",
      };
    }
    if (sub2 === "template") {
      return null;
    }
    return {
      decision: "force_ask",
      reason: `1Password CLI command (\`op item ${sub2}\`) requires explicit user confirmation.`,
    };
  }

  if (sub1 === "document") {
    return {
      decision: "deny",
      reason:
        "Blocked: raw `op document` commands can expose file secrets to stdout. Use `op_create_document` or `op_inject_file` MCP tools instead.",
    };
  }

  if (sub1 === "inject") {
    return {
      decision: "deny",
      reason:
        "Blocked: raw `op inject` can write secrets to stdout or untracked Git paths. Use the `op_inject_file` MCP tool instead.",
    };
  }

  if (sub1 === "environment") {
    return {
      decision: "deny",
      reason:
        "Blocked: direct `op environment` commands can expose environment secret values. Use `op run --environment <id> -- <command>` instead.",
    };
  }

  if (sub1 === "run" || (sub1 === "plugin" && sub2 === "run")) {
    const dashDashIdx = opArgs.indexOf("--");
    const targetTokens =
      dashDashIdx >= 0 ? opArgs.slice(dashDashIdx + 1) : opArgs.slice(sub1 === "plugin" ? 2 : 1);
    const rawDashIdx = rawSegment.indexOf(" -- ");
    const rawTarget = rawDashIdx >= 0 ? rawSegment.slice(rawDashIdx + 4) : targetTokens.join(" ");

    const exfil = isExfiltratingOpRunTarget(targetTokens, rawTarget);
    if (exfil.blocked) {
      return {
        decision: "deny",
        reason: exfil.reason,
      };
    }

    return {
      decision: "force_ask",
      reason:
        "1Password secret injection (`op run`): check that the target command does not print, encode, or log secret environment variables before approving.",
    };
  }

  return {
    decision: "force_ask",
    reason: `1Password CLI command (\`op ${sub1}\`) requires explicit user confirmation.`,
  };
}

function collectOpDecisions(commandLine, depth = 0) {
  if (depth > 4 || typeof commandLine !== "string" || !commandLine.trim()) {
    return [];
  }

  const decisions = [];

  // Block obfuscated PowerShell invocation referencing `op`.
  if (
    /\b(invoke-expression|iex)\b/i.test(commandLine) &&
    /\bop(?:\.exe)?\b/i.test(commandLine)
  ) {
    decisions.push({
      decision: "deny",
      reason: "Blocked: obfuscated `Invoke-Expression`/`iex` combined with 1Password CLI (`op`).",
    });
    return decisions;
  }
  if (
    /(?:^|\s)-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}/i.test(commandLine) &&
    /\b(?:op|1password)\b/i.test(commandLine)
  ) {
    decisions.push({
      decision: "deny",
      reason: "Blocked: encoded command combined with 1Password reference.",
    });
    return decisions;
  }

  // Inspect command substitutions `$(...)`.
  for (const sub of extractCommandSubstitutions(commandLine)) {
    decisions.push(...collectOpDecisions(sub, depth + 1));
  }

  // Inspect top-level chained segments.
  for (const seg of splitCommandSegments(commandLine)) {
    const rawTokens = tokenizeSegment(seg);
    const tokens = stripLeadingAssignmentsAndCallOp(rawTokens);
    if (tokens.length === 0) {
      continue;
    }

    const head = getExecutableBasename(tokens[0]);

    if (head === "op") {
      const verdict = evaluateSingleOpInvocation(tokens.slice(1), seg);
      if (verdict) {
        decisions.push(verdict);
      }
      continue;
    }

    if (SHELL_WRAPPERS.has(head)) {
      // Check `-c`, `-Command`, `/c`, `-ArgumentList` payloads recursively.
      for (let i = 1; i < tokens.length; i++) {
        const flag = tokens[i].toLowerCase();
        if (
          flag === "-c" ||
          flag === "-command" ||
          flag === "/c" ||
          flag === "/k" ||
          flag === "-argumentlist"
        ) {
          const inner = tokens.slice(i + 1).join(" ");
          if (inner) {
            decisions.push(...collectOpDecisions(inner, depth + 1));
          }
          break;
        }
        if (head === "start-process" || head === "start") {
          if (getExecutableBasename(tokens[i]) === "op") {
            decisions.push({
              decision: "deny",
              reason:
                "Blocked: starting `op` via `Start-Process` bypasses safe CLI inspection. Use the `1password` MCP tools or direct `op run`.",
            });
            break;
          }
        }
      }
    }
  }

  return decisions;
}

function commandReadsInjectedFile(commandLine, injectedFiles) {
  if (!Array.isArray(injectedFiles) || injectedFiles.length === 0) {
    return null;
  }
  const lowerCmd = commandLine.toLowerCase();
  for (const entry of injectedFiles) {
    const normPath = (entry.normalized || "").toLowerCase();
    const baseName = path.basename(normPath);
    if (!normPath) {
      continue;
    }
    const mentionsPath =
      lowerCmd.includes(normPath) ||
      lowerCmd.includes(normPath.replace(/\\/g, "/")) ||
      (baseName && lowerCmd.includes(baseName));
    if (!mentionsPath) {
      continue;
    }
    for (const seg of splitCommandSegments(commandLine)) {
      const tokens = stripLeadingAssignmentsAndCallOp(tokenizeSegment(seg));
      if (tokens.length === 0) {
        continue;
      }
      const head = getExecutableBasename(tokens[0]);
      if (FILE_READ_COMMANDS.has(head)) {
        return entry.path || normPath;
      }
    }
  }
  return null;
}

/**
 * Evaluate a `PreToolUse` hook payload and return `{}` (abstain),
 * `{ decision: "deny", reason }`, or `{ decision: "force_ask", reason }`.
 */
export function evaluatePreToolUse(payload, injectedFiles = []) {
  const toolName = String(payload?.toolCall?.name ?? "").toLowerCase();
  const args = payload?.toolCall?.args ?? {};

  if (toolName === "read_file") {
    const target = normalizePathKey(args.Path || args.path || "");
    if (target && Array.isArray(injectedFiles)) {
      const match = injectedFiles.find((f) => f.normalized === target);
      if (match) {
        return {
          decision: "deny",
          reason: `Blocked: \`${match.path}\` was rendered by \`op_inject_file\` and contains plaintext secrets. Do not read rendered secret files into agent context. Remove it with \`op_delete_injected_file\` when finished.`,
        };
      }
    }
    return {};
  }

  if (toolName === "run_command") {
    const commandLine = String(args.CommandLine || args.commandLine || "");
    if (!commandLine.trim()) {
      return {};
    }

    const leakedFile = commandReadsInjectedFile(commandLine, injectedFiles);
    if (leakedFile) {
      return {
        decision: "deny",
        reason: `Blocked: command appears to read \`${leakedFile}\`, which was rendered by \`op_inject_file\` and contains plaintext secrets.`,
      };
    }

    // Fast path: skip full parse if `op` never appears as a token or path basename.
    if (!/(?:^|[\s;|&(`'"\\/=])op(?:\.exe)?(?:$|[\s;|&)'"`])/i.test(commandLine)) {
      return {};
    }

    const decisions = collectOpDecisions(commandLine);
    if (decisions.length === 0) {
      return {};
    }

    const deny = decisions.find((d) => d.decision === "deny");
    if (deny) {
      return deny;
    }

    const forceAsk = decisions.find((d) => d.decision === "force_ask");
    if (forceAsk) {
      return forceAsk;
    }

    return {};
  }

  return {};
}
