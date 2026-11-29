// Zero-exposure 1Password stdio MCP server for Antigravity.
// Strictly strips all secret values from every response and routes writes out-of-band.

import fs from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import {
  applyFieldUpdatesToTemplate,
  itemHasPasskey,
  sanitizeDocument,
  sanitizeItem,
  sanitizeItemSummary,
  sanitizeVault,
  sanitizeWhoami,
  scrubSecretsFromText,
  validateEnvName,
  validateSecretRef,
} from "./sanitize.mjs";
import {
  checkGitSafetyForOutputFile,
  clearClipboard,
  deleteRegisteredInjectedFile,
  execOp,
  execOpJson,
  promptUserSecrets,
  readClipboardSecret,
  readEnvSecret,
  readFileSecret,
  registerInjectedFile,
  setWindowsUserEnvVar,
} from "./op-client.mjs";

const SERVER_INFO = {
  name: "1password-safe",
  version: "1.0.0",
};

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);

const SERVER_INSTRUCTIONS = [
  "Zero-exposure 1Password MCP server.",
  "All inspect, list, create, and update tools strip every field value and return metadata and `op://` references only.",
  "Use `prompt_user`, `clipboard`, `file`, or `env` modes to save or update secrets out-of-band without putting secrets into chat.",
  "Use `op run` in `run_command` (with masking enabled) to inject `op://` references into commands.",
].join(" ");

const SECRET_INPUT_SCHEMA = {
  type: "object",
  description:
    "Out-of-band secret input specification. Never pass raw secret values directly from chat.",
  properties: {
    mode: {
      type: "string",
      enum: ["prompt_user", "clipboard", "file", "env"],
      description:
        "`prompt_user` opens a native Windows masked dialog; `clipboard` reads Windows clipboard; `file` reads a local file; `env` reads an environment variable.",
    },
    field_label: {
      type: "string",
      description:
        "Target field label or ID, such as `credential`, `password`, `api key`, `token`, or `notesPlain`.",
    },
    field_type: {
      type: "string",
      enum: ["CONCEALED", "STRING", "EMAIL", "URL", "OTP"],
      description: "Field type when creating a new field. Defaults to `CONCEALED`.",
    },
    section_label: {
      type: "string",
      description: "Optional section name.",
    },
    prompt_message: {
      type: "string",
      description: "Context shown to the user inside the Windows input dialog.",
    },
    masked: {
      type: "boolean",
      description: "Mask input characters in the Windows dialog. Defaults to `true`.",
    },
    clear_clipboard: {
      type: "boolean",
      description: "For `clipboard` mode: clear the clipboard after saving. Defaults to `true`.",
    },
    file_path: {
      type: "string",
      description: "For `file` mode: path to the local UTF-8 file to read.",
    },
    delete_source_file: {
      type: "boolean",
      description:
        "For `file` mode: remove the local file after 1Password saves the item. Defaults to `false`.",
    },
    env_var: {
      type: "string",
      description: "For `env` mode: environment variable name to read from process or User scope.",
    },
  },
  required: ["mode", "field_label"],
  additionalProperties: false,
};

const EXTRA_PROMPT_FIELD_SCHEMA = {
  type: "object",
  properties: {
    field_label: { type: "string" },
    field_type: {
      type: "string",
      enum: ["CONCEALED", "STRING", "EMAIL", "URL", "OTP"],
    },
    section_label: { type: "string" },
    masked: { type: "boolean" },
  },
  required: ["field_label"],
  additionalProperties: false,
};

export const TOOLS = [
  {
    name: "op_status",
    description:
      "Check 1Password CLI version and signed-in account metadata. Prompts Windows Hello if 1Password is locked.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_list_vaults",
    description: "List 1Password vaults (ID, name, item count). Never returns secret values.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Optional case-insensitive substring filter on vault name.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_list_items",
    description:
      "Browse or search 1Password items by vault, title, category, or tags. Returns metadata only (no usernames, emails, or secret values).",
    inputSchema: {
      type: "object",
      properties: {
        vault: { type: "string", description: "Optional vault name or ID." },
        query: {
          type: "string",
          description: "Optional case-insensitive substring filter on title, tags, or URL host.",
        },
        categories: {
          type: "array",
          items: { type: "string" },
          description: "Optional category names (for example `Login`, `API Credential`, `Password`).",
        },
        tags: {
          type: "array",
          items: { type: "string" },
          description: "Optional tags filter.",
        },
        favorite: { type: "boolean", description: "List favorites only when true." },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 200,
          description: "Maximum items to return. Defaults to 50.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_inspect_item",
    description:
      "Inspect a 1Password item structure: sections, field labels, field types, `op://` secret references, and `has_value`. Strictly strips every field value.",
    inputSchema: {
      type: "object",
      properties: {
        item: { type: "string", description: "Item name or ID." },
        vault: { type: "string", description: "Optional vault name or ID." },
      },
      required: ["item"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_list_templates",
    description: "List available 1Password item category templates for creating new items.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_create_item",
    description:
      "Create a new 1Password item safely. Generates passwords/SSH keys in 1Password or reads secret fields out-of-band via Windows dialog (`prompt_user`), clipboard, local file, or environment variable. Never returns secret values.",
    inputSchema: {
      type: "object",
      properties: {
        title: { type: "string", description: "New item title." },
        vault: { type: "string", description: "Destination vault name or ID." },
        category: {
          type: "string",
          description:
            "Item category (for example `API Credential`, `Login`, `Password`, `Secure Note`, `SSH Key`).",
        },
        tags: {
          type: "array",
          items: { type: "string" },
          description: "Optional item tags.",
        },
        url: { type: "string", description: "Optional website URL." },
        favorite: { type: "boolean", description: "Mark item as favorite." },
        generate_password: {
          oneOf: [{ type: "boolean" }, { type: "string" }],
          description:
            "Generate a random password in 1Password (`true` for default 32-char or a recipe like `letters,digits,symbols,32`).",
        },
        ssh_generate_key: {
          type: "string",
          enum: ["ed25519", "rsa2048", "rsa3072", "rsa4096"],
          description: "Generate an SSH key inside 1Password (for `SSH Key` category).",
        },
        secret_input: SECRET_INPUT_SCHEMA,
        extra_prompt_fields: {
          type: "array",
          items: EXTRA_PROMPT_FIELD_SCHEMA,
          description:
            "Additional fields to collect in the same Windows dialog when `secret_input.mode` is `prompt_user`.",
        },
      },
      required: ["title", "vault", "category"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "op_update_item",
    description:
      "Update an existing 1Password item safely (metadata, tags, URL, password rotation, field removal, or out-of-band secret updates via Windows dialog, clipboard, file, or env). Protects passkeys and never returns secret values.",
    inputSchema: {
      type: "object",
      properties: {
        item: { type: "string", description: "Item name or ID." },
        vault: { type: "string", description: "Optional vault name or ID." },
        title: { type: "string", description: "New item title." },
        tags: {
          type: "array",
          items: { type: "string" },
          description: "Replace item tags with this list.",
        },
        url: { type: "string", description: "Update primary URL." },
        favorite: { type: "boolean", description: "Set favorite flag." },
        generate_password: {
          oneOf: [{ type: "boolean" }, { type: "string" }],
          description: "Rotate password using 1Password generator.",
        },
        delete_fields: {
          type: "array",
          items: { type: "string" },
          description: "Custom field specifiers to remove (for example `section.field` or `field`).",
        },
        secret_input: SECRET_INPUT_SCHEMA,
        extra_prompt_fields: {
          type: "array",
          items: EXTRA_PROMPT_FIELD_SCHEMA,
          description:
            "Additional fields to collect in the same Windows dialog when `secret_input.mode` is `prompt_user`.",
        },
      },
      required: ["item"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "op_create_document",
    description:
      "Store a local file (such as a certificate, key file, or JSON credential) as a 1Password Document item without exposing file contents to chat.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Path to the local file to store." },
        title: { type: "string", description: "Document item title in 1Password." },
        vault: { type: "string", description: "Destination vault name or ID." },
        file_name: { type: "string", description: "Optional filename stored inside 1Password." },
        tags: { type: "array", items: { type: "string" } },
        delete_source_file: {
          type: "boolean",
          description: "Remove the local file after 1Password saves it. Defaults to `false`.",
        },
      },
      required: ["file_path", "title", "vault"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "op_inject_file",
    description:
      "Render a template file with `op://` references to an output file via `op inject -i ... -o ...`. Refuses un-ignored paths inside Git repositories and registers the output file so `read_file` is blocked on it.",
    inputSchema: {
      type: "object",
      properties: {
        in_file: { type: "string", description: "Path to the template file containing `op://` refs." },
        out_file: { type: "string", description: "Destination path for the rendered file." },
        force: {
          type: "boolean",
          description: "Overwrite `out_file` if it already exists. Defaults to `false`.",
        },
      },
      required: ["in_file", "out_file"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
  },
  {
    name: "op_delete_injected_file",
    description:
      "Remove a temporary secret file created earlier by `op_inject_file` and unregister it from the read guard.",
    inputSchema: {
      type: "object",
      properties: {
        out_file: { type: "string", description: "Path previously written by `op_inject_file`." },
      },
      required: ["out_file"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "op_set_user_env",
    description:
      "Set a persistent Windows User environment variable directly from a 1Password `op://` secret reference without exposing the secret value.",
    inputSchema: {
      type: "object",
      properties: {
        env_name: { type: "string", description: "Target Windows User environment variable name." },
        reference: {
          type: "string",
          description: "1Password secret reference (`op://<vault>/<item>/<field>`).",
        },
      },
      required: ["env_name", "reference"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

const DEFAULT_DEPS = {
  checkGitSafetyForOutputFile,
  clearClipboard,
  deleteRegisteredInjectedFile,
  execOp,
  execOpJson,
  promptUserSecrets,
  readClipboardSecret,
  readEnvSecret,
  readFileSecret,
  registerInjectedFile,
  setWindowsUserEnvVar,
};

async function collectOutOfBandUpdates(
  actionLabel,
  vaultLabel,
  itemTitle,
  secretInput,
  extraFields,
  deps = DEFAULT_DEPS,
) {
  if (!secretInput) {
    return { updates: [], secretsToScrub: [], cleanup: async () => {} };
  }

  const mode = secretInput.mode;
  const secretsToScrub = [];

  if (mode === "prompt_user") {
    const fieldSpecs = [
      {
        key: "f0",
        label: secretInput.field_label,
        section_label: secretInput.section_label || "",
        field_type: secretInput.field_type || "CONCEALED",
        masked: secretInput.masked !== false,
      },
    ];
    if (Array.isArray(extraFields)) {
      extraFields.forEach((ef, idx) => {
        fieldSpecs.push({
          key: `f${idx + 1}`,
          label: ef.field_label,
          section_label: ef.section_label || "",
          field_type: ef.field_type || "CONCEALED",
          masked: ef.masked !== false,
        });
      });
    }

    const values = await deps.promptUserSecrets({
      action: actionLabel,
      vault: vaultLabel,
      title: itemTitle,
      message: secretInput.prompt_message || "",
      fields: fieldSpecs.map((f) => ({
        key: f.key,
        label: f.section_label ? `${f.section_label} / ${f.label}` : f.label,
        masked: f.masked,
      })),
    });

    const updates = [];
    for (const spec of fieldSpecs) {
      const val = typeof values[spec.key] === "string" ? values[spec.key] : "";
      if (val.length > 0) {
        secretsToScrub.push(val);
        updates.push({
          field_label: spec.label,
          field_type: spec.field_type,
          section_label: spec.section_label,
          value: val,
        });
      }
    }
    if (updates.length === 0) {
      throw new Error("No field values were entered.");
    }
    return { updates, secretsToScrub, cleanup: async () => {} };
  }

  if (mode === "clipboard") {
    const val = await deps.readClipboardSecret();
    secretsToScrub.push(val);
    const shouldClear = secretInput.clear_clipboard !== false;
    return {
      updates: [
        {
          field_label: secretInput.field_label,
          field_type: secretInput.field_type || "CONCEALED",
          section_label: secretInput.section_label || "",
          value: val,
        },
      ],
      secretsToScrub,
      cleanup: async () => {
        if (shouldClear) {
          await deps.clearClipboard();
        }
      },
    };
  }

  if (mode === "file") {
    if (!secretInput.file_path) {
      throw new Error("`secret_input.file_path` is required for `file` mode.");
    }
    const resolved = path.resolve(secretInput.file_path);
    const val = await deps.readFileSecret(resolved);
    secretsToScrub.push(val);
    const shouldDelete = secretInput.delete_source_file === true;
    return {
      updates: [
        {
          field_label: secretInput.field_label,
          field_type: secretInput.field_type || "CONCEALED",
          section_label: secretInput.section_label || "",
          value: val,
        },
      ],
      secretsToScrub,
      cleanup: async () => {
        if (shouldDelete) {
          await fs.unlink(resolved);
        }
      },
    };
  }

  if (mode === "env") {
    if (!secretInput.env_var) {
      throw new Error("`secret_input.env_var` is required for `env` mode.");
    }
    const envCheck = validateEnvName(secretInput.env_var);
    if (!envCheck.ok) {
      throw new Error(envCheck.error);
    }
    const val = await deps.readEnvSecret(secretInput.env_var);
    secretsToScrub.push(val);
    return {
      updates: [
        {
          field_label: secretInput.field_label,
          field_type: secretInput.field_type || "CONCEALED",
          section_label: secretInput.section_label || "",
          value: val,
        },
      ],
      secretsToScrub,
      cleanup: async () => {},
    };
  }

  throw new Error(`Unsupported \`secret_input.mode\`: ${String(mode)}`);
}

function appendGeneratePasswordFlag(args, generatePassword) {
  if (generatePassword === true) {
    args.push("--generate-password");
  } else if (typeof generatePassword === "string" && generatePassword.trim()) {
    args.push(`--generate-password=${generatePassword.trim()}`);
  }
}

export async function handleToolCall(name, args = {}, overrides = {}) {
  const deps = { ...DEFAULT_DEPS, ...overrides };
  switch (name) {
    case "op_status": {
      const version = (await deps.execOp(["--version"])).trim();
      try {
        const who = await deps.execOpJson(["whoami", "--format", "json"]);
        return {
          cli_version: version,
          signed_in: true,
          account: sanitizeWhoami(who),
        };
      } catch (err) {
        return {
          cli_version: version,
          signed_in: false,
          detail: err.message,
        };
      }
    }

    case "op_list_vaults": {
      const raw = (await deps.execOpJson(["vault", "list", "--format", "json"])) || [];
      let vaults = raw.map(sanitizeVault).filter(Boolean);
      if (typeof args.query === "string" && args.query.trim()) {
        const q = args.query.trim().toLowerCase();
        vaults = vaults.filter((v) => v.name.toLowerCase().includes(q));
      }
      return { count: vaults.length, vaults };
    }

    case "op_list_items": {
      const opArgs = ["item", "list", "--format", "json"];
      if (args.vault) {
        opArgs.push("--vault", String(args.vault));
      }
      if (Array.isArray(args.categories) && args.categories.length > 0) {
        opArgs.push("--categories", args.categories.join(","));
      }
      if (Array.isArray(args.tags) && args.tags.length > 0) {
        opArgs.push("--tags", args.tags.join(","));
      }
      if (args.favorite === true) {
        opArgs.push("--favorite");
      }
      const raw = (await deps.execOpJson(opArgs)) || [];
      let items = raw.map(sanitizeItemSummary).filter(Boolean);
      if (typeof args.query === "string" && args.query.trim()) {
        const q = args.query.trim().toLowerCase();
        items = items.filter(
          (item) =>
            item.title.toLowerCase().includes(q) ||
            item.tags.some((t) => t.toLowerCase().includes(q)) ||
            item.urls.some((u) => u.toLowerCase().includes(q)),
        );
      }
      const limit = Math.min(Math.max(Number(args.limit) || 50, 1), 200);
      const total = items.length;
      return {
        total_matched: total,
        returned: Math.min(total, limit),
        truncated: total > limit,
        items: items.slice(0, limit),
      };
    }

    case "op_inspect_item": {
      if (!args.item || typeof args.item !== "string") {
        throw new Error("`item` is required.");
      }
      const opArgs = ["item", "get", args.item, "--format", "json"];
      if (args.vault) {
        opArgs.push("--vault", String(args.vault));
      }
      const raw = await deps.execOpJson(opArgs);
      return sanitizeItem(raw);
    }

    case "op_list_templates": {
      const raw = (await deps.execOpJson(["item", "template", "list", "--format", "json"])) || [];
      const templates = raw.map((t) => ({
        uuid: String(t.uuid ?? ""),
        name: String(t.name ?? ""),
      }));
      return { count: templates.length, templates };
    }

    case "op_create_item": {
      if (!args.title || !args.vault || !args.category) {
        throw new Error("`title`, `vault`, and `category` are required.");
      }

      const oob = await collectOutOfBandUpdates(
        "Create 1Password Item",
        args.vault,
        args.title,
        args.secret_input,
        args.extra_prompt_fields,
        deps,
      );

      let created;
      if (oob.updates.length > 0) {
        const template = await deps.execOpJson(["item", "template", "get", String(args.category)]);
        template.title = String(args.title);
        if (Array.isArray(args.tags) && args.tags.length > 0) {
          template.tags = args.tags.map((t) => String(t));
        }
        if (args.url) {
          template.urls = [{ label: "website", primary: true, href: String(args.url) }];
        }
        const populated = applyFieldUpdatesToTemplate(template, oob.updates);
        const opArgs = ["item", "create", "-", "--vault", String(args.vault), "--format", "json"];
        if (args.favorite === true) {
          opArgs.push("--favorite");
        }
        appendGeneratePasswordFlag(opArgs, args.generate_password);
        if (args.ssh_generate_key) {
          opArgs.push(`--ssh-generate-key=${String(args.ssh_generate_key)}`);
        }
        created = await deps.execOpJson(opArgs, {
          stdin: JSON.stringify(populated),
          secretsToScrub: oob.secretsToScrub,
        });
      } else {
        const opArgs = [
          "item",
          "create",
          "--category",
          String(args.category),
          "--title",
          String(args.title),
          "--vault",
          String(args.vault),
          "--format",
          "json",
        ];
        if (Array.isArray(args.tags) && args.tags.length > 0) {
          opArgs.push("--tags", args.tags.join(","));
        }
        if (args.url) {
          opArgs.push("--url", String(args.url));
        }
        if (args.favorite === true) {
          opArgs.push("--favorite");
        }
        appendGeneratePasswordFlag(opArgs, args.generate_password);
        if (args.ssh_generate_key) {
          opArgs.push(`--ssh-generate-key=${String(args.ssh_generate_key)}`);
        }
        created = await deps.execOpJson(opArgs);
      }

      await oob.cleanup();
      return {
        status: "created",
        item: sanitizeItem(created),
      };
    }

    case "op_update_item": {
      if (!args.item || typeof args.item !== "string") {
        throw new Error("`item` is required.");
      }

      const getArgs = ["item", "get", args.item, "--format", "json"];
      if (args.vault) {
        getArgs.push("--vault", String(args.vault));
      }
      const existing = await deps.execOpJson(getArgs);
      const itemId = String(existing.id);
      const vaultId = String(existing.vault?.id ?? args.vault ?? "");
      const vaultName = String(existing.vault?.name ?? args.vault ?? "");
      const hasPasskey = itemHasPasskey(existing);

      const hasSecretInput = Boolean(args.secret_input);
      if (hasSecretInput && hasPasskey) {
        throw new Error(
          "This item contains a passkey. 1Password CLI JSON template edits overwrite passkeys, so secret field edits on passkey items must be done directly in 1Password Desktop.",
        );
      }

      const oob = await collectOutOfBandUpdates(
        "Update 1Password Item",
        vaultName || vaultId,
        args.title || String(existing.title ?? args.item),
        args.secret_input,
        args.extra_prompt_fields,
        deps,
      );

      let updated;
      if (oob.updates.length > 0) {
        const modified = applyFieldUpdatesToTemplate(existing, oob.updates);
        if (typeof args.title === "string" && args.title.trim()) {
          modified.title = args.title.trim();
        }
        if (Array.isArray(args.tags)) {
          modified.tags = args.tags.map((t) => String(t));
        }
        if (typeof args.url === "string" && args.url.trim()) {
          modified.urls = [{ label: "website", primary: true, href: args.url.trim() }];
        }
        const editArgs = ["item", "edit", itemId, "--vault", vaultId, "--format", "json"];
        if (typeof args.favorite === "boolean") {
          editArgs.push(`--favorite=${args.favorite ? "true" : "false"}`);
        }
        appendGeneratePasswordFlag(editArgs, args.generate_password);
        if (Array.isArray(args.delete_fields)) {
          for (const fieldSpec of args.delete_fields) {
            editArgs.push(`${String(fieldSpec)}[delete]`);
          }
        }
        updated = await deps.execOpJson(editArgs, {
          stdin: JSON.stringify(modified),
          secretsToScrub: oob.secretsToScrub,
        });
      } else {
        const editArgs = ["item", "edit", itemId, "--vault", vaultId, "--format", "json"];
        let hasChanges = false;
        if (typeof args.title === "string" && args.title.trim()) {
          editArgs.push("--title", args.title.trim());
          hasChanges = true;
        }
        if (Array.isArray(args.tags)) {
          editArgs.push("--tags", args.tags.join(","));
          hasChanges = true;
        }
        if (typeof args.url === "string" && args.url.trim()) {
          editArgs.push("--url", args.url.trim());
          hasChanges = true;
        }
        if (typeof args.favorite === "boolean") {
          editArgs.push(`--favorite=${args.favorite ? "true" : "false"}`);
          hasChanges = true;
        }
        if (args.generate_password) {
          appendGeneratePasswordFlag(editArgs, args.generate_password);
          hasChanges = true;
        }
        if (Array.isArray(args.delete_fields) && args.delete_fields.length > 0) {
          for (const fieldSpec of args.delete_fields) {
            editArgs.push(`${String(fieldSpec)}[delete]`);
          }
          hasChanges = true;
        }
        if (!hasChanges) {
          throw new Error("Specify at least one update field or `secret_input`.");
        }
        updated = await deps.execOpJson(editArgs);
      }

      await oob.cleanup();
      return {
        status: "updated",
        item: sanitizeItem(updated),
      };
    }

    case "op_create_document": {
      if (!args.file_path || !args.title || !args.vault) {
        throw new Error("`file_path`, `title`, and `vault` are required.");
      }
      const resolved = path.resolve(args.file_path);
      const stat = await fs.stat(resolved);
      if (!stat.isFile()) {
        throw new Error(`Path is not a file: ${resolved}`);
      }
      const opArgs = [
        "document",
        "create",
        resolved,
        "--title",
        String(args.title),
        "--vault",
        String(args.vault),
        "--format",
        "json",
      ];
      if (args.file_name) {
        opArgs.push("--file-name", String(args.file_name));
      }
      if (Array.isArray(args.tags) && args.tags.length > 0) {
        opArgs.push("--tags", args.tags.join(","));
      }
      const created = await deps.execOpJson(opArgs);
      if (args.delete_source_file === true) {
        await fs.unlink(resolved);
      }
      return {
        status: "created",
        document: sanitizeDocument(created, String(args.vault)),
        source_deleted: args.delete_source_file === true,
      };
    }

    case "op_inject_file": {
      if (!args.in_file || !args.out_file) {
        throw new Error("`in_file` and `out_file` are required.");
      }
      const inPath = path.resolve(args.in_file);
      const outPath = path.resolve(args.out_file);
      if (inPath.toLowerCase() === outPath.toLowerCase()) {
        throw new Error("`out_file` must be different from `in_file`.");
      }
      const gitCheck = await deps.checkGitSafetyForOutputFile(outPath);
      if (gitCheck.inGitRepo && !gitCheck.ignored) {
        throw new Error(
          `Blocked: \`${outPath}\` is inside a Git repository (${gitCheck.gitRoot}) and is not ignored by \`.gitignore\`. Write injected secrets outside the repository or add the path to \`.gitignore\` first.`,
        );
      }
      const opArgs = ["inject", "-i", inPath, "-o", outPath];
      if (args.force === true) {
        opArgs.push("-f");
      }
      await deps.execOp(opArgs);
      await deps.registerInjectedFile(outPath);
      return {
        status: "injected",
        in_file: inPath,
        out_file: outPath,
        read_guard_registered: true,
        note: "File contains plaintext secrets and is blocked from `read_file`. Remove it with `op_delete_injected_file` when finished.",
      };
    }

    case "op_delete_injected_file": {
      if (!args.out_file) {
        throw new Error("`out_file` is required.");
      }
      const removed = await deps.deleteRegisteredInjectedFile(args.out_file);
      return {
        status: "removed",
        out_file: removed,
      };
    }

    case "op_set_user_env": {
      const envCheck = validateEnvName(args.env_name);
      if (!envCheck.ok) {
        throw new Error(envCheck.error);
      }
      const refCheck = validateSecretRef(args.reference);
      if (!refCheck.ok) {
        throw new Error(refCheck.error);
      }
      const secretVal = await deps.execOp(["read", args.reference, "--no-newline"]);
      try {
        await deps.setWindowsUserEnvVar(args.env_name, secretVal);
      } catch (err) {
        throw new Error(scrubSecretsFromText(err.message, [secretVal]));
      }
      return {
        status: "set",
        env_name: args.env_name,
        reference: args.reference,
        scope: "User",
        note: "New terminal sessions and processes will inherit this User environment variable.",
      };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

function sendMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message) {
  sendMessage({ jsonrpc: "2.0", id, error: { code, message } });
}

export async function processJsonRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return;
  }
  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  const method = msg.method;

  if (!hasId) {
    // Notification: never reply.
    return;
  }

  try {
    switch (method) {
      case "initialize": {
        const requested = msg.params?.protocolVersion;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requested)
          ? requested
          : "2025-03-26";
        sendResult(msg.id, {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: SERVER_INFO,
          instructions: SERVER_INSTRUCTIONS,
        });
        return;
      }

      case "ping": {
        sendResult(msg.id, {});
        return;
      }

      case "tools/list": {
        sendResult(msg.id, { tools: TOOLS });
        return;
      }

      case "resources/list": {
        sendResult(msg.id, { resources: [] });
        return;
      }

      case "prompts/list": {
        sendResult(msg.id, { prompts: [] });
        return;
      }

      case "tools/call": {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments ?? {};
        try {
          const data = await handleToolCall(toolName, toolArgs);
          sendResult(msg.id, {
            content: [
              {
                type: "text",
                text: JSON.stringify(data, null, 2),
              },
            ],
            isError: false,
          });
        } catch (err) {
          sendResult(msg.id, {
            content: [
              {
                type: "text",
                text: err?.message || "Tool execution failed.",
              },
            ],
            isError: true,
          });
        }
        return;
      }

      default: {
        sendError(msg.id, -32601, `Method not found: ${String(method)}`);
      }
    }
  } catch (err) {
    sendError(msg.id, -32603, err?.message || "Internal server error.");
  }
}

export function startServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return;
    }
    void processJsonRpcMessage(parsed);
  });

  rl.on("close", () => {
    process.exit(0);
  });
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMain) {
  startServer();
}
