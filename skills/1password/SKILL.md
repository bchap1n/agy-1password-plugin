---
name: 1password
description: >-
  Browse 1Password vaults and item metadata, inject secrets safely into commands
  or config files, and save or update secrets out-of-band without exposing raw
  values to the agent or chat. Use whenever a task needs API keys, tokens,
  passwords, SSH keys, certificates, environment secrets, or vault lookups.
---

# 1Password Safe Workflow

Use the `1password` MCP server and masked `op run` to work with secrets while keeping all secret values out of agent context, chat transcripts, shell history, and Git commits.

Windows Hello prompts appear through 1Password Desktop integration when authorization is needed. Always serialize 1Password calls (one at a time) so Windows Hello prompts do not collide.

## Security Boundaries

- **Strict zero-values**: Every `1password` MCP tool strips all field values (`value`, `totp`, notes, usernames, emails, URL credentials/queries) and returns only metadata, field labels/types, `has_value`, and `op://` references.
- **No secrets in chat**: Never ask the user to paste a secret into chat. Use out-of-band input modes (`prompt_user`, `clipboard`, `file`, or `env`) instead.
- **Mechanical hook enforcement**: A `PreToolUse` hook (`hooks/op-guard.mjs`) blocks raw `op read`, `op item get/list/create/edit`, `op document`, `op inject`, `--reveal`, `--no-masking`, `--otp`, env-dumping `op run` targets, and `read_file` on any file written by `op_inject_file`.
- **Explicit confirmation for `op run`**: The hook returns `force_ask` on every allowed `op run` call so the user approves the exact child command before secrets are injected.

## 1. Check Status and Browse Vaults

Call MCP tools on server `1password`:

1. `op_status` — check CLI version and signed-in account.
2. `op_list_vaults` — list vaults (optional `query` filter).
3. `op_list_items` — search items by `vault`, `query`, `categories`, `tags`, or `favorite`.
4. `op_inspect_item` — get sections, field labels, field types, `has_value`, `has_passkey`, and exact `op://vault/item/[section/]field` references.

## 2. Use Secrets in Commands (`op run`)

Never read a secret into stdout or a shell variable to pass it to a tool. Inject `op://` references into the child process environment with `op run`.

Run `op run` through `run_command` with `BypassSandbox: true` so `op.exe` can reach 1Password Desktop and trigger Windows Hello.

### Option A: Inline secret reference environment variable

```powershell
$env:API_KEY = 'op://Private/My Service/credential'
op run -- my-cli --check
```

### Option B: Reference `.env.op` file (safe to keep because it holds only `op://` refs)

```env
DATABASE_URL=op://Private/Postgres Dev/connection string
API_KEY=op://Private/My Service/credential
```

```powershell
op run --env-file='.env.op' -- cargo test
```

### Rules for `op run`

- Never pass `--no-masking`.
- Remember that `op run` masking is best-effort and cannot hide secrets that a child process encodes (for example base64 or hex), splits, or writes to disk.
- Never run `env`, `printenv`, `Get-ChildItem env:`, `echo $env:...`, or inline scripts that print `process.env` / `os.environ` under `op run`.

## 3. Render a Config File (`op_inject_file`)

Use `op_inject_file` when a tool requires a config file on disk instead of environment variables.

1. Write a template file (for example `config.yml.tpl`) containing `{{ op://Vault/Item/Field }}` placeholders.
2. Call `op_inject_file` with `in_file` and `out_file`.
   - `op_inject_file` refuses un-ignored paths inside a Git repository.
   - `op_inject_file` registers `out_file` in the read guard so `read_file` and terminal read commands are blocked on it.
3. Run the tool that consumes `out_file`.
4. Call `op_delete_injected_file` with `out_file` when finished if the rendered file is temporary.

## 4. Set a Persistent Windows User Environment Variable (`op_set_user_env`)

Use `op_set_user_env` when an application or scheduled task expects a persistent Windows User environment variable (such as `GOOGLE_GENERATIVE_AI_API_KEY`):

- Pass `env_name` and `reference` (`op://<vault>/<item>/<field>`).
- The MCP server reads the reference internally and writes `HKCU\Environment` through stdin without returning or logging the value.

## 5. Save a New Secret (`op_create_item` / `op_create_document`)

Call `op_list_templates` first if you need exact category names (`API Credential`, `Login`, `Password`, `Secure Note`, `SSH Key`, `Database`, `Server`).

Choose the right out-of-band mode:

- **User enters or pastes a secret (`mode: "prompt_user"`)**: Opens a native Windows masked dialog (`prompt-secret.ps1`) showing the destination vault and item title. Use `extra_prompt_fields` to collect multiple fields (for example `username` with `masked: false` and `password` with `masked: true`) in one dialog. Tell the user a Windows dialog is opening.
- **User already copied a secret (`mode: "clipboard"`)**: Reads the Windows clipboard directly, pipes it to `op` stdin, and clears the clipboard (`clear_clipboard: true` by default).
- **Secret is in a local file (`mode: "file"`)**: Reads UTF-8 text from `file_path` into a field, optionally removing the file afterward (`delete_source_file: true`). For binary files, certificates, or files over 1 MB, call `op_create_document` instead.
- **Secret is in an environment variable (`mode: "env"`)**: Copies `env_var` straight into 1Password without printing it.
- **Generated credentials**: Set `generate_password: true` (or a recipe such as `"letters,digits,symbols,32"`) or `ssh_generate_key: "ed25519"` to make random credentials directly inside 1Password.

## 6. Update an Existing Secret (`op_update_item`)

1. Call `op_inspect_item` first to check exact field labels, sections, and `has_passkey`.
2. Call `op_update_item` to:
   - Update metadata (`title`, `tags`, `url`, `favorite`) or remove custom fields (`delete_fields`).
   - Rotate a password inside 1Password (`generate_password`).
   - Update or add secret fields out-of-band via `secret_input` (`prompt_user`, `clipboard`, `file`, or `env`).
3. **Passkey protection**: `op_update_item` refuses JSON-template secret edits on items where `has_passkey` is `true`, because 1Password CLI JSON templates overwrite passkeys. Ask the user to edit passkey items directly in 1Password Desktop.

## Troubleshooting

- **Windows Hello timeout or prompt not visible**: Unlock 1Password Desktop, check **Settings > Developer > Integrate with 1Password CLI**, and retry one operation at a time.
- **Sandbox error on `op run`**: Retry the single `op run` command with `BypassSandbox: true` so `op.exe` can reach 1Password Desktop IPC.
- **Hook blocked an `op` command**: Switch to the matching `1password` MCP tool instead of calling `op` directly.
