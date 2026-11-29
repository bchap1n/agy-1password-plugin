# agy-1password-plugin

Zero-exposure 1Password CLI plugin for Google Antigravity (`agy`) on Windows.

Agents browse vaults and item metadata, inject secrets into commands and config files, and save or update secrets out-of-band. Raw secret values never enter agent context, chat transcripts, CLI arguments, or Git commits. Windows Hello prompts protect vault access through 1Password Desktop integration.

## Components

- **Always-on rule** (`rules/AGENTS.md`): Gives every `agy` session awareness of the `1password` MCP tools and zero-exposure rules.
- **On-demand skill** (`skills/1password/SKILL.md`): Runbook for browsing, masked `op run`, file injection, User environment variables, and out-of-band secret writes.
- **Zero-exposure MCP server** (`mcp_config.json`, `server/`): Zero-dependency Node.js stdio server with 11 tools and a FIFO queue that serializes `op.exe` calls so Windows Hello prompts do not collide.
- **`PreToolUse` safety hook** (`hooks.json`, `hooks/`): Blocks raw `op read`, `op item get/list/create/edit`, `op document`, `op inject`, `--reveal`, `--no-masking`, `--otp`, env-dumping `op run` targets, and `read_file` on files rendered by `op_inject_file`. Forces explicit confirmation (`force_ask`) on every allowed `op run` command.

## Security Model

- **Strict zero-values**: Every MCP tool strips all field values (`value`, `totp`, notes, usernames, emails, `additional_information`, and URL credentials or query parameters) and returns only metadata, field labels and types, `has_value`, `has_passkey`, and `op://` references.
- **Out-of-band secret entry**: `op_create_item` and `op_update_item` never accept secret values from chat. They collect secrets through:
  - `mode: "prompt_user"`: Native Windows WPF masked dialog (`server/prompt-secret.ps1`) piped directly to `op.exe` stdin.
  - `mode: "clipboard"`: Reads the Windows clipboard and clears it after saving (default).
  - `mode: "file"`: Reads a local UTF-8 file and optionally removes it after saving.
  - `mode: "env"`: Copies an environment variable directly into 1Password.
  - `generate_password` / `ssh_generate_key`: Makes random credentials inside 1Password.
- **Passkey protection**: `op_update_item` refuses JSON-template secret edits on items that contain a passkey so passkeys cannot be overwritten.
- **Git-safe file injection**: `op_inject_file` refuses un-ignored paths inside Git repositories and registers every rendered path in the read guard so `read_file` and shell read commands cannot read it back.

## Prerequisites

- Windows 11 with PowerShell 7+ (`pwsh.exe`)
- Node.js 20+ (`node` on `PATH`)
- 1Password Desktop with **Settings > Developer > Integrate with 1Password CLI** enabled
- 1Password CLI (`op.exe` on `PATH` or installed via WinGet)

## Install

Clone directly into Antigravity's global plugins directory:

```powershell
git clone git@github.com:bchap1n/agy-1password-plugin.git "$env:USERPROFILE\.gemini\config\plugins\1password"
```

Check that Antigravity discovers and enables the plugin:

```powershell
agy plugin validate "$env:USERPROFILE\.gemini\config\plugins\1password" --strict
agy plugin list
```

Start a new `agy` session to load the plugin live.

## Update

```powershell
git -C "$env:USERPROFILE\.gemini\config\plugins\1password" pull
```

## MCP Tools

| Tool | Purpose |
| --- | --- |
| `op_status` | Check 1Password CLI version and signed-in account metadata |
| `op_list_vaults` | List vaults (ID, name, item count) |
| `op_list_items` | Search items by vault, title, category, tags, or favorite |
| `op_inspect_item` | Inspect sections, field labels and types, `has_value`, `has_passkey`, and `op://` refs |
| `op_list_templates` | List available 1Password item categories |
| `op_create_item` | Create an item with generated credentials or out-of-band secret input |
| `op_update_item` | Update metadata, rotate passwords, or update secret fields out-of-band |
| `op_create_document` | Store a local file as a 1Password Document item |
| `op_inject_file` | Render an `op://` template file to disk with Git-safety and read-guard checks |
| `op_delete_injected_file` | Remove a rendered secret file and clear its read-guard entry |
| `op_set_user_env` | Set a persistent Windows User environment variable from an `op://` ref |

## Run Tests

```powershell
node --test test/plugin.test.mjs
```

## License

MIT
