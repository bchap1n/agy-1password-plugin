# 1Password Secrets

1Password CLI (`op`) and the `1password` MCP server are installed on this machine with Windows Hello authentication.

Read the `1password` skill before working with vaults, items, credentials, API keys, tokens, certificates, or `.env` secrets.

## Hard Rules

1. Never expose secret values to chat, tool output, logs, or files that you read back.
2. Never ask the user to paste a secret into chat. Use `op_create_item` or `op_update_item` with `mode: "prompt_user"` (native Windows masked dialog), `"clipboard"`, `"file"`, or `"env"` instead.
3. Use `1password` MCP tools (`op_list_vaults`, `op_list_items`, `op_inspect_item`, `op_create_item`, `op_update_item`, `op_create_document`, `op_inject_file`, `op_delete_injected_file`, `op_set_user_env`) for all browsing, inspection, file injection, and writes. All MCP responses strip every field value strictly and return metadata and `op://` references only.
4. Use `op run` in `run_command` (with `BypassSandbox: true` and default masking enabled) to inject `op://` references into commands. Never pass `--no-masking`, and never run commands under `op run` that print, encode, or dump environment variables.
5. Never run raw `op read`, `op item get`, `op item list`, `op item create`, `op item edit`, `op document`, or `op inject` in `run_command`. A `PreToolUse` hook blocks those commands and blocks `read_file` on files made by `op_inject_file`.
6. Run 1Password operations one at a time so Windows Hello prompts do not collide.
