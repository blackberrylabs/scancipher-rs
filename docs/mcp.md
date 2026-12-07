# MCP server for coding assistants

`scancipher-rs mcp` starts a Model Context Protocol server over stdio, so that a coding assistant (Claude Code, Cursor, a local Qwen) can audit cryptography while it writes code: scan the file it just edited, flag classical asymmetric cryptography with its NIST replacement target, export the CBOM of the project. The protocol layer is the official Rust SDK (`rmcp`); the server identifies itself as `scancipher-rs`.

The server is started in the project directory (the assistant does this by itself): the working directory at startup is the project root of the path policy.

## Tools

| Tool | Input | Returns |
|---|---|---|
| `crypto_scan` | `{ "target": "...", "format": "summary" \| "full" }` | Per-severity counters, quantum exposure block with migration priorities, and findings: the first 20 in `summary` (default), up to 100 in `full`, with `total_findings`, `returned_findings` and an explicit `truncated` field. |
| `crypto_export_cbom` | `{ "target": "..." }` | The absolute path of a CycloneDX 1.6 CBOM written under the scanned root (`scancipher-cbom.json`) with a summary of its components and findings. The CBOM itself is never returned inline. |

A `target` is a file path, a directory path, or a host name with an optional `:port` for the TLS audit (`example.com`, `example.com:8443`, `[2001:db8::1]:443`). A target that exists on disk is a path, whatever it looks like; a target that does not exist and carries a path separator is refused as a path, not read as a host. A target that does not exist and is not an explicit host form — `host:port`, a bracketed IPv6, an IP address, or a dotted name whose last label is not a source or config extension — is refused rather than resolved as a host name (a broken symlink is refused as a path), so a typo like `config.py` never triggers a DNS lookup.

## Confinement and privacy policy

- **Paths stay in the project.** Every received path is canonicalized, symlink resolution included, before the check; anything that resolves outside the project root is refused. To scan outside the project on purpose, list additional roots in the `SCANCIPHER_MCP_ALLOW` environment variable of the server (path list, platform separator). A variable that is set but contains no real root — an unresolved editor variable, a lone separator — is refused at startup with a message naming it: an empty entry must never read as "allow everything".

  ```json
  { "mcpServers": { "scancipher": { "command": "scancipher-rs", "args": ["mcp"],
      "env": { "SCANCIPHER_MCP_ALLOW": "/home/you/other-project:/data/corpus" } } } }
  ```

  The CBOM export destination obeys the same confinement from the writing side: `scancipher-cbom.json` is written without following symlinks (an existing symlink at the destination is refused), and its directory must itself be under an allowed root — allowing only a single file does not allow writing next to it.

- **The code scan is local and network-free.** Nothing is uploaded, no telemetry. The only network egress of the server is the TLS audit, and only when a host target is explicitly requested.
- **Evidence is redacted.** Whatever enters an AI assistant's context leaves the machine, so no code excerpt travels over MCP: a finding carries its location (file, line, column), open the file for context. A secret finding carries only its type and length, never its value, and secret values never leave the machine in any mode. Two documented exceptions to know about: the response carries the absolute path of the project root (the scan root, needed to locate findings), and when the project configures a secret salt in `.scancipher.toml`, a secret finding's `id` embeds a truncated HMAC-SHA256 of the secret bytes under that public salt — a verification oracle that confirms a guess without revealing anything, 96 bits, used for rotation detection.
- **Responses are capped.** 20 findings in `summary`, 100 in `full`, with the honest `total_findings` count and a `truncated` flag; the response's `notes` field restates this contract so the assistant knows what it is seeing.

## Assistant configuration

One server declaration per editor. `scancipher-rs` must be on the `PATH` of the assistant (or give the absolute path in `command`).

### Claude Code

Project scope (`.mcp.json` at the project root, shared with the team):

```json
{
  "mcpServers": {
    "scancipher": {
      "command": "scancipher-rs",
      "args": ["mcp"]
    }
  }
}
```

Or from the command line, user scope:

```bash
claude mcp add scancipher -- scancipher-rs mcp
```

### Cursor

`.cursor/mcp.json` at the project root:

```json
{
  "mcpServers": {
    "scancipher": {
      "command": "scancipher-rs",
      "args": ["mcp"]
    }
  }
}
```

### Qwen Code (local)

```bash
qwen mcp add scancipher -- scancipher-rs mcp
```

The same declaration also works in the settings file of the Qwen Code installation (`mcpServers` block, same JSON shape as above).

## Manual acceptance checklist (out of CI)

The CI replays a complete exchange with a simulated client (`crates/cli/tests/mcp.rs`); real clients are checked by hand before a release, once per editor:

1. Start the assistant in a project, confirm `scancipher` appears in its MCP servers.
2. Ask it to list the tools: `crypto_scan` and `crypto_export_cbom`, with their descriptions.
3. Ask it to scan the project: findings are reported by severity with locations, no code excerpt is shown, and the quantum block is mentioned.
4. Ask it to scan a path outside the project: the refusal message quotes the policy and `SCANCIPHER_MCP_ALLOW`.
5. Ask it to scan a file containing a hardcoded secret: the secret value never appears in the conversation.
6. Ask it to export the CBOM: it reports the written path and a summary, and the file opens as valid CycloneDX 1.6.
7. Disconnect and confirm the server process exits.
