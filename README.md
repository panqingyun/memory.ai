# AI Memory (`memory.net.ai`)

End-to-end encrypted, zero-knowledge personal & multi-user long-term memory hub + encrypted cloud vault + AI client integrations (MCP / CLI / Windows Vault Agent / DSH Plugin).

- Website: <https://memory.net.ai/>
- Repository: <https://github.com/panqingyun/memory.ai>

## Repository Structure

| Directory | Description | Key Files |
| --- | --- | --- |
| `cloudflare-worker/` | **Cloudflare Worker (`ai-memory-site`) powering `https://memory.net.ai/`** | `src/worker.js`, `wrangler.jsonc`, `package.json` |
| `memory-hub/` | **Zero-knowledge E2EE memory server, Web UI & AI Skill/MCP/Vault kit** | `server.py`, `encstore.py`, `totp_qr.py`, `backup.sh`, `web/`, `guide/`, `tools/`, `deploy/`, `skill/ai-memory/` (`mcp_server.py`, `vault_broker.py`, `vault_store.py`, `vault_ui.py`, `memory_agent.py`, `memory_cli.py`, `install-antigravity.ps1`) |
| `memory-plugin/` | **DSH memory plugin** (`@local/memory-server`) | `index.js`, `package.json`, `docs/`, `locale/` |
| `vault-agent/` | **Windows interactive single-shot Vault/Memory authorization agent** (.NET 8 + Bitwarden SDK) | `Agent.cs`, `Enroll.cs`, `Modern.cs`, `Program.cs`, `Setup.cs`, `vault-sdk.cjs`, `Install.ps1`, `Package.ps1`, `skill/`, `tests/` |
| `deploy/` | **Self-hosting deployment templates** | `nginx.example.conf`, `memoryhub.service` |

## Cloudflare Auto-Deployment (`memory.net.ai`)

The `cloudflare-worker/` directory deploys directly to `ai-memory-site` (`memory.net.ai` + `www.memory.net.ai`):

- **Option A — Cloudflare Workers Builds (Recommended)**: In Cloudflare Dashboard → **Workers & Pages → `ai-memory-site` → Settings → Build**, connect GitHub repo `panqingyun/memory.ai` with root directory `cloudflare-worker` and deploy command `npx wrangler deploy`.
- **Option B — GitHub Actions**: Add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in GitHub repo Secrets; `.github/workflows/deploy-worker.yml` deploys automatically on push to `main`.

## Security Model

- **Zero-knowledge auth (`zk1`)**: Master password is never transmitted to the server; clients derive a domain-separated authentication proof locally via PBKDF2-SHA256 before server-side scrypt storage.
- **End-to-end encryption**: Memories and cloud vault entries are encrypted client-side with AES-256-GCM; the server stores only ciphertext, metadata, and an append-only hash chain.
- **Zero plaintext secrets in repo**: No private keys, tokens, `.env` files, or SQLite databases are tracked in Git.
