# Remote memory library (end-to-end encrypted)

Store and recall long-term memory in your own server-side memory library over HTTPS.
Content is encrypted **on your machine** with your own key before upload: the server stores only
ciphertext (plus ids, timestamps, supersedes links and a hash chain) and cannot read or search it.
Recall and search are decrypted and ranked locally.

## Capabilities

- **Automatic summary injection** — the latest `summaryCount` (default 8) current memories are fetched once per new session (`agent/created`), decrypted locally, and injected into the system prompt (`memory:summary`, order 400).
- **memory_recall** — fetch encrypted entries from the server, decrypt locally, then fuzzy-search them (project filter, history option supported) and return topic, kind, projects, score and body of your own library.
- **memory_remember** — validate, encrypt (AES-256-GCM) and append one entry (`fact` / `decision` / `preference` / `progress` / `hypothesis` / `correction`). Append-only: existing records are never modified or deleted.

## How it works

1. The plugin signs in with the configured token or username/password and gets a session token.
2. It reads the local encryption key (32 random bytes, base64) from `encryptionKeyFile` (default `~/.config/ai-memory/key.txt`). The key never leaves the machine.
3. Remember: generate a UUID, encrypt `{topic, body, kind, tags, projects, sources}` with AES-256-GCM (12-byte nonce, AAD `memory-hub:entry:v1:<id>`), POST `{id, enc, supersedes}` to `/api/remember`.
4. Recall: `GET /api/entries` (paginated, ciphertext) → decrypt locally → score/filter locally.
5. Summary: `GET /api/latest?n=…` → decrypt locally.

The server never sees the key or plaintext; `/api/search` is disabled.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `baseUrl` | `https://memory.net.ai/memory` | Memory-hub base URL |
| `username` | — | Account username (alternative to token) |
| `password` | — | Account password (the plugin signs in automatically) |
| `token` | — | Optional pre-issued bearer token (web: "接入令牌") |
| `tokenFile` | — | Path to a token file: raw token text or the JSON written by `memory_cli.py login` (`{"tokens":{"<baseUrl>":"<token>"}}`); re-read on every request |
| `encryptionKeyFile` | `~/.config/ai-memory/key.txt` | Local AES-256 key file (single-line base64, 32 bytes). Never uploaded |
| `encryptionKey` | — | Optional inline base64 key (takes precedence over the file) |
| `summaryCount` | `8` | Number of recent memories in the injected summary |
| `requestTimeoutMs` | `30000` | HTTP request timeout |

Legacy transport: when no `username`/`password`/`token`/`tokenFile` is configured **and** `server` is set explicitly, the plugin falls back to the old SSH transport against the shared `/opt/memory` library (deprecated; that library is not encrypted and should not be used).

## Notes

- Minimum to keep: the account (username + password) and a recovery code stored off this machine. `key.txt` is the
  device's working copy; if it is lost, rebuild it with `memory_cli.py recover --code <code>` (or the web page's
  "用恢复码解锁"). On the web page, paste the same key into "🔐 端到端加密" to unlock; without key or recovery code
  nothing can be decrypted.
- The session token lives only in plugin memory; in `username`/`password` mode the plugin signs in again automatically when it expires. With `token`/`tokenFile` mode there is no password to re-login with: run `memory_cli.py login` again when the token expires.
- Only append is exposed to the model; no delete or rewrite path exists.
- Even though content is encrypted, avoid storing passwords, keys or tokens in memory.
