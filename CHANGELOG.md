# Changelog

## Unreleased

### Changed

- `agent present` no longer needs `--service-key`. The permission is revealed to the service's BRC-103 identity key, which the agent learns from the service's BRC-104 handshake at its own `/.well-known/auth` (BRC-103 verifiable certificates carry a keyring for exactly that key), and the request is pinned to it. `--service-key` is now an optional pin: when given, a service that proves another key gets nothing. An address with no BRC-104 server behind it gets nothing.

## 0.0.7

### Changed

- `auth sign-up` signs the registration of the identity: one token from the account key and one from the identity's root key, over the path and the exact body. Servers that require proof of the identity refuse the older, unsigned registration.
- Send the sign-in server's own Origin with every request that carries the session cookie, sign-out included. Sigma Auth refuses cookie-authenticated changes that do not say where they came from; versions 0.0.1 to 0.0.6 are told to update.
- `agent` now starts the connection itself: `agent connect` makes the agent's own keys, asks for access, shows the owner a link and code, waits, proves its wallet key and collects the permission the owner signs. The agent accepts permissions only from its owner's wallet key (from the server, `--owner-key`, or confirmed at a terminal) and re-checks them before use. New `agent collect` and `agent present`; `agent status` makes one request. The setup-code flow and the commands `agent capabilities`, `agent execute` and `agent disconnect` are removed.
- Update every dependency: @bsv/sdk 4, bitcoin-backup 0.2, bsv-bap 0.3.7, TypeScript 7, @types/bun, Biome 2.6. Drop `@auth/agent`; add `@bsv/auth`.
- Upgrade the remediated BSV dependencies (thanks to Ty J Everett).

- Folders the CLI creates are private to you; a folder that already exists is left as it is (it no longer fails in `/tmp`).
- `--force` writes a new file and swaps it in, so a failed write never destroys the old backup.
- A wrong password, or a file that is not a backup, gets a plain sentence.
- Control characters in server text are replaced with `?` wherever it is printed, `--json` included.
- A Sigma server that cannot take self-connecting agents yet says so plainly.

- `identity create` no longer has `--signin` or `--push-backup`: a new key is never enrolled, so they could not work. Use `auth sign-up`, then `backup push`.
- `oauth register` no longer says the token endpoint rejects a client without a signing key; it describes the public-client (PKCE) and signed-client paths.
- `agent connect --quiet` still prints the link and code.
- `diagnose last-oauth` uses your sign-in and no longer takes `--pubkey`: Sigma answers it only for the signed-in person.
- `diagnose bap` reports a rate limit or other failure instead of "no profile".
- `--help` lists every agent and `oauth register` flag, `--timeout`, `--force` and the cookie jar default.

### Unchanged

- Backups are written in the same format as before and existing `.bep` files open. Compatibility tests use the fixtures Sigma uses.

### Fixed

- Lint, format and type problems across the CLI and its tests.

## 0.0.6

- Add explicit agent-owned Type42 identity enrollment with both server-required proofs and verified profile mapping.
- Bind ordinary sign-in tokens to the exact request body without modifying profiles.
- Require a fresh signup session; support explicit recovery after interrupted enrollment without automatic replay.
- Give cryptographic CLI regression tests a bounded 30-second deadline.

## 0.0.5

### Fixed

- Agent command examples use Sigma's published capability names and create the arguments file before execution.

## 0.0.4

### Added

- Resumable Better Auth agent connect, status, execute, and revoke commands with private local registration storage.
- Server-authoritative approval status, persisted retry timing, and provider-origin transport checks.

### Changed

- `identity create` mints a Type42 `rootPk` directly (`PrivateKey.fromRandom().toWif()`). No HD wallet, mnemonic, seed, or `m/0'/0` hop. Existing Type42 `.bep` files keep working; no re-key.

### Removed

- `--show-mnemonic` and `--mnemonic-file`

## 0.0.3

### Added

- `diagnose bap` — public `GET /api/bap/profile`; optional `--pubkey` checks `GET /api/user/bap-ids`
- `diagnose identities` — list registered BAP ids by `--pubkey` or session
- `diagnose last-oauth` — last selected identity for `--pubkey` `--client-id`
- `diagnose client` — public OAuth client metadata

## 0.0.2

### Security

- `backup push` requires a bitcoin-backup ciphertext envelope; WIF, mnemonic, xprv, and raw text are refused
- Whitespace-only `SIGMA_BACKUP_PASSWORD` fails closed without trimming the env value

### Fixed

- `identity create --signin` with `--password-stdin` no longer consumes stdin twice
- Failed BAP registration signs out and deletes the cookie jar
- HTTP errors include `Retry-After` when the server sent it
- `doctor --json` failure includes `data.checks`

## 0.0.1

### Added

- Initial `@sigma-auth/cli` (`sigma`) for headless Sigma Auth
- `identity create` — Type42 master + first BAP, encrypted `.bep` locally
- `identity info` — public fields from a local backup
- `backup encrypt` — JSON → `.bep`
- `backup push` — ciphertext only (plaintext refused)
- `auth sign-in` — member-key Bitcoin-Auth, cookie jar, BAP register
- `oauth register` — session `/api/oauth-clients` or RFC 7591 DCR
- `doctor` — env, files, RFC 8414, session
- Password from `--password-file`, `--password-stdin`, or `SIGMA_BACKUP_PASSWORD` only; `--password` on argv is rejected
- Empty `SIGMA_AUTH_URL` fails closed; default unset is `https://auth.sigmaidentity.com`
