# @sigma-auth/cli

Headless CLI for [Sigma Auth](https://auth.sigmaidentity.com). Create a Bitcoin (BAP) identity key **locally**, sign in with Bitcoin-Auth, push `bitcoin-backup` ciphertext, and register OAuth clients.

The server never sees private keys. Identity is a BAP member key, not an API key.

`identity create` mints a Type42 `rootPk` directly. Existing Type42 `.bep` files keep working; no re-key.

```bash
bunx @sigma-auth/cli --help
```

## Explicit agent-owned enrollment

Create a local encrypted identity, then explicitly enroll it on the selected
Sigma deployment. Keep the backup password in a private password file or the
process environment; it is never sent to Sigma.

```bash
export SIGMA_AUTH_URL=https://staging.sigmaidentity.com
sigma identity create --label "agent" --out ./identity.bep --password-file ./password.txt --json
sigma auth sign-up --backup ./identity.bep --password-file ./password.txt --json
# Optional encrypted recovery upload, after successful enrollment:
sigma backup push --backup ./identity.bep --json
```

`auth sign-up` supports canonical Type42 identities, including a selected
`--bap-id` from a multi-identity backup. It signs explicit enrollment intent,
registers that exact member key and derivation counter, and verifies login.
An already enrolled identity signs in without changing its profile. Ownership
failures stop enrollment. Unknown request outcomes are not retried automatically;
inspect server state before retrying. Neither signup nor backup upload funds a
wallet or authorizes a sponsor.

`auth sign-in` only signs in to an existing identity. `identity create --signin`
and `--push-backup` retain that meaning; they never silently enroll a fresh key.
Use the explicit sequence above for a new agent-owned identity.

This command requires authorization to create the agent's account. It is not a
phone approval or a human identity claim. Human-owned signup stays in Sigma's
browser flow (WebMCP `sign_up` opens it), followed by separate delegated Agent
Auth approval below. The CLI decrypts its own backup locally; it never requests
a human's password, browser cookies, or wallet private key. Generic external
BRC-100 wallet enrollment is not supported by this command.

## Commands

| Command                     | Job                                                                   |
| --------------------------- | --------------------------------------------------------------------- |
| `sigma identity create`     | Mint a Type42 `rootPk` + first BAP, encrypt `.bep`                    |
| `sigma identity info`       | Public fields from a local backup                                     |
| `sigma backup encrypt`      | JSON → `.bep`                                                         |
| `sigma auth sign-in`        | Existing-profile Bitcoin-Auth; cookie jar; no profile mutation        |
| `sigma auth sign-up`        | Explicit agent-owned Type42 enrollment and exact mapping verification |
| `sigma backup push`         | POST ciphertext only                                                  |
| `sigma oauth register`      | Session `/api/oauth-clients` or RFC 7591 DCR                          |
| `sigma doctor`              | Env, files, RFC 8414, session                                         |
| `sigma diagnose bap`        | Public BAP profile; optional `--pubkey` registered-list check         |
| `sigma diagnose identities` | `GET /api/user/bap-ids` (`--pubkey` or session cookie)                |
| `sigma diagnose last-oauth` | Last selected BAP for `--pubkey` `--client-id`                        |
| `sigma diagnose client`     | Public OAuth client metadata                                          |

Password sources (exactly one): `--password-file`, `--password-stdin`, or `SIGMA_BACKUP_PASSWORD`. `--password` on argv is rejected.

## Diagnose (no private keys)

Public HTTP lookups against `https://auth.sigmaidentity.com`. Use these when a Sigma login shows the wrong faucet, a profile 404s, or last-selected identity looks stuck.

```bash
bunx @sigma-auth/cli diagnose bap --bap-id 3QpdyNb9HScYmWEyfqtRQbKzwyf --json
bunx @sigma-auth/cli diagnose bap --bap-id 33mGVYzkGE9XMbu346XkUaMHyzwV --pubkey 03a42932… --json
bunx @sigma-auth/cli diagnose identities --pubkey 03a42932… --json
bunx @sigma-auth/cli diagnose last-oauth --pubkey 03a42932… --client-id droplit --json
```

`diagnose bap` treats a profile 404 as a successful diagnosis (`found: false`), not a command failure.

Contract: `docs/specs/sigma-cli-v1.md` in [sigma-auth](https://github.com/b-open-io/sigma-auth).

### Agents that start their own connection

An agent connects itself to its owner's Sigma account. It starts the connection
and the owner approves it on one page, like OAuth.

```sh
sigma agent connect --name "Research bot" --scope messages:read --hours 48 \
  --owner-key 02ab... --json
# --owner-key is the owner's wallet identity key (ask the owner). Without it, and
# with nobody at a terminal, the agent accepts nothing; once approved, run
# `sigma agent collect --owner-key KEY`. The command prints a link and a short
# code on stderr. The owner opens the link, checks the
# code, and approves. Then the owner's wallet signs a permission for the agent.
sigma agent status --json
sigma agent collect --wait 600 --json
sigma agent present --service https://service.example/api --service-key 02ab... --json
```

The agent makes its own keys: Ed25519 host and agent keys for Agent Auth and a
secp256k1 wallet key that is never derived from anyone else's. They live in one
owner-only file (`SIGMA_HOME/agent/<host>.json`, or `--state FILE`). The CLI
never holds or asks for the owner's identity key, password or session.

- `connect` asks for access (everything it wants goes in the request: `--scope`
  repeated, `--hours`, `--spend-limit`, `--total-limit`, `--identity`), prints the
  link, waits, asks again by itself when the link lapses, proves its wallet key,
  then collects the permission the owner signs. It ends with exit status 6 if the
  owner approves and never signs; run `collect` after they do.
- `status` makes one status request. `collect` picks up permissions and reveals
  their terms to Sigma. The agent accepts permissions only from its owner's
  wallet key: the key Sigma's approval status names, `--owner-key HEX`, or, at a
  terminal, a key you confirm. It is saved before anything else is asked of the
  network, and with none of these nothing is accepted. Each stored permission is
  checked again before it is revealed or presented.
- `present` sends a permission Sigma has accepted to another service over
  BRC-104. It requires the service to prove the key you name, and never pays.

HTTPS is required (HTTP only on localhost). The approval link must be on the
server you connected to. Everything the server sends is stripped of control
characters before it is printed.
