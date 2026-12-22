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

`identity create` always makes a new key, which Sigma does not know yet, so it
has no sign-in or upload options. Use the sequence above: create, `auth sign-up`,
then `backup push`. `auth sign-in` only signs in to an identity that is already
enrolled.

This command requires authorization to create the agent's account. It is not a
phone approval or a human identity claim. Human-owned signup stays in Sigma's
browser flow (WebMCP `sign_up` opens it), followed by separate delegated Agent
Auth approval below. The CLI decrypts its own backup locally; it never requests
a human's password, browser cookies, or wallet private key. Generic external
BRC-100 wallet enrollment is not supported by this command.

## Commands

| Command                     | Job                                                                   |
| --------------------------- | --------------------------------------------------------------------- |
| `sigma agent connect`       | The agent asks its owner for access, then collects the permission     |
| `sigma agent status`        | One status request for the connection                                 |
| `sigma agent collect`       | Pick up permissions the owner has signed                              |
| `sigma agent present`       | Show a permission to a service over BRC-104                           |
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
| `sigma diagnose last-oauth` | Your last selected BAP for `--client-id` (needs `auth sign-in`)       |
| `sigma diagnose client`     | Public OAuth client metadata                                          |

Password sources (exactly one): `--password-file`, `--password-stdin`, or `SIGMA_BACKUP_PASSWORD`. `--password` on argv is rejected.

## Diagnose (no private keys)

Public HTTP lookups against `https://auth.sigmaidentity.com`. Use these when a Sigma login shows the wrong faucet, a profile 404s, or last-selected identity looks stuck.

```bash
bunx @sigma-auth/cli diagnose bap --bap-id <BAP_ID> --json
bunx @sigma-auth/cli diagnose bap --bap-id <BAP_ID> --pubkey <PUBKEY_HEX> --json
bunx @sigma-auth/cli diagnose identities --pubkey <PUBKEY_HEX> --json
```

`diagnose last-oauth` answers only for the signed-in person, so run `auth sign-in` first:

```bash
bunx @sigma-auth/cli diagnose last-oauth --client-id <CLIENT_ID> --json
```

`diagnose bap` treats a profile 404 as a successful diagnosis (`found: false`), not a command failure.

## Exit status

| Code | Meaning                                                                                              |
| ---- | ---------------------------------------------------------------------------------------------------- |
| 0    | Done                                                                                                 |
| 1    | Usage, settings, connection, `doctor` failure, an agent refusal, or any other 4xx                    |
| 2    | Sigma answered 401 or 403                                                                            |
| 3    | Sigma answered 404                                                                                   |
| 4    | Sigma answered 409                                                                                   |
| 5    | Sigma answered 429                                                                                   |
| 6    | Sigma answered 5xx, enrollment was not confirmed, or the owner approved but no permission was signed |
| 7    | A password or backup problem                                                                         |

### Agents that start their own connection

An agent connects itself to its owner's Sigma account. It starts the connection
and the owner approves it on one page, like OAuth.

This needs a Sigma server that lets agents connect themselves. Until yours does, `agent connect` stops and says so.

```sh
# Prints a link and a short code on stderr, then waits. The owner opens the
# link, checks the code and approves; then the owner's wallet signs a permission.
sigma agent connect --name "Research bot" --scope messages:read --hours 48 \
  --owner-key <OWNER_WALLET_KEY_HEX> --json
sigma agent status --json
# Only if connect ended before the permission arrived:
sigma agent collect --wait 600 --json
sigma agent present --service https://service.example/api --json
```

`--owner-key` is the owner's wallet identity key: ask the owner for it.

The agent makes its own keys: Ed25519 host and agent keys for Agent Auth and a
secp256k1 wallet key that is never derived from anyone else's. They live in one
owner-only file (`SIGMA_HOME/agent/<host>-<16 hex characters>.json`, or `--state FILE`). The
agent commands never hold or ask for the owner's private key, password or
session.

- `connect` asks for access (everything it wants goes in the request: `--scope`
  repeated, `--hours`, `--spend-limit`, `--total-limit`, `--identity`), prints the
  link, waits, asks again by itself when the link lapses, proves its wallet key,
  then collects the permission the owner signs. It ends with exit status 6 if the
  owner approves and never signs; run `collect` after they do.
- `status` makes one status request. `collect` picks up permissions and reveals
  their terms to Sigma. The agent accepts permissions only from its owner's
  wallet key. That key comes from `--owner-key HEX`, from the approval status
  during `connect` if the server sends it, or from your confirmation at a
  terminal. It is saved before anything else is asked of the
  network, and with none of these nothing is accepted. Each stored permission is
  checked again before it is revealed or presented.
- `collect` looks once unless you pass `--wait`, and exits 0 even when nothing
  arrived: read `finished` in the JSON.
- `present` sends a permission Sigma has accepted to another service over
  BRC-104. The permission is revealed to the service's BRC-103 identity key,
  the key the service proves in the BRC-104 handshake at its own
  `/.well-known/auth`; the request is pinned to that key. `--service-key HEX` is
  optional: when given, the service must prove exactly that key or nothing is sent. It never pays, and
  exits 0 whatever the service answers: read `status` in the JSON.

HTTPS is required (HTTP only on localhost). The approval link must be on the
server you connected to. Control characters in anything the server sends are
replaced with `?` in plain output, errors and `--json` (line breaks and tabs
stay). `--quiet` still prints the approval link and code.
