import { readFileSync } from "node:fs";
import { KeyDeriver, PrivateKey } from "@bsv/sdk";
import { getAuthToken } from "bitcoin-auth";
import type { BapMasterBackup } from "bitcoin-backup";
import { isLegacyBackup, isType42Backup } from "bitcoin-backup";
import type { ParsedArgs } from "./args.ts";
import { flag, flagList } from "./args.ts";
import { backupPath, type RuntimeConfig } from "./config.ts";
import {
	cookieHeaderFor,
	deleteJar,
	loadJar,
	sessionCookieNames,
} from "./cookies.ts";
import { CliError, cryptoFail, usage } from "./error.ts";
import { ensureDir, pathExists, readText, writeSecretFile } from "./fsutil.ts";
import { createHttp, requestJson, throwHttp } from "./http.ts";
import {
	assertBitcoinBackupCiphertext,
	bapFromBackup,
	createMasterBackup,
	decryptMaster,
	encryptMaster,
	looksLikePlaintextBackup,
	memberWif,
	publicFields,
	rootPubkey,
} from "./identity.ts";
import { type OutputMode, printHuman, printJson, printWarn } from "./output.ts";
import { resolvePassword } from "./password.ts";

function mode(cfg: RuntimeConfig): OutputMode {
	return { json: cfg.json, quiet: cfg.quiet };
}

function succeed(
	cfg: RuntimeConfig,
	data: Record<string, unknown>,
	human: string,
): number {
	if (cfg.json) {
		printJson(true, data);
	} else {
		printHuman(mode(cfg), human);
	}
	return 0;
}

async function loadBackup(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	password: string,
): Promise<{ path: string; backup: BapMasterBackup; ciphertext: string }> {
	const path = backupPath(args, cfg.home);
	const ciphertext = readText(path);
	const backup = await decryptMaster(ciphertext, password);
	return { path, backup, ciphertext };
}

export async function identityCreate(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const label = flag(args, "label");
	if (!label) {
		usage("--label is required");
	}
	const password = await resolvePassword(args, true);
	if (!password) {
		usage("password required");
	}
	const created = createMasterBackup(label);
	const encrypted = await encryptMaster(created.backup, password);
	const out = flag(args, "out") ?? `${cfg.home}/identity.bep`;
	writeSecretFile(out, encrypted, cfg.force);

	return succeed(
		cfg,
		{
			bapId: created.bapId,
			pubkey: created.pubkey,
			address: created.address,
			backupPath: out,
		},
		`created ${created.bapId}\n${out}`,
	);
}

export async function identityInfo(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const password = await resolvePassword(args, true);
	if (!password) {
		usage("password required");
	}
	const { backup } = await loadBackup(args, cfg, password);
	const fields = publicFields(backup, flag(args, "bap-id"));
	return succeed(
		cfg,
		fields,
		`${fields.bapId}\n${fields.pubkey}\n${fields.address}`,
	);
}

export async function backupEncrypt(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const input = flag(args, "in");
	const out = flag(args, "out");
	if (!input || !out) {
		usage("--in and --out are required");
	}
	const password = await resolvePassword(args, true);
	if (!password) {
		usage("password required");
	}
	const raw = readText(input);
	if (!looksLikePlaintextBackup(raw)) {
		cryptoFail("--in does not look like a decrypted master backup JSON");
	}
	const parsed = JSON.parse(raw) as BapMasterBackup;
	if (!(isType42Backup(parsed) || isLegacyBackup(parsed))) {
		cryptoFail("--in is not a Type42 or legacy master backup");
	}
	let warning: string | undefined;
	const bap = bapFromBackup(parsed);
	if (bap.listIds().length === 0) {
		warning = "ids is empty; auth sign-in will reject this backup";
		printWarn(mode(cfg), warning);
	}
	const encrypted = await encryptMaster(parsed, password);
	writeSecretFile(out, encrypted, cfg.force);
	return succeed(cfg, { backupPath: out, warning }, out);
}

export async function authSignIn(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	emit = true,
	resolvedPassword?: string,
): Promise<number> {
	const password = resolvedPassword ?? (await resolvePassword(args, true));
	if (!password) {
		usage("password required");
	}
	const { backup } = await loadBackup(args, cfg, password);
	const ids = bapFromBackup(backup).listIds();
	if (ids.length === 0) {
		cryptoFail("backup has no identities; run identity create");
	}
	const member = memberWif(backup, flag(args, "bap-id"));
	const body = { bapId: member.bapId };
	const token = getAuthToken({
		privateKeyWif: member.wif,
		requestPath: "/api/auth/sign-in/sigma",
		body: JSON.stringify(body),
		scheme: "brc77",
	});
	const client = createHttp(cfg);
	ensureDir(cfg.home);
	const signed = await requestJson(client, "POST", "/api/auth/sign-in/sigma", {
		body,
		headers: { "x-auth-token": token },
		saveCookies: true,
	});
	if (signed.status >= 400) {
		throwHttp(
			"/api/auth/sign-in/sigma",
			signed.status,
			signed.json,
			signed.text,
			signed.headers,
		);
	}
	const payload = signed.json as {
		user?: { id?: string; pubkey?: string };
	};
	if (!emit) {
		return 0;
	}
	return succeed(
		cfg,
		{
			userId: payload.user?.id,
			pubkey: member.pubkey,
			bapId: member.bapId,
			cookieJar: cfg.cookieJar,
		},
		`signed in as ${member.bapId}`,
	);
}

/** Enrollment is explicit: ordinary login must never create or alter profiles. */
export async function authSignUp(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const password = await resolvePassword(args, true);
	if (!password) usage("password required");
	const { backup } = await loadBackup(args, cfg, password);
	const member = memberWif(backup, flag(args, "bap-id"));
	const selected = bapFromBackup(backup).getId(member.bapId);
	const match = selected?.rootPath.match(/^bap:(0|[1-9][0-9]*)$/);
	const counter = match ? Number(match[1]) : NaN;
	if (!isType42Backup(backup) || !Number.isSafeInteger(counter)) {
		usage(
			"CLI enrollment requires a Type42 identity with a bap:<counter> path; use the browser enrollment flow for other backups",
		);
	}
	const client = createHttp(cfg);
	ensureDir(cfg.home);
	const loginBody = JSON.stringify({ bapId: member.bapId });
	const login = () =>
		requestJson(client, "POST", "/api/auth/sign-in/sigma", {
			body: loginBody,
			headers: {
				"x-auth-token": getAuthToken({
					privateKeyWif: member.wif,
					requestPath: "/api/auth/sign-in/sigma",
					body: loginBody,
					scheme: "brc77",
				}),
			},
			saveCookies: true,
		});
	// An exact-profile login makes a repeated explicit command read-only with
	// respect to registration. Only the server's precise missing-profile result
	// permits enrollment; ownership failures and outages stop here.
	const existing = await login();
	if (existing.status >= 400) {
		const error = existing.json as { code?: string } | null;
		if (
			existing.status !== 403 ||
			error?.code !== "RESTORE_PROFILE_NOT_FOUND"
		) {
			throwHttp(
				"/api/auth/sign-in/sigma",
				existing.status,
				existing.json,
				existing.text,
				existing.headers,
			);
		}
		const body = JSON.stringify({ bapId: member.bapId, intent: "sign-up" });
		const enrolled = await requestJson(
			client,
			"POST",
			"/api/auth/sign-up/sigma",
			{
				body,
				headers: {
					"x-auth-token": getAuthToken({
						privateKeyWif: member.wif,
						requestPath: "/api/auth/sign-in/sigma",
						scheme: "brc77",
					}),
					"x-sigma-enrollment-proof": getAuthToken({
						privateKeyWif: member.wif,
						requestPath: "/api/auth/sign-up/sigma",
						body,
						scheme: "brc77",
					}),
				},
				saveCookies: true,
				replaceCookies: true,
			},
		);
		if (enrolled.status >= 400)
			throwHttp(
				"/api/auth/sign-up/sigma",
				enrolled.status,
				enrolled.json,
				enrolled.text,
				enrolled.headers,
			);
		try {
			const user = (
				enrolled.json as { user?: { id?: string; pubkey?: string } } | null
			)?.user;
			if (!user?.id || user.pubkey !== member.pubkey) {
				throw new CliError(
					6,
					"enrollment_unverified",
					"Enrollment response did not confirm the expected member key",
				);
			}
			const sessionCookie = cookieHeaderFor(
				`${cfg.baseUrl}/api/user/bap-ids`,
				loadJar(client.cookieJar),
			);
			if (
				!/(?:^|; )(?:__Secure-)?better-auth\.session_token=[^;]+/.test(
					sessionCookie,
				)
			) {
				throw new CliError(
					6,
					"enrollment_unverified",
					"Enrollment did not provide a usable session cookie; no profile registration was attempted",
				);
			}

			// Registering an identity is signed twice over this path and the exact
			// body: by the account key it names, and by the identity's root key
			// (identity-0 of the account key), which is where the ID comes from.
			const registerBody = JSON.stringify({
				bapId: member.bapId,
				name: ("label" in backup && backup.label) || "Agent identity",
				isPrimary: true,
				accountPubkey: member.pubkey,
				counter,
			});
			const rootWif = new KeyDeriver(PrivateKey.fromWif(member.wif))
				.derivePrivateKey([1, "sigma"], "identity-0", "self")
				.toWif();
			const registered = await requestJson(
				client,
				"POST",
				"/api/user/bap-ids",
				{
					body: registerBody,
					headers: {
						"x-auth-token": getAuthToken({
							privateKeyWif: member.wif,
							requestPath: "/api/user/bap-ids",
							body: registerBody,
							scheme: "brc77",
						}),
						"x-root-key-token": getAuthToken({
							privateKeyWif: rootWif,
							requestPath: "/api/user/bap-ids",
							body: registerBody,
							scheme: "brc77",
						}),
					},
					withCookies: true,
				},
			);
			if (registered.status >= 400)
				throwHttp(
					"/api/user/bap-ids",
					registered.status,
					registered.json,
					registered.text,
					registered.headers,
				);
			const row = (
				registered.json as {
					bapId?: {
						bap_id?: string;
						user_id?: string;
						account_pubkey?: string;
						counter?: number | null;
					};
				} | null
			)?.bapId;
			// The current API stores counter zero as null. Nonzero counters must
			// survive unchanged; the public key must always be the selected member.
			if (
				row?.bap_id !== member.bapId ||
				row.user_id !== user.id ||
				row.account_pubkey !== member.pubkey ||
				(row.counter ?? 0) !== counter
			) {
				throw new CliError(
					6,
					"enrollment_unverified",
					"The server did not confirm the exact enrolled identity mapping; inspect its state before retrying",
				);
			}
			const verified = await login();
			if (verified.status >= 400)
				throwHttp(
					"/api/auth/sign-in/sigma",
					verified.status,
					verified.json,
					verified.text,
					verified.headers,
				);
		} catch (error) {
			try {
				await requestJson(client, "POST", "/api/auth/sign-out", {
					withCookies: true,
				});
			} catch {
				/* Preserve the enrollment error; never replay enrollment. */
			} finally {
				deleteJar(client.cookieJar);
			}
			throw error;
		}
	}
	return succeed(
		cfg,
		{ bapId: member.bapId, pubkey: member.pubkey, cookieJar: cfg.cookieJar },
		`signed in as ${member.bapId}`,
	);
}

export async function backupPush(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	emit = true,
): Promise<number> {
	const path = backupPath(args, cfg.home);
	const ciphertext = readText(path).replace(/\n+$/, "");
	assertBitcoinBackupCiphertext(ciphertext);
	const client = createHttp(cfg);
	const result = await requestJson(client, "POST", "/api/backup", {
		body: { encryptedBackup: ciphertext },
		withCookies: true,
	});
	if (result.status >= 400) {
		throwHttp(
			"/api/backup",
			result.status,
			result.json,
			result.text,
			result.headers,
		);
	}
	const payload = result.json as { bapId?: string; message?: string };
	if (!emit) {
		return 0;
	}
	return succeed(
		cfg,
		{ bapId: payload.bapId, message: payload.message },
		payload.message ?? "backup stored",
	);
}

export async function oauthRegister(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const name = flag(args, "name");
	const redirectUris = flagList(args, "redirect-uri");
	if (!name) {
		usage("--name is required");
	}
	if (redirectUris.length === 0) {
		usage("at least one --redirect-uri is required");
	}
	const signingPubkey = flag(args, "signing-pubkey");
	const client = createHttp(cfg);
	if (signingPubkey) {
		const ownerBapId = flag(args, "owner-bap-id");
		const clientId = flag(args, "client-id");
		if (!ownerBapId || !clientId) {
			usage(
				"--owner-bap-id and --client-id are required with --signing-pubkey",
			);
		}
		const result = await requestJson(client, "POST", "/api/oauth-clients", {
			body: {
				clientId,
				ownerBapId,
				name,
				redirectUris,
				accountPubkey: signingPubkey,
			},
			withCookies: true,
		});
		if (result.status >= 400) {
			throwHttp(
				"/api/oauth-clients",
				result.status,
				result.json,
				result.text,
				result.headers,
			);
		}
		const payload = result.json as {
			client?: {
				clientId?: string;
				accountPubkey?: string;
				ownerBapId?: string;
			};
		};
		return succeed(
			cfg,
			{
				clientId: payload.client?.clientId ?? clientId,
				accountPubkey: signingPubkey,
				ownerBapId,
				redirectUris,
				public: true,
				path: "session",
			},
			payload.client?.clientId ?? clientId,
		);
	}

	const grantTypes = flagList(args, "grant-type");
	const result = await requestJson(
		client,
		"POST",
		"/api/auth/oauth2/register",
		{
			body: {
				client_name: name,
				redirect_uris: redirectUris,
				grant_types:
					grantTypes.length > 0
						? grantTypes
						: ["authorization_code", "refresh_token"],
				response_types: ["code"],
				token_endpoint_auth_method: "none",
			},
		},
	);
	if (result.status >= 400) {
		throwHttp(
			"/api/auth/oauth2/register",
			result.status,
			result.json,
			result.text,
			result.headers,
		);
	}
	const payload = result.json as {
		client_id?: string;
		client_secret?: string;
	};
	printWarn(
		mode(cfg),
		"Registered a public client: use authorization code with PKCE (S256), with no client secret and no X-Auth-Token. For a client that signs its token requests, run auth sign-in, then register with --signing-pubkey, --owner-bap-id and --client-id.",
	);
	return succeed(
		cfg,
		{
			clientId: payload.client_id,
			public: true,
			path: "dcr",
			client_secret: payload.client_secret,
		},
		payload.client_id ?? "registered",
	);
}

type Check = {
	id: string;
	ok: boolean;
	required: boolean;
	detail: string;
	skipped?: boolean;
};

export async function doctor(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const checks: Check[] = [];
	const add = (check: Check) => {
		checks.push(check);
		if (cfg.json) {
			return;
		}
		const mark = check.skipped ? "skip" : check.ok ? "ok" : "FAIL";
		printHuman(mode(cfg), `${mark}  ${check.id}  ${check.detail}`);
	};

	add({
		id: "env.base_url",
		ok: Boolean(cfg.baseUrl),
		required: true,
		detail: cfg.baseUrl,
	});
	try {
		ensureDir(cfg.home);
		add({ id: "env.home", ok: true, required: true, detail: cfg.home });
	} catch (error) {
		add({
			id: "env.home",
			ok: false,
			required: true,
			detail: error instanceof Error ? error.message : "home failed",
		});
	}

	let password: string | undefined;
	try {
		password = await resolvePassword(args, false);
		add({
			id: "env.password",
			ok: true,
			required: false,
			detail: password ? "present" : "unset",
			skipped: !password,
		});
	} catch (error) {
		add({
			id: "env.password",
			ok: false,
			required: false,
			detail: error instanceof Error ? error.message : "password failed",
		});
	}

	const backup = backupPath(args, cfg.home);
	if (pathExists(backup)) {
		add({
			id: "fs.backup",
			ok: true,
			required: false,
			detail: backup,
		});
	} else {
		add({
			id: "fs.backup",
			ok: true,
			required: false,
			detail: "missing",
			skipped: true,
		});
	}
	if (pathExists(cfg.cookieJar)) {
		add({
			id: "fs.cookie_jar",
			ok: true,
			required: false,
			detail: cfg.cookieJar,
		});
	} else {
		add({
			id: "fs.cookie_jar",
			ok: true,
			required: false,
			detail: "missing",
			skipped: true,
		});
	}

	const client = createHttp(cfg);
	try {
		const meta = await requestJson(
			client,
			"GET",
			"/.well-known/oauth-authorization-server",
		);
		const body = meta.json as {
			issuer?: string;
			token_endpoint?: string;
			authorization_endpoint?: string;
			registration_endpoint?: string;
			code_challenge_methods_supported?: string[];
		};
		const ok =
			meta.status === 200 &&
			Boolean(body.issuer) &&
			Boolean(body.token_endpoint) &&
			Boolean(body.authorization_endpoint) &&
			Boolean(body.registration_endpoint);
		add({
			id: "http.rfc8414",
			ok,
			required: true,
			detail: ok
				? `token_endpoint=${body.token_endpoint}`
				: `status ${meta.status}`,
		});
		add({
			id: "http.pkce",
			ok: Boolean(body.code_challenge_methods_supported?.includes("S256")),
			required: true,
			detail: (body.code_challenge_methods_supported ?? []).join(","),
		});
	} catch (error) {
		add({
			id: "http.rfc8414",
			ok: false,
			required: true,
			detail: error instanceof Error ? error.message : "rfc8414 failed",
		});
		add({
			id: "http.pkce",
			ok: false,
			required: true,
			detail: "skipped; rfc8414 failed",
			skipped: true,
		});
	}

	if (password && pathExists(backup)) {
		try {
			const ciphertext = readFileSync(backup, "utf8");
			const decrypted = await decryptMaster(ciphertext, password);
			const bap = bapFromBackup(decrypted);
			const ids = bap.listIds();
			add({
				id: "crypto.backup",
				ok: ids.length >= 1,
				required: true,
				detail: `${ids.length} identities`,
			});
			if (ids.length >= 1) {
				const member = memberWif(decrypted);
				const root = rootPubkey(decrypted);
				add({
					id: "crypto.member_key",
					ok: !root || root !== member.pubkey,
					required: true,
					detail: member.pubkey,
				});
			}
		} catch (error) {
			add({
				id: "crypto.backup",
				ok: false,
				required: true,
				detail: error instanceof Error ? error.message : "decrypt failed",
			});
		}
	}

	if (pathExists(cfg.cookieJar)) {
		const cookies = loadJar(cfg.cookieJar);
		const names = sessionCookieNames(cookies);
		const sessionNameOk = names.some(
			(name) =>
				name === "better-auth.session_token" ||
				name === "__Secure-better-auth.session_token",
		);
		add({
			id: "session.cookie",
			ok: sessionNameOk,
			required: false,
			detail: names.join(",") || "no cookies",
		});
		try {
			const session = await requestJson(
				client,
				"GET",
				"/api/auth/get-session",
				{
					withCookies: true,
				},
			);
			const body = session.json as { user?: { id?: string } } | null;
			add({
				id: "session.get",
				ok: session.status === 200 && Boolean(body?.user?.id),
				required: false,
				detail: body?.user?.id ?? `status ${session.status}`,
			});
		} catch (error) {
			add({
				id: "session.get",
				ok: false,
				required: false,
				detail: error instanceof Error ? error.message : "session failed",
			});
		}
	}

	const failed = checks.some(
		(check) => check.required && !check.ok && !check.skipped,
	);
	if (cfg.json) {
		printJson(!failed, { baseUrl: cfg.baseUrl, checks });
	}
	return failed ? 1 : 0;
}

export const HELP = `sigma — Sigma Auth CLI

Create a Bitcoin (BAP) identity key locally, sign in with Bitcoin-Auth, push
encrypted bitcoin-backup ciphertext, and register OAuth clients.

Commands:
  agent connect --name NAME [--scope TOKEN]... [--hours N] [--spend-limit SATS] [--total-limit SATS]
                [--identity BAP_ID] [--owner-key HEX] [--wait SECONDS] [--state FILE]
  agent status [--state FILE]
  agent collect [--wait SECONDS] [--owner-key HEX] [--state FILE]
  agent present --service URL [--service-key HEX] [--serial SERIAL] [--state FILE]
  identity create    Create Type42 master + first BAP, encrypt, write .bep
  identity info      Decrypt local backup; print public fields
  backup encrypt     Encrypt a BapMasterBackup JSON file to .bep
  auth sign-in       Sign in to an enrolled BAP identity; save cookies
  auth sign-up       Explicitly enroll an agent-owned Type42 identity
  backup push        POST ciphertext with session; never decrypt
  oauth register --name NAME --redirect-uri URI [--redirect-uri URI]...
                     [--grant-type TYPE]... Register a public client (RFC 7591)
                     [--signing-pubkey HEX --owner-bap-id ID --client-id ID]
                                        Register a client that signs its token requests (needs auth sign-in)
  doctor             Non-interactive health check
  diagnose bap       Public BAP profile (+ --pubkey registered-list check)
  diagnose identities  GET /api/user/bap-ids [--pubkey]
  diagnose last-oauth  Your last selected BAP for --client-id (needs auth sign-in)
  diagnose client    Public OAuth client metadata --client-id

Global flags:
  --base-url <url>   SIGMA_AUTH_URL (default https://auth.sigmaidentity.com)
  --home <dir>       SIGMA_HOME (default ~/.sigma)
  --cookie-jar <path>  SIGMA_COOKIE_JAR (default <home>/cookies.txt)
  --timeout <ms>     Request deadline (default 10000)
  --force            Replace a file that already exists (the new file is written first)
  --json             Machine output
  --quiet
  -h, --help

Password: --password-file, --password-stdin, or SIGMA_BACKUP_PASSWORD.
--password on argv is rejected.

This CLI never sends private keys to the server. Identity is a BAP key, not an API key.
`;
