import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { Certificate, PrivateKey, PublicKey } from "@bsv/sdk";
import { CliError } from "./error.ts";

export type Jwk = {
	kty?: string;
	crv?: string;
	x?: string;
	d?: string;
	kid?: string;
};

/** What an agent keeps between runs. Private keys: this file is owner-only. */
export type StoredPermission = {
	serialNumber: string;
	certificate: Record<string, unknown>;
	/** The owner's field keys, encrypted to the agent's wallet key. */
	subjectKeyring: Record<string, string>;
	revealedToSigma: boolean;
};

export type AgentState = {
	base: string;
	/** secp256k1, hex. The agent's own wallet key, never anyone else's. */
	identityPrivateKey: string;
	hostPrivateJwk: Jwk;
	agentPrivateJwk: Jwk;
	hostId?: string;
	agentId?: string;
	hostKid: string;
	/** The wallet key of the owner whose permissions this agent accepts. */
	ownerKey?: string;
	permissions: StoredPermission[];
};

const JWT_LIFETIME_SECONDS = 60;
const COMPRESSED_KEY = /^0[23][0-9a-f]{64}$/;

export function agentFail(message: string): never {
	throw new CliError(1, "agent", message);
}

export function loadState(path: string): AgentState {
	if (!existsSync(path)) {
		agentFail(`No agent state at ${path}; run agent connect first`);
	}
	return JSON.parse(readFileSync(path, "utf8")) as AgentState;
}

/**
 * Owner-only, written whole so a crash never leaves half a key. The
 * temporary file is created exclusively, so an existing file or link at that
 * name is an error, never a place the keys get written.
 */
export function saveState(path: string, state: AgentState): void {
	const temporary = `${path}.${randomUUID()}.tmp`;
	writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`, {
		flag: "wx",
		mode: 0o600,
	});
	renameSync(temporary, path);
}

export function base64url(bytes: Uint8Array | string): string {
	return Buffer.from(bytes).toString("base64url");
}

async function newEd25519Jwk(): Promise<Jwk> {
	const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
		"sign",
		"verify",
	])) as unknown as { privateKey: CryptoKey };
	return (await crypto.subtle.exportKey("jwk", pair.privateKey)) as Jwk;
}

/** A key's id: the SHA-256 of its public half, so two keys never share one. */
export async function keyId(privateJwk: Jwk): Promise<string> {
	const digest = await crypto.subtle.digest(
		"SHA-256",
		new TextEncoder().encode(String(privateJwk.x)),
	);
	return base64url(new Uint8Array(digest));
}

export async function publicWithId(privateJwk: Jwk): Promise<Jwk> {
	return {
		crv: privateJwk.crv,
		kty: privateJwk.kty,
		x: privateJwk.x,
		kid: await keyId(privateJwk),
	};
}

export async function newState(base: string): Promise<AgentState> {
	const host = await newEd25519Jwk();
	return {
		agentPrivateJwk: await newEd25519Jwk(),
		base,
		hostKid: await keyId(host),
		hostPrivateJwk: host,
		identityPrivateKey: PrivateKey.fromRandom().toHex(),
		permissions: [],
	};
}

export function identityKey(state: AgentState): PrivateKey {
	return PrivateKey.fromHex(state.identityPrivateKey);
}

async function signJwt(
	privateJwk: Jwk,
	typ: "agent+jwt" | "host+jwt",
	claims: Record<string, unknown>,
): Promise<string> {
	const key = await crypto.subtle.importKey(
		"jwk",
		privateJwk,
		{ name: "Ed25519" },
		false,
		["sign"],
	);
	const now = Math.floor(Date.now() / 1000);
	const input = `${base64url(JSON.stringify({ alg: "EdDSA", typ }))}.${base64url(
		JSON.stringify({
			exp: now + JWT_LIFETIME_SECONDS,
			iat: now,
			jti: crypto.randomUUID(),
			...claims,
		}),
	)}`;
	const signature = await crypto.subtle.sign(
		{ name: "Ed25519" },
		key,
		new TextEncoder().encode(input),
	);
	return `${input}.${base64url(new Uint8Array(signature))}`;
}

/** The host token: its issuer is the host id once Sigma named it, else its key id. */
export async function hostJwt(
	state: AgentState,
	withKeys: boolean,
): Promise<string> {
	return signJwt(state.hostPrivateJwk, "host+jwt", {
		aud: `${state.base}/api/auth`,
		iss: state.hostId ?? state.hostKid,
		// Public keys go inline: Sigma refuses key URLs from a host it has not met.
		...(withKeys
			? {
					agent_public_key: await publicWithId(state.agentPrivateJwk),
					host_public_key: await publicWithId(state.hostPrivateJwk),
				}
			: {}),
	});
}

export function agentJwt(state: AgentState): Promise<string> {
	if (!(state.agentId && state.hostId)) {
		agentFail("The agent is not registered; run agent connect first");
	}
	return signJwt(state.agentPrivateJwk, "agent+jwt", {
		aud: `${state.base}/api/auth`,
		iss: state.hostId,
		sub: state.agentId,
	});
}

export function isCompressedPublicKey(value: unknown): value is string {
	if (typeof value !== "string" || !COMPRESSED_KEY.test(value)) return false;
	try {
		return PublicKey.fromString(value).toString() === value;
	} catch {
		return false;
	}
}

/** Does the certificate's signature check out against its certifier? */
export async function certificateIsSigned(
	certificate: Record<string, unknown>,
): Promise<boolean> {
	try {
		const { keyring: _keyring, ...signed } = certificate;
		return await Certificate.fromObject(
			signed as Parameters<typeof Certificate.fromObject>[0],
		).verify();
	} catch {
		return false;
	}
}
