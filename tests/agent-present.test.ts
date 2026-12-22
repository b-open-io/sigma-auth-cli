import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	type AuthRequest,
	createAuthMiddleware,
} from "@bsv/auth-express-middleware";
import {
	Certificate,
	MasterCertificate,
	PrivateKey,
	VerifiableCertificate,
	type WalletInterface,
} from "@bsv/sdk";
import { ProtoWallet } from "@bsv/sdk/wallet";
import express from "express";
import { agentCommand } from "../src/agent.ts";
import { newState, saveState } from "../src/agent-keys.ts";
import { parseArgs } from "../src/args.ts";
import { loadConfig } from "../src/config.ts";

/**
 * `agent present` against the reference BRC-104 server
 * (`@bsv/auth-express-middleware`). The agent is told only the service's
 * address: it learns the service's key from the handshake, and the service
 * checks the certificate and opens every field with its own key. A front
 * server can hand the handshake and the request to different keys, and
 * records every request that reaches an application route.
 */

const DELEGATION_TYPE = "30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
const SIGMA = "http://127.0.0.1:9";
const owner = PrivateKey.fromRandom();
const service = PrivateKey.fromRandom();
const impostor = PrivateKey.fromRandom();
const pub = (key: PrivateKey) => key.toPublicKey().toString();

type Delegation = {
	type: string;
	serialNumber: string;
	subject: string;
	certifier: string;
	revocationOutpoint: string;
	fields: Record<string, string>;
	signature: string;
	keyring: Record<string, string>;
};

type Seen = {
	caller?: string;
	fields?: Record<string, string>;
	signed?: boolean;
	certificate?: Delegation;
};
let seen: Seen = {};
/** Requests that reached an application route, on either key. */
let delivered: string[] = [];
/** "service": every request to the service key. "switch": the first handshake to it, the rest to the impostor. */
let mode: "service" | "switch" = "service";
let handshakes = 0;
const servers: Server[] = [];
let front: ReturnType<typeof Bun.serve>;
let base: string;

async function backend(key: PrivateKey): Promise<string> {
	const app = express();
	app.use(express.json());
	app.use(
		createAuthMiddleware({
			wallet: new ProtoWallet(key) as unknown as WalletInterface,
		}),
	);
	app.post("/api/act", async (req: AuthRequest, res) => {
		delivered.push(pub(key));
		const { delegation } = req.body as { delegation: Delegation };
		seen.caller = req.auth?.identityKey;
		seen.certificate = delegation;
		seen.signed = await Certificate.fromObject({
			certifier: delegation.certifier,
			fields: delegation.fields,
			revocationOutpoint: delegation.revocationOutpoint,
			serialNumber: delegation.serialNumber,
			signature: delegation.signature,
			subject: delegation.subject,
			type: delegation.type,
		})
			.verify()
			.catch(() => false);
		seen.fields = await new VerifiableCertificate(
			delegation.type,
			delegation.serialNumber,
			delegation.subject,
			delegation.certifier,
			delegation.revocationOutpoint,
			delegation.fields,
			delegation.keyring,
			delegation.signature,
		).decryptFields(new ProtoWallet(key));
		res.json({ ok: true });
	});
	const server = await new Promise<Server>((resolve) => {
		const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
	});
	servers.push(server);
	const address = server.address();
	if (!address || typeof address === "string") throw new Error("no port");
	return `http://127.0.0.1:${address.port}`;
}

beforeAll(async () => {
	const real = await backend(service);
	const fake = await backend(impostor);
	front = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		async fetch(request) {
			const url = new URL(request.url);
			let target = real;
			if (mode === "switch") {
				if (url.pathname === "/.well-known/auth") handshakes += 1;
				target =
					handshakes === 1 && url.pathname === "/.well-known/auth"
						? real
						: fake;
			}
			const body = await request.arrayBuffer();
			const answer = await fetch(`${target}${url.pathname}${url.search}`, {
				body: body.byteLength > 0 ? body : undefined,
				headers: request.headers,
				method: request.method,
				redirect: "manual",
			});
			return new Response(await answer.arrayBuffer(), {
				headers: answer.headers,
				status: answer.status,
			});
		},
	});
	base = `http://127.0.0.1:${front.port}`;
});

afterAll(() => {
	front?.stop(true);
	for (const server of servers) server.close();
});

beforeEach(() => {
	seen = {};
	delivered = [];
	mode = "service";
	handshakes = 0;
});

async function agentWithPermission() {
	const home = mkdtempSync(join(tmpdir(), "sigma-agent-present-"));
	const statePath = join(home, "agent.json");
	const state = await newState(SIGMA);
	state.agentId = "agent-1";
	state.hostId = "host-1";
	state.ownerKey = pub(owner);
	const agentKey = PrivateKey.fromHex(state.identityPrivateKey);
	const master = await MasterCertificate.issueCertificateForSubject(
		new ProtoWallet(owner),
		pub(agentKey),
		{
			delegator: "@owner@sigma.example",
			expiry: "2099-01-01T00:00:00Z",
			scope: "drafts:edit",
		},
		DELEGATION_TYPE,
		async () => `${"ab".repeat(32)}.0`,
	);
	state.permissions.push({
		certificate: {
			certifier: master.certifier,
			fields: master.fields,
			revocationOutpoint: master.revocationOutpoint,
			serialNumber: master.serialNumber,
			signature: master.signature,
			subject: master.subject,
			type: master.type,
		},
		revealedToSigma: true,
		serialNumber: master.serialNumber,
		subjectKeyring: master.masterKeyring,
	});
	saveState(statePath, state);
	return { agentKey, home, statePath };
}

async function present(
	home: string,
	statePath: string,
	address: string,
	extra: string[] = [],
) {
	const args = parseArgs([
		"agent",
		"present",
		"--service",
		address,
		"--state",
		statePath,
		...extra,
		"--base-url",
		SIGMA,
		"--home",
		home,
		"--json",
		"--quiet",
	]);
	const output: string[] = [];
	const write = process.stdout.write.bind(process.stdout);
	process.stdout.write = ((chunk: string | Uint8Array) => {
		output.push(String(chunk));
		return true;
	}) as typeof process.stdout.write;
	try {
		await agentCommand(args, loadConfig(args));
	} finally {
		process.stdout.write = write;
	}
	return output.join("");
}

test("present learns the service's key from the handshake and the service accepts what arrives", async () => {
	const { agentKey, home, statePath } = await agentWithPermission();
	const output = await present(home, statePath, `${base}/api/act`);
	expect(output).toContain('"status":200');
	expect(delivered).toEqual([pub(service)]);
	expect(seen.caller).toBe(pub(agentKey));
	expect(seen.signed).toBe(true);
	expect(seen.certificate?.type).toBe(DELEGATION_TYPE);
	expect(seen.certificate?.subject).toBe(pub(agentKey));
	expect(seen.certificate?.certifier).toBe(pub(owner));
	expect(seen.fields).toEqual({
		delegator: "@owner@sigma.example",
		expiry: "2099-01-01T00:00:00Z",
		scope: "drafts:edit",
	});
});

test("a pinned --service-key the service does not prove sends nothing", async () => {
	const { home, statePath } = await agentWithPermission();
	await expect(
		present(home, statePath, `${base}/api/act`, [
			"--service-key",
			pub(impostor),
		]),
	).rejects.toThrow("not the --service-key you gave");
	expect(delivered).toEqual([]);
	// The right pin goes through.
	await present(home, statePath, `${base}/api/act`, [
		"--service-key",
		pub(service),
	]);
	expect(delivered).toEqual([pub(service)]);
});

test("a server that answers the request with another key than the handshake gets nothing", async () => {
	mode = "switch";
	const { home, statePath } = await agentWithPermission();
	await expect(present(home, statePath, `${base}/api/act`)).rejects.toThrow();
	expect(delivered).toEqual([]);
});

test("an address with no BRC-104 server behind it gets nothing", async () => {
	const paths: string[] = [];
	const plain = Bun.serve({
		fetch: (request) => {
			paths.push(new URL(request.url).pathname);
			return new Response("{}", { status: 404 });
		},
		hostname: "127.0.0.1",
		port: 0,
	});
	try {
		const { home, statePath } = await agentWithPermission();
		await expect(
			present(home, statePath, `http://127.0.0.1:${plain.port}/api/act`),
		).rejects.toThrow("did not prove a BRC-103 identity key");
		expect(paths.every((path) => path === "/.well-known/auth")).toBe(true);
	} finally {
		plain.stop(true);
	}
});
