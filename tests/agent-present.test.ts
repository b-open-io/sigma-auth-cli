import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	type AuthRequest,
	createAuthMiddleware,
} from "@bsv/auth-express-middleware";
import {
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
 * opens every field of the permission with its own key.
 */

const DELEGATION_TYPE = "30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
const SIGMA = "http://127.0.0.1:9";
const owner = PrivateKey.fromRandom();
const service = PrivateKey.fromRandom();

type Seen = { caller?: string; fields?: Record<string, string> };
let seen: Seen = {};
let server: Server;
let base: string;

beforeAll(async () => {
	const app = express();
	app.use(express.json());
	app.use(
		createAuthMiddleware({
			wallet: new ProtoWallet(service) as unknown as WalletInterface,
		}),
	);
	app.post("/api/act", async (req: AuthRequest, res) => {
		const { delegation } = req.body as {
			delegation: {
				type: string;
				serialNumber: string;
				subject: string;
				certifier: string;
				revocationOutpoint: string;
				fields: Record<string, string>;
				signature: string;
				keyring: Record<string, string>;
			};
		};
		seen.caller = req.auth?.identityKey;
		seen.fields = await new VerifiableCertificate(
			delegation.type,
			delegation.serialNumber,
			delegation.subject,
			delegation.certifier,
			delegation.revocationOutpoint,
			delegation.fields,
			delegation.keyring,
			delegation.signature,
		).decryptFields(new ProtoWallet(service));
		res.json({ ok: true });
	});
	await new Promise<void>((resolve) => {
		server = app.listen(0, "127.0.0.1", () => resolve());
	});
	const address = server.address();
	if (!address || typeof address === "string") throw new Error("no port");
	base = `http://127.0.0.1:${address.port}`;
});

afterAll(() => {
	server?.close();
});

async function agentWithPermission() {
	const home = mkdtempSync(join(tmpdir(), "sigma-agent-present-"));
	const statePath = join(home, "agent.json");
	const state = await newState(SIGMA);
	state.agentId = "agent-1";
	state.hostId = "host-1";
	state.ownerKey = owner.toPublicKey().toString();
	const agentKey = PrivateKey.fromHex(state.identityPrivateKey);
	const master = await MasterCertificate.issueCertificateForSubject(
		new ProtoWallet(owner),
		agentKey.toPublicKey().toString(),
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

async function present(home: string, statePath: string, address: string) {
	const args = parseArgs([
		"agent",
		"present",
		"--service",
		address,
		"--state",
		statePath,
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
	return JSON.parse(output.join("")) as { data?: { status?: number } };
}

test("present learns the service's key from the handshake and reveals every field to it", async () => {
	seen = {};
	const { agentKey, home, statePath } = await agentWithPermission();
	const result = await present(home, statePath, `${base}/api/act`);
	expect(JSON.stringify(result)).toContain('"status":200');
	expect(seen.caller).toBe(agentKey.toPublicKey().toString());
	expect(seen.fields).toEqual({
		delegator: "@owner@sigma.example",
		expiry: "2099-01-01T00:00:00Z",
		scope: "drafts:edit",
	});
});

test("an address with no BRC-104 server behind it gets nothing", async () => {
	const plain = Bun.serve({
		fetch: () => new Response("{}", { status: 404 }),
		hostname: "127.0.0.1",
		port: 0,
	});
	try {
		const { home, statePath } = await agentWithPermission();
		await expect(
			present(home, statePath, `http://127.0.0.1:${plain.port}/api/act`),
		).rejects.toThrow("did not prove a BRC-103 identity key");
	} finally {
		plain.stop(true);
	}
});
