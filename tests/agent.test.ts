import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PrivateKey } from "@bsv/sdk";
import { agentCommand, agentOrigin, ownerPrompt } from "../src/agent.ts";
import { type AgentState, newState, saveState } from "../src/agent-keys.ts";
import { parseArgs } from "../src/args.ts";
import { loadConfig } from "../src/config.ts";
import { clean } from "../src/output.ts";

const servers: ReturnType<typeof Bun.serve>[] = [];
afterEach(() => {
	for (const server of servers.splice(0)) server.stop(true);
});

const DELEGATION_TYPE = "30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
const SIGMA_KEY = PrivateKey.fromRandom().toPublicKey().toString();

type Seen = { method: string; path: string };

/** A stand-in for Sigma that answers the few routes the agent commands use. */
function sigma(handler: (request: Request, url: URL) => Response | undefined) {
	const seen: Seen[] = [];
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(request) {
			const url = new URL(request.url);
			seen.push({ method: request.method, path: url.pathname });
			if (url.pathname === "/manifest.json") {
				return Response.json({ metanet: { trust: { publicKey: SIGMA_KEY } } });
			}
			return handler(request, url) ?? new Response("{}", { status: 404 });
		},
	});
	servers.push(server);
	return { origin: `http://127.0.0.1:${server.port}`, seen };
}

function setup(origin: string) {
	const home = mkdtempSync(join(tmpdir(), "sigma-agent-test-"));
	return { home, state: join(home, "agent.json"), origin };
}

async function run(origin: string, home: string, argv: string[]) {
	const args = parseArgs([
		"agent",
		...argv,
		"--base-url",
		origin,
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
		const code = await agentCommand(args, loadConfig(args));
		return { code, output: output.join("") };
	} finally {
		process.stdout.write = write;
	}
}

async function withState(
	origin: string,
	statePath: string,
	edit: (state: AgentState) => void,
) {
	const state = await newState(origin);
	state.agentId = "agent-1";
	state.hostId = "host-1";
	edit(state);
	saveState(statePath, state);
	return state;
}

test("an address with credentials, a query, or plain http off this machine is refused", () => {
	expect(agentOrigin("https://staging.sigmaidentity.com")).toBe(
		"https://staging.sigmaidentity.com",
	);
	expect(agentOrigin("http://127.0.0.1:1911")).toBe("http://127.0.0.1:1911");
	for (const bad of [
		"http://example.com",
		"https://user:pw@example.com",
		"https://example.com/path",
		"https://example.com/?a=1",
		"not a url",
	]) {
		expect(() => agentOrigin(bad)).toThrow();
	}
});

test("what a server sends loses its control characters before it is printed", () => {
	expect(clean("ok\u001b[2J\u0007\nnext\u0085")).toBe("ok?[2J??next?");
	expect(clean("plain text")).toBe("plain text");
});

test("an approval link on another server is refused, and nothing more is asked", async () => {
	const { origin, seen } = sigma((request, url) =>
		url.pathname === "/api/auth/agent/register" && request.method === "POST"
			? Response.json({
					agent_id: "agent-1",
					approval: {
						expires_in: 300,
						interval: 1,
						user_code: "ABCD-EFGH",
						verification_uri_complete:
							"https://evil.example.com/agent/approve?code=ABCD-EFGH",
					},
					host_id: "host-1",
					status: "pending",
				})
			: undefined,
	);
	const { home, state } = setup(origin);
	await expect(
		run(origin, home, [
			"connect",
			"--name",
			"bot",
			"--state",
			state,
			"--wait",
			"5",
		]),
	).rejects.toThrow("another server");
	expect(seen.map((entry) => entry.path)).toEqual(["/api/auth/agent/register"]);
});

test("an approval link carrying credentials is refused", async () => {
	const { origin } = sigma((request, url) =>
		url.pathname === "/api/auth/agent/register" && request.method === "POST"
			? Response.json({
					agent_id: "a",
					approval: {
						user_code: "ABCD-EFGH",
						verification_uri_complete: "http://user:pw@127.0.0.1/agent/approve",
					},
					host_id: "h",
				})
			: undefined,
	);
	const { home, state } = setup(origin);
	await expect(
		run(origin, home, ["connect", "--name", "bot", "--state", state]),
	).rejects.toThrow();
});

test("a server's refusal is printed without its control characters", async () => {
	const { origin } = sigma((_request, url) =>
		url.pathname === "/api/auth/agent/register"
			? Response.json({ message: "no\u001b]0;pwned\u0007" }, { status: 400 })
			: undefined,
	);
	const { home, state } = setup(origin);
	await expect(
		run(origin, home, ["connect", "--name", "bot", "--state", state]),
	).rejects.toThrow("no?]0;pwned?");
});

test("present refuses a service address that is not https, or that has credentials", async () => {
	const { origin } = sigma(() => undefined);
	const { home, state } = setup(origin);
	await withState(origin, state, (saved) => {
		saved.permissions.push({
			certificate: {},
			revealedToSigma: true,
			serialNumber: "s1",
			subjectKeyring: {},
		});
	});
	const service = PrivateKey.fromRandom().toPublicKey().toString();
	for (const address of [
		"http://service.example.com/x",
		"https://user:pw@service.example.com/x",
	]) {
		await expect(
			run(origin, home, [
				"present",
				"--state",
				state,
				"--service",
				address,
				"--service-key",
				service,
			]),
		).rejects.toThrow("must be https");
	}
});

test("present will not send a permission Sigma has not accepted", async () => {
	const { origin } = sigma(() => undefined);
	const { home, state } = setup(origin);
	await withState(origin, state, (saved) => {
		saved.permissions.push({
			certificate: {},
			revealedToSigma: false,
			serialNumber: "s1",
			subjectKeyring: {},
		});
	});
	await expect(
		run(origin, home, [
			"present",
			"--state",
			state,
			"--service",
			"http://127.0.0.1:9/x",
			"--service-key",
			PrivateKey.fromRandom().toPublicKey().toString(),
		]),
	).rejects.toThrow("accepted");
});

test("a server that does not prove it is the service gets nothing and is an error", async () => {
	const plain = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch: () => new Response("anything", { status: 402 }),
	});
	servers.push(plain);
	const { origin } = sigma(() => undefined);
	const { home, state } = setup(origin);
	await withState(origin, state, (saved) => {
		saved.permissions.push({
			certificate: { certifier: SIGMA_KEY, fields: {} },
			revealedToSigma: true,
			serialNumber: "s1",
			subjectKeyring: {},
		});
	});
	await expect(
		run(origin, home, [
			"present",
			"--state",
			state,
			"--service",
			`http://127.0.0.1:${plain.port}/x`,
			"--service-key",
			PrivateKey.fromRandom().toPublicKey().toString(),
		]),
	).rejects.toThrow();
});

test("a certificate listed under another serial number, or by another owner, is not saved", async () => {
	const owner = PrivateKey.fromRandom().toPublicKey().toString();
	const stranger = PrivateKey.fromRandom().toPublicKey().toString();
	let holder = "";
	const { origin } = sigma((_request, url) => {
		if (url.pathname.endsWith("/delegations/pending")) {
			return Response.json({
				delegations: [
					{
						certificate: {
							certifier: owner,
							fields: {},
							serialNumber: "other",
							subject: holder,
							type: DELEGATION_TYPE,
						},
						revealTo: SIGMA_KEY,
						revelationPath: "/api/agents/agent-1/delegations/listed/revelation",
						serialNumber: "listed",
						subjectKeyring: {},
					},
					{
						certificate: {
							certifier: stranger,
							fields: {},
							serialNumber: "by-stranger",
							subject: holder,
							type: DELEGATION_TYPE,
						},
						revealTo: SIGMA_KEY,
						revelationPath:
							"/api/agents/agent-1/delegations/by-stranger/revelation",
						serialNumber: "by-stranger",
						subjectKeyring: {},
					},
				],
			});
		}
		return undefined;
	});
	const { home, state } = setup(origin);
	const saved = await withState(origin, state, (draft) => {
		draft.ownerKey = owner;
	});
	holder = PrivateKey.fromHex(saved.identityPrivateKey)
		.toPublicKey()
		.toString();
	const { output } = await run(origin, home, ["collect", "--state", state]);
	expect(JSON.parse(output).data.finished).toBe(false);
	expect(JSON.parse(readFileSync(state, "utf8")).permissions).toEqual([]);
});

const OWNER = PrivateKey.fromRandom().toPublicKey().toString();
const OTHER = PrivateKey.fromRandom().toPublicKey().toString();

function pendingFor(holder: string, certifier: string) {
	return Response.json({
		delegations: [
			{
				certificate: {
					certifier,
					fields: {},
					serialNumber: "s1",
					subject: holder,
					type: DELEGATION_TYPE,
				},
				revealTo: SIGMA_KEY,
				revelationPath: "/api/agents/agent-1/delegations/s1/revelation",
				serialNumber: "s1",
				subjectKeyring: {},
			},
		],
	});
}

test("with no owner key known and nobody to ask, nothing is accepted and the state stays empty", async () => {
	let holder = "";
	const { origin } = sigma((_request, url) =>
		url.pathname.endsWith("/delegations/pending")
			? pendingFor(holder, OWNER)
			: undefined,
	);
	const { home, state } = setup(origin);
	const saved = await withState(origin, state, () => undefined);
	holder = PrivateKey.fromHex(saved.identityPrivateKey)
		.toPublicKey()
		.toString();
	const interactive = ownerPrompt.interactive;
	ownerPrompt.interactive = () => false;
	try {
		await expect(
			run(origin, home, ["collect", "--state", state]),
		).rejects.toThrow("--owner-key");
	} finally {
		ownerPrompt.interactive = interactive;
	}
	const after = JSON.parse(readFileSync(state, "utf8"));
	expect(after.ownerKey).toBeUndefined();
	expect(after.permissions).toEqual([]);
});

test("a person at the keyboard can decline the key, and then nothing is accepted", async () => {
	let holder = "";
	const { origin } = sigma((_request, url) =>
		url.pathname.endsWith("/delegations/pending")
			? pendingFor(holder, OWNER)
			: undefined,
	);
	const { home, state } = setup(origin);
	const saved = await withState(origin, state, () => undefined);
	holder = PrivateKey.fromHex(saved.identityPrivateKey)
		.toPublicKey()
		.toString();
	const { interactive, confirm } = ownerPrompt;
	ownerPrompt.interactive = () => true;
	ownerPrompt.confirm = () => false;
	try {
		const { output } = await run(origin, home, ["collect", "--state", state]);
		expect(JSON.parse(output).data.finished).toBe(false);
	} finally {
		ownerPrompt.interactive = interactive;
		ownerPrompt.confirm = confirm;
	}
	const after = JSON.parse(readFileSync(state, "utf8"));
	expect(after.ownerKey).toBeUndefined();
	expect(after.permissions).toEqual([]);
});

test("a confirmed owner key is saved before anything else is asked of the network", async () => {
	let holder = "";
	const { origin } = sigma((_request, url) =>
		url.pathname.endsWith("/delegations/pending")
			? pendingFor(holder, OWNER)
			: undefined,
	);
	const { home, state } = setup(origin);
	const saved = await withState(origin, state, () => undefined);
	holder = PrivateKey.fromHex(saved.identityPrivateKey)
		.toPublicKey()
		.toString();
	const { interactive, confirm } = ownerPrompt;
	ownerPrompt.interactive = () => true;
	ownerPrompt.confirm = () => true;
	try {
		// The certificate is not signed, so it is refused, but the key was
		// confirmed first and stays saved.
		await run(origin, home, ["collect", "--state", state]);
	} finally {
		ownerPrompt.interactive = interactive;
		ownerPrompt.confirm = confirm;
	}
	const after = JSON.parse(readFileSync(state, "utf8"));
	expect(after.ownerKey).toBe(OWNER);
	expect(after.permissions).toEqual([]);
});

test("--owner-key is saved before any network request", async () => {
	const { home, state } = setup("http://127.0.0.1:9");
	await withState("http://127.0.0.1:9", state, () => undefined);
	await expect(
		run("http://127.0.0.1:9", home, [
			"collect",
			"--state",
			state,
			"--owner-key",
			OWNER,
		]),
	).rejects.toThrow();
	expect(JSON.parse(readFileSync(state, "utf8")).ownerKey).toBe(OWNER);
	await expect(
		run("http://127.0.0.1:9", home, [
			"collect",
			"--state",
			state,
			"--owner-key",
			OTHER,
		]),
	).rejects.toThrow("different owner key");
});

test("the approval status can name the owner, and a different one than the pinned key is an error", async () => {
	const { origin } = sigma((request, url) => {
		if (
			url.pathname === "/api/auth/agent/register" &&
			request.method === "POST"
		) {
			return Response.json({
				agent_id: "agent-1",
				approval: {
					expires_in: 300,
					interval: 1,
					user_code: "ABCD-EFGH",
					verification_uri_complete: `${url.origin}/agent/approve?code=ABCD-EFGH`,
				},
				host_id: "host-1",
			});
		}
		if (url.pathname === "/api/auth/agent/status") {
			return Response.json({ owner_identity_key: OWNER, status: "active" });
		}
		return undefined;
	});
	const a = setup(origin);
	// Binding is not served here, so the run ends after the owner is adopted.
	await expect(
		run(origin, a.home, ["connect", "--name", "bot", "--state", a.state]),
	).rejects.toThrow("Wallet binding");
	expect(JSON.parse(readFileSync(a.state, "utf8")).ownerKey).toBe(OWNER);
	const b = setup(origin);
	await expect(
		run(origin, b.home, [
			"connect",
			"--name",
			"bot",
			"--state",
			b.state,
			"--owner-key",
			OTHER,
		]),
	).rejects.toThrow("different owner");
});

test("a stored permission that no longer checks out is not presented", async () => {
	const { origin } = sigma(() => undefined);
	const { home, state } = setup(origin);
	const saved = await withState(origin, state, (draft) => {
		draft.ownerKey = OWNER;
	});
	const holder = PrivateKey.fromHex(saved.identityPrivateKey)
		.toPublicKey()
		.toString();
	saved.permissions.push({
		// Revealed once, but by a different owner than the one trusted now.
		certificate: {
			certifier: OTHER,
			fields: {},
			serialNumber: "s1",
			subject: holder,
			type: DELEGATION_TYPE,
		},
		revealedToSigma: true,
		serialNumber: "s1",
		subjectKeyring: {},
	});
	saveState(state, saved);
	await expect(
		run(origin, home, [
			"present",
			"--state",
			state,
			"--service",
			"http://127.0.0.1:9/x",
			"--service-key",
			OTHER,
		]),
	).rejects.toThrow("accepted");
});
