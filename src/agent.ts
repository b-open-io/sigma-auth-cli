import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { createAuthProof } from "@bsv/auth";
import {
	AuthFetch,
	MasterCertificate,
	Peer,
	SimplifiedFetchTransport,
	type WalletInterface,
} from "@bsv/sdk";
import { ProtoWallet } from "@bsv/sdk/wallet";
import {
	type AgentState,
	agentFail,
	agentJwt,
	certificateIsSigned,
	hostJwt,
	identityKey,
	isCompressedPublicKey,
	loadState,
	newState,
	type StoredPermission,
	saveState,
} from "./agent-keys.ts";
import { flag, flagList, type ParsedArgs } from "./args.ts";
import type { RuntimeConfig } from "./config.ts";
import { CliError, usage } from "./error.ts";
import { ensureDir, pathExists } from "./fsutil.ts";
import { clean, printHuman, printJson } from "./output.ts";

const DELEGATION_TYPE = "30kchAJIGfLxzCNloCJNLI3AtkgA8UbkxlXU2Cj4PpA=";
const BINDING_PROTOCOL: [2, string] = [2, "sigma agent binding"];
const BINDING_WINDOW_MS = 300_000;
const POLL_MS = 5000;
const DEFAULT_WAIT_SECONDS = 3600;
/** A fresh link is asked for this long before the current one lapses. */
const DEFAULT_RENEW_MARGIN_SECONDS = 15;
const SCOPE_TOKEN = /^[A-Za-z0-9:_.*-]{1,80}$/;
const COMMANDS = ["connect", "status", "collect", "present"];

type Approval = {
	userCode: string;
	link: string;
	expiresAt: number;
	intervalMs: number;
};

type Json = Record<string, unknown>;

/** The one place that talks to Sigma: no cookies, no redirects, a deadline. */
type Network = (url: string, init?: RequestInit) => Promise<Response>;

function progress(cfg: RuntimeConfig, text: string): void {
	if (!cfg.quiet) process.stderr.write(`${text}\n`);
}

function checkedUrl(value: string, what: string, allowPath: boolean): URL {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		return agentFail(`Invalid ${what}`);
	}
	const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
	const pathOk = allowPath || url.pathname === "/" || url.pathname === "";
	if (
		url.username ||
		url.password ||
		url.hash ||
		!pathOk ||
		(!allowPath && url.search) ||
		!(url.protocol === "https:" || (url.protocol === "http:" && loopback))
	) {
		agentFail(
			`The ${what} must be https (http only on localhost) with no credentials`,
		);
	}
	return url;
}

export function agentOrigin(value: string): string {
	return checkedUrl(value, "Sigma address", false).origin;
}

async function readJson(response: Response): Promise<Json> {
	const body = (await response.json().catch(() => null)) as unknown;
	return body && typeof body === "object" && !Array.isArray(body)
		? (body as Json)
		: {};
}

function refused(what: string, response: Response, body: Json): never {
	const reason =
		typeof body.message === "string"
			? body.message
			: typeof body.error === "string"
				? body.error
				: "no reason given";
	throw new CliError(
		response.status === 429 ? 5 : 1,
		"agent",
		`${what} failed (HTTP ${response.status}): ${clean(reason)}`,
		response.status,
	);
}

function scopesFrom(args: ParsedArgs): string[] {
	const list = flagList(args, "scope");
	for (const scope of list) {
		if (!SCOPE_TOKEN.test(scope))
			usage(`--scope ${scope} is not a scope token`);
	}
	return [...new Set(list)];
}

/**
 * Everything the agent asks for, in the one shape Sigma reads. The owner sees
 * a summary of exactly this. Nothing given asks for the least useful set.
 */
function termsNote(args: ParsedArgs): string | undefined {
	const terms: string[] = [];
	const scopes = scopesFrom(args);
	if (scopes.length > 0) terms.push(`scope=${scopes.join(",")}`);
	for (const [name, key] of [
		["hours", "hours"],
		["spend-limit", "cap"],
		["total-limit", "total"],
		["identity", "as"],
	] as const) {
		const value = flag(args, name);
		if (value !== undefined) terms.push(`${key}=${value}`);
	}
	return terms.length > 0 ? `terms:1 ${terms.join(" ")}` : undefined;
}

function seconds(args: ParsedArgs, name: string, fallback: number): number {
	const raw = flag(args, name);
	const value = raw === undefined ? fallback : Number(raw);
	if (!(Number.isSafeInteger(value) && value >= 0)) {
		usage(`--${name} must be a whole number of seconds`);
	}
	return value;
}

function statePath(args: ParsedArgs, cfg: RuntimeConfig, base: string): string {
	const given = flag(args, "state");
	if (given) return given;
	const directory = join(cfg.home, "agent");
	ensureDir(directory);
	const host = createHash("sha256").update(base).digest("hex").slice(0, 16);
	return join(directory, `${new URL(base).hostname}-${host}.json`);
}

function readApproval(body: Json, base: string): Approval | null {
	const approval = body.approval as Json | undefined;
	if (
		!approval ||
		typeof approval.user_code !== "string" ||
		typeof approval.verification_uri_complete !== "string"
	) {
		return null;
	}
	const link = checkedUrl(
		approval.verification_uri_complete,
		"approval link",
		true,
	);
	if (link.origin !== base) {
		agentFail("Sigma gave an approval link on another server; not continuing");
	}
	const expiresIn = Number(approval.expires_in);
	const interval = Number(approval.interval);
	return {
		expiresAt:
			Date.now() + (Number.isFinite(expiresIn) ? expiresIn : 300) * 1000,
		intervalMs:
			(Number.isFinite(interval) && interval > 0 ? interval : 5) * 1000,
		link: link.href,
		userCode: clean(approval.user_code),
	};
}

/**
 * Ask for access. The same keys asking again, while still waiting, get a
 * fresh link for the same agent, so renewing never makes a second agent.
 */
async function requestAccess(
	net: Network,
	state: AgentState,
	path: string,
	name: string,
	terms: string | undefined,
): Promise<Approval> {
	const response = await net(`${state.base}/api/auth/agent/register`, {
		body: JSON.stringify({
			...(terms ? { binding_message: terms } : {}),
			host_name: name,
			mode: "delegated",
			name,
		}),
		headers: {
			authorization: `Bearer ${await hostJwt(state, true)}`,
			"content-type": "application/json",
		},
		method: "POST",
	});
	const body = await readJson(response);
	if (
		!response.ok ||
		typeof body.agent_id !== "string" ||
		typeof body.host_id !== "string"
	) {
		if (
			JSON.stringify(body).includes("Dynamic host registration is disabled")
		) {
			agentFail(
				"This Sigma server does not support agents connecting themselves yet.",
			);
		}
		refused("Registration", response, body);
	}
	state.agentId = body.agent_id as string;
	state.hostId = body.host_id as string;
	saveState(path, state);
	const approval = readApproval(body, state.base);
	if (!approval) {
		agentFail(
			`Sigma did not ask for an owner's approval (status ${clean(body.status)}); not continuing`,
		);
	}
	return approval;
}

/** The link and code are the point of the command, so --quiet does not hide them. */
function showLink(approval: Approval, renewed: boolean) {
	const lines = [
		renewed
			? "The earlier link is about to lapse. Use this new one:"
			: "Ask the owner to open this link and approve:",
		`  link: ${approval.link}`,
		`  code: ${approval.userCode}`,
		"The owner should approve only if the page shows this code.",
	];
	process.stderr.write(`${lines.join("\n")}\n`);
}

async function agentStatus(net: Network, state: AgentState): Promise<Json> {
	const response = await net(
		`${state.base}/api/auth/agent/status?agent_id=${encodeURIComponent(String(state.agentId))}`,
		{ headers: { authorization: `Bearer ${await hostJwt(state, false)}` } },
	);
	const body = await readJson(response);
	if (!response.ok) refused("Status", response, body);
	return body;
}

/** The approving person's wallet key, when the server's approval status carries it. */
function adoptServerOwner(waiting: Waiting, status: Json): void {
	const key = status.owner_identity_key;
	if (!isCompressedPublicKey(key)) return;
	if (waiting.state.ownerKey !== undefined && waiting.state.ownerKey !== key) {
		agentFail(
			"Sigma says a different owner approved this agent than the key you trust",
		);
	}
	waiting.state.ownerKey = key;
	saveState(waiting.path, waiting.state);
}

type Waiting = {
	net: Network;
	cfg: RuntimeConfig;
	state: AgentState;
	path: string;
	name: string;
	terms: string | undefined;
	renewMarginMs: number;
};

/** Wait for the owner's decision, renewing the link when it is about to lapse. */
async function awaitApproval(
	waiting: Waiting,
	first: Approval,
	deadline: number,
): Promise<Json> {
	let approval = first;
	for (;;) {
		const status = await agentStatus(waiting.net, waiting.state);
		if (status.status === "active") {
			adoptServerOwner(waiting, status);
			return status;
		}
		if (status.status !== "pending") {
			agentFail(
				`The owner did not approve this agent (status ${clean(status.status)})`,
			);
		}
		if (Date.now() >= deadline) {
			agentFail("Gave up waiting for the owner to approve");
		}
		if (Date.now() >= approval.expiresAt - waiting.renewMarginMs) {
			approval = await requestAccess(
				waiting.net,
				waiting.state,
				waiting.path,
				waiting.name,
				waiting.terms,
			);
			showLink(approval, true);
		}
		await Bun.sleep(approval.intervalMs);
	}
}

async function sigmaTrustKey(net: Network, base: string): Promise<string> {
	const manifest = await readJson(await net(`${base}/manifest.json`));
	const key = (
		manifest.metanet as { trust?: { publicKey?: unknown } } | undefined
	)?.trust?.publicKey;
	if (!isCompressedPublicKey(key)) {
		agentFail(`${base}/manifest.json has no metanet.trust.publicKey`);
	}
	return key;
}

/** The agent proves it holds its own wallet key. Nothing is signed for it before. */
async function bindWallet(
	net: Network,
	cfg: RuntimeConfig,
	state: AgentState,
): Promise<void> {
	const agentId = String(state.agentId);
	const proof = await createAuthProof({
		action: "bind agent",
		body: agentId,
		counterparty: await sigmaTrustKey(net, state.base),
		protocol: BINDING_PROTOCOL,
		wallet: new ProtoWallet(identityKey(state)),
		windowMs: BINDING_WINDOW_MS,
	});
	const response = await net(
		`${state.base}/api/agents/${encodeURIComponent(agentId)}/identity-binding`,
		{
			body: JSON.stringify({ proof }),
			headers: {
				authorization: `Bearer ${await agentJwt(state)}`,
				"content-type": "application/json",
			},
			method: "POST",
		},
	);
	const body = await readJson(response);
	if (response.ok) {
		progress(cfg, "Wallet key bound to the agent.");
	} else if (response.status === 409 && body.error === "already_bound") {
		progress(cfg, "The agent already has a wallet key bound; leaving it.");
	} else {
		refused("Wallet binding", response, body);
	}
}

type Package = {
	certificate: Json;
	subjectKeyring: Record<string, string>;
	revealTo: string;
	revelationPath: string;
	serialNumber: string;
};

function agentWallet(state: AgentState): WalletInterface {
	return new ProtoWallet(identityKey(state)) as unknown as WalletInterface;
}

function authFetch(state: AgentState): AuthFetch {
	return new AuthFetch(agentWallet(state));
}

/**
 * The key a permission is revealed to: the service's BRC-103 identity key,
 * which it proves by signing the BRC-104 handshake at its origin's
 * `/.well-known/auth`. Nothing else is configured or published for it.
 */
async function serviceIdentityKey(
	state: AgentState,
	service: URL,
): Promise<string> {
	let key: string | undefined;
	try {
		const peer = new Peer(
			agentWallet(state),
			new SimplifiedFetchTransport(service.origin),
		);
		key = (await peer.getAuthenticatedSession()).peerIdentityKey;
	} catch {
		key = undefined;
	}
	if (!isCompressedPublicKey(key)) {
		agentFail(
			`${service.origin} did not prove a BRC-103 identity key at /.well-known/auth`,
		);
	}
	return key;
}

async function keyringFor(
	state: AgentState,
	permission: StoredPermission,
	verifierKey: string,
): Promise<Record<string, string>> {
	const certificate = permission.certificate as {
		certifier: string;
		fields: Record<string, string>;
	};
	return await MasterCertificate.createKeyringForVerifier(
		new ProtoWallet(identityKey(state)),
		certificate.certifier,
		verifierKey,
		certificate.fields,
		Object.keys(certificate.fields),
		permission.subjectKeyring,
		permission.serialNumber,
	);
}

async function permissionTerms(
	state: AgentState,
	permission: StoredPermission,
): Promise<Record<string, string>> {
	const certificate = permission.certificate as {
		certifier: string;
		fields: Record<string, string>;
	};
	return await MasterCertificate.decryptFields(
		new ProtoWallet(identityKey(state)),
		permission.subjectKeyring,
		certificate.fields,
		certificate.certifier,
	);
}

async function revealToSigma(
	cfg: RuntimeConfig,
	state: AgentState,
	item: Package,
	permission: StoredPermission,
): Promise<boolean> {
	if (!(await storedPermissionHolds(state, permission))) {
		agentFail("The stored permission does not check out; not revealing it");
	}
	const target = new URL(item.revelationPath, state.base);
	if (
		target.origin !== state.base ||
		!target.pathname.startsWith("/api/agents/") ||
		!target.pathname.endsWith("/revelation")
	) {
		agentFail(`Unexpected revelation address ${clean(item.revelationPath)}`);
	}
	const response = await authFetch(state).fetch(target.toString(), {
		allowPayments: false,
		body: JSON.stringify({
			keyring: await keyringFor(state, permission, item.revealTo),
		}),
		expectedIdentityKey: item.revealTo,
		headers: { "content-type": "application/json" },
		method: "POST",
	});
	const body = await readJson(response);
	if (!response.ok) {
		progress(
			cfg,
			`Sigma refused permission ${clean(permission.serialNumber)} (HTTP ${response.status}).`,
		);
		return false;
	}
	progress(
		cfg,
		`Permission ${clean(permission.serialNumber)} is ${clean(body.status)} until ${clean(body.expiry)}.`,
	);
	return true;
}

type Collecting = {
	net: Network;
	cfg: RuntimeConfig;
	state: AgentState;
	path: string;
	ownKey: string;
	trustKey: string;
};

/** Keep one package and reveal it to Sigma. True once Sigma accepted it. */
async function acceptPackage(
	collecting: Collecting,
	item: Package,
): Promise<boolean> {
	const { cfg, state, path } = collecting;
	const certificate = item.certificate;
	if (
		certificate.type !== DELEGATION_TYPE ||
		certificate.subject !== collecting.ownKey
	) {
		progress(
			cfg,
			`Skipping ${clean(item.serialNumber)}: it is not for this agent.`,
		);
		return false;
	}
	if (certificate.serialNumber !== item.serialNumber) {
		progress(
			cfg,
			`Skipping ${clean(item.serialNumber)}: it is a different certificate.`,
		);
		return false;
	}
	if (!(await knownOwner(cfg, state, path, String(certificate.certifier)))) {
		progress(
			cfg,
			`Skipping ${clean(item.serialNumber)}: it is not signed by the owner who approved.`,
		);
		return false;
	}
	if (!(await certificateIsSigned(certificate))) {
		progress(
			cfg,
			`Skipping ${clean(item.serialNumber)}: its signature is not valid.`,
		);
		return false;
	}
	if (item.revealTo !== collecting.trustKey) {
		agentFail("revealTo is not the key Sigma's manifest publishes");
	}
	const checked: StoredPermission = {
		certificate,
		revealedToSigma: false,
		serialNumber: item.serialNumber,
		subjectKeyring: item.subjectKeyring,
	};
	// A stored entry is the same permission only with the same certifier and
	// serial number, and is replaced only by the certificate just checked.
	const at = state.permissions.findIndex(
		(entry) =>
			entry.serialNumber === item.serialNumber &&
			entry.certificate.certifier === certificate.certifier,
	);
	if (at >= 0) state.permissions[at] = checked;
	else state.permissions.push(checked);
	const permission = checked;
	// Kept before revealing: Sigma forgets the keyring once it is revealed.
	saveState(path, state);
	const fields = await permissionTerms(state, permission);
	progress(
		cfg,
		`Permission ${clean(item.serialNumber)}: scope ${clean(fields.scope)}, from ${clean(fields.delegator)}, until ${clean(fields.expiry)}.`,
	);
	if (!(await revealToSigma(cfg, state, item, permission))) return false;
	permission.revealedToSigma = true;
	saveState(path, state);
	return true;
}

/** Asks the person running the CLI. Replaced in tests. */
export const ownerPrompt = {
	interactive: (): boolean =>
		Boolean(process.stdin.isTTY && process.stderr.isTTY),
	confirm: (question: string): boolean =>
		(prompt(question) ?? "").trim().toLowerCase() === "yes",
};

/**
 * Is this certifier the owner who approved the agent? The key comes from the
 * server's authenticated approval status, or from --owner-key, or from the
 * person at the keyboard. With none of those the agent accepts nothing.
 * Once known it is saved before anything else is asked of the network.
 */
async function knownOwner(
	cfg: RuntimeConfig,
	state: AgentState,
	path: string,
	certifier: string,
): Promise<boolean> {
	if (state.ownerKey !== undefined) return state.ownerKey === certifier;
	if (!isCompressedPublicKey(certifier)) return false;
	if (!ownerPrompt.interactive()) {
		agentFail(
			`Sigma did not say who approved this agent, so the owner's key is unknown and nothing was accepted. The approval is done; ask your owner for their wallet identity key and run: sigma agent collect --owner-key <their key>. (A permission was signed by ${certifier}; use that key only if it is your owner's.)`,
		);
	}
	progress(cfg, `A permission was signed by wallet key ${certifier}.`);
	if (
		!ownerPrompt.confirm(
			"Is that your owner's wallet identity key? Type yes to trust it: ",
		)
	) {
		return false;
	}
	state.ownerKey = certifier;
	saveState(path, state);
	return true;
}

/** An owner key given on the command line is kept at once, and may not change. */
function pinOwner(args: ParsedArgs, state: AgentState, path: string): void {
	const given = flag(args, "owner-key");
	if (given === undefined) return;
	if (!isCompressedPublicKey(given)) {
		usage("--owner-key must be a compressed public key in hex");
	}
	if (state.ownerKey !== undefined && state.ownerKey !== given) {
		agentFail("This agent already trusts a different owner key");
	}
	state.ownerKey = given;
	ensureDir(dirname(path));
	saveState(path, state);
}

/** A stored permission is checked again each time it is used. */
async function storedPermissionHolds(
	state: AgentState,
	permission: StoredPermission,
): Promise<boolean> {
	const certificate = permission.certificate;
	return (
		state.ownerKey !== undefined &&
		certificate.type === DELEGATION_TYPE &&
		certificate.subject === identityKey(state).toPublicKey().toString() &&
		certificate.serialNumber === permission.serialNumber &&
		certificate.certifier === state.ownerKey &&
		(await certificateIsSigned(certificate))
	);
}

async function pendingPackages(collecting: Collecting): Promise<Package[]> {
	const { net, state } = collecting;
	const response = await net(
		`${state.base}/api/agents/${encodeURIComponent(String(state.agentId))}/delegations/pending`,
		{ headers: { authorization: `Bearer ${await agentJwt(state)}` } },
	);
	const body = await readJson(response);
	if (!response.ok) refused("Collecting permissions", response, body);
	return Array.isArray(body.delegations) ? (body.delegations as Package[]) : [];
}

/** Poll for the owner's signed permission until one is revealed or time runs out. */
async function collectUntil(
	net: Network,
	cfg: RuntimeConfig,
	state: AgentState,
	path: string,
	deadline: number,
): Promise<boolean> {
	const collecting: Collecting = {
		cfg,
		net,
		ownKey: identityKey(state).toPublicKey().toString(),
		path,
		state,
		trustKey: await sigmaTrustKey(net, state.base),
	};
	for (;;) {
		let revealed = 0;
		for (const item of await pendingPackages(collecting)) {
			revealed += (await acceptPackage(collecting, item)) ? 1 : 0;
		}
		if (revealed > 0) return true;
		if (Date.now() >= deadline) return false;
		progress(cfg, "Waiting for the owner to sign a permission...");
		await Bun.sleep(POLL_MS);
	}
}

function summary(state: AgentState, finished: boolean, extra: Json = {}): Json {
	return {
		agentId: state.agentId,
		identityKey: identityKey(state).toPublicKey().toString(),
		permissions: state.permissions.map((entry) => ({
			serialNumber: entry.serialNumber,
			revealedToSigma: entry.revealedToSigma,
		})),
		finished,
		...extra,
	};
}

function emit(cfg: RuntimeConfig, data: Json): number {
	if (cfg.json) printJson(true, data);
	else printHuman(cfg, JSON.stringify(data, null, 2));
	return 0;
}

async function connect(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	net: Network,
	base: string,
): Promise<number> {
	const name = flag(args, "name")?.trim() || usage("--name is required");
	const terms = termsNote(args);
	const waitSeconds = seconds(args, "wait", DEFAULT_WAIT_SECONDS);
	const renewMargin = seconds(
		args,
		"renew-margin",
		DEFAULT_RENEW_MARGIN_SECONDS,
	);
	const path = statePath(args, cfg, base);
	const state = pathExists(path) ? loadState(path) : await newState(base);
	if (state.base !== base) {
		agentFail(`${path} belongs to ${state.base}; use another --state`);
	}
	ensureDir(dirname(path));
	pinOwner(args, state, path);
	saveState(path, state);
	progress(
		cfg,
		`Agent wallet key: ${identityKey(state).toPublicKey().toString()}`,
	);
	const deadline = Date.now() + waitSeconds * 1000;
	const approval = await requestAccess(net, state, path, name, terms);
	showLink(approval, false);
	await awaitApproval(
		{ cfg, name, net, path, renewMarginMs: renewMargin * 1000, state, terms },
		approval,
		deadline,
	);
	await bindWallet(net, cfg, state);
	progress(
		cfg,
		"Waiting for the owner to sign a permission for this wallet...",
	);
	const finished = await collectUntil(net, cfg, state, path, deadline);
	if (!finished) {
		throw new CliError(
			6,
			"agent",
			`Approved, but no permission arrived: the agent can do nothing yet. The owner can finish from Agents, then run agent collect (state: ${path})`,
		);
	}
	return emit(cfg, summary(state, true, { state: path }));
}

async function status(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	net: Network,
	base: string,
): Promise<number> {
	const path = statePath(args, cfg, base);
	const state = loadState(path);
	if (state.base !== base) agentFail(`${path} belongs to ${state.base}`);
	const answer = await agentStatus(net, state);
	return emit(
		cfg,
		summary(state, state.permissions.length > 0, {
			status: clean(answer.status),
			state: path,
		}),
	);
}

async function collect(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	net: Network,
	base: string,
): Promise<number> {
	const path = statePath(args, cfg, base);
	const state = loadState(path);
	if (state.base !== base) agentFail(`${path} belongs to ${state.base}`);
	pinOwner(args, state, path);
	const waitSeconds = seconds(args, "wait", 0);
	const finished = await collectUntil(
		net,
		cfg,
		state,
		path,
		Date.now() + waitSeconds * 1000,
	);
	return emit(cfg, summary(state, finished, { state: path }));
}

/** Send a permission to another service over BRC-104 with the agent's own key. */
async function present(
	args: ParsedArgs,
	cfg: RuntimeConfig,
	base: string,
): Promise<number> {
	const path = statePath(args, cfg, base);
	const state = loadState(path);
	const service = checkedUrl(
		flag(args, "service") ?? usage("--service is required"),
		"--service address",
		true,
	);
	// Optional pin: when given, the service must prove exactly this key.
	const pinned = flag(args, "service-key");
	if (pinned !== undefined && !isCompressedPublicKey(pinned)) {
		usage("--service-key must be a compressed public key in hex");
	}
	const serial = flag(args, "serial");
	let permission: StoredPermission | undefined;
	for (const entry of state.permissions) {
		if (
			entry.revealedToSigma &&
			(serial === undefined || entry.serialNumber === serial) &&
			(await storedPermissionHolds(state, entry))
		) {
			permission = entry;
		}
	}
	if (!permission) {
		agentFail(
			serial
				? `No permission ${serial} in the agent state`
				: "No permission that Sigma has accepted yet; run agent collect",
		);
	}
	const serviceKey = await serviceIdentityKey(state, service);
	if (pinned !== undefined && serviceKey !== pinned) {
		agentFail(
			`${service.origin} proved key ${serviceKey}, not the --service-key you gave; nothing was sent`,
		);
	}
	const response = await authFetch(state).fetch(service.href, {
		allowPayments: false,
		expectedIdentityKey: serviceKey,
		body: JSON.stringify({
			delegation: {
				...permission.certificate,
				keyring: await keyringFor(state, permission, serviceKey),
			},
		}),
		headers: { "content-type": "application/json" },
		method: "POST",
	});
	return emit(cfg, {
		status: response.status,
		body: clean(await response.text()),
	});
}

export async function agentCommand(
	args: ParsedArgs,
	cfg: RuntimeConfig,
): Promise<number> {
	const command = args.positional[1] ?? "";
	if (!COMMANDS.includes(command)) {
		usage("Expected agent connect, status, collect, or present");
	}
	const base = agentOrigin(cfg.baseUrl);
	const net: Network = (url, init) =>
		fetch(url, {
			...init,
			credentials: "omit",
			redirect: "error",
			signal: AbortSignal.timeout(cfg.timeoutMs),
		});
	if (command === "connect") return connect(args, cfg, net, base);
	if (command === "status") return status(args, cfg, net, base);
	if (command === "collect") return collect(args, cfg, net, base);
	return present(args, cfg, base);
}
