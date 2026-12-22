import { expect, spyOn, test } from "bun:test";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { agentCommand } from "../src/agent.ts";
import { parseArgs } from "../src/args.ts";
import { loadConfig } from "../src/config.ts";
import { CliError } from "../src/error.ts";
import { ensureDir, writeSecretFile } from "../src/fsutil.ts";
import { decryptMaster, encryptMaster } from "../src/identity.ts";
import { printHuman, printJson, reportError } from "../src/output.ts";

const mode = (path: string) => statSync(path).mode & 0o777;

test("ensureDir makes missing folders private and leaves an existing folder alone", () => {
	const root = mkdtempSync(join(tmpdir(), "sigma-fs-"));
	const own = join(root, "mine");
	mkdirSync(own, { mode: 0o755 });
	chmodSync(own, 0o755);
	ensureDir(own);
	expect(mode(own)).toBe(0o755);
	const made = join(own, "new", "deeper");
	ensureDir(made);
	expect(mode(made)).toBe(0o700);
	// A folder we do not own, like /tmp, is never touched, so this does not fail.
	ensureDir(tmpdir());
});

test("--force writes a new file and swaps it in; the old backup survives a failed write", () => {
	const root = mkdtempSync(join(tmpdir(), "sigma-fs-"));
	const target = join(root, "id.bep");
	writeSecretFile(target, "first", false);
	expect(() => writeSecretFile(target, "second", false)).toThrow("--force");
	writeSecretFile(target, "second", true);
	expect(readFileSync(target, "utf8")).toBe("second");
	expect(mode(target)).toBe(0o600);
	expect(readdirSync(root)).toEqual(["id.bep"]);
	// A folder where the file should go makes the swap fail; nothing is lost
	// and no temporary file is left behind.
	const blocked = join(root, "blocked.bep");
	mkdirSync(blocked);
	writeFileSync(join(blocked, "keep"), "x");
	expect(() => writeSecretFile(blocked, "third", true)).toThrow();
	expect(readdirSync(root).sort()).toEqual(["blocked.bep", "id.bep"]);
});

test("a wrong password and a damaged file each get a plain sentence", async () => {
	const encrypted = await encryptMaster(
		{
			createdAt: "2026-01-01T00:00:00.000Z",
			ids: "x",
			rootPk: "L4yP5dC2vRj6nGgk9nfxv9VjVoV1EvB1uGQp8uGpgorT5p7YZ863",
		} as never,
		"right-password-1",
	);
	await expect(decryptMaster(encrypted, "wrong-password-1")).rejects.toThrow(
		"That password does not open this backup.",
	);
	await expect(
		decryptMaster("not a backup!!", "right-password-1"),
	).rejects.toThrow("not a Sigma backup, or it is damaged");
});

test("server text is cleaned where it is printed", () => {
	const err = spyOn(process.stderr, "write").mockImplementation(() => true);
	const out = spyOn(process.stdout, "write").mockImplementation(() => true);
	try {
		reportError(
			{ json: false, quiet: false },
			new CliError(1, "x", "bad\u001b]0;pwned\u0007 news"),
		);
		printHuman({ json: false, quiet: false }, "line one\n\tline\u001b[2J two");
		expect(String(err.mock.calls[0]?.[0])).toBe("bad?]0;pwned? news\n");
		expect(String(out.mock.calls[0]?.[0])).toBe("line one\n\tline?[2J two\n");
	} finally {
		err.mockRestore();
		out.mockRestore();
	}
});

test("a Sigma server that cannot take self-connecting agents says so plainly", async () => {
	const server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch: () =>
			Response.json(
				{
					message:
						"Dynamic host registration is disabled. Enable it by passing `allowDynamicHostRegistration: true` to `agentAuth({...})`",
				},
				{ status: 403 },
			),
	});
	try {
		const home = mkdtempSync(join(tmpdir(), "sigma-agent-"));
		const args = parseArgs([
			"agent",
			"connect",
			"--name",
			"bot",
			"--base-url",
			`http://127.0.0.1:${server.port}`,
			"--home",
			home,
		]);
		await expect(agentCommand(args, loadConfig(args))).rejects.toThrow(
			"This Sigma server does not support agents connecting themselves yet.",
		);
	} finally {
		server.stop(true);
	}
});

test("JSON output is cleaned too", () => {
	const out = spyOn(process.stdout, "write").mockImplementation(() => true);
	try {
		printJson(true, { text: "a\u001b[2Jb\nc" });
		expect(String(out.mock.calls[0]?.[0])).toBe(
			'{"ok":true,"data":{"text":"a?[2Jb\\nc"}}\n',
		);
	} finally {
		out.mockRestore();
	}
});

test("diagnose bap reports a rate limit as one, not as a missing profile", async () => {
	const { diagnoseBap } = await import("../src/diagnose.ts");
	const original = globalThis.fetch;
	globalThis.fetch = (async () =>
		new Response("slow down", {
			status: 429,
			headers: { "retry-after": "5" },
		})) as unknown as typeof fetch;
	try {
		const args = parseArgs(["diagnose", "bap", "--bap-id", "x", "--json"]);
		let code = 0;
		try {
			await diagnoseBap(args, loadConfig(args));
		} catch (error) {
			code = error instanceof CliError ? error.exitCode : -1;
		}
		expect(code).toBe(5);
	} finally {
		globalThis.fetch = original;
	}
});
