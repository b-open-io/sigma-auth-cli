import { describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHttp, requestJson } from "../src/http.ts";

// The server refuses a cookie-authenticated change with no Origin, so every
// request that carries the session cookie must also say where it came from.
describe("requests that carry the session cookie also send an Origin", () => {
	function client(seen: Headers[]) {
		const dir = mkdtempSync(join(tmpdir(), "sigma-cli-origin-"));
		const jar = join(dir, "cookies.txt");
		writeFileSync(
			jar,
			"auth.example.test\tFALSE\t/\tTRUE\t0\tbetter-auth.session_token\tabc\n",
		);
		return createHttp({
			baseUrl: "https://auth.example.test",
			cookieJar: jar,
			fetchImpl: (async (_url: unknown, init?: RequestInit) => {
				seen.push(new Headers(init?.headers));
				return new Response("{}", { status: 200 });
			}) as unknown as typeof fetch,
			timeoutMs: 1000,
		});
	}

	test("with the cookie: Origin is the server's own origin", async () => {
		const seen: Headers[] = [];
		await requestJson(client(seen), "POST", "/api/oauth-clients", {
			body: { a: 1 },
			withCookies: true,
		});
		expect(seen[0]?.get("cookie")).toContain("session_token=abc");
		expect(seen[0]?.get("origin")).toBe("https://auth.example.test");
	});

	test("without the cookie: no Origin is invented", async () => {
		const seen: Headers[] = [];
		await requestJson(client(seen), "POST", "/api/anything", {
			body: { a: 1 },
		});
		expect(seen[0]?.get("cookie")).toBeNull();
		expect(seen[0]?.get("origin")).toBeNull();
	});
});
