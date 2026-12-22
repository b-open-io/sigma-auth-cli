import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { decryptBackup, encryptBackup } from "bitcoin-backup";
import { createMasterBackup, decryptMaster } from "../src/identity.ts";

/**
 * Backups must open both ways. Files written by earlier packages and by CLI
 * 0.0.6 open here; what this version writes is the same layout, which a
 * 0.0.6 client (bitcoin-backup 0.0.13) opens with plain WebCrypto.
 * The fixtures are shared with the Sigma site (tests/fixtures/backup-compat).
 */
const DIR = join(import.meta.dir, "fixtures/backup-compat");
const PASSWORD = "fixture-password-2026";
const SALT_BYTES = 16;
const IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

const payloads = JSON.parse(
	readFileSync(join(DIR, "payloads.json"), "utf8"),
) as Record<string, Record<string, unknown>>;

function withoutStamp(value: unknown): Record<string, unknown> {
	const { createdAt: _createdAt, ...rest } = value as Record<string, unknown>;
	return rest;
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
	return Uint8Array.from(Buffer.from(value, "base64"));
}

/** What a 0.0.6 client does with a backup, with none of the package's code. */
async function decryptLikeOldClient(
	encrypted: string,
	password: string,
): Promise<unknown> {
	const bytes = fromBase64(encrypted);
	const material = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(password),
		{ name: "PBKDF2" },
		false,
		["deriveKey"],
	);
	const key = await crypto.subtle.deriveKey(
		{
			name: "PBKDF2",
			salt: bytes.slice(0, SALT_BYTES),
			iterations: 600_000,
			hash: "SHA-256",
		},
		material,
		{ name: "AES-GCM", length: 256 },
		false,
		["decrypt"],
	);
	const plain = await crypto.subtle.decrypt(
		{ name: "AES-GCM", iv: bytes.slice(SALT_BYTES, SALT_BYTES + IV_BYTES) },
		key,
		bytes.slice(SALT_BYTES + IV_BYTES),
	);
	return JSON.parse(new TextDecoder().decode(plain));
}

describe("files from earlier packages open", () => {
	for (const version of ["0.0.13", "0.0.14"]) {
		for (const name of Object.keys(payloads)) {
			let encrypted: string;
			try {
				encrypted = readFileSync(
					join(DIR, `v${version}-${name}.bep`),
					"utf8",
				).trim();
			} catch {
				continue;
			}
			test(`${name} written by bitcoin-backup ${version}`, async () => {
				const opened = await decryptBackup(encrypted, PASSWORD);
				expect(withoutStamp(opened)).toEqual(withoutStamp(payloads[name]));
			});
		}
	}

	test("an identity written by CLI 0.0.6 opens and keeps its identity", async () => {
		const encrypted = readFileSync(
			join(DIR, "cli-0.0.6-identity.bep"),
			"utf8",
		).trim();
		const backup = await decryptMaster(
			encrypted,
			"correct-horse-battery-staple-9",
		);
		expect((backup as { label?: string }).label).toBe("old");
	});
});

describe("what this version writes opens in 0.0.6", () => {
	for (const name of Object.keys(payloads)) {
		test(name, async () => {
			const encrypted = await encryptBackup(
				payloads[name] as unknown as Parameters<typeof encryptBackup>[0],
				PASSWORD,
			);
			const bytes = fromBase64(encrypted);
			expect(new TextDecoder().decode(bytes.slice(0, 4))).not.toBe("BEP2");
			expect(
				bytes.length - SALT_BYTES - IV_BYTES - GCM_TAG_BYTES,
			).toBeGreaterThan(0);
			expect(
				withoutStamp(await decryptLikeOldClient(encrypted, PASSWORD)),
			).toEqual(withoutStamp(payloads[name]));
		});
	}

	test("a new identity", async () => {
		const { backup } = createMasterBackup("compat");
		const encrypted = await encryptBackup(backup, PASSWORD);
		expect(await decryptLikeOldClient(encrypted, PASSWORD)).toMatchObject({
			label: "compat",
			rootPk: (backup as { rootPk: string }).rootPk,
		});
	});
});
