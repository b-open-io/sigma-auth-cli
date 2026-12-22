import { randomUUID } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readFileSync,
	renameSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { ioFail, usage } from "./error.ts";

/**
 * Make the folder if it is missing, private to its owner. A folder that is
 * already there is somebody's own and is left exactly as it is.
 */
export function ensureDir(path: string, mode = 0o700): void {
	if (existsSync(path)) return;
	mkdirSync(path, { recursive: true, mode });
}

export function writeSecretFile(
	path: string,
	contents: string,
	force: boolean,
): void {
	if (existsSync(path) && !force) {
		usage(`refusing to overwrite ${path} (pass --force)`);
	}
	ensureDir(dirname(path));
	// Written whole to a new file, then swapped in, so a failure or a crash
	// never leaves a half-written or replaced-by-nothing secret behind.
	const temporary = `${path}.${randomUUID()}.tmp`;
	try {
		writeFileSync(temporary, contents, {
			encoding: "utf8",
			flag: "wx",
			mode: 0o600,
		});
		renameSync(temporary, path);
	} finally {
		rmSync(temporary, { force: true });
	}
}

export function readText(path: string): string {
	try {
		return readFileSync(path, "utf8");
	} catch {
		ioFail(`cannot read ${path}`);
	}
}

export function fileMode(path: string): number {
	try {
		return statSync(path).mode & 0o777;
	} catch {
		return 0;
	}
}

export function pathExists(path: string): boolean {
	return existsSync(path);
}
