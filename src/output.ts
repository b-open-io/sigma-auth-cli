import { CliError } from "./error.ts";

function isControl(code: number, keepLines: boolean): boolean {
	if (keepLines && (code === 0x09 || code === 0x0a)) return false;
	return (
		code <= 0x1f ||
		(code >= 0x7f && code <= 0x9f) ||
		code === 0x2028 ||
		code === 0x2029
	);
}

function strip(value: unknown, keepLines: boolean): string {
	let out = "";
	for (const char of String(value)) {
		out += isControl(char.codePointAt(0) ?? 0, keepLines) ? "?" : char;
	}
	return out;
}

/** Anything a server sent, made safe to print on one line. */
export function clean(value: unknown): string {
	return strip(value, false);
}

/** The same for text that has lines of its own. */
export function cleanText(value: unknown): string {
	return strip(value, true);
}

export type OutputMode = {
	json: boolean;
	quiet: boolean;
};

/** Strings from a server are cleaned in JSON too; line breaks and tabs are already escaped. */
function jsonLine(value: unknown): string {
	return `${JSON.stringify(value, (_key, item) => (typeof item === "string" ? cleanText(item) : item))}\n`;
}

export function printJson(ok: boolean, data: unknown, error?: unknown): void {
	if (ok) {
		process.stdout.write(jsonLine({ ok: true, data }));
		return;
	}
	const body: Record<string, unknown> = { ok: false };
	if (error !== undefined) {
		body.error = error;
	}
	if (data !== undefined) {
		body.data = data;
	}
	process.stdout.write(jsonLine(body));
}

export function printHuman(mode: OutputMode, text: string): void {
	if (mode.quiet || mode.json) {
		return;
	}
	process.stdout.write(`${cleanText(text)}\n`);
}

export function printWarn(mode: OutputMode, text: string): void {
	if (mode.json) {
		return;
	}
	process.stderr.write(`${cleanText(text)}\n`);
}

export function reportError(mode: OutputMode, err: unknown): number {
	if (err instanceof CliError) {
		if (mode.json) {
			printJson(false, undefined, {
				code: err.code,
				message: clean(err.message),
				status: err.status,
			});
		} else if (!mode.quiet) {
			process.stderr.write(`${clean(err.message)}\n`);
		}
		return err.exitCode;
	}
	const message = clean(err instanceof Error ? err.message : String(err));
	if (mode.json) {
		printJson(false, undefined, { code: "io", message });
	} else {
		process.stderr.write(`${message}\n`);
	}
	return 1;
}
