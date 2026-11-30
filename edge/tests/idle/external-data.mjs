import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout } from "node:timers/promises";

export function outboundModules(entry) {
	return [entry, "external-responses.mjs"].map((file) => ({
		type: "ESModule",
		path: path.resolve(import.meta.dirname, file),
	}));
}

// Full upstream inputs, fetched before the profiled Worker starts.
const sources = {
	SERDE_INDEX: {
		url: "https://raw.githubusercontent.com/rust-lang/crates.io-index/e01f438da0564e13f027e5d06b5e2688e05e13cf/se/rd/serde",
		sha256: "9eb6e78eab279f168b5787e4eb801765e1d5a2b40c50789e12166a616d73bbc5",
	},
	STABLE_MANIFEST: {
		url: "https://static.rust-lang.org/dist/2026-10-15/channel-rust-stable.toml",
		sha256: "fb152be80975c194aa5fc684b2aec3a6e14e2b855efe2faa4e5f8ae6e590f463",
	},
};

const CACHE_DIR = path.join(os.tmpdir(), "stow-edge-external-cache");
const FETCH_ATTEMPTS = 3;
const FETCH_TIMEOUT_MS = 15_000;

function sha256Hex(bytes) {
	return createHash("sha256").update(bytes).digest("hex");
}

async function readCached(sha256) {
	const target = path.join(CACHE_DIR, sha256);
	try {
		const bytes = new Uint8Array(await readFile(target));
		if (sha256Hex(bytes) === sha256) return bytes;
	} catch (error) {
		if (error?.code !== "ENOENT") throw error;
	}
	return null;
}

async function writeCached(sha256, bytes) {
	await mkdir(CACHE_DIR, { recursive: true });
	const target = path.join(CACHE_DIR, sha256);
	const tmp = path.join(CACHE_DIR, `${sha256}.${process.pid}.${randomUUID()}.tmp`);
	await writeFile(tmp, bytes);
	try {
		await rename(tmp, target);
	} catch (error) {
		await rm(tmp, { force: true }).catch(() => {});
		throw error;
	}
}

async function fetchVerified(name, source) {
	const cached = await readCached(source.sha256);
	if (cached) return cached;
	let lastError;
	for (let attempt = 1; attempt <= FETCH_ATTEMPTS; attempt++) {
		try {
			const response = await fetch(source.url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
			if (!response.ok) throw new Error(`HTTP ${response.status}`);
			const bytes = new Uint8Array(await response.arrayBuffer());
			const digest = sha256Hex(bytes);
			if (digest !== source.sha256) throw new Error(`SHA-256 mismatch: ${digest}`);
			await writeCached(source.sha256, bytes);
			return bytes;
		} catch (error) {
			lastError = new Error(
				`fetch ${name} (${source.url}) failed on attempt ${attempt}/${FETCH_ATTEMPTS}: ${error?.message ?? error}`,
				{ cause: error },
			);
			if (attempt < FETCH_ATTEMPTS) await setTimeout(500 * attempt);
		}
	}
	throw lastError;
}

export async function externalBindings() {
	return Object.fromEntries(await Promise.all(Object.entries(sources).map(async ([name, source]) => {
		const bytes = await fetchVerified(name, source);
		return [name, new TextDecoder("utf-8", { fatal: true }).decode(bytes)];
	})));
}
