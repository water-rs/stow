import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readdir, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";
import { externalBindings, outboundModules } from "./external-data.mjs";

const startedAt = Date.now();
async function step(name, fn) {
	const t0 = Date.now();
	console.info(`[cpu-runtime +${t0 - startedAt}ms] step ${name}: start`);
	try {
		const result = await fn();
		console.info(`[cpu-runtime +${Date.now() - startedAt}ms] step ${name}: done (${Date.now() - t0}ms)`);
		return result;
	} catch (error) {
		const elapsed = Date.now() - t0;
		const message = `[cpu-runtime] step "${name}" failed after ${elapsed}ms: ${error?.message ?? error}`;
		console.error(message);
		throw new Error(message, { cause: error });
	}
}

const require = createRequire(import.meta.url);
const { unstable_getMiniflareWorkerOptions, unstable_readConfig } = require("wrangler");
// Use precisely the Miniflare version Wrangler's locked API targets.
const wranglerRequire = createRequire(require.resolve("wrangler"));
const { Miniflare, compileModuleRules, convertV4MiniflareOptions, testRegExps } = wranglerRequire("miniflare");
const { values } = parseArgs({ options: {
	config: { type: "string" },
	port: { type: "string" },
	"inspector-port": { type: "string" },
	"persist-to": { type: "string" },
	"ready-file": { type: "string" },
	var: { type: "string", multiple: true, default: [] },
} });
for (const name of ["config", "port", "inspector-port", "persist-to", "ready-file"]) {
	if (!values[name]) throw new Error(`missing --${name}`);
}
const config = unstable_readConfig({ config: path.resolve(values.config) });
const { workerOptions, main, externalWorkers, define } = unstable_getMiniflareWorkerOptions(config);
if (!config.name) throw new Error("generated Worker configuration has no name");
if (!main) throw new Error("generated Worker configuration has no main module");
if (Object.keys(define).length) throw new Error("CPU runtime needs a built artifact without compile-time defines");
// Build the deployment module graph before adapting it to v5's manifest.
// Scanning the source directory also registers unrelated tests and dependencies.
const { modulesRules, ...runtimeOptions } = workerOptions;
await mkdir(path.resolve(values["persist-to"]), { recursive: true });
const modulesRoot = await mkdtemp(path.join(path.resolve(values["persist-to"]), "bundle-"));
const wranglerBin = path.resolve(path.dirname(require.resolve("wrangler")), "../bin/wrangler.js");
try {
	await step("wrangler-dry-run", async () => {
		const build = spawn(process.execPath, [wranglerBin, "deploy", "--dry-run",
			"--config", path.resolve(values.config), "--outdir", modulesRoot],
			{ stdio: "inherit", detached: true, env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });
		const buildDeadline = setTimeout(() => process.kill(-build.pid, "SIGKILL"), 30_000);
		try {
			await new Promise((resolve, reject) => {
				build.once("error", reject);
				build.once("exit", (code, signal) => code === 0 ? resolve()
					: reject(new Error(`Wrangler dry run failed: code ${code}, signal ${signal}`)));
			});
		} finally {
			clearTimeout(buildDeadline);
		}
	});
} catch (error) {
	await rm(modulesRoot, { recursive: true, force: true });
	throw error;
}
const builtMain = path.join(modulesRoot, config.no_bundle ? path.basename(main) : `${path.parse(main).name}.js`);
const modules = await step("discover-modules", async () => {
	const rules = compileModuleRules([
		...modulesRules,
		{ type: "ESModule", include: ["**/*.js", "**/*.mjs"] },
		{ type: "CommonJS", include: ["**/*.cjs"] },
	]);
	const discovered = [{ type: "ESModule", path: builtMain }];
	for (const file of (await readdir(modulesRoot, { recursive: true, withFileTypes: true }))
		.filter((entry) => entry.isFile())
		.map((entry) => path.join(entry.parentPath, entry.name)).sort()) {
		if (file === builtMain) continue;
		const relative = path.relative(modulesRoot, file).split(path.sep).join("/");
		const rule = rules.find(({ include }) => testRegExps(include, relative));
		if (rule) discovered.push({ type: rule.type, path: file });
	}
	return discovered;
});
const bindings = { ...workerOptions.bindings };
for (const entry of values.var) {
	const colon = entry.indexOf(":");
	if (colon < 1) throw new Error(`malformed --var ${entry}`);
	bindings[entry.slice(0, colon)] = entry.slice(colon + 1);
}
const origins = ["STOW_LOCAL_CI_URL", "GHCR_BASE_URL", "STOW_GITHUB_API_URL", "STOW_STATS_SQL_URL"]
	.map((name) => {
		const url = new URL(bindings[name]);
		if (url.hostname !== "127.0.0.1") throw new Error(`${name} is not a mock loopback URL`);
		return url.origin;
	});
const external = await step("external-bindings", () => externalBindings());
// The stable rustc the egress's pinned channel manifest names: the one the
// Worker resolves a human request under, so a drive of that lifecycle
// names the same toolchain.
const stableRustc = Bun.TOML.parse(external.STABLE_MANIFEST).pkg.rustc.version.split(" ")[0];
const miniflare = new Miniflare(convertV4MiniflareOptions({
	host: "127.0.0.1",
	port: Number(values.port),
	inspectorPort: Number(values["inspector-port"]),
	unsafeTriggerHandlers: true,
	resourcePersistencePath: path.resolve(values["persist-to"]),
	workers: [
		{ ...runtimeOptions, name: config.name, modules, modulesRoot, bindings,
			outboundService: "cpu-egress", unsafeInspectorProxy: false },
		...externalWorkers,
		{
			name: "cpu-egress",
			modules: outboundModules("cpu-egress.mjs"),
			modulesRoot: import.meta.dirname,
			compatibilityDate: workerOptions.compatibilityDate,
			unsafeInspectorProxy: false,
			bindings: { ...external, LOOPBACK_ORIGINS: JSON.stringify([...new Set(origins)]) },
		},
	],
}));
try {
	const stopped = new Promise((resolve) => {
		process.once("SIGTERM", resolve);
		process.once("SIGINT", resolve);
	});
	const url = await step("miniflare-ready", async () => String(await miniflare.ready));
	const targets = await step("inspector-listing", async () => {
		const listing = await miniflare.getInspectorURL();
		listing.protocol = "http:";
		listing.pathname = "/json";
		let lastError;
		for (let attempt = 1; attempt <= 3; attempt++) {
			try {
				const response = await fetch(listing, { signal: AbortSignal.timeout(10_000) });
				if (!response.ok) throw new Error(`Inspector listing: HTTP ${response.status}`);
				const matched = (await response.json()).filter((target) => target.id === `core:user:${config.name}`);
				if (matched.length !== 1) throw new Error(`Inspector has ${matched.length} targets for ${config.name}`);
				return matched;
			} catch (error) {
				lastError = error;
				if (attempt < 3) await delay(250 * attempt);
			}
		}
		throw lastError;
	});
	const ready = { main: builtMain, modulesRoot, modules, url, inspector: targets[0].webSocketDebuggerUrl,
		stable_rustc: stableRustc };
	await step("write-ready-file", async () => {
		const temporary = values["ready-file"] + ".pending";
		await writeFile(temporary, JSON.stringify(ready));
		await rename(temporary, values["ready-file"]);
	});
	console.info("CPU runtime ready", JSON.stringify(ready));
	await stopped;
} finally {
	await miniflare.dispose();
	await rm(modulesRoot, { recursive: true, force: true });
}
