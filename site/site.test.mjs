import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const source = readFileSync(new URL("templates/site.js", import.meta.url), "utf8");
const section = (start, end) => {
  const at = source.indexOf(start);
  const until = source.indexOf(end, at);
  assert.ok(at >= 0 && until > at);
  return source.slice(at, until);
};

test("default features and the request name the same stable release", async () => {
  const versions = ["2.0.0-rc.1+build", "1.2.3+spec-1.1.0", "0.9.8"];
  let submitted;
  let loaded;
  const context = {
    versionTicket: 0, featureTicket: 0, featureState: "ready",
    crateNameInput: { value: "toml", setAttribute() {} },
    versionSelect: { value: "", replaceChildren() {} },
    featureList: { querySelectorAll: () => [] },
    submitButton: {}, crateNote: {}, Option: class {},
    resetVersions() {}, resetFeatures() {}, setNote() {}, setStatus() {}, showOutcome() {},
    getJson: async () => ({ versions }),
    loadFeatures: (_, version) => { loaded = version; },
    fetch: async (_, request) => {
      submitted = JSON.parse(request.body);
      return { ok: true, json: async () => ({}) };
    },
  };
  const api = runInNewContext([
    "let resolvedCrate, latestStableVersion;",
    section("const loadVersions =", "/* ---- features"),
    section("const selectedVersion =", "/* ---- submission"),
    section("const submitRequest =", "/* ---- wiring"),
    "({ loadVersions, submitRequest })",
  ].join("\n"), context);
  await api.loadVersions("toml");
  assert.equal(loaded, "1.2.3+spec-1.1.0");
  versions.unshift("1.3.0");
  await api.submitRequest("token");
  assert.equal(submitted.version, loaded);
});

test("lookup coalesces requests, expires by HTTP age and retries errors", async () => {
  let now = 0;
  let calls = 0;
  const context = {
    Date: { now: () => now }, targetSelect: { value: "aarch64-apple-darwin" },
    sliceLabel: {}, LOOKUP_BASE_URL: "", LOOKUP_FORMAT_VERSION: 1,
    fetch: async () => {
      calls += 1;
      if (calls === 2) throw new Error("offline");
      return {
        ok: true,
        headers: new Headers({ "Cache-Control": "public, max-age=300", Age: "10" }),
        json: async () => ({
          header: { format_version: 1, crate_count: 1, row_count: 1, rustc_version: "1.100.0" },
          crates: { serde: calls },
        }),
      };
    },
  };
  const get = runInNewContext([
    "let sliceRequest = null;",
    section("const fetchSlice =", "const formatSize ="),
    "ensureSlice",
  ].join("\n"), context);
  const first = get();
  assert.equal(get(), first);
  await first;
  now = 289999;
  assert.equal(get(), first);
  now += 1;
  await assert.rejects(get(), /offline/);
  assert.equal((await get()).serde, 3);
  context.targetSelect.value = "x86_64-unknown-linux-gnu";
  assert.equal((await get()).serde, 4);
});
