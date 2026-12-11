# Public request API

`POST /api/v1/requests` is the submission path behind the request form on
`stow.waterui.dev`: a human asks for one crate (and its dependency
closure) to be prebuilt into the public cache for every CI target the
build fleet covers. Admission is a Cloudflare Turnstile token — the
miss path's proof-of-work admission on `/api/v1/enqueue` is unchanged
and unrelated. Accepted work enters the scheduler's human lane ahead of
queued misses; see
[`ARCHITECTURE.md`](ARCHITECTURE.md#human-request-lane) for the lane
semantics.

All wire types live in `stow_types::api`; names below are the Rust
fields serialized by serde.

## `POST /api/v1/requests`

Body: `CrateRequest`.

| Field | Type | Notes |
|---|---|---|
| `crate_name` | `CrateName` | Name as published on crates.io |
| `version` | `CrateVersion?` | Exact version; when absent the edge resolves the newest non-prerelease, non-yanked release |
| `features_json` | `FeaturesJson` | Canonical sorted feature list; `[]` means `--no-default-features` with nothing added — the `default` feature must be listed explicitly to keep the crate's default set |
| `turnstile_token` | `string` | Token minted by the invisible Turnstile widget on the request page; its siteverify `hostname` must equal the deployment's `TURNSTILE_HOSTNAME` |

```json
{
  "crate_name": "serde_json",
  "version": null,
  "features_json": "[\"preserve_order\"]",
  "turnstile_token": "0.aBCDef…"
}
```

Response `200`: `CrateRequestStatus` — the request record as it stands
at the moment of admission. The edge resolves nothing itself: a request
the scheduler accepts is dispatched to `resolve-request.yml` on GitHub
Actions, which resolves the closure and submits the tasks; `status`
walks `accepted` → `resolving` → `enqueued` (or `failed`) over the
record's lifetime.

| Field | Type | Notes |
|---|---|---|
| `request_id` | `string` | Stable id `req-<crate>-<version>-<features-hash>-<rustc>`; resubmitting an identical request re-answers the live record |
| `crate_name`, `version`, `features_json`, `rustc_version` | identity newtypes | The request's identity — version and rustc resolved to concrete values at admission |
| `status` | `CrateRequestPhase` | `accepted` \| `resolving` \| `enqueued` \| `failed` |
| `targets` | `CrateRequestTarget[]` | Per-target outcome, `CI_TARGET_TRIPLES` order (`aarch64-apple-darwin`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-linux-android`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `wasm32-unknown-unknown`); empty until `status` reaches `enqueued` |
| `error` | `string?` | Why the record failed; `null` otherwise |
| `github_run_id`, `github_run_url` | `string?` | The Actions resolve run once it starts (`resolving` onward); `null` before |

```json
{
  "request_id": "req-serde_json-1.0.149-4f0a1b2c-1_98_1",
  "crate_name": "serde_json",
  "version": "1.0.149",
  "features_json": "[\"preserve_order\"]",
  "rustc_version": "1.98.1",
  "status": "accepted",
  "targets": []
}
```

`CrateRequestTarget` (populated at `enqueued`; states then keep moving
on each read until the target is `cached` or `failed`):

| Field | Type | Notes |
|---|---|---|
| `target` | `TargetTriple` | The CI target |
| `state` | `CrateRequestState` | `cached` \| `queued` \| `already_queued` \| `building` \| `closure_queued` \| `failed` |
| `task_id` | `string?` | Scheduler task id for the root crate on this target; absent when `state` is `cached` or `closure_queued` |
| `human_lane_position` | `u32?` | 1-based position among pending human-lane tasks; `null` unless still pending there |

`closure_queued` means the requested crate publishes no library target
(a bin-only package): the cache has no identity to publish it under, so
the crate itself is never a task and what enqueued was its dependency
closure — exactly what `cargo install <crate>` would otherwise compile.

A record ends `failed` when the resolve job cannot complete it — the
closure exceeding `STOW_HUMAN_MAX_CLOSURE` crates (150 in the production
manifest) is one such failure; `error` names the reason.

Errors:

- `400` — a malformed feature name.
- `403` — Turnstile rejected the token. The body is
  `{"error":"turnstile rejected","error-codes":[...]}`: siteverify's own
  `error-codes` when the challenge failed, `["siteverify-unavailable"]`
  when siteverify itself could not be reached or read, and
  `["hostname-mismatch"]` when the token's siteverify `hostname` does not
  equal the deployment's `TURNSTILE_HOSTNAME` — tokens are pinned to the
  site that minted them.
- `404` — the crate (or the requested exact version) is not published on
  crates.io.
- `429` — the human lane has spent its `STOW_HUMAN_DAILY_TASK_BUDGET` for
  today (2000 tasks in production); `Retry-After` counts the seconds to
  00:00 UTC, when the counter resets.

## `GET /api/v1/requests/{request_id}`

`{request_id}` is the `request_id` returned above. Response `200`: the
same `CrateRequestStatus` shape, live — `status` advances as the resolve
run reports in (`accepted` → `resolving`) and as its outcome lands
(`enqueued` with `targets` populated, or `failed` with `error`). An
`enqueued` record's targets are re-read against the queue on every
request, so `state`/`human_lane_position` stay truthful until every
target is `cached` or `failed`.

```json
{
  "request_id": "req-serde_json-1.0.149-4f0a1b2c-1_98_1",
  "crate_name": "serde_json",
  "version": "1.0.149",
  "features_json": "[\"preserve_order\"]",
  "rustc_version": "1.98.1",
  "status": "enqueued",
  "targets": [
    { "target": "aarch64-apple-darwin", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-aarch64_apple_darwin-1.98.1-d1c4f9…", "human_lane_position": 1 },
    { "target": "aarch64-apple-ios", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-aarch64_apple_ios-1.98.1-d3a8e2b…", "human_lane_position": 2 },
    { "target": "aarch64-apple-ios-sim", "state": "building", "task_id": "serde_json-1.0.149-4f0a…-aarch64_apple_ios_sim-1.98.1-d5f2c71…", "human_lane_position": null },
    { "target": "aarch64-linux-android", "state": "already_queued", "task_id": "serde_json-1.0.149-4f0a…-aarch64_linux_android-1.98.1-d77b0e4…", "human_lane_position": 3 },
    { "target": "x86_64-unknown-linux-gnu", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-x86_64_unknown_linux_gnu-1.98.1-da9d3f6…", "human_lane_position": 4 },
    { "target": "aarch64-unknown-linux-gnu", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-aarch64_unknown_linux_gnu-1.98.1-d4e6b21…", "human_lane_position": 5 },
    { "target": "x86_64-pc-windows-msvc", "state": "cached", "task_id": null, "human_lane_position": null },
    { "target": "aarch64-pc-windows-msvc", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-aarch64_pc_windows_msvc-1.98.1-d8f0a53…", "human_lane_position": 6 },
    { "target": "wasm32-unknown-unknown", "state": "queued", "task_id": "serde_json-1.0.149-4f0a…-wasm32_unknown_unknown-1.98.1-d2b9c6d…", "human_lane_position": 7 }
  ],
  "github_run_id": "123456789",
  "github_run_url": "https://github.com/water-rs/stow/actions/runs/123456789"
}
```

`404` when the id is not a live request record.

## Crate catalog

Three read-only lookups back the request form's crate field, version
picker, and feature checkboxes. They are a thin, cached proxy over
crates.io: the browser never talks to crates.io directly, so its CORS
and user-agent rules do not apply to every visitor, and the version and
feature answers come out of the same TTL-bounded Workers Cache entries the
dependency resolver fills — a catalog lookup and a later graph expansion
of the same version share one round trip.

Every response carries `Cache-Control: public, max-age=…` (300 s for
search, 600 s for versions and features).

### `GET /api/v1/crates/search`

| Query | Type | Notes |
|---|---|---|
| `q` | `string` | Search text; at least 2 characters after trimming |
| `limit` | `u32?` | Default 10, clamped into `1..=25` |

Response `200`: `CrateSearchResponse`, most relevant first.

```json
{
  "crates": [
    {
      "crate_name": "serde",
      "description": "A generic serialization/deserialization framework",
      "max_version": "1.0.229",
      "downloads": 1410307353
    }
  ]
}
```

`max_version` is the newest non-prerelease release, falling back to the
newest prerelease for a crate that has never published a stable one.

`400` when `q` is shorter than two characters.

### `GET /api/v1/crates/{crate_name}/versions`

Response `200`: `CrateVersionsResponse` — every published, non-yanked
version, newest first.

```json
{ "versions": ["1.0.229", "1.0.228", "1.0.227"] }
```

`400` when `{crate_name}` is not a legal crate name; `404` when
crates.io does not publish it.

### `GET /api/v1/crates/{crate_name}/versions/{version}/features`

Response `200`: `CrateFeaturesResponse` — every feature a request may
select on that version, `default` first and the rest alphabetical.

```json
{
  "features": [
    { "name": "default", "implies": ["std"], "default": true },
    { "name": "derive", "implies": ["serde_derive"], "default": false },
    { "name": "std", "implies": [], "default": true }
  ]
}
```

The list is the crate's declared `[features]` keys plus the implicit
feature cargo grants each optional dependency — minus the optional
dependencies a declared feature reaches through `dep:<name>`, which
hides the implicit one. `implies` is empty for such an implicit feature.
`default` marks the features the `default` set enables, directly or
transitively, and is what lets a client show them as already on.

A `features_json` that omits `default` is what makes the build
`--no-default-features`; the features it implies need not be listed —
cargo derives the enabled closure when it builds.

`400` when `{crate_name}` is not a legal crate name or `{version}` is
not semver; `404` when crates.io does not publish the crate.

## Site lookup index (R2)

The landing page's "is this crate cached?" lookup does not go through the
Worker. `index-publish.yml` projects each stable rustc's published
`ArtifactIndex` down to a deduplicated `LookupIndex` JSON document
(`(crate_name, version, features) -> bundle_size`) and uploads it to the
`stow-lookup` R2 bucket at `/v1/lookup/{target}.json`, served directly
from `https://stow-index.waterui.dev/v1/lookup/{target}.json` behind
Cloudflare CDN (`Cache-Control: public, max-age=300`, Cache Rule
ignoring query strings, and a zone WAF allowlist restricting paths to
`CI_TARGET_TRIPLES`).

```json
{
  "header": {
    "format_version": 1,
    "target": "x86_64-unknown-linux-gnu",
    "rustc_version": "1.100.0",
    "generated_at": "2026-11-24T00:00:00Z",
    "generation": 324,
    "crate_count": 5252,
    "row_count": 181094
  },
  "crates": {
    "serde": {
      "1.0.219": {
        "default, std": 143872
      }
    }
  }
}
```

## `GET /requests/{request_id}`

The same state as `GET /api/v1/requests/{request_id}`, rendered for a
person: the request form's result table links here. The page is a
Cloudflare Pages shell (`_redirects` rewrites `/requests/*` to
`request.html`) whose script reads the JSON route and polls it every 20
seconds while the record is unsettled; a `404` renders a page saying the
scheduler does not know the id.

## `GET /api/v1/stats`

Response `200`: `UsageStats` — the anonymous usage aggregates the
`/stats` page renders. `builds_24h`, `hits_24h`, `misses_24h`, and
`cpu_hours_saved_30d` come from daily CLI build reports; `daily_active_installs_7d`
is `null` below the minimum publication threshold of distinct daily-salted
install hashes per day.

| Field | Type | Notes |
|---|---|---|
| `daily_active_installs_7d` | `u64?` | Average distinct installs served a hit per day over 7 days (sampled lower bound) |
| `builds_24h` | `u64` | Builds reported by CLIs in the last 24 hours |
| `hits_24h` | `u64` | Artifacts served from cache in the last 24 hours |
| `misses_24h` | `u64` | Artifacts compiled locally in the last 24 hours |
| `hit_rate_24h` | `f64` | `hits_24h / (hits_24h + misses_24h)`; `0.0` when nothing was served |
| `cpu_hours_saved_30d` | `f64` | Recorded compile time of served artifacts over 30 days, in hours |
| `top_digests_30d` | `UsageStatEntry[]` | Most-served bundle digests over 30 days (edge-observed) |
| `rustc_versions_30d` | `UsageStatEntry[]` | Edge-observed hits per rustc version over 30 days |
| `cli_versions_30d` | `UsageStatEntry[]` | Reported activity per `stow-cli` version over 30 days |
| `operating_systems_30d` | `UsageStatEntry[]` | Reported activity per operating system over 30 days |
| `countries_30d` | `UsageStatEntry[]` | Reported activity per Cloudflare country code over 30 days |
| `environments_30d` | `UsageStatEntry[]` | Reported activity split between CI and local builds over 30 days |

```json
{
  "daily_active_installs_7d": 1320,
  "builds_24h": 4200,
  "hits_24h": 48110,
  "misses_24h": 5210,
  "hit_rate_24h": 0.902,
  "cpu_hours_saved_30d": 118.4,
  "top_digests_30d": [{ "name": "sha256:...", "hits": 12940 }],
  "rustc_versions_30d": [{ "name": "1.100.0", "hits": 30210 }],
  "cli_versions_30d": [{ "name": "0.21.17", "hits": 45100 }],
  "operating_systems_30d": [{ "name": "linux", "hits": 31000 }],
  "countries_30d": [{ "name": "US", "hits": 19500 }],
  "environments_30d": [{ "name": "ci", "hits": 29000 }]
}
```


## `GET /stats`

The `GET /api/v1/stats` numbers rendered for a person, linked from the
landing page's nav — a Cloudflare Pages page whose script fetches the
JSON route. The JSON is anonymous and Workers-Cached for one hour. The
collected fields, sampling, retention, and opt-out are documented in
[`PRIVACY.md`](../PRIVACY.md).