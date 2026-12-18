## OFFA 0.7.1

This release consists of the `go-oidfed/lib` upgrade to 0.16.0 (covering
0.15.0 and 0.16.0) and dependency refreshes; OFFA's own code is unchanged
apart from a documentation update to the supported signing algorithms.

### Important

- **Composite signatures are not verifiable across versions.** `go-oidfed/lib`
  0.16.0 follows `draft-ietf-jose-pq-composite-sigs-07` and RFC 10073:
  composite signatures produced by earlier releases no longer verify, and
  signatures from this release do not verify under earlier versions of the
  library. Re-sign issued artifacts after upgrading, or bridge the transition
  with `compsig.SetLegacyBase64URLVerification(true)` on verifiers that must
  keep accepting old signatures while they are in circulation.
- **The composite algorithms `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are no
  longer supported** (dropped upstream with the draft-07 update). A
  configuration listing them now fails at startup with
  `signing.*: unsupported signing algorithm …`. `ML-DSA-65-ES384` is new.

### Enhancements

- **Hardened federation HTTP client** (go-oidfed/lib 0.15.0). Response bodies
  are capped at 4 MiB, GET redirects stay on the original host and port and
  never downgrade https to http, POST requests are neither redirected nor
  retried, and an outbound dial-control hook is available
  (`oidfed.SetResponseBodyLimit` / `SetDialControl` / `SetMaxRedirects`).
- **RFC 10070 conformance for client-authentication JWTs.** Assertions carry
  the protected header `typ: client-authentication+jwt`, and the OIDC
  token-endpoint client assertion uses the authorization server's issuer
  identifier as `aud`. Federation-endpoint assertions (resolve, fetch, list,
  trust mark) use the called entity's identifier as `aud` — for
  auto-discovered per-trust-anchor resolve endpoints. Explicitly configured
  `federation.external_resolver` endpoints keep the endpoint URL as `aud`.
- **More robust OP discovery** (go-oidfed/lib 0.15.0). The
  `SimpleEntityCollector` used for local OP discovery shares one worker pool
  across the whole federation tree instead of spawning up to 128 workers per
  level. Errors from `federation_list_endpoint`s are reported instead of
  being read as an empty list. Cached trust chains are keyed on the trust
  anchors' key thumbprints, so a rotated or re-pinned trust anchor no longer
  serves previously verified chains; a failed initial trust-anchor JWKS poll
  is retried in the background instead of aborting the refresher; and the
  resolver's background cache-grace refresh is deduplicated per statement and
  keyed on the elapsed (not remaining) lifetime fraction.
- **Composite private keys are exported in the draft-07 private-key format.**
  Existing PEM files keep loading; the legacy raw-scalar encoding is still
  parsed on import.
- **Documentation.** The supported-algorithm lists in
  `docs/config/signing.md` now include `ML-DSA-65-ES384` and no longer list
  the dropped composites.

### Dependencies / Build

- `go-oidfed/lib` 0.14.0 → **0.16.0**.
- `lestrrat-go/jwx/v4` 4.6.0 → 4.7.2, `jwx-go/compsig/v4` 4.0.6 → 4.1.0
  (indirect), `lestrrat-go/dsig` 1.4.0 → 1.5.0 (indirect),
  `coreos/go-oidc/v3` 3.21.0 → 3.22.0, `go-jose/go-jose/v4` 4.1.7 → 4.1.8
  (indirect), `redis/go-redis/v9` 9.23.0 → 9.24.1,
  `lithammer/fuzzysearch` 1.1.8 → 1.1.9 (indirect).
- `gofiber/fiber/v3` 3.6.1 → 3.8.0, `gofiber/template/mustache/v3` 3.1.4 →
  3.1.8, `valyala/fasthttp` 1.77.0 → 1.83.0, `golang.org/x/oauth2` 0.37.0 →
  0.38.0.
- Indirect: `gofiber/schema` 1.9.2 → 1.11.2, `gofiber/template/v2` 2.1.5 →
  2.1.8, `gofiber/utils/v2` 2.6.3 → 2.6.6, `klauspost/compress` 1.20.3 →
  1.20.5, `molecule-man/go-brrr` 1.3.1 → 1.3.2-0.20261101111244-7f3bd1ff320b,
  `golang.org/x/crypto` 0.58.0 → 0.61.0, `golang.org/x/net` 0.62.0 → 0.65.0,
  `golang.org/x/sys` 0.49.0 → 0.51.0, `golang.org/x/text` 0.43.0 → 0.45.0.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.7.0...v0.7.1

---

## OFFA 0.7.0

### Enhancements
- **Configured resolve endpoints are now raced in parallel.** The
  `federation.external_resolver` endpoints are resolved concurrently through the
  library's `ParallelMetadataResolver` instead of strictly in order: a slow or
  unresponsive endpoint can no longer delay a fast valid one, and the whole
  endpoint stage is bounded by a configurable deadline. The `smart`/`strict`
  fallback semantics are unchanged.
- **`federation.external_resolver.timeout` / `.grace`.** `timeout` bounds the
  total time a resolve attempt may spend across the configured endpoints;
  `grace` is how long it keeps waiting after the first endpoint succeeded for a
  better (shorter) chain. Both use the library defaults (15s / 1s) when 0.
- **Bounded local resolution.** The local trust-tree build (used when no
  endpoints are configured, or by the `smart` fallback) is now parallel and
  bounded in the library (deadline + grace cutoff), and `ResolveOPMetadata`
  results are cached for half of their remaining lifetime.

### Dependencies
- Upgraded go-oidfed library to version 0.14.0
  - `ParallelMetadataResolver` for racing resolve endpoints
  - Bounded, parallel local trust-tree resolution with single-pass hint modes
  - `ResolveResponsePayload.ValidUntil` and `ResolveOPMetadata` result caching
  - Split HTTP timeouts (dial/TLS/headers/total) and no timeout retries
- Migrated `gofiber/fiber/v2` 2.52.15 → `gofiber/fiber/v3` 3.6.1
  - `fiber.Ctx` is now an interface taken by value in handlers
  - static asset serving now uses `middleware/static` (replaces `middleware/filesystem`)
  - the access log request id tag is rendered from the request id context (`${requestid}`)
  - trusted proxies are configured via `TrustProxy` + `TrustProxyConfig.Proxies`
  - TLS is served via `Listen(addr, ListenConfig{CertFile, CertKeyFile})`
- Migrated `gofiber/template/mustache/v2` 2.0.14 → `gofiber/template/mustache/v3` 3.0.0


## OFFA 0.6.2

- Upgraded go-oidfed library to version 0.13.2
  - Fixes application of metadata policy on custom metadata types
  - Ensures the EC does not publish duplicated kids in `jwks`

## OFFA 0.6.1

### Important
**This release can use external entity collection endpoints that comply with 
draft 01. This means LightHouse version >= 0.23.0 With older versions of 
LightHouse the entity collection endpoint cannot be used.

### Enhancements
- **Faster startup with unreachable trust anchors.** OP discovery collection (`op_discovery.local`) previously ran synchronously at startup, so an unreachable or slow trust anchor delayed HTTP server start by the connection timeout for each anchor. Collection now runs in the background: the server binds immediately and the login page is populated as soon as the data arrives. The OP options slice is now guarded by a mutex for safe read/write from the background collector.

### Dependencies
- Upgraded go-oidfed library to version 0.13.0

## OFFA 0.6.0

This is a minor release adding support for external OP discovery buttons on the login page, along with dependency updates.

### New Features

- **External OP discovery buttons.** The login page can now render one or more buttons that link to external OP discovery services. Configured under `op_discovery.external` (`enabled` + `services`), each service becomes an anchor-button linking to its `url`, always carrying OFFA's `target_link_uri` query parameter and optionally an `entity_id` (when `include_entity_id` is enabled). Button appearance is controlled per service via `button.text`, `button.html_class`, and `button.custom_css`.
- **External resolve endpoints with per-endpoint client auth.** The new `federation.external_resolver` configuration object replaces the legacy `federation.use_resolve_endpoint` boolean (which keeps working and is normalized into `external_resolver.enabled: true`). It supports `enabled`, `strategy` (`smart` = fall back to per-trust-anchor resolving and local resolving, default; `strict` = no fallback), and an optional ordered `endpoints` list with `url` and `client_auth.enabled` per entry. With `client_auth.enabled: true`, requests to that endpoint are authenticated with a `private_key_jwt` client assertion (signed with OFFA's federation signing key, audience = endpoint URL) sent as a form-encoded POST. Without explicit endpoints, resolve endpoints are auto-discovered from the trust anchors' Entity Configurations, authenticating with `private_key_jwt` exactly against anchors that advertise it in `federation_resolve_endpoint_auth_methods`. Fetch/list/trust-mark requests also honor the corresponding `*_auth_methods` advertisement (requires `go-oidfed/lib` 0.12.0).
- **ML-DSA private keys migrated to RFC 9935 encoding.** At startup, any **active** ML-DSA private key files still in the legacy PEM encoding (OCTET-STRING-wrapped seed) are re-encoded to the interoperable RFC 9935 seed-only format. Only keys listed as active in the public key storage are touched; retired or rotated legacy keys are left untouched until they become active.

### Dependencies / Build

- Go **1.27**.
- `go-oidfed/lib` 0.11.1 → **0.12.0**.
- `gofiber/fiber/v2` 2.52.14 → 2.52.15.
- `coreos/go-oidc/v3` 3.20.0 → 3.21.0.
- `lestrrat-go/jwx/v4` 4.2.0 → 4.5.0.
- `valyala/fasthttp` 1.73.0 → 1.75.0.
- `golang.org/x/oauth2` 0.36.0 → 0.37.0.
- `redis/go-redis/v9` 9.22.0 → 9.23.0.
- `go-jose/go-jose/v4` 4.1.4 → 4.1.5.
- `sirupsen/logrus` 1.9.4 → 1.10.2 (indirect).
- `klauspost/compress` 1.19.1 → 1.20.1 (indirect).
- `jwx-go/compsig/v4` 4.0.4 → 4.0.6, `jwx-go/ed448/v4` → 4.0.5, `jwx-go/mldsa/v4` → 4.0.6 (indirect).
- `filippo.io/mldsa` → **1.0.0**, `cloudflare/circl` 1.6.4 → 1.6.5, `molecule-man/go-brrr` 1.2.0 (new, indirect).
- `golang.org/x/crypto` 0.54.0 → 0.57.0, `golang.org/x/net` → 0.59.0, `golang.org/x/sys` → 0.48.0, `golang.org/x/text` → 0.42.0 (indirect).

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.5.0...v0.6.0

---

## OFFA 0.5.0

This is a major release. Federation signing keys can now be synced to authority hints on rotation, trust-anchor JWKS can be auto-refreshed, and the logging stack has migrated from logrus to zerolog. Post-quantum and composite signing algorithms, configurable key announcement lead times, and automatic key rotation round out the headline changes.

### New Features

#### JWKS Sync to Authority Hints on Key Rotation
`federation.authority_hints` entries may now be given as objects (`entity_id` + optional `jwks_sync`) in addition to the legacy plain-string form. Each authority hint can independently opt into one of two sync modes that fire whenever OFFA rotates its federation signing keys (i.e. when `signing.federation.automatic_key_rollover.enabled` is `true`):

- **`push`** — OFFA signs a JWK Set (`application/jwk-set+jwt`) and pushes it to the hint's `federation_jwks_update_endpoint`.
- **`trigger`** — OFFA POSTs its `entity_id` (authenticated with `private_key_jwt`) to the hint's `federation_jwks_update_trigger_endpoint`, asking it to re-fetch OFFA's JWKS.
- **`none`** — no sync (default; equivalent to the plain-string form).

The target endpoint URL and acceptable signing algorithms are resolved dynamically from the authority hint's Entity Configuration at the time of each rotation — no URLs need to be hardcoded. Per-hint options: `jwks_sync.jwt_lifetime` (default 10m), `jwks_sync.timeout` (default 20s), `jwks_sync.headers`. A warning is logged at startup if `jwks_sync` is configured but automatic key rollover is disabled. The initial key seeding (when no key file exists yet) does not trigger sync hooks — only subsequent rotations do.

#### Trust-Anchor JWKS Refreshing
Trust anchors may now set `enable_jwks_update: true` to have OFFA periodically poll and persist their JWKS to `<key_storage>/ta-jwks/`. The refresher is started at boot and stopped/restarted on `SIGHUP` config reload.

#### Key Announcement Lead Time
Two new key-rotation options control how far in advance a new key is published in the JWKS before it becomes active: `key_announcement_lead_time` (fixed duration) and `key_announcement_lead_time_ec_multiplier` (multiplier on EC lifetime; takes precedence). Default is `max(5 × EC lifetime, 24h)`; values shorter than the EC lifetime are clamped with a warning. Available for both `signing.federation` and `signing.oidc`.

#### Post-Quantum & Hybrid Signing Algorithms
Added support for ML-DSA (FIPS 204) and composite PQC-hybrid signatures for both federation and OIDC signing: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, and the hybrids `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448`. Also added `ES256K`, and curve-specific `Ed25519` / `Ed448`.

### Improvements

- **Logging migrated from logrus to zerolog.** Output is now human-readable, no-color console text (RFC 3339 timestamp + level + `key=value` fields). The `internal/logger` package exposes a logrus-compatible facade (`Debug`/`Info`/`Warn`/`Error`/`Fatal`, `WithError`, `WithField`, `WithFields`, `Debugf`, …) so call sites are unchanged.
- **go-oidfed library logs consolidated.** The library's internal logs are now routed to the same destination and level as OFFA's internal logs, so all output lands in `offa.log`.
- **Startup algorithm validation.** `signing.federation` and `signing.oidc` algorithms (including `default_alg`) are now validated against the library's supported set at config load; unknown algorithms are fatal with an actionable message instead of failing later during KMS setup.
- **`authority_hints` validation.** Object-form entries must have an `entity_id`, `jwks_sync.mode` must be a known value, and entity IDs must be unique.
- **Curated default OIDC algorithm allow-list** (`ES256`, `ES384`, `ES512`, `Ed25519`, `Ed448`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`) instead of "all supported algorithms".
- The internal logger now defaults to a sane stderr/console writer before `Init` is called (e.g. during the initial config load).

### Bug Fixes

- **Automatic key rotation was silently disabled.** Although the `automatic_key_rollover` config was parsed and validated, `StartAutomaticRotation` was never invoked — rotation never began. This is now corrected for both OIDC and federation keys.

### Dependencies / Build

- Go **1.26** (built with `GOEXPERIMENT=jsonv2` in the Docker image and CI).
- `lestrrat-go/jwx` upgraded v3 → **v4**.
- `go-oidfed/lib` upgraded to **0.11.0**.
- `coreos/go-oidc/v3` 3.18.0 → 3.20.0.
- `gofiber/fiber/v2` 2.52.13 → 2.52.14.
- `redis/go-redis/v9` 9.19.0 → 9.21.0.
- `valyala/fasthttp` 1.71.0 → 1.73.0.
- `bradfitz/gomemcache` and `zachmann/go-utils` bumped.
- `logrus` replaced by `rs/zerolog` v1.35.1.

---

## OFFA 0.4.8

### Bug Fixes

- Fixed a problem with the `essential` metadata policy and array claims.
- Fixed a bug that prevented creation of OIDC signing keys.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.7...v0.4.8

---

## OFFA 0.4.7

### New Features

- Publish trust anchors in the entity configuration.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.6...v0.4.7

---

## OFFA 0.4.6

### New Features

- Added `publish_informational_claims_in_federation_entity` config option to control whether informational metadata claims are copied from the RP to `federation_entity`.
- Added `extra_fe_metadata` support to customize `federation_entity` metadata.

### Dependencies / Build

- `go-oidfed/lib` 0.10.4 → 0.10.8.
- `valyala/fasthttp` 1.70.0 → 1.71.0.
- `lestrrat-go/jwx/v3` 3.1.0 → 3.1.1.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.5...v0.4.6

---

## OFFA 0.4.5

### Dependencies / Build

- `go-oidfed/lib` 0.10.3 → 0.10.4.
- `redis/go-redis/v9` 9.18.0 → 9.19.0.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.4...v0.4.5

---

## OFFA 0.4.4

### New Features

- Upgraded `go-oidfed/lib` to `v0.10.3`, which includes changes to signing key storage and (very small) configuration.
- Automatic migration of legacy key formats to the new storage structure.

### Bug Fixes

- Updated helmet middleware configuration to set `CrossOriginEmbedderPolicy=unsafe-none` (fixes #82).
- Fixed integer precision loss in the log output of `UserClaims` (fixes #67).

### Dependencies / Build

- `go-oidfed/lib` bumped to v0.10.3.
- `gofiber/fiber/v2` bumped to 2.52.12.
- `redis/go-redis/v9` bumped to 9.18.0.
- `go-jose/go-jose/v4` bumped to 4.1.4.
- `valyala/fasthttp` bumped to 1.70.0.
- `coreos/go-oidc/v3` bumped to 3.18.0.
- `lestrrat-go/jwx/v3` bumped to 3.1.0.
- `go-resty/resty/v2` bumped to 2.17.2.
- `golang.org/x/oauth2` bumped to 0.35.0.
- `sirupsen/logrus` bumped to 1.9.4.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.3...v0.4.4

---

## OFFA 0.4.3

### Bug Fixes

- Fixed RP metadata field name from `request_object_alg_values_supported` to `request_object_signing_alg_values_supported`.

### Dependencies / Build

- `coreos/go-oidc/v3` 3.16.0 → 3.17.0.
- `go-resty/resty/v2` 2.16.5 → 2.17.1.
- `redis/go-redis/v9` 9.17.0 → 9.17.2.
- `golang.org/x/oauth2` 0.33.0 → 0.34.0.
- `lestrrat-go/jwx/v3` 3.0.12 → 3.0.13.
- `gofiber/utils` 1.1.0 → 1.2.0.
- `valyala/fasthttp` 1.68.0 → 1.69.0.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.2...v0.4.3

---

## OFFA 0.4.2

### Dependencies / Build

- `golang.org/x/crypto` 0.44.0 → 0.45.0.
- `redis/go-redis/v9` 9.16.0 → 9.17.0.
- `go-oidfed/lib` bumped to 0.8.4.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.1...v0.4.2

---

## OFFA 0.4.1

### Dependencies / Build

- Updated `go-oidfed/lib` to 0.8.3.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.4.0...v0.4.1

---

## OFFA 0.4.0

### New Features

- Added support for requiring OPs to have certain trust marks.
- Added multi-platform Docker builds.

### Dependencies / Build

- Upgraded dependencies.
- Upgraded `go-oidfed/lib` to 0.8.1.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.3.1...v0.4.0

---

## OFFA 0.3.1

### Bug Fixes

- Fixed a config check.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.3.0...v0.3.1

---

## OFFA 0.3.0

### New Features

- OFFA now obtains user attributes from userinfo (in addition to the id token).
- Added support for thiss.js (seamless access) for discovery.
- Added support for explicit client registration (experimental).
- Some smaller enhancements.

### Dependencies / Build

- Updated dependencies.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.2.1...v0.3.0

---

## OFFA 0.2.1

### Improvements

- Informational metadata is copied to `federation_entity`.
- Docker container now stops gracefully.
- Allow configuring the network address to which OFFA binds.
- Log the real client IP (header is configurable).

### Dependencies / Build

- Updated dependencies.

**Full Changelog**: https://github.com/go-oidfed/offa/compare/v0.2.0...v0.2.1

---

## OFFA 0.2.0

This is the first official release of OFFA. OFFA was in use before, so the following lists the changes since the last pre-release state.

### New Features

- The Entity Configuration lifetime is now configurable.
- Support for signing key rotation and signing algorithms other than ES512.
- OFFA now offers a default landing page (`/`) that shows information about the user, allowing OFFA to serve as a dummy RP.
- Improved OP selection including a search box.
- Added the ability to forward all OIDC claims as HTTP headers by defining a prefix without listing each one explicitly.
- Improved support for setting Entity Configuration metadata.
- Improved login URL to be compliant with third-party initiated login from OIDC core.

### Breaking Changes

- **Improved config format for durations** (e.g. entity configuration lifetime).
  - **Incompatible change for `federation.entity_collection_interval`.** This was previously given in minutes. If only a number is given, it is now interpreted as seconds. A small number will result in an error. To keep your existing config, append `m` to the number.
- **Config change: signing now has its own config section.** See https://go-oidfed.github.io/offa/config/signing/
