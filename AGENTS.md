# AGENTS.md

`fmind/scoop-bucket` publishes verified Windows x64 and ARM64 Scoop manifests for Fmind command-line tools.

It owns only the authorized tool catalog, generated manifests, and verified updater, leaving tool source upstream and macOS or Linux packages in `fmind/homebrew-tap`.

## Principles

- **Catalog is the single authority**: Only tools listed in [catalog.json](catalog.json) are allowed, kept in sync with [update.yml](.github/workflows/update.yml), [README.md](README.md), and `bucket/`.
- **Generate, never hand-edit manifests**: [update.yml](.github/workflows/update.yml) writes canonical 4-space JSON matching the official Scoop schema with `64bit` and `arm64` entries, distinct SHA-256 digests, and zero install hooks.
- **Verify before publishing**: Isolate read-only archive verification (pinned public-IP HTTPS, SLSA v1 provenance, safe ZIP paths, Windows PE machine headers) from `main`-only Contents API commits under `bucket-publish`.
- **Keep history monotonic and live**: Reject prereleases, downgrades, hash replacements, and commits whose tool spec drifted from `main`'s [catalog.json](catalog.json).
- **Stay zero-dependency and locked**: Keep `go.mod` stdlib-only using `encoding/json/v2` (`govulncheck` isolated in `tools/`), lock tools in `mise.lock`, and pin GitHub Actions by SHA.

## Commands

- **Full CI gate**: `mise run all` (runs `check` and `test` in parallel, then `build`).
- **Offline checks & formatting**: `mise run check`, `mise run test`, `mise run format`, `mise run install`, or `go run ./cmd/bucket validate`.
- **Online audits & upgrades**: `mise run secure` (weekly in [security.yml](.github/workflows/security.yml)), `mise run vuln`, and `mise run upgrade`.

## Layout

- **`catalog.json` & `bucket/`**: Human-authorized tool metadata and auto-generated Scoop manifests (excluded from `dprint`, `typos`, and Go module scans).
- **`cmd/bucket/` & `internal/bucket/`**: Stdlib-only Go CLI (`validate`, `verify`, `commit`) and offline test suite.
- **`.github/workflows/` & `tools/`**: Offline CI ([ci.yml](.github/workflows/ci.yml)), weekly audit ([security.yml](.github/workflows/security.yml)), manifest updater ([update.yml](.github/workflows/update.yml)), and `govulncheck` module.
- **`README.md` & `CONTRIBUTING.md`**: User install and attestation guide, plus contribution rules routing tool issues upstream and security reports to `fmind/.github`.

## Gotchas

- **Adding a tool takes three edits**: Add the entry in [catalog.json](catalog.json), keep `inputs.tool.options` alphabetical in [update.yml](.github/workflows/update.yml), and add the row to `Available tools` in [README.md](README.md).
- **4-space manifest JSON**: `dprint.jsonc` excludes `bucket/**` because `bucket validate` diffs manifests byte-for-byte against canonical 4-space output instead of 2-space repo JSON.
- **Main-branch ref guard**: `bucket verify` and `bucket commit` refuse non-`refs/heads/main` refs, and `verify` requires both `windows_amd64.zip` and `windows_arm64.zip` attested by upstream `cd.yml`.
