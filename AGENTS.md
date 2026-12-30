# AGENTS.md

`fmind/scoop-bucket` publishes verified Windows x64 and ARM64 Scoop manifests for Fmind command-line tools.

It keeps `bucket/` strictly declarative and automated from [catalog.json](catalog.json), leaving tool source, issues, and macOS or Linux packages to upstream repos and `fmind/homebrew-tap`.

## Principles

- **Catalog is the authority**: Manage supported tools in [catalog.json](catalog.json) and never hand-edit generated files under `bucket/`.
- **Strictly declarative manifests**: Emit canonical 4-space JSON matching the official Scoop schema with `64bit` and `arm64` entries, distinct SHA-256 digests, and zero install hooks.
- **Verified automated updates**: Publish `bucket/` only via [update.yml](.github/workflows/update.yml) on `refs/heads/main` (`bucket-publish`) after GitHub SLSA v1 checks against upstream `cd.yml` without self-hosted runners.
- **Monotonic, immutable releases**: Accept only stable `vX.Y.Z` releases, skipping older tags and failing closed on downgrades, prereleases, unreleased tags, or same-version hash changes.
- **Fail-closed archive and network checks**: Enforce `os.Root` non-symlink bounded reads, HTTPS-only GitHub redirects on port 443, public-IP DNS pinning, safe ZIP paths, and matching Windows PE machine headers.
- **Stdlib-only Go tooling**: Keep `cmd/bucket` and `internal/bucket` free of third-party Go dependencies, using stdlib `encoding/json/v2` and structured `gh` CLI calls.
- **Locked toolchain and zero secrets**: Regenerate `mise.lock` and SHA-pinned Actions via `mise`, never hand-editing locks or committing credentials.

## Commands

- **Full offline gate**: `mise run all` (runs `check` and `test` in parallel, then `build`). List tasks via `mise tasks`.
- **Static checks**: `mise run check` (lint, manifest validation, lockfile, formatting, prose, links, workflows, and secrets).
- **Tests**: `mise run test` (offline race-detected suite with coverage), or focused `go test -race ./internal/bucket` and `go test -race ./cmd/bucket`.
- **Manifest validation**: `go run ./cmd/bucket validate` to check `catalog.json`, `bucket/`, and `update.yml` parity.
- **Format**: `mise run format` (formats Go sources and non-`bucket/` configs and docs).
- **Online security audit**: `mise run secure` (runs `govulncheck`, `mise audit`, strict online `arbitre`, and online `lychee` over the network).

## Layout

- **[catalog.json](catalog.json)**: Human-maintained registry of supported tools, upstream repos, homepages, descriptions, and licenses.
- **`bucket/`**: Auto-generated Scoop manifests (`<tool>.json`), excluded from `dprint` and `go.mod` (`ignore ./bucket`).
- **`cmd/bucket/` & `internal/bucket/`**: Go updater CLI (`validate`, `verify`, `commit`) and offline contract and security tests.
- **`.github/`**: Workflows [ci.yml](.github/workflows/ci.yml), [security.yml](.github/workflows/security.yml), and [update.yml](.github/workflows/update.yml), plus `arbitre.yaml` and `dependabot.yml`.
- **`tools/`**: Isolated `govulncheck` tool module (`tools/govulncheck.mod`), keeping root `go.mod` dependency-free.
- **Docs & policies**: [README.md](README.md) for install and provenance verification, [CONTRIBUTING.md](CONTRIBUTING.md), and [LICENSE](LICENSE), with security policy and Code of Conduct in `fmind/.github`.

## Gotchas

- **Sorted tool parity**: Keep `catalog.json`, `bucket/<tool>.json`, and alphabetically sorted `inputs.tool.options` in `update.yml` in sync, with no dotfiles or symlinks in `bucket/`.
- **4-space manifest JSON**: `dprint.jsonc` excludes `bucket/**` because `bucket validate` diffs manifests byte-for-byte against canonical 4-space output instead of 2-space repo JSON.
- **Main-only updater commands**: `bucket verify` and `bucket commit` refuse non-`refs/heads/main` refs, and `verify` requires both `windows_amd64.zip` and `windows_arm64.zip` attested by upstream `cd.yml`.
