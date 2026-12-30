# fmind/scoop-bucket

[![CI](https://github.com/fmind/scoop-bucket/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fmind/scoop-bucket/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-174EA6)](LICENSE)

[Scoop](https://scoop.sh/) bucket for [fmind](https://www.fmind.dev/) command-line tools on Windows x64 and ARM64 (no 32-bit builds).

macOS and Linux users can install `bf`, `data-gouv-fr`, `fmind`, and `supagents` through the [fmind Homebrew tap](https://github.com/fmind/homebrew-tap) (`bf` supports macOS and Linux only).

## Available tools

| Manifest       | Repository                                                          | Description                                                                   |
| :------------- | :------------------------------------------------------------------ | :---------------------------------------------------------------------------- |
| `data-gouv-fr` | [fmind/data-gouv-fr-uai](https://github.com/fmind/data-gouv-fr-uai) | Search, query, and download French open datasets from data.gouv.fr            |
| `fmind`        | [fmind/cli](https://github.com/fmind/cli)                           | Read Médéric Hurier's portfolio and daily tech news, or bridge its MCP server |
| `supagents`    | [fmind/supagents](https://github.com/fmind/supagents)               | Compile shared Markdown subagent roles across AI coding tools                 |

## Install

Requires [Scoop](https://scoop.sh/) and Git (`scoop install git`) in PowerShell.

```powershell
scoop bucket add fmind https://github.com/fmind/scoop-bucket
scoop install fmind/data-gouv-fr
scoop install fmind/fmind
scoop install fmind/supagents
```

Confirm the shim works with `data-gouv-fr --version`, `fmind --version`, or `supagents --version`.

Generate PowerShell completions with `<tool> completion pwsh` (see `<tool> completion --help`).

> **Windows note**: Binaries are static Go executables for x64 and ARM64 without Authenticode signing.
>
> If Windows SmartScreen warns on first run, verify build provenance in [Security](#security) first, then choose _More info_ > _Run anyway_ if your policy permits.

## Upgrade

Refresh bucket manifests first, then update the installed tool:

```powershell
scoop update
scoop update <tool>
```

## Uninstall

```powershell
scoop uninstall <tool>
scoop bucket rm fmind # optional: remove the bucket
```

## Maintenance

Manifests under `bucket/` are updated automatically from [catalog.json](catalog.json) by a verified GitHub Actions workflow on each stable release.

Issues are disabled on this repository. Open tool issues and feature pull requests in the upstream repository listed in [Available tools](#available-tools) rather than editing `bucket/` here.

## Security

Every release archive (`windows_amd64.zip` and `windows_arm64.zip`) ships with a GitHub SLSA build provenance attestation.

Verify the cached Scoop archive (`~\scoop\cache\<tool>#<version>#*.zip`, or your configured `scoop config cache_path`) in PowerShell with the [GitHub CLI](https://cli.github.com/), replacing `<tool>` (`data-gouv-fr`, `fmind`, or `supagents`), `<repo>` (`data-gouv-fr-uai`, `cli`, or `supagents`), and `<version>`:

```powershell
$zip = (Get-Item "$env:USERPROFILE\scoop\cache\<tool>#<version>#*.zip").FullName
gh attestation verify $zip --repo fmind/<repo> --deny-self-hosted-runners `
  --signer-workflow fmind/<repo>/.github/workflows/cd.yml --source-ref refs/tags/v<version>
```

If you installed with `--no-cache`, download `<tool>_<version>_windows_<arch>.zip` (`amd64` or `arm64`) from the upstream GitHub Release first.

To confirm the installed binary matches the verified archive, compare `(Get-FileHash "$(scoop prefix <tool>)\<tool>.exe").Hash` against `Get-FileHash` on the extracted `<tool>.exe`.

Report vulnerabilities via the [security policy](https://github.com/fmind/scoop-bucket/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)
