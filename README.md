# fmind/scoop-bucket

[Scoop](https://scoop.sh/) bucket for [fmind](https://www.fmind.dev/) command-line tools on Windows x64 and ARM64 (no 32-bit builds).

macOS and Linux users can install `bf`, `fmind`, and `supagents` through the [fmind Homebrew tap](https://github.com/fmind/homebrew-tap).

## Available tools

| Manifest    | Repository                                            | Description                                                                                     |
| :---------- | :---------------------------------------------------- | :---------------------------------------------------------------------------------------------- |
| `fmind`     | [fmind/cli](https://github.com/fmind/cli)             | Read Médéric Hurier's portfolio and daily tech news from the terminal, or bridge its MCP server |
| `supagents` | [fmind/supagents](https://github.com/fmind/supagents) | Compile shared Markdown subagent roles across AI coding tools                                   |

Manifests under `bucket/` update automatically on each stable release. Do not edit them by hand.

## Install

```powershell
scoop bucket add fmind https://github.com/fmind/scoop-bucket
scoop install fmind/fmind
scoop install fmind/supagents
```

Confirm the shim works with `fmind --version` or `supagents --version`.

> **Windows note**: Binaries are static Go executables for x64 and ARM64 without Authenticode signing. If Windows SmartScreen warns on first run, verify the release archive below and unblock it with `Unblock-File -Path "$(scoop prefix <tool>)\<tool>.exe"`.

## Upgrade

Refresh bucket manifests first, then pass the tool name without the `fmind/` prefix:

```powershell
scoop update
scoop update <tool>
```

## Uninstall

```powershell
scoop uninstall <tool>
scoop bucket rm fmind # optional: remove the bucket
```

## Security

Every release archive ships with a GitHub build provenance attestation.

Verify a downloaded release archive independently with the [GitHub CLI](https://cli.github.com/):

```powershell
gh attestation verify fmind_<version>_windows_amd64.zip --repo fmind/cli
gh attestation verify supagents_<version>_windows_amd64.zip --repo fmind/supagents
```

Report vulnerabilities via the [security policy](https://github.com/fmind/scoop-bucket/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)
