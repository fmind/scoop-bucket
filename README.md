# fmind/scoop-bucket

[Scoop](https://scoop.sh/) bucket for [fmind](https://www.fmind.dev/) command-line tools on Windows.

Manifests under `bucket/` are generated and updated automatically by GoReleaser on each tagged release.

## Install

```powershell
scoop bucket add fmind https://github.com/fmind/scoop-bucket
scoop install fmind/fmind
scoop install fmind/supagents
```

## Upgrade

```powershell
scoop update
scoop update <tool>
```

## Available tools

| Manifest    | Repository                                            | Description                                                                                     |
| :---------- | :---------------------------------------------------- | :---------------------------------------------------------------------------------------------- |
| `fmind`     | [fmind/cli](https://github.com/fmind/cli)             | Read Médéric Hurier's portfolio and daily tech news from the terminal, or bridge its MCP server |
| `supagents` | [fmind/supagents](https://github.com/fmind/supagents) | Compile shared Markdown subagent roles across AI coding tools                                   |

## Security

Report vulnerabilities via the [security policy](https://github.com/fmind/scoop-bucket/security/policy).

## License

[MIT](LICENSE) © Médéric Hurier (Fmind)
