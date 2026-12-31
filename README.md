# mcp-config-audit

[![CI](https://github.com/rcortez056-spec/mcp-config-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/rcortez056-spec/mcp-config-audit/actions/workflows/ci.yml)

A command-line tool that reads an MCP config file (the JSON that lists the tool servers an AI client starts) and flags risky setups: keys written into the file, servers that fetch whatever version is newest, folders that are too broad, unencrypted URLs, shell strings, extra privileges, turned-off certificate checks and commands found through `PATH` and variables that load extra code.

MCP configs get copied between machines, pasted into chats and committed to repos, and almost nobody reviews them. Each entry is a command that runs with your permissions, so a bad line here is a bad line on your computer.

It reads the file only. It starts no servers, downloads no packages and contacts no URLs. Standard library only, Python 3.11 or newer.

## Run it

From a clone, with nothing to install:

```
python -m mcp_config_audit examples/risky-config.json
```

Or install the command:

```
pip install .
mcp-config-audit path/to/mcp.json
```

Pass several files at once, or `-` to read standard input.

## Sample output

This is the real output for [`examples/risky-config.json`](examples/risky-config.json), a deliberately bad config with fake values:

```
examples/risky-config.json: 5 server(s), 16 findings (8 high, 4 medium, 4 low)

db-tool
  HIGH    MCP003  broad-path            args[5]
          The server is given "/var/run/docker.sock", which is a credentials or container-control location.
          fix: Give the server one project folder, not a root, home or credentials folder.
  HIGH    MCP006  privileged-run        args[3]
          --privileged gives the container almost full access to the host.
          fix: Drop sudo and container privileges the server does not need.
  HIGH    MCP007  tls-verification-off  args[7]
          NODE_TLS_REJECT_UNAUTHORIZED=0 turns certificate checks off.
          fix: Remove the setting that turns certificate checks off.
  MEDIUM  MCP002  unpinned-package      args[8]
          docker fetches the image "example/db-mcp:latest" with the "latest" tag, which moves, so a new release runs the next time the client starts.
          fix: Pin an exact version (a digest for container images) so the server cannot change under you.
  LOW     MCP008  path-lookup           command
          "docker" is found by searching PATH at launch, so a pinned package does not pin the program that starts it.
          fix: Use the full path to the program, and do not change PATH in the config.

docs-remote
  HIGH    MCP001  hardcoded-secret      headers.Authorization
          A literal value (Bearer token, 33 characters) is written into the config.
          fix: Keep the value in the environment or a secret store and reference it, for example ${API_KEY}.
  HIGH    MCP004  cleartext-url         url
          http:// to mcp.example.net is not encrypted, so anything sent can be read on the way.
          fix: Use an https:// or wss:// address.

filesystem
  HIGH    MCP003  broad-path            args[2]
          The server is given "/", which is the filesystem root.
          fix: Give the server one project folder, not a root, home or credentials folder.
  MEDIUM  MCP002  unpinned-package      args[1]
          npx fetches the package "@example/server-filesystem" with no version, so a new release runs the next time the client starts.
          fix: Pin an exact version (a digest for container images) so the server cannot change under you.
  LOW     MCP008  path-lookup           command
          "npx" is found by searching PATH at launch, so a pinned package does not pin the program that starts it.
          fix: Use the full path to the program, and do not change PATH in the config.

github
  HIGH    MCP001  hardcoded-secret      env.GITHUB_TOKEN
          A literal value (value under a secret-looking name, 27 characters) is written into the config.
          fix: Keep the value in the environment or a secret store and reference it, for example ${API_KEY}.
  MEDIUM  MCP002  unpinned-package      args[1]
          npx fetches the package "example-github-server@latest" with "latest", which is not an exact version, so a new release runs the next time the client starts.
          fix: Pin an exact version (a digest for container images) so the server cannot change under you.
  MEDIUM  MCP009  env-injection         env.NODE_OPTIONS
          NODE_OPTIONS can add options or code to the program when it starts.
          fix: Remove the variable, or check exactly what it loads before you keep it.
  LOW     MCP008  path-lookup           command
          "npx" is found by searching PATH at launch, so a pinned package does not pin the program that starts it.
          fix: Use the full path to the program, and do not change PATH in the config.

installer
  HIGH    MCP005  shell-exec            args
          Downloads a script and pipes it straight into a shell.
          fix: Run the server program directly. Avoid shell strings and pipe-to-shell installs.
  LOW     MCP008  path-lookup           command
          "bash" is found by searching PATH at launch, so a pinned package does not pin the program that starts it.
          fix: Use the full path to the program, and do not change PATH in the config.
```

Run on [`examples/safe-config.json`](examples/safe-config.json), the same servers with each problem fixed, it prints `0 findings` and exits 0.

Secret values are never printed. A finding gives the place, the kind of value and its length, so the report is safe to paste into a ticket.

## Rules

| Rule | Name | Severity | Catches |
| --- | --- | --- | --- |
| MCP001 | hardcoded-secret | high | A literal value under a secret-looking name (key, token, secret, password, auth) in `env`, `headers` or arguments, a known token format in `env`, `headers`, arguments or URLs, a password in a URL |
| MCP002 | unpinned-package | medium | `npx`, `bunx`, `uvx`, `pipx run`, `pnpm dlx`, `yarn dlx`, `npm exec`, `bun x` or `docker run` fetching a package or image with no exact version, `latest`, or a range |
| MCP003 | broad-path | high / medium | A root, system folder, credentials folder (`.ssh`, `.aws`, ...) or `docker.sock` is high. A whole home folder is medium. Checks arguments and container mounts |
| MCP004 | cleartext-url | high / low | `http://` or `ws://` to a remote host is high, to a private-network address is low. Localhost is ignored |
| MCP005 | shell-exec | high / medium | A download piped into a shell, or an encoded PowerShell command, is high. A shell run with `-c` or `/c` is medium |
| MCP006 | privileged-run | high / medium / low | `sudo`, `--privileged`, `--cap-add SYS_ADMIN` or `ALL` are high. Host `pid`, `ipc` or `userns` is medium. Host networking is low |
| MCP007 | tls-verification-off | high | `NODE_TLS_REJECT_UNAUTHORIZED=0`, `--insecure` and similar flags |
| MCP008 | path-lookup | medium / low | Setting `PATH` in `env` is medium. A bare or relative command such as `npx`, which decides what runs at launch, is low |
| MCP009 | env-injection | high / medium | `LD_PRELOAD`, `BASH_ENV`, `PYTHONSTARTUP` and similar are high. `NODE_OPTIONS`, `PYTHONPATH`, `JAVA_TOOL_OPTIONS` and similar are medium. Memory limits in `NODE_OPTIONS` are ignored |

## Options and exit codes

```
mcp-config-audit [--format text|json] [--fail-on low|medium|high|never] paths...
```

| Exit code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` (default `medium`) |
| 1 | At least one finding at or above `--fail-on` |
| 2 | A file could not be read, was not valid JSON, or had no MCP servers in it |

`--format json` prints one JSON document with every finding, for scripts.

To check a config in CI:

```yaml
- run: python -m mcp_config_audit .vscode/mcp.json --fail-on high
```

## Config formats it reads

JSON, with `//` comments and trailing commas allowed. It looks for server entries under `mcpServers`, `servers`, `mcp.servers` and `projects.*.mcpServers`. Check your client's documentation for where its file lives, for example `.mcp.json` for a project, `.vscode/mcp.json` for VS Code, or the client's own settings folder.

## Honest limits

- **It reads text, not behavior.** It never runs a server, resolves a package or contacts a URL, so it cannot tell what a server actually does. A clean report means the file has none of these nine problems, not that the servers are safe.
- **The checks are heuristics.** Secret detection uses secret-looking names plus seven token formats, so it misses other formats and can flag a harmless value that sits under a name like `AUTH_MODE`.
- **A pin is a text check.** It accepts an exact version or a digest. A container tag such as `1.4.0` can still be re-pointed by whoever owns the image, and only a digest cannot. Launchers it does not recognize (`deno`, custom scripts, `python -m`) are not checked.
- **A full path is not a guarantee.** The tool does not check who can write to that file.
- **Paths are checked as written.** It does not expand `$HOME`, resolve relative paths or know what a server does with a folder it is given.
- **Only the layouts above are read.** A config that keeps its servers somewhere else reports "no MCP servers found". Values pulled in from `.env` files or `${input:...}` prompts are not inspected.
- **The severity levels are my judgment**, not a published standard.
- **Tested on Linux only.** CI runs Python 3.11, 3.12 and 3.13 on Ubuntu. Windows-style paths are covered by unit tests but the tool has not been run on Windows.
- **Not affiliated** with the MCP project or any MCP client.

## Tests

```
python -m unittest discover -s tests -t .
```

The suite covers every rule with passing and failing cases and the command-line exit codes. CI also runs the installed command against both example files.

## License

MIT. See [LICENSE](LICENSE).

## Support

Shared as is. I don't offer free support.
