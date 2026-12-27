"""Static checks for MCP server configuration files (standard library only)."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import parse_qsl, urlsplit

SEVERITIES = ("low", "medium", "high")
RANK = {name: index for index, name in enumerate(SEVERITIES)}

# rule id -> (short name, one-line fix)
RULES = {
    "MCP001": (
        "hardcoded-secret",
        "Keep the value in the environment or a secret store and reference it, for example ${API_KEY}.",
    ),
    "MCP002": (
        "unpinned-package",
        "Pin an exact version (a digest for container images) so the server cannot change under you.",
    ),
    "MCP003": (
        "broad-path",
        "Give the server one project folder, not a root, home or credentials folder.",
    ),
    "MCP004": ("cleartext-url", "Use an https:// or wss:// address."),
    "MCP005": (
        "shell-exec",
        "Run the server program directly. Avoid shell strings and pipe-to-shell installs.",
    ),
    "MCP006": ("privileged-run", "Drop sudo and container privileges the server does not need."),
    "MCP007": ("tls-verification-off", "Remove the setting that turns certificate checks off."),
    "MCP008": (
        "path-lookup",
        "Use the full path to the program, and do not change PATH in the config.",
    ),
    "MCP009": (
        "env-injection",
        "Remove the variable, or check exactly what it loads before you keep it.",
    ),
}

# Environment variables that make a program run code or take extra options at start-up.
LOADER_VARS = ("LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP")
OPTION_VARS = (
    "NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
    "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB",
)


@dataclass(frozen=True)
class Finding:
    """One problem found in one server entry."""

    rule: str
    name: str
    severity: str
    server: str
    where: str
    message: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditResult:
    """Everything found in one config."""

    servers: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    skipped: list = field(default_factory=list)

    def counts(self) -> dict:
        counts = {name: 0 for name in SEVERITIES}
        for item in self.findings:
            counts[item.severity] += 1
        return counts


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings untouched."""
    out = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        char = text[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            i += 1
            continue
        if char == "/" and text[i : i + 2] == "//":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if char == "/" and text[i : i + 2] == "/*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated /* comment")
            i = end + 2
            continue
        out.append(char)
        i += 1
    return _strip_trailing_commas("".join(out))


def _strip_trailing_commas(text: str) -> str:
    out = []
    in_string = False
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
            continue
        if char == '"':
            in_string = True
        elif char == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(char)
        i += 1
    return "".join(out)


def load_config(text: str) -> dict:
    """Parse a config file (JSON, with comments and trailing commas allowed)."""
    try:
        data = json.loads(strip_jsonc(text))
    except (json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"not valid JSON: {error}") from None
    if not isinstance(data, dict):
        raise ValueError("the top level must be a JSON object")
    return data


def find_servers(config: dict) -> dict:
    """Return {name: entry} for the places MCP clients keep server lists."""
    found = {}

    def take(block, prefix=""):
        if isinstance(block, dict):
            for name, entry in block.items():
                found[f"{prefix}{name}"] = entry

    take(config.get("mcpServers"))
    take(config.get("servers"))
    mcp = config.get("mcp")
    if isinstance(mcp, dict):
        take(mcp.get("servers"))
    projects = config.get("projects")
    if isinstance(projects, dict):
        for path, project in projects.items():
            if isinstance(project, dict):
                take(project.get("mcpServers"), prefix=f"{path}::")
    return found


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

_REFERENCE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]*\}\}")
_PLACEHOLDER = re.compile(r"your[_-]|changeme|placeholder|^x{3,}$|^\*{3,}$|<[^>]+>", re.I)
_SECRET_NAME = re.compile(
    r"(api[_-]?key|apikey|secret|token|passw(?:or)?d|passwd|credential|private[_-]?key"
    r"|access[_-]?key|auth|bearer|(?:^|[_-])key$)",
    re.I,
)
_NOT_SECRET_SUFFIX = re.compile(
    r"(?:^|[_.-])(file|path|dir|url|uri|name|id|env|var|type|enabled|header)$", re.I
)
_QUIET_WORDS = {"true", "false", "none", "null", "enabled", "disabled", "undefined"}

_TOKEN_PATTERNS = [
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.I)),
]

_EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
_NON_REGISTRY = re.compile(
    r"^(?:\.{0,2}/|~/|file:|git\+|git:|github:|gitlab:|bitbucket:|https?://|[A-Za-z]:[\\/])"
)

_SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh"}
_SHELL_STRING_FLAGS = {"-c", "-lc", "-ic", "/c", "/k", "-command"}
_ENCODED_FLAGS = {"-encodedcommand", "-enc", "-e"}
_PIPE_TO_SHELL = re.compile(
    r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
    r"|\|\s*iex\b",
    re.I,
)

_CONTAINER_TOOLS = {"docker", "podman", "nerdctl"}
_DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--net",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--env-file", "--label", "-l",
    "--mount", "--add-host", "--platform", "--pull", "--memory", "-m", "--cpus",
    "--restart", "--hostname", "-h", "--cap-add", "--cap-drop", "--device", "--tmpfs",
    "--log-driver", "--ulimit", "--pid", "--ipc", "--userns",
}

_TLS_OFF_ENV = {
    "NODE_TLS_REJECT_UNAUTHORIZED": {"0"},
    "PYTHONHTTPSVERIFY": {"0"},
    "GIT_SSL_NO_VERIFY": {"1", "true"},
}
_TLS_OFF_FLAGS = {
    "--insecure", "--no-check-certificate", "--tls-no-verify", "--ignore-certificate-errors",
    "--disable-ssl-verification", "--no-verify-ssl", "--insecure-skip-tls-verify",
}

_SENSITIVE_SEGMENTS = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure"}
_SENSITIVE_DIRS = {"/etc", "/root", "/var", "/usr", "/proc", "/sys", "/boot", "/dev", "c:/windows"}
_HOME_NAMES = {"~", "$home", "${home}", "%userprofile%", "%homepath%", "%homedrive%%homepath%"}


def _base(command: str) -> str:
    name = re.split(r"[\\/]", command.strip())[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _is_literal(value: str) -> bool:
    text = value.strip()
    if len(text) < 6 or text.lower() in _QUIET_WORDS:
        return False
    return not (_REFERENCE.search(text) or _PLACEHOLDER.search(text))


def _secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name)) and not _NOT_SECRET_SUFFIX.search(name)


def _secret_label(name, value):
    """Return a short label if (name, value) looks like a literal secret."""
    if not isinstance(value, str) or not _is_literal(value):
        return None
    for label, pattern in _TOKEN_PATTERNS:
        if pattern.search(value):
            return label
    if name and _secret_name(name):
        return "value under a secret-looking name"
    return None


def _looks_like_path(text: str) -> bool:
    if text.startswith(("/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEPATH%")):
        return True
    return bool(re.match(r"^[A-Za-z]:[\\/]", text)) or text == "\\"


def _classify_path(text: str):
    """Return (severity, description) for a path that is too broad, else None."""
    raw = text.strip().strip("\"'")
    if raw in ("/", "\\") or re.fullmatch(r"[A-Za-z]:[\\/]*", raw):
        return "high", "the filesystem root"
    norm = raw.replace("\\", "/").rstrip("/").lower()
    segments = [part for part in norm.split("/") if part]
    if any(part in _SENSITIVE_SEGMENTS for part in segments) or norm.endswith("docker.sock"):
        return "high", "a credentials or container-control location"
    if norm in _SENSITIVE_DIRS:
        return "high", "a system folder"
    if (
        norm in _HOME_NAMES
        or re.fullmatch(r"/(?:users|home)/[^/]+", norm)
        or re.fullmatch(r"[a-z]:/users/[^/]+", norm)
    ):
        return "medium", "your whole home folder"
    return None


def _volume_source(spec: str) -> str:
    match = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]+):", spec)
    return match.group(1) if match else spec


def _mount_source(spec: str):
    for part in spec.split(","):
        key, _, value = part.partition("=")
        if key.strip() in ("source", "src") and value:
            return value
    return None


def _split_npm(spec: str):
    at = spec.rfind("@")
    if at > 0:
        return spec[:at], spec[at + 1 :]
    return spec, ""


def _npm_problem(spec: str):
    if _NON_REGISTRY.match(spec) or spec.startswith(("$", "%")):
        return None
    _, version = _split_npm(spec)
    if not version:
        return "no version"
    if _EXACT_NPM.match(version):
        return None
    return f'"{version}", which is not an exact version'


def _pypi_problem(spec: str):
    if _NON_REGISTRY.match(spec) or spec.endswith((".whl", ".tar.gz")) or spec.startswith(("$", "%")):
        return None
    match = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?(.*)$", spec)
    rest = match.group(1).strip() if match else ""
    if not rest:
        return "no version"
    if rest.startswith("==") and "*" not in rest and "," not in rest:
        return None
    if rest.startswith("@") and _EXACT_NPM.match(rest[1:]):
        return None
    return f'"{rest}", which is not an exact version'


def _image_problem(image: str):
    if image.startswith(("$", "%")) or "@sha256:" in image or "@sha512:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "no tag or digest"
    if last.split(":", 1)[1].lower() == "latest":
        return 'the "latest" tag, which moves'
    return None


def _spec_after(args, start, value_flags, package_flags):
    """Find the package spec in args[start:], skipping flags. Return (index, spec) or None."""
    i = start
    while i < len(args):
        token = args[i]
        if token in package_flags and i + 1 < len(args):
            return i + 1, args[i + 1]
        eq_flag = token.split("=", 1)[0]
        if "=" in token and eq_flag in package_flags:
            return i, token.split("=", 1)[1]
        if token == "--":
            i += 1
            continue
        if token.startswith("-"):
            if token in value_flags:
                i += 1
            i += 1
            continue
        return i, token
    return None


def _launch(command: str, args: list):
    """Return (launcher, kind, index, spec) when the command fetches a package or image."""
    cmd = _base(command)
    npm_values = {"--cache", "--userconfig", "--registry", "-w", "--workspace"}
    if cmd in ("npx", "bunx"):
        if "-c" in args or "--call" in args:
            return None
        hit = _spec_after(args, 0, npm_values, {"-p", "--package"})
        return (cmd, "npm", *hit) if hit else None
    if cmd == "uvx" or (cmd == "uv" and args[:2] == ["tool", "run"]):
        start = 0 if cmd == "uvx" else 2
        values = {
            "--with", "--python", "-p", "--index", "--index-url", "--extra-index-url",
            "--constraint", "--env-file", "--directory", "--project", "--config-file",
        }
        hit = _spec_after(args, start, values, {"--from"})
        return (cmd, "pypi", *hit) if hit else None
    if cmd == "pipx" and args[:1] == ["run"]:
        hit = _spec_after(args, 1, {"--python", "--pip-args"}, {"--spec"})
        return (cmd, "pypi", *hit) if hit else None
    if cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        hit = _spec_after(args, 1, npm_values, {"-p", "--package"})
        return (f"{cmd} dlx", "npm", *hit) if hit else None
    if cmd == "npm" and args[:1] and args[0] in ("exec", "x"):
        hit = _spec_after(args, 1, npm_values, {"-p", "--package"})
        return ("npm exec", "npm", *hit) if hit else None
    if cmd == "bun" and args[:1] == ["x"]:
        hit = _spec_after(args, 1, npm_values, {"-p", "--package"})
        return ("bun x", "npm", *hit) if hit else None
    if cmd in _CONTAINER_TOOLS and "run" in args:
        i = args.index("run") + 1
        while i < len(args):
            token = args[i]
            if token.startswith("-"):
                i += 2 if ("=" not in token and token in _DOCKER_VALUE_FLAGS) else 1
                continue
            return cmd, "image", i, token
    return None


# ---------------------------------------------------------------------------
# Per-server audit
# ---------------------------------------------------------------------------


class _ServerAudit:
    """Runs every rule against one server entry."""

    def __init__(self, name: str, entry: dict):
        self.name = name
        self.entry = entry
        self.findings = []
        self._seen = set()
        command = entry.get("command")
        self.command = command if isinstance(command, str) else ""
        self.cmd = _base(self.command)
        args = entry.get("args")
        self.args = [str(item) for item in args] if isinstance(args, list) else []
        self.env = self._string_map(entry.get("env"))
        self.headers = self._string_map(entry.get("headers"))
        self.urls = self._collect_urls()

    @staticmethod
    def _string_map(raw) -> dict:
        if not isinstance(raw, dict):
            return {}
        return {str(k): v for k, v in raw.items() if isinstance(v, (str, int, float, bool))}

    def _collect_urls(self) -> list:
        urls = []
        for key in ("url", "serverUrl", "httpUrl"):
            value = self.entry.get(key)
            if isinstance(value, str):
                urls.append((key, value))
        for index, arg in enumerate(self.args):
            match = re.search(r"(?:^|=)((?:https?|wss?)://\S+)$", arg)
            if match:
                urls.append((f"args[{index}]", match.group(1)))
        return urls

    def add(self, rule: str, severity: str, where: str, message: str) -> None:
        key = (rule, where)
        if key in self._seen:
            return
        self._seen.add(key)
        name, fix = RULES[rule]
        self.findings.append(Finding(rule, name, severity, self.name, where, message, fix))

    def run(self) -> list:
        self.check_secrets()
        self.check_unpinned()
        self.check_paths()
        self.check_urls()
        self.check_shell()
        self.check_privileges()
        self.check_tls()
        self.check_lookup()
        self.check_injection()
        return self.findings

    # MCP001 ---------------------------------------------------------------
    def _secret(self, where: str, name, value) -> None:
        label = _secret_label(name, value)
        if label:
            self.add(
                "MCP001", "high", where,
                f"A literal value ({label}, {len(str(value))} characters) is written into the config.",
            )

    def check_secrets(self) -> None:
        for key, value in self.env.items():
            self._secret(f"env.{key}", key, value)
        for key, value in self.headers.items():
            self._secret(f"headers.{key}", key, value)
        flag_name = None
        for index, arg in enumerate(self.args):
            where = f"args[{index}]"
            pair = re.match(r"^(-{0,2}[A-Za-z0-9_.-]+)=(.*)$", arg)
            if pair:
                self._secret(where, pair.group(1).lstrip("-"), pair.group(2))
            elif flag_name is not None and not arg.startswith("-"):
                self._secret(where, flag_name, arg)
            else:
                self._secret(where, None, arg)
            flag_name = arg.lstrip("-") if arg.startswith("-") and "=" not in arg else None
        for where, url in self.urls:
            try:
                parts = urlsplit(url)
            except ValueError:
                continue
            if parts.password and _is_literal(parts.password):
                self.add("MCP001", "high", where, "The URL carries a literal password.")
            for key, value in parse_qsl(parts.query):
                label = _secret_label(key, value)
                if label:
                    self.add(
                        "MCP001", "high", where,
                        f'URL parameter "{key}" holds a literal value ({label}, {len(value)} characters).',
                    )

    # MCP002 ---------------------------------------------------------------
    def check_unpinned(self) -> None:
        hit = _launch(self.command, self.args)
        if not hit:
            return
        launcher, kind, index, spec = hit
        problem = {"npm": _npm_problem, "pypi": _pypi_problem, "image": _image_problem}[kind](spec)
        if problem:
            what = "image" if kind == "image" else "package"
            self.add(
                "MCP002", "medium", f"args[{index}]",
                f'{launcher} fetches the {what} "{spec}" with {problem}, so a new release runs the next time the client starts.',
            )

    # MCP003 ---------------------------------------------------------------
    def _paths(self) -> list:
        found = []
        consumed = set()
        args = self.args
        for i, arg in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else None
            if arg in ("-v", "--volume") and nxt is not None:
                found.append((f"args[{i + 1}]", _volume_source(nxt)))
                consumed.add(i + 1)
            elif arg.startswith("--volume="):
                found.append((f"args[{i}]", _volume_source(arg.split("=", 1)[1])))
                consumed.add(i)
            elif arg == "--mount" and nxt is not None:
                source = _mount_source(nxt)
                if source:
                    found.append((f"args[{i + 1}]", source))
                consumed.add(i + 1)
            elif arg.startswith("--mount="):
                source = _mount_source(arg.split("=", 1)[1])
                if source:
                    found.append((f"args[{i}]", source))
                consumed.add(i)
        for i, arg in enumerate(args):
            if i in consumed:
                continue
            if _looks_like_path(arg):
                found.append((f"args[{i}]", arg))
                continue
            match = re.match(r"^--?[A-Za-z0-9_-]+=(.+)$", arg)
            if match and _looks_like_path(match.group(1)):
                found.append((f"args[{i}]", match.group(1)))
        return found

    def check_paths(self) -> None:
        for where, path in self._paths():
            verdict = _classify_path(path)
            if verdict:
                severity, what = verdict
                self.add("MCP003", severity, where, f'The server is given "{path}", which is {what}.')

    # MCP004 ---------------------------------------------------------------
    def check_urls(self) -> None:
        for where, url in self.urls:
            try:
                parts = urlsplit(url)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            if parts.scheme not in ("http", "ws"):
                continue
            if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".localhost"):
                continue
            try:
                private = ipaddress.ip_address(host).is_private
            except ValueError:
                private = False
            if private:
                self.add("MCP004", "low", where, f"{parts.scheme}:// to a private-network address ({host}) is not encrypted.")
            else:
                self.add("MCP004", "high", where, f"{parts.scheme}:// to {host} is not encrypted, so anything sent can be read on the way.")

    # MCP005 ---------------------------------------------------------------
    def check_shell(self) -> None:
        text = " ".join([self.command, *self.args])
        if _PIPE_TO_SHELL.search(text):
            where = "command" if _PIPE_TO_SHELL.search(self.command) else "args"
            self.add("MCP005", "high", where, "Downloads a script and pipes it straight into a shell.")
            return
        lowered = [arg.lower() for arg in self.args]
        if self.cmd in _SHELLS:
            for index, arg in enumerate(lowered):
                if arg in _ENCODED_FLAGS and self.cmd in ("powershell", "pwsh"):
                    self.add("MCP005", "high", f"args[{index}]", "Runs an encoded PowerShell command that cannot be read at a glance.")
                    return
                if arg in _SHELL_STRING_FLAGS:
                    self.add("MCP005", "medium", f"args[{index}]", f"{self.cmd} runs a shell string, so the real command is hidden inside one argument.")
                    return
        elif self.cmd in ("npx", "bunx") and "-c" in lowered:
            index = lowered.index("-c")
            self.add("MCP005", "medium", f"args[{index}]", f"{self.cmd} -c runs a shell string.")

    # MCP006 ---------------------------------------------------------------
    def check_privileges(self) -> None:
        if self.cmd in ("sudo", "doas"):
            self.add("MCP006", "high", "command", f"{self.cmd} runs the server as root.")
            return
        if self.cmd not in _CONTAINER_TOOLS:
            return
        args = self.args
        for i, arg in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else ""
            where = f"args[{i}]"
            if arg == "--privileged" or arg.startswith("--privileged="):
                self.add("MCP006", "high", where, "--privileged gives the container almost full access to the host.")
            elif arg == "--cap-add" or arg.startswith("--cap-add="):
                cap = (arg.split("=", 1)[1] if "=" in arg else nxt).upper()
                if cap in ("ALL", "SYS_ADMIN"):
                    self.add("MCP006", "high", where, f"--cap-add {cap} gives the container broad host powers.")
            elif arg in ("--network=host", "--net=host") or (arg in ("--network", "--net") and nxt == "host"):
                self.add("MCP006", "low", where, "Host networking removes the container's network isolation.")
            elif arg in ("--pid=host", "--ipc=host", "--userns=host") or (
                arg in ("--pid", "--ipc", "--userns") and nxt == "host"
            ):
                self.add("MCP006", "medium", where, f"{arg.split('=')[0]} host shares the host's namespace with the container.")

    # MCP009 ---------------------------------------------------------------
    def check_injection(self) -> None:
        pairs = [(f"env.{key}", key, str(value)) for key, value in self.env.items()]
        for index, arg in enumerate(self.args):  # docker -e NAME=value and similar
            match = re.match(r"^(?:--env=|-e=?)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", arg)
            if match:
                pairs.append((f"args[{index}]", match.group(1), match.group(2)))
        for where, key, value in pairs:
            name, value = key.upper(), value.strip()
            if not value:
                continue
            if name == "NODE_OPTIONS" and re.fullmatch(r"(--max[-_](old|semi)[-_]space[-_]size=\d+\s*)+", value):
                continue  # memory limits only
            if name in LOADER_VARS:
                self.add("MCP009", "high", where, f"{key} makes another file run when the program starts.")
            elif name in OPTION_VARS:
                self.add("MCP009", "medium", where, f"{key} can add options or code to the program when it starts.")

    # MCP008 ---------------------------------------------------------------
    def check_lookup(self) -> None:
        command = self.command.strip()
        if command and not command.startswith(("/", "\\", "~", "$", "%")) and not re.match(r"^[A-Za-z]:[\\/]", command):
            if "/" in command or "\\" in command:
                message = f'"{command}" is a relative path, so what runs depends on the folder the client starts in.'
            else:
                message = f'"{command}" is found by searching PATH at launch, so a pinned package does not pin the program that starts it.'
            self.add("MCP008", "low", "command", message)
        for key in self.env:
            if key.upper() == "PATH":
                self.add("MCP008", "medium", f"env.{key}", f"The config sets {key}, which changes where programs are looked up.")

    # MCP007 ---------------------------------------------------------------
    def check_tls(self) -> None:
        for key, value in self.env.items():
            if str(value).strip().lower() in _TLS_OFF_ENV.get(key.upper(), set()):
                self.add("MCP007", "high", f"env.{key}", f"{key}={value} turns certificate checks off.")
        for index, arg in enumerate(self.args):
            where = f"args[{index}]"
            if arg.lower() in _TLS_OFF_FLAGS:
                self.add("MCP007", "high", where, f"{arg} turns certificate checks off.")
                continue
            pair = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", arg)
            if pair and pair.group(2).strip().lower() in _TLS_OFF_ENV.get(pair.group(1).upper(), set()):
                self.add("MCP007", "high", where, f"{pair.group(1)}={pair.group(2)} turns certificate checks off.")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def audit_config(config: dict) -> AuditResult:
    """Audit every server entry found in a parsed config."""
    result = AuditResult()
    for name, entry in find_servers(config).items():
        result.servers.append(name)
        if not isinstance(entry, dict):
            result.skipped.append((name, "entry is not an object"))
            continue
        result.findings.extend(_ServerAudit(name, entry).run())
    result.findings.sort(key=lambda item: (-RANK[item.severity], item.server, item.rule, item.where))
    return result


def audit_text(text: str) -> AuditResult:
    """Parse and audit config text."""
    return audit_config(load_config(text))
