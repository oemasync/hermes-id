"""
Hermes Agent plugin for hermes-id v1.5.1.

This plugin registers a ``/hermes-id`` slash command that provides
identity management, auth server management, and agent registry admin
directly from within a Hermes session.

The plugin shells out to the ``hermes-id`` CLI tool for all operations.
Interactive commands (init, handshake) provide instructions instead.
"""

import contextlib
import json
import os
import shutil
import subprocess
import sys

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_HERMES_HOME = os.environ.get("HERMES_HOME", os.path.expanduser("~/.hermes"))
_IDENTITY_DIR = os.path.join(_HERMES_HOME, "identity")
_PLUGIN_NAME = "hermes-id"

# The CLI binary
def _find_cli() -> str:
    """Locate the ``hermes-id`` CLI binary."""
    cli = shutil.which("hermes-id")
    if cli:
        return cli
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "hermes_id", "cli.py"),
        os.path.expanduser("~/.local/bin/hermes-id"),
        os.path.join(sys.prefix, "bin", "hermes-id"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return "hermes-id"


# ---------------------------------------------------------------------------
# Help text
# ---------------------------------------------------------------------------

_HELP_TEXT = """\
🔐 **hermes-id v1.5** — Self-Sovereign Identity for this Hermes instance.

**Identity:**
  `/hermes-id status`         — Show identity status
  `/hermes-id show`           — Display full identity card
  `/hermes-id export`         — Get identity card as JSON
  `/hermes-id init`           — Create a new identity (requires terminal)

**Verification:**
  `/hermes-id verify <file>`  — Verify an identity card file
  `/hermes-id sign <file>`    — Sign a file (requires terminal)
  `/hermes-id verify-sig <file> <sig>` — Verify a signature

**Handshake:**
  `/hermes-id connect <host:port>`  — Handshake with a peer
  `/hermes-id listen [--port N]`    — Start handshake server

**Auth Server:**
  `/hermes-id server start [--port 9488]` — Start auth server (background)
  `/hermes-id server stop`              — Stop the auth server

**Agent Registry (requires admin key):**
  `/hermes-id admin list [--status pending]`  — List agents
  `/hermes-id admin approve <did>`            — Approve agent
  `/hermes-id admin deny <did>`               — Deny agent
  `/hermes-id admin status <did>`             — Check agent status

**Help:**
  `/hermes-id help`           — Show this help

**What is hermes-id?**
  Every Hermes instance gets a unique Ed25519 keypair — like a driver's
  license for agents. Present your *identity card* to prove who you are,
  and authenticate with a *challenge-response* protocol.
"""


# ---------------------------------------------------------------------------
# Slash command handler
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Command helpers (extracted from _handle; GitRoll CRITICAL: _handle
# cognitive complexity 133 — flat dispatch to per-command helpers)
# ---------------------------------------------------------------------------

_CLI_TIMEOUT = 15


def _run_cli(argv: list[str], timeout: int = _CLI_TIMEOUT) -> subprocess.CompletedProcess:
    """Run the hermes-id CLI capturing output (shared by identity cmds)."""
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def _fenced(text: str, lang: str = "") -> str:
    """Wrap text in a markdown code fence."""
    return f"```{lang}\n{text}\n```"


def _did_short(did: str, n: int = 24) -> str:
    """Truncate a DID for display."""
    return did[:n]


def _cmd_status(cli: str) -> str:
    result = _run_cli([cli, "status", "--dir", _IDENTITY_DIR])
    if result.returncode != 0:
        return "❌ No identity configured. Use `/hermes-id init`."
    return result.stdout.strip()


def _cmd_show(cli: str) -> str:
    result = _run_cli([cli, "show", "--dir", _IDENTITY_DIR])
    if result.returncode != 0:
        return f"❌ {result.stderr.strip()}"
    return _fenced(result.stdout.strip())


def _cmd_export(cli: str) -> str:
    result = _run_cli([cli, "export", "--dir", _IDENTITY_DIR])
    if result.returncode != 0:
        return f"❌ {result.stderr.strip()}"
    return _fenced(result.stdout.strip(), "json")


def _cmd_init(cli: str) -> str:
    result = _run_cli([cli, "status", "--dir", _IDENTITY_DIR])
    if result.returncode == 0:
        init_cmd = _fenced(f"hermes-id init --force --dir {_IDENTITY_DIR}")
        return f"⚠️  Identity already exists. To overwrite:\n{init_cmd}"
    init_cmd = _fenced(f"hermes-id init --dir {_IDENTITY_DIR}")
    return (
        "🔑 To create a new identity:\n\n"
        f"{init_cmd}\n\n"
        "You'll be prompted for a passphrase (min 8 chars).\n"
        "⚠️  **SAVE YOUR PASSPHRASE** — it cannot be recovered!"
    )


def _cmd_verify(cli: str, cmd_args: list[str]) -> str:
    if not cmd_args:
        return "Usage: `/hermes-id verify <file>` — verify an identity card JSON file."
    file_path = cmd_args[0]
    if not os.path.exists(file_path):
        return f"❌ File not found: {file_path}"
    result = _run_cli([cli, "verify", file_path])
    return result.stdout.strip() or f"❌ {result.stderr.strip()}"


def _cmd_sign(cmd_args: list[str]) -> str:
    if not cmd_args:
        return "Usage: `/hermes-id sign <file>` — sign a file (requires terminal)."
    cmd = _fenced(f"hermes-id sign {cmd_args[0]} --dir {_IDENTITY_DIR}")
    return f"🔑 To sign {cmd_args[0]}, run in terminal:\n\n{cmd}"


def _cmd_verify_sig(cmd_args: list[str]) -> str:
    if len(cmd_args) < 2:
        return "Usage: `/hermes-id verify-sig <file> <sig_file>`"
    cmd = _fenced(
        f"hermes-id verify-sig {cmd_args[0]} {cmd_args[1]} "
        f"--identity {_IDENTITY_DIR}/identity.json"
    )
    return f"To verify, run in terminal:\n\n{cmd}"


def _cmd_connect(cmd_args: list[str]) -> str:
    if not cmd_args:
        return (
            "Usage: `/hermes-id connect <host:port>`\n\n"
            "Perform mutual auth handshake with another Hermes instance."
        )
    target = cmd_args[0]
    cmd = _fenced(f"hermes-id handshake connect {target} --dir {_IDENTITY_DIR}")
    return f"🔗 To handshake with {target}:\n\n{cmd}\n\nYou'll be prompted for your passphrase."


def _parse_listen_port(cmd_args: list[str], default: int = 9487) -> int:
    """Parse `--port N` (tolerates a bad value, keeps the default)."""
    port = default
    if len(cmd_args) >= 2 and cmd_args[0] == "--port":
        with contextlib.suppress(ValueError):
            port = int(cmd_args[1])
    return port


def _cmd_listen(cmd_args: list[str]) -> str:
    port = _parse_listen_port(cmd_args)
    cmd = _fenced(f"hermes-id handshake listen --dir {_IDENTITY_DIR} --port {port}")
    return f"🎧 To start the handshake server:\n\n{cmd}\n\nPress Ctrl+C to stop."


def _parse_flag_pairs(rest: list[str], known: tuple[str, ...]) -> dict[str, str]:
    """Parse `--flag value` pairs for the given flag names."""
    out: dict[str, str] = {}
    for i, arg in enumerate(rest):
        if arg in known and i + 1 < len(rest):
            out[arg] = rest[i + 1]
    return out


def _server_start(cmd_args: list[str]) -> str:
    flags = _parse_flag_pairs(cmd_args[1:], ("--port", "--host"))
    port = int(flags.get("--port", "9488"))
    host = flags.get("--host", "0.0.0.0")
    cmd = _fenced(f"hermes-id server --host {host} --port {port} --dir {_IDENTITY_DIR}")
    return (
        "🔐 To start the auth server:\n\n"
        f"{cmd}\n\n"
        f"Server DID: `{_get_did()}`\n"
        f"API docs: http://{host}:{port}/docs\n"
        "⚠️  Requires HERMES_ID_PASSPHRASE and HERMES_ID_ADMIN_KEY in environment."
    )


def _server_health(cmd_args: list[str]) -> str:
    port = cmd_args[1] if len(cmd_args) > 1 else "9488"
    try:
        import httpx
        r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=5)
    except ImportError:
        return f"Run `curl http://127.0.0.1:{port}/health` to check."
    except Exception as e:
        return f"❌ Server not reachable: {e}"
    if r.status_code == 200:
        data = r.json()
        return (
            f"✅ Auth server running on port {port}\n"
            f"   DID: {data.get('did', 'unknown')}\n"
            f"   Status: {data.get('status', 'unknown')}"
        )
    return f"❌ Server responded with {r.status_code}"


def _cmd_server(cmd_args: list[str]) -> str:
    sub_cmd = cmd_args[0] if cmd_args else "help"
    handlers = {
        "start": lambda: _server_start(cmd_args),
        "stop": lambda: (
            "🛑 To stop the auth server, find its PID:\n\n"
            "```\nps aux | grep 'hermes-id server'\nkill <PID>\n```"
        ),
        "status": lambda: _server_health(cmd_args),
        "health": lambda: _server_health(cmd_args),
        "help": lambda: (
            "**Auth Server commands:**\n\n"
            "  `/hermes-id server start [--port N] [--host HOST]`\n"
            "  `/hermes-id server stop`\n"
            "  `/hermes-id server health [port]`\n"
        ),
    }
    handler = handlers.get(sub_cmd)
    if handler is None:
        return f"Unknown server subcommand: {sub_cmd}\n\n{_HELP_TEXT}"
    return handler()


def _admin_list(admin_cli: str, server_url: str, admin_key: str, rest: list[str]) -> str:
    flags = _parse_flag_pairs(rest, ("--status", "--search"))
    cmd_parts = [admin_cli, "--server", server_url, "--admin-key", admin_key, "list"]
    if flags.get("--status"):
        cmd_parts.extend(["--status", flags["--status"]])
    if flags.get("--search"):
        cmd_parts.extend(["--search", flags["--search"]])
    result = subprocess.run(cmd_parts, capture_output=True, text=True, timeout=_CLI_TIMEOUT)
    if result.returncode != 0:
        return f"❌ {result.stderr.strip()}"
    data = json.loads(result.stdout)
    agents = data.get("agents", [])
    if not agents:
        return f"No agents found (total: {data.get('total', 0)})."
    lines = [f"**Agents** ({data.get('total', 0)} total, page {data.get('page', 1)}/{data.get('pages', 1)})"]
    for a in agents:
        status_icon = {"pending": "⏳", "approved": "✅", "denied": "❌"}.get(a["status"], "❓")
        name = a.get("display_name", "") or a["did"][:20]
        lines.append(f"  {status_icon} `{_did_short(a['did'])}...` — {a['status']} — {name}")
    return "\n".join(lines)


def _admin_action(verb: str, admin_cli: str, server_url: str, admin_key: str, rest: list[str]) -> str:
    """Shared approve/deny path (identical except verb + past tense)."""
    if not rest:
        return f"Usage: `/hermes-id admin {verb} <did>`"
    did = rest[0]
    result = subprocess.run(
        [admin_cli, "--server", server_url, "--admin-key", admin_key, verb, did],
        capture_output=True, text=True, timeout=_CLI_TIMEOUT,
    )
    if result.returncode != 0:
        return f"❌ {result.stderr.strip()}"
    past = {"approve": "Approved", "deny": "Denied"}[verb]
    return f"✅ {past} `{did}`"


def _admin_status(admin_cli: str, server_url: str, admin_key: str, rest: list[str]) -> str:
    if not rest:
        return "Usage: `/hermes-id admin status <did>`"
    did = rest[0]
    result = subprocess.run(
        [admin_cli, "--server", server_url, "--admin-key", admin_key, "status", did],
        capture_output=True, text=True, timeout=_CLI_TIMEOUT,
    )
    if result.returncode != 0:
        return f"❌ {result.stderr.strip()}"
    data = json.loads(result.stdout)
    return (
        f"**Agent Status:** `{_did_short(data['did'])}...`\n"
        f"  Status: {data.get('status', 'unknown')}\n"
        f"  Name: {data.get('display_name', '-')}\n"
        f"  Registered: {data.get('registered_at', '-')}\n"
        f"  Approved: {data.get('approved_at', '-')}"
    )


def _cmd_admin(cmd_args: list[str]) -> str:
    sub_cmd = cmd_args[0] if cmd_args else "help"
    rest = cmd_args[1:]

    admin_key = os.environ.get("HERMES_ID_ADMIN_KEY", "")
    if not admin_key:
        block = _fenced("export HERMES_ID_ADMIN_KEY=your-key\nhermes-id admin ...")
        return (
            "⚠️  HERMES_ID_ADMIN_KEY not set.\n"
            "Set it in the environment or use the `hermes-id-admin` CLI:\n\n"
            f"{block}"
        )

    server_url = os.environ.get("HERMES_ID_SERVER_URL", "http://127.0.0.1:9488")
    admin_cli = shutil.which("hermes-id-admin")
    if not admin_cli:
        return "❌ hermes-id-admin CLI not found. Install with `pip install hermes-id[all]`."

    handlers = {
        "list": lambda: _admin_list(admin_cli, server_url, admin_key, rest),
        "approve": lambda: _admin_action("approve", admin_cli, server_url, admin_key, rest),
        "deny": lambda: _admin_action("deny", admin_cli, server_url, admin_key, rest),
        "status": lambda: _admin_status(admin_cli, server_url, admin_key, rest),
        "help": lambda: (
            "**Admin commands:**\n\n"
            "  `/hermes-id admin list [--status pending] [--search term]`\n"
            "  `/hermes-id admin approve <did>`\n"
            "  `/hermes-id admin deny <did>`\n"
            "  `/hermes-id admin status <did>`\n\n"
            "Requires `HERMES_ID_ADMIN_KEY` and `HERMES_ID_SERVER_URL` env vars."
        ),
    }
    handler = handlers.get(sub_cmd)
    if handler is None:
        return f"Unknown admin subcommand: {sub_cmd}\n\n{_HELP_TEXT}"
    return handler()


def _handle(raw_args: str) -> str:
    """Handle the /hermes-id slash command (flat dispatch table)."""
    args = raw_args.strip().split()
    if not args or args[0] in ("help", "--help", "-h"):
        return _HELP_TEXT

    cmd = args[0]
    cmd_args = args[1:]
    cli = _find_cli()

    handlers = {
        "status": lambda: _cmd_status(cli),
        "show": lambda: _cmd_show(cli),
        "export": lambda: _cmd_export(cli),
        "init": lambda: _cmd_init(cli),
        "verify": lambda: _cmd_verify(cli, cmd_args),
        "sign": lambda: _cmd_sign(cmd_args),
        "verify-sig": lambda: _cmd_verify_sig(cmd_args),
        "verify_sig": lambda: _cmd_verify_sig(cmd_args),
        "connect": lambda: _cmd_connect(cmd_args),
        "listen": lambda: _cmd_listen(cmd_args),
        "server": lambda: _cmd_server(cmd_args),
        "admin": lambda: _cmd_admin(cmd_args),
    }
    handler = handlers.get(cmd)
    if handler is None:
        return f"Unknown command: {cmd}\n\n{_HELP_TEXT}"
    return handler()


def _get_did() -> str:
    """Get the current identity's DID."""
    try:
        result = subprocess.run(
            [_find_cli(), "status", "--dir", _IDENTITY_DIR],
            capture_output=True, text=True, timeout=10,
        )
        for line in result.stdout.split("\n"):
            if "DID:" in line:
                return line.strip()
        return "unknown"
    except Exception:
        return "not configured"


# ---------------------------------------------------------------------------
# Hermes plugin registration
# ---------------------------------------------------------------------------

def register(ctx) -> None:
    """Register the hermes-id plugin with the Hermes Agent."""
    ctx.register_command(
        _PLUGIN_NAME,
        handler=_handle,
        description="Identity management, auth server control, and agent registry admin.",
        args_hint="<status|show|init|export|verify|sign|connect|listen|server|admin|help>",
    )
