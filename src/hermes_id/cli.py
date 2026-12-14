"""
hermes-id CLI — command-line interface for identity management.

Usage::

    hermes-id init                    Create a new identity
    hermes-id show                    Display identity card
    hermes-id export                  Export identity card (JSON)
    hermes-id status                  Show identity status
    hermes-id verify <file>           Verify an identity card
    hermes-id sign <file>             Sign a file/message
    hermes-id verify-sig <file> <sig> Verify a signature
    hermes-id handshake listen        Start handshake server
    hermes-id handshake connect <host:port>  Connect for handshake
"""

import argparse
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

from hermes_id import __version__ as hermes_id_version
from hermes_id.crypto import (
    _b64,
    _unb64,
    sign,
    verify,
)
from hermes_id.handshake import (
    run_handshake_client,
    run_handshake_server,
)
from hermes_id.identity import (
    IdentityCard,
    format_identity_card,
    verify_identity_card,
    verify_key_rotation,
)
from hermes_id.storage import IdentityStorage

# Shared CLI text (GitRoll CRITICAL duplicate-literal smells): single source
# for messages/prompts that were repeated across command handlers.
_PROMPT_PASSPHRASE_FOR_KEY = "Passphrase for private key"
_PROMPT_PASSPHRASE = "Passphrase: "
_MSG_NO_IDENTITY_LONG = "❌ No identity configured. Run `hermes-id init` first."
_MSG_NO_IDENTITY_SHORT = "❌ No identity configured."
_DEFAULT_HANDSHAKE_PORT = 9487


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    # Parent parser with shared arguments
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--dir", help="Identity storage directory")

    parser = argparse.ArgumentParser(
        prog="hermes-id",
        description="Self-Sovereign Identity for Hermes Agent instances",
    )
    parser.add_argument("--version", action="store_true", help="Show version and exit")
    sub = parser.add_subparsers(dest="command")

    # init
    init_p = sub.add_parser("init", parents=[parent], help="Create a new identity card + keypair")
    init_p.add_argument("--password", help="Encryption passphrase (prompts if omitted)")
    init_p.add_argument("--profile", help="Profile name (stored in metadata)")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing identity")

    # rotate
    rotate_p = sub.add_parser(
        "rotate", parents=[parent],
        help="Rotate the identity keypair (new key + transition proof signed by old key)",
    )
    rotate_p.add_argument("--password", help="Passphrase for the current private key (prompts if omitted)")
    rotate_p.add_argument("--note", help="Optional note stored in new identity metadata")
    rotate_p.add_argument("--no-backup", action="store_true", help="Skip backing up the previous key")
    rotate_p.add_argument("--force", action="store_true", help="Skip the confirmation prompt")

    # show
    sub.add_parser("show", parents=[parent], help="Display your identity card")

    # export
    export_p = sub.add_parser("export", parents=[parent], help="Export identity card as JSON")
    export_p.add_argument("output", nargs="?", help="Output file (default: stdout)")

    # status
    sub.add_parser("status", parents=[parent], help="Show identity status")

    # verify
    verify_p = sub.add_parser("verify", parents=[parent], help="Verify an identity card file")
    verify_p.add_argument("file", help="Path to identity card JSON")

    # sign
    sign_p = sub.add_parser("sign", parents=[parent], help="Sign a file with your identity")
    sign_p.add_argument("file", help="File to sign")
    sign_p.add_argument("--password", help=_PROMPT_PASSPHRASE_FOR_KEY)

    # verify-sig
    vs_p = sub.add_parser("verify-sig", parents=[parent], help="Verify a signature against an identity card")
    vs_p.add_argument("file", help="Original file")
    vs_p.add_argument("signature", nargs="?", help="Signature file or base64 string")
    vs_p.add_argument("--signature", dest="signature_opt",
                      help="Signature as base64 string (use this instead of the "
                           "positional when the signature starts with '-' — the "
                           "base64url alphabet includes '-' and '_', which argparse "
                           "would otherwise mistake for an option flag)")
    vs_p.add_argument("--identity", help="Identity card JSON file (required)")

    # handshake
    hs_p = sub.add_parser("handshake", parents=[parent], help="Perform a mutual authentication handshake")
    hs_sub = hs_p.add_subparsers(dest="handshake_cmd", required=True)

    hs_listen = hs_sub.add_parser("listen", parents=[parent], help="Start handshake server (responder)")
    hs_listen.add_argument("--port", type=int, default=_DEFAULT_HANDSHAKE_PORT, help="TCP port")
    hs_listen.add_argument("--host", default="127.0.0.1", help="Bind address")
    hs_listen.add_argument("--password", help=_PROMPT_PASSPHRASE_FOR_KEY)

    hs_connect = hs_sub.add_parser("connect", parents=[parent], help="Connect to a handshake server")
    hs_connect.add_argument("target", help="host:port to connect to")
    hs_connect.add_argument("--password", help=_PROMPT_PASSPHRASE_FOR_KEY)
    hs_connect.add_argument("--peer-did", help="Expected peer DID")

    # server
    server_p = sub.add_parser(
        "server", parents=[parent],
        help="Start the HTTP Auth Server (FastAPI) — challenge-response auth, agent registry, token issuance",
    )
    server_p.add_argument("--port", type=int, default=9488, help="TCP port (default: 9488)")
    server_p.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    server_p.add_argument("--db", help="Path to agent registry database (default: agent_registry.db)")
    server_p.add_argument("--token-ttl", type=int, default=86400, help="Token lifetime in seconds (default: 86400)")
    server_p.add_argument("--rate-limit-max", type=int, default=30, help="Max requests per IP per window (default: 30)")
    server_p.add_argument("--rate-limit-window", type=float, default=60.0, help="Rate-limit window in seconds (default: 60)")
    server_p.add_argument("--admin-key", help="Admin API key for approving/denying agents (default: random)")
    server_p.add_argument("--cors-origins", default="*", help="Comma-separated CORS allowed origins (default: *)")
    server_p.add_argument("--tls-cert", help="Path to TLS certificate (PEM) — enables HTTPS")
    server_p.add_argument("--tls-key", help="Path to TLS private key (PEM) for the certificate")

    # register (bootstrap Path A — pre-provision our agents for a project)
    reg_p = sub.add_parser(
        "register", parents=[parent],
        help="Register this agent with an auth server, requesting project access (bootstrap)",
    )
    reg_p.add_argument("--server", default=os.environ.get("HERMES_AUTH_SERVER_URL", ""),
                       help="Auth server URL (default: HERMES_AUTH_SERVER_URL env)")
    reg_p.add_argument("--for", dest="projects", action="append", metavar="PROJECT",
                       help="Request access for a project (audience). Repeatable.")
    reg_p.add_argument("--scope", choices=("global", "project"), default="project",
                       help="License-model scope: 'global' (approved everywhere, services decide locally) or 'project' (legacy). Default: project")
    reg_p.add_argument("--display-name", help="Human-readable name for this agent")
    reg_p.add_argument("--password", help="Passphrase for the private key (default: HERMES_ID_PASSPHRASE env)")

    # mcp
    sub.add_parser(
        "mcp", parents=[parent],
        help="Start the MCP stdio server for agent-to-agent auth tools",
    )

    argv = _normalize_verify_sig_argv(argv)
    args = parser.parse_args(argv)
    return _dispatch(args)


def _normalize_verify_sig_argv(argv: list[str] | None) -> list[str] | None:
    """Rewrite ``verify-sig <file> <sig>`` when ``<sig>`` starts with '-'.

    The base64url alphabet includes '-' and '_', so a valid signature can
    begin with a dash. argparse treats a leading-dash positional as an
    option flag and fails with SystemExit(2). Rewriting the positional to
    the explicit ``--signature=<value>`` (equals) form makes the intent
    unambiguous, so ``hermes-id verify-sig msg -abc... --identity card``
    just works.
    """
    if not argv:
        return argv
    if len(argv) < 2 or argv[0] != "verify-sig":
        return argv
    return _rewrite_verify_sig_argv(argv)


def _rewrite_verify_sig_argv(argv: list[str]) -> list[str]:
    """Normalize verify-sig argv so a leading-dash signature is never
    mistaken for an option flag.

    Two cases:
    - ``verify-sig <file> <sig>`` positional: rewrite to
      ``verify-sig <file> --signature=<sig>``.
    - ``verify-sig <file> --signature <sig>`` separate-arg option: rewrite
      to the equals-form ``--signature=<sig>`` (argparse treats a
      leading-dash value after ``--signature`` as another option).
    """
    positional: list[str] = []
    options: list[str] = []

    def _append_signature_option(tok: str, val: str) -> None:
        # GitRoll MAJOR (duplicate branch): a leading-dash signature value
        # must always use the equals form, whether it arrived as a
        # separate-arg option or (below) as the second positional.
        if val.startswith("-"):
            options.append(f"--signature={val}")
        else:
            options.extend([tok, val])

    i = 1  # skip the subcommand
    seen_file = False
    while i < len(argv):
        tok = argv[i]
        if tok in ("--dir", "--identity"):
            options.extend([tok, argv[i + 1]])
            i += 2
        elif tok == "--signature":
            # Separate-arg form; if the value starts with '-', merge into
            # equals-form so argparse consumes it as the option's value.
            _append_signature_option(tok, argv[i + 1])
            i += 2
        elif tok.startswith("--signature="):
            options.append(tok)
            i += 1
        elif tok.startswith("-") and not seen_file:
            # Before the file positional, a dash token is an option.
            options.append(tok)
            i += 1
        else:
            # Positional: file first, then signature (a signature MAY start
            # with '-' — once we've seen the file, treat the next token as
            # the signature positional even if it looks like an option).
            positional.append(tok)
            seen_file = True
            i += 1

    # A leading-dash value after `--signature` was already merged above;
    # if the caller used the positional form with a leading-dash sig, move
    # it into the option form too.
    if len(positional) >= 2 and positional[1].startswith("-"):
        file_ = positional[0]
        sig = positional[1]
        return ["verify-sig", file_, *options, f"--signature={sig}"]

    return ["verify-sig", *positional, *options]


# Command name -> handler. A plain table keeps _dispatch's cognitive
# complexity flat (GitRoll CRITICAL: chain of 13 conditionals, plus mixed
# bare `command` vs `args.command` references).
_COMMAND_HANDLERS = {
    "init": lambda a: _cmd_init(a),
    "rotate": lambda a: _cmd_rotate(a),
    "show": lambda a: _cmd_show(a),
    "export": lambda a: _cmd_export(a),
    "status": lambda a: _cmd_status(a),
    "verify": lambda a: _cmd_verify(a),
    "sign": lambda a: _cmd_sign(a),
    "verify-sig": lambda a: _cmd_verify_sig(a),
    "handshake": lambda a: _cmd_handshake(a),
    "server": lambda a: _cmd_server(a),
    "register": lambda a: _cmd_register(a),
    "mcp": lambda a: _cmd_mcp(),
}


def _dispatch(args: argparse.Namespace) -> int:
    """Route parsed args to the correct handler."""
    try:
        if getattr(args, "version", False):
            print(f"hermes-id {hermes_id_version}")
            return 0

        command = getattr(args, "command", None)
        if not command:
            print("Usage: hermes-id <command> [options]\n"
                  "Run `hermes-id --help` for available commands.", file=sys.stderr)
            return 2

        handler = _COMMAND_HANDLERS.get(command)
        if handler is None:  # pragma: no cover — argparse validates subcommands
            print(f"Unknown command: {command}")
            return 1
        return handler(args)
    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

def _get_storage(args: argparse.Namespace) -> IdentityStorage:
    """Build storage object from CLI args."""
    directory = getattr(args, "dir", None)
    return IdentityStorage(directory=directory)


def _prompt_password(prompt: str = _PROMPT_PASSPHRASE) -> str:
    """Prompt for a passphrase with confirmation."""
    import getpass
    while True:
        p1 = getpass.getpass(prompt)
        if len(p1) < 8:
            print("❌ Passphrase must be at least 8 characters.", file=sys.stderr)
            continue
        p2 = getpass.getpass("Confirm: ")
        if p1 != p2:
            print("❌ Passphrases don't match.", file=sys.stderr)
            continue
        return p1


def _cmd_init(args: argparse.Namespace) -> int:
    """Initialize a new identity."""
    storage = _get_storage(args)

    if storage.exists() and not args.force:
        print(
            "❌ Identity already exists. Use --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    password = args.password
    if not password:
        password = os.environ.get("HERMES_ID_PASSPHRASE") or ""
    if not password:
        password = _prompt_password()

    metadata = {}
    if args.profile:
        metadata["profile"] = args.profile

    card = storage.create(password, metadata=metadata)
    print()
    print(format_identity_card(card))
    print()
    print(f"✅ Identity created at {storage._dir}")
    print(f"   DID: {card.id}")
    print("   Card valid: ✅")
    print()
    print("⚠️  KEEP YOUR PASSPHRASE SAFE. It cannot be recovered.")
    print("   Your identity card (public) can be shared freely.")
    return 0


def _cmd_rotate(args: argparse.Namespace) -> int:
    """Rotate the identity keypair."""
    storage = _get_storage(args)

    if not storage.exists():
        print(
            _MSG_NO_IDENTITY_LONG,
            file=sys.stderr,
        )
        return 1

    password = args.password
    if not password:
        password = os.environ.get("HERMES_ID_PASSPHRASE") or ""
    if not password:
        password = _prompt_password("Current passphrase: ")

    old_card = storage.get_identity_card()

    if not args.force:
        print("⚠️  This will replace your current identity:")
        print(f"      Old DID: {old_card.did_short}")
        print("      New DID: (generated)")
        try:
            answer = input("   Continue? [y/N] ").strip().lower()
        except EOFError:
            answer = "n"
        if answer not in ("y", "yes"):
            print("❌ Rotation cancelled.")
            return 1

    metadata = {}
    if getattr(args, "note", None):
        metadata["note"] = args.note

    card = storage.rotate(
        password=password,
        metadata=metadata,
        keep_backup=not args.no_backup,
    )

    print()
    print(format_identity_card(card))
    print()
    print(f"✅ Key rotated. New DID: {card.id}")
    print(f"   Previous: {old_card.id}")
    print(f"   Transition proof: {'✅ valid' if verify_key_rotation(card) else '❌ missing'}")
    if not args.no_backup:
        print(f"   Backup of old key: {storage._dir / 'rotated'}")
    print()
    print("⚠️  Update every service that pins your DID to the new one.")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    """Display identity card."""
    storage = _get_storage(args)
    if not storage.exists():
        print(_MSG_NO_IDENTITY_LONG, file=sys.stderr)
        return 1
    card = storage.get_identity_card()
    print()
    print(format_identity_card(card))
    print()
    if card.metadata:
        print("Metadata:")
        for k, v in card.metadata.items():
            print(f"  {k}: {v}")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    """Export identity card as JSON."""
    storage = _get_storage(args)
    if not storage.exists():
        print(_MSG_NO_IDENTITY_SHORT, file=sys.stderr)
        return 1
    card = storage.get_identity_card()
    output = card.to_json()
    if args.output:
        Path(args.output).write_text(output)
        print(f"✅ Identity card exported to {args.output}")
    else:
        print(output)
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    """Show identity status."""
    storage = _get_storage(args)
    print(storage.show_status())
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    """Verify an identity card file."""
    try:
        raw = Path(args.file).read_text()
        card = IdentityCard.from_json(raw)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"❌ Cannot read identity card: {e}", file=sys.stderr)
        return 1

    valid = verify_identity_card(card)
    print()
    print(format_identity_card(card))
    print()
    if valid:
        print("✅ Identity card is VALID (self-signature verified)")
        return 0
    else:
        print("❌ Identity card is INVALID (signature mismatch or missing)")
        return 1


def _cmd_sign(args: argparse.Namespace) -> int:
    """Sign a file with your identity."""
    storage = _get_storage(args)
    if not storage.exists():
        print(_MSG_NO_IDENTITY_LONG, file=sys.stderr)
        return 1

    password = args.password
    if not password:
        password = os.environ.get("HERMES_ID_PASSPHRASE") or ""
    if not password:
        import getpass
        password = getpass.getpass(_PROMPT_PASSPHRASE)

    try:
        with storage.use_key(password) as private_key:
            file_path = Path(args.file)
            data = file_path.read_bytes()
            signature = sign(private_key, data)
    except Exception as e:
        print(f"❌ Cannot unlock identity: {e}", file=sys.stderr)
        return 1

    sig_b64 = _b64(signature)

    # Write signature alongside file
    sig_path = file_path.with_suffix(file_path.suffix + ".sig")
    sig_path.write_text(sig_b64)
    print(f"✅ Signed {args.file}")
    print(f"   Signature: {sig_b64[:32]}...")
    print(f"   Saved to:  {sig_path}")
    return 0


def _cmd_verify_sig(args: argparse.Namespace) -> int:
    """Verify a signature."""
    if not args.identity:
        print("❌ --identity is required to verify a signature.", file=sys.stderr)
        return 1

    try:
        raw = Path(args.identity).read_text()
        card = IdentityCard.from_json(raw)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"❌ Cannot read identity card: {e}", file=sys.stderr)
        return 1

    # Read signature (--signature flag wins; positional accepts a base64
    # string or a file path)
    sig_param = args.signature_opt or args.signature
    if not sig_param:
        print("❌ Signature required: pass it positionally or via --signature.", file=sys.stderr)
        return 1
    sig_b64 = (
        Path(sig_param).read_text().strip()
        if Path(sig_param).exists()
        else sig_param
    )

    try:
        sig_bytes = _unb64(sig_b64)
    except Exception as e:
        print(f"❌ Invalid signature encoding: {e}", file=sys.stderr)
        return 1

    # Recover public key from identity card
    pub_b64 = card.public_key_multibase
    if not pub_b64:
        print("❌ Identity card has no public key.", file=sys.stderr)
        return 1

    try:
        pub_raw = _unb64(pub_b64[1:])  # strip multibase prefix 'u'
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
    except Exception as e:
        print(f"❌ Cannot parse public key: {e}", file=sys.stderr)
        return 1

    data = Path(args.file).read_bytes()
    if verify(public_key, data, sig_bytes):
        print("✅ Signature VALID")
        print(f"   Signed by: {card.did_short}")
        print("   Key type:  Ed25519")
        return 0
    else:
        print("❌ Signature INVALID")
        return 1


def _unlock_for_handshake(args: argparse.Namespace):
    """Resolve storage + private key for a handshake command.

    Returns (identity_card, private_key) or None after printing the error.
    Extracted to flatten _cmd_handshake (GitRoll CRITICAL: complexity 20).
    """
    storage = _get_storage(args)
    if not storage.exists():
        print(_MSG_NO_IDENTITY_LONG, file=sys.stderr)
        return None

    password = args.password or os.environ.get("HERMES_ID_PASSPHRASE") or ""
    if not password:
        import getpass
        password = getpass.getpass(_PROMPT_PASSPHRASE)

    try:
        private_key = storage.unlock(password)
    except Exception as e:
        print(f"❌ Cannot unlock identity: {e}", file=sys.stderr)
        return None
    return storage.get_identity_card(), private_key


def _handshake_connect(args: argparse.Namespace, identity_card, private_key) -> int:
    """`handshake connect` — parse host:port and run the client."""
    target = args.target
    if ":" in target:
        host, port_str = target.rsplit(":", 1)
        port = int(port_str)
    else:
        host, port = target, _DEFAULT_HANDSHAKE_PORT

    print(f"🔗 Connecting to {host}:{port}...")

    # peer_did pinning is enforced inside run_handshake_client
    # (expected_peer_did) — do not duplicate it in a local on_verify.
    success, _, session_key = run_handshake_client(
        identity_card=identity_card,
        private_key=private_key,
        peer_did=getattr(args, "peer_did", "") or "",
        host=host,
        port=port,
    )
    if not success:
        return 1
    print("✅ Handshake successful!")
    if session_key:
        print(f"   Session key: {_b64(session_key)[:16]}...")
    return 0


def _cmd_handshake(args: argparse.Namespace) -> int:
    """Handle handshake subcommands."""
    unlocked = _unlock_for_handshake(args)
    if unlocked is None:
        return 1
    identity_card, private_key = unlocked

    if args.handshake_cmd == "listen":
        print("🎧 Starting handshake server...")
        run_handshake_server(
            identity_card=identity_card,
            private_key=private_key,
            host=getattr(args, "host", "127.0.0.1"),
            port=args.port,
        )
        return 0
    if args.handshake_cmd == "connect":
        return _handshake_connect(args, identity_card, private_key)
    return 1


def _cmd_server(args: argparse.Namespace) -> int:
    """Start the HTTP Auth Server."""
    try:
        from hermes_id.server import AuthServer
    except ImportError as e:
        print(f"❌ Cannot start server: {e}", file=sys.stderr)
        print("   Install: pip install 'hermes-id[server]'", file=sys.stderr)
        return 1

    server = AuthServer(
        identity_dir=args.dir,
        db_path=args.db,
        token_ttl=args.token_ttl,
        admin_key=args.admin_key,
        cors_origins=args.cors_origins.split(",") if args.cors_origins else None,
        rate_limit_max=args.rate_limit_max,
        rate_limit_window=args.rate_limit_window,
    )
    server.run(
        host=args.host,
        port=args.port,
        ssl_certfile=args.tls_cert,
        ssl_keyfile=args.tls_key,
    )
    return 0


def _cmd_register(args: argparse.Namespace) -> int:
    """Register this agent with an auth server, requesting project access.

    Bootstrap Path A: run once per (agent, project) pair at scaffold time.
    The agent appears in the registry as ``pending`` with the requested
    projects; an admin (or a scoped admin key) approves it, after which the
    agent can ``AuthFlow.login(aud=project)`` and get scoped tokens.
    """
    try:
        from hermes_id.auth_client import AuthClient
    except ImportError as e:
        print(f"❌ Cannot register: {e}", file=sys.stderr)
        return 1

    if not args.server:
        print(
            "❌ No auth server URL. Pass --server or set HERMES_AUTH_SERVER_URL.",
            file=sys.stderr,
        )
        return 1

    projects = args.projects or []
    if not projects:
        print(
            "⚠️  No --for <project> given — agent will be registered without "
            "any project scoping (approvers won't see it in project filters).",
            file=sys.stderr,
        )

    storage = _get_storage(args)
    if not storage.exists():
        print(_MSG_NO_IDENTITY_LONG, file=sys.stderr)
        return 1

    client = AuthClient(args.server, identity_dir=args.dir)
    try:
        card = storage.get_identity_card()
        display_name = args.display_name or f"hermes-agent-{card.did_short.split(':')[-1][:8]}"
        result = client.register_agent(
            card.id,
            display_name=display_name,
            projects=projects,
            scope=getattr(args, "scope", "project"),
        )
    finally:
        client.close()

    status = result.get("status", "?")
    print(f"✅ Registered {card.id}")
    print(f"   Status:   {status}")
    if projects:
        print(f"   Projects: {', '.join(projects)}")
    if status == "pending":
        print("   Awaiting admin approval. Approve with:")
        print(f"   hermes-id-admin --server {args.server} approve {card.id} --for <project>")
    return 0


def _cmd_mcp() -> int:
    """Start the MCP stdio server."""
    try:
        from hermes_id.mcp_server import main as mcp_main
    except ImportError as e:
        print(f"❌ Cannot start MCP server: {e}", file=sys.stderr)
        print("   Install: pip install 'hermes-id[mcp]'", file=sys.stderr)
        return 1

    mcp_main()
    return 0


if __name__ == "__main__":  # pragma: no cover — entrypoint guard
    sys.exit(main())

__all__ = ["main"]
