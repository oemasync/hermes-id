"""
Tests for the handshake protocol.

Covers: full handshake flow (in-process), error cases, transport helpers.
"""

import json
import socket
import threading
import time

import pytest

from hermes_id.crypto import (
    _b64,
    _unb64,
    generate_challenge,
    generate_keypair,
)
from hermes_id.handshake import (
    HandshakeError,
    HandshakeMessage,
    HandshakeProtocol,
    recv_message,
    run_handshake_client,
    run_handshake_server,
    send_message,
)
from hermes_id.identity import (
    create_identity,
)


def _free_port() -> int:
    """Return an available TCP port (bind port 0, read, release). Tiny
    race window is acceptable for tests; beats hardcoded ports that
    collide under concurrent runs."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def alice():
    private, public = generate_keypair()
    card = create_identity(private, public, metadata={"name": "Alice"})
    return private, card


@pytest.fixture
def bob():
    private, public = generate_keypair()
    card = create_identity(private, public, metadata={"name": "Bob"})
    return private, card


# ---------------------------------------------------------------------------
# Message encoding/decoding
# ---------------------------------------------------------------------------

class TestHandshakeMessage:
    def test_encode_decode(self):
        msg = HandshakeMessage("hello", {"version": "1.0", "from": "did:hermes:test"})
        data = msg.encode()
        decoded = HandshakeMessage.decode(data)
        assert decoded.msg_type == "hello"
        assert decoded.payload["version"] == "1.0"
        assert decoded.payload["from"] == "did:hermes:test"

    def test_encode_large_message(self):
        msg = HandshakeMessage("test", {"data": "x" * 70000})
        with pytest.raises(ValueError):
            msg.encode()

    def test_decode_short_buffer(self):
        with pytest.raises(ValueError):
            HandshakeMessage.decode(b"abc")

    def test_decode_truncated(self):
        data = b"\x00\x00\x00\x10" + b"x" * 5  # claims 16 bytes, only 5 provided
        with pytest.raises(ValueError, match="Truncated"):
            HandshakeMessage.decode(data)

    def test_error_message(self):
        msg = HandshakeMessage("error", {"error": "Something went wrong"})
        data = msg.encode()
        decoded = HandshakeMessage.decode(data)
        assert decoded.msg_type == "error"
        assert "Something went wrong" in str(decoded.payload)


# ---------------------------------------------------------------------------
# Full Handshake (in-process, no transport)
# ---------------------------------------------------------------------------

class TestHandshakeProtocol:
    def test_full_handshake(self, alice, bob):
        """Complete mutual authentication, no session key."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        # Alice initiates
        alice_hp = HandshakeProtocol(alice_card, alice_private, is_responder=False)

        # Bob listens
        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)

        # 1. Alice sends HELLO
        hello = alice_hp.start()
        assert hello.msg_type == "hello"
        assert hello.payload["from"] == alice_card.id

        # 2. Bob receives HELLO, sends CHALLENGE
        challenge = bob_hp.handle_message(hello)
        assert challenge.msg_type == "challenge"
        assert challenge.payload.get("from") == bob_card.id
        assert "challenge" in challenge.payload
        assert "signature" in challenge.payload

        # 3. Alice receives CHALLENGE, sends AUTH
        auth = alice_hp.handle_message(challenge)
        assert auth.msg_type == "auth"
        assert auth.payload.get("signature") is not None
        assert auth.payload.get("identity_card") is not None

        # 4. Bob receives AUTH, sends CONFIRM
        confirm = bob_hp.handle_message(auth)
        assert confirm.msg_type == "confirm"
        assert confirm.payload.get("status") in ("ok", "session_established")

        # 5. Alice receives CONFIRM
        _final = alice_hp.handle_message(confirm)

        # Both should be authenticated
        assert alice_hp.is_authenticated is True
        assert bob_hp.is_authenticated is True

        # Bob should have Alice's verified card
        assert bob_hp.peer_card is not None
        assert bob_hp.peer_card.id == alice_card.id
        assert bob_hp.peer_did_verified is True

        # Alice should have Bob's verified card
        assert alice_hp.peer_card is not None
        assert alice_hp.peer_card.id == bob_card.id

    def test_full_handshake_with_session_key(self, alice, bob):
        """Complete mutual authentication with X25519 session key."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        alice_hp = HandshakeProtocol(alice_card, alice_private, is_responder=False)
        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)

        # Run handshake
        alice_hp.handle_message(bob_hp.handle_message(
            alice_hp.handle_message(bob_hp.handle_message(alice_hp.start()))
        ))

        # Both should have session keys
        assert alice_hp.session_key is not None
        assert len(alice_hp.session_key) == 32  # AES-256 key

    def test_handshake_rejects_wrong_identity(self, alice, bob):
        """Bob should reject Alice if she can't prove her identity."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        # Create an imposter: wrong private key with Alice's card
        imposter_key, _ = generate_keypair()

        # Bob initiates normally
        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)

        # Alice starts with correct hello
        alice_hp = HandshakeProtocol(alice_card, alice_private, is_responder=False)
        hello = alice_hp.start()
        challenge = bob_hp.handle_message(hello)

        # But Alice signs with WRONG key -> create a custom auth message
        auth_msg = HandshakeMessage("auth", {
            "identity_card": alice_card.to_json(),
            "challenge": challenge.payload["challenge"],
            "signature": _b64(imposter_key.sign(
                _unb64(challenge.payload["challenge"]) + bob_card.id.encode("utf-8")
            )),
        })

        # Bob should reject
        result = bob_hp.handle_message(auth_msg)
        assert result.msg_type == "error"

    def test_handshake_rejects_tampered_card(self, alice, bob):
        """Bob should reject if identity card has been tampered."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)
        alice_hp = HandshakeProtocol(alice_card, alice_private, is_responder=False)

        hello = alice_hp.start()
        challenge = bob_hp.handle_message(hello)

        # Tamper with Alice's card before sending
        tampered_card = alice_card.to_json().replace(
            alice_card.id,
            "did:hermes:EvilDid123"
        )

        auth_msg = HandshakeMessage("auth", {
            "identity_card": tampered_card,
            "challenge": challenge.payload["challenge"],
            "signature": _b64(alice_private.sign(
                _unb64(challenge.payload["challenge"]) + bob_card.id.encode("utf-8")
            )),
        })

        result = bob_hp.handle_message(auth_msg)
        assert result.msg_type == "error"
        assert "self-signature" in result.payload.get("error", "")

    def test_handshake_out_of_order(self, alice, bob):
        """Protocol should reject out-of-sequence messages."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)

        # Send AUTH without HELLO/CHALLENGE
        result = bob_hp.handle_message(HandshakeMessage("auth", {
            "identity_card": alice_card.to_json(),
            "challenge": _b64(generate_challenge()),
            "signature": "fake",
        }))
        assert result.msg_type == "error"

    def test_handshake_unknown_message_type(self, alice, bob):
        alice_private, alice_card = alice
        bob_private, bob_card = bob
        bob_hp = HandshakeProtocol(bob_card, bob_private, is_responder=True)
        result = bob_hp.handle_message(HandshakeMessage("unknown", {}))
        assert result.msg_type == "error"

    def test_callbacks_are_called(self, alice, bob):
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        verify_called = []
        confirm_called = []

        def on_verify(card):
            verify_called.append(card.id)
            return True

        def on_confirm(card, key):
            confirm_called.append(card.id)

        alice_hp = HandshakeProtocol(
            alice_card, alice_private, is_responder=False,
            on_verify=on_verify, on_confirm=on_confirm,
        )
        bob_hp = HandshakeProtocol(
            bob_card, bob_private, is_responder=True,
            on_verify=on_verify, on_confirm=on_confirm,
        )

        alice_hp.handle_message(bob_hp.handle_message(
            alice_hp.handle_message(bob_hp.handle_message(alice_hp.start()))
        ))

        assert len(verify_called) >= 1  # at least one side verified
        # Both sides confirm, but who fires on_confirm depends on flow
        # Bob fires on_confirm in _handle_auth when sending CONFIRM
        # Alice fires on_confirm in _handle_confirm when receiving CONFIRM
        assert len(confirm_called) >= 1  # at least one side confirmed


# ---------------------------------------------------------------------------
# TCP Transport Integration
# ---------------------------------------------------------------------------

class TestTCPTransport:
    def test_send_recv_loopback(self):
        """Test send_message/recv_message over a real TCP socket."""
        import socket
        import threading

        server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_sock.bind(("127.0.0.1", 0))
        server_sock.listen(1)
        port = server_sock.getsockname()[1]

        received = []

        def server():
            conn, _ = server_sock.accept()
            msg = recv_message(conn)
            received.append(msg)
            # Echo back
            send_message(conn, msg)
            conn.close()

        t = threading.Thread(target=server, daemon=True)
        t.start()
        time.sleep(0.1)

        client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_sock.connect(("127.0.0.1", port))

        original = HandshakeMessage("hello", {"version": "1.0", "test": True})
        send_message(client_sock, original)

        response = recv_message(client_sock)
        client_sock.close()
        server_sock.close()

        assert len(received) == 1
        assert received[0].msg_type == "hello"
        assert response.msg_type == "hello"

class TestHandshakeIntegration:
    def test_tcp_handshake_with_helpers(self, alice, bob):
        """Use run_handshake_server and run_handshake_client."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        port = _free_port()

        # Start Bob's server in a thread
        stop_event = threading.Event()
        server_thread = threading.Thread(
            target=lambda: run_handshake_server(
                bob_card, bob_private,
                host="127.0.0.1", port=port,
                stop_event=stop_event,
            ),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.3)  # wait for server to start

        # Alice connects
        success, peer_card, session_key = run_handshake_client(
            alice_card, alice_private,
            peer_did=bob_card.id,
            host="127.0.0.1", port=port,
        )

        stop_event.set()
        time.sleep(0.1)

        assert success is True
        assert peer_card is not None
        assert peer_card.id == bob_card.id
        # Session key may or may not be set depending on protocol flow

    def test_tcp_handshake_rejects_wrong_peer(self, alice, bob):
        """Handshake should fail if peer DID doesn't match expected."""
        alice_private, alice_card = alice
        bob_private, bob_card = bob

        port = _free_port()

        stop_event = threading.Event()
        server_thread = threading.Thread(
            target=lambda: run_handshake_server(
                bob_card, bob_private,
                host="127.0.0.1", port=port,
                stop_event=stop_event,
            ),
            daemon=True,
        )
        server_thread.start()
        time.sleep(0.3)

        # Alice connects expecting a different DID
        success, peer_card, _ = run_handshake_client(
            alice_card, alice_private,
            peer_did="did:hermes:WrongExpectedDID",
            host="127.0.0.1", port=port,
        )

        stop_event.set()

        # peer_did is now enforced by the client (GitRoll MAJOR: it was
        # accepted and ignored).
        assert success is False  # peer_did enforced by client


# ---------------------------------------------------------------------------
# Protocol error-path coverage (the defensive branches)
# ---------------------------------------------------------------------------

def _alice_hp(alice, is_responder=False):
    private, card = alice
    return HandshakeProtocol(card, private, is_responder=is_responder)


class TestMessageEncodeDecodeErrors:
    def test_decode_too_large(self):
        import struct

        from hermes_id.handshake import _MAX_MESSAGE_SIZE

        oversized = struct.pack("!I", _MAX_MESSAGE_SIZE + 1) + b"x" * 16
        with pytest.raises(ValueError):
            HandshakeMessage.decode(oversized)


class TestProtocolSequenceErrors:
    def test_hello_when_not_responder(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        resp = hp.handle_message(HandshakeMessage(msg_type="hello", payload={"from": "x"}))
        assert resp.msg_type == "error"
        assert "Not a responder" in resp.payload["error"]

    def test_hello_out_of_sequence(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp.start()  # moves state to HELLO_SENT (not IDLE)
        resp = hp.handle_message(HandshakeMessage(msg_type="hello", payload={"from": "x"}))
        assert resp.msg_type == "error"
        assert "out of sequence" in resp.payload["error"]

    def test_challenge_when_responder(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        resp = hp.handle_message(HandshakeMessage(msg_type="challenge", payload={}))
        assert resp.msg_type == "error"
        assert "Not an initiator" in resp.payload["error"]

    def test_challenge_out_of_sequence(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        resp = hp.handle_message(HandshakeMessage(msg_type="challenge", payload={}))
        assert resp.msg_type == "error"
        assert "out of sequence" in resp.payload["error"]

    def test_challenge_malformed(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        hp.start()
        resp = hp.handle_message(HandshakeMessage(msg_type="challenge", payload={"from": "x"}))
        assert resp.msg_type == "error"
        assert "Malformed" in resp.payload["error"]

    def test_auth_when_not_responder(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        resp = hp.handle_message(HandshakeMessage(msg_type="auth", payload={}))
        assert resp.msg_type == "error"
        assert "Not a responder" in resp.payload["error"]

    def test_auth_out_of_sequence(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        resp = hp.handle_message(HandshakeMessage(msg_type="auth", payload={}))
        assert resp.msg_type == "error"
        assert "out of sequence" in resp.payload["error"]

    def test_auth_missing_card(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT  # reach the card check
        resp = hp.handle_message(HandshakeMessage(msg_type="auth", payload={}))
        assert resp.msg_type == "error"
        assert "Missing identity card" in resp.payload["error"]

    def test_auth_invalid_card_json(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT
        resp = hp.handle_message(HandshakeMessage(msg_type="auth", payload={"identity_card": "not json"}))
        assert resp.msg_type == "error"
        assert "Invalid identity card" in resp.payload["error"]

    def test_auth_invalid_self_signature(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT
        alice_private, alice_card = alice
        import json as _json

        bad = _json.loads(alice_card.to_json())
        bad["proof"]["signatureValue"] = bad["proof"]["signatureValue"][:-4] + "AAAA"
        resp = hp.handle_message(HandshakeMessage(
            msg_type="auth",
            payload={"identity_card": _json.dumps(bad), "signature": _b64(b"x" * 64)},
        ))
        assert resp.msg_type == "error"
        assert "self-signature" in resp.payload["error"]

    def test_auth_missing_signature(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT
        alice_private, alice_card = alice
        resp = hp.handle_message(HandshakeMessage(
            msg_type="auth",
            payload={"identity_card": alice_card.to_json()},
        ))
        assert resp.msg_type == "error"
        assert "Missing authentication signature" in resp.payload["error"]

    def test_auth_card_without_key_fails_at_self_signature(self, alice, bob):
        """A card whose verification_method is empty is rejected at the
        self-signature stage (verify_identity_card requires a public key),
        so it can never reach the auth signature check."""
        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT
        alice_private, alice_card = alice
        import json as _json

        no_key = _json.loads(alice_card.to_json())
        no_key["verification_method"] = []
        resp = hp._handle_auth(HandshakeMessage(
            msg_type="auth",
            payload={"identity_card": _json.dumps(no_key), "signature": _b64(b"x" * 64)},
        ))
        assert resp.msg_type == "error"
        # Effective rejection: self-signature cannot be verified without a key
        assert "self-signature" in resp.payload["error"]

    def test_auth_on_verify_rejects(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        hp.on_verify = lambda card: False  # application policy rejects
        alice_private, alice_card = alice

        # Responder: hello → challenge
        hello = HandshakeMessage(msg_type="hello", payload={"from": alice_card.id})
        challenge_resp = hp._handle_hello(hello)
        assert challenge_resp.msg_type == "challenge"
        hp._challenge = _unb64(challenge_resp.payload["challenge"])

        # Initiator: challenge → auth
        initiator = _alice_hp(alice, is_responder=False)
        initiator._state = initiator._state.__class__.HELLO_SENT
        initiator._challenge = hp._challenge
        initiator.peer_did = bob[1].id
        auth_msg = initiator._handle_challenge(challenge_resp)
        assert auth_msg.msg_type == "auth"

        resp = hp._handle_auth(auth_msg)
        assert resp.msg_type == "error"
        assert "rejected by application policy" in resp.payload["error"]

    def test_confirm_when_responder(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        resp = hp.handle_message(HandshakeMessage(msg_type="confirm", payload={}))
        assert resp.msg_type == "error"
        assert "Not an initiator" in resp.payload["error"]

    def test_confirm_missing_card(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        resp = hp.handle_message(HandshakeMessage(msg_type="confirm", payload={}))
        assert resp.msg_type == "error"
        assert "Missing responder identity card" in resp.payload["error"]

    def test_confirm_invalid_card(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        resp = hp.handle_message(HandshakeMessage(msg_type="confirm", payload={"identity_card": "garbage"}))
        assert resp.msg_type == "error"
        assert "Invalid responder identity card" in resp.payload["error"]

    def test_confirm_missing_signature(self, alice, bob):
        hp = _alice_hp(alice, is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        bob_private, bob_card = bob
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={"identity_card": bob_card.to_json()},
        ))
        assert resp.msg_type == "error"
        assert "Missing confirmation signature" in resp.payload["error"]

    def test_error_message_raises(self, alice, bob):
        hp = _alice_hp(bob, is_responder=True)
        with pytest.raises(HandshakeError) as exc:
            hp.handle_message(HandshakeMessage(msg_type="error", payload={"error": "peer exploded"}))
        assert "peer exploded" in str(exc.value)


class TestRecvMessageErrors:
    def test_recv_connection_closed(self):
        a, b = socket.socketpair()
        a.close()
        with pytest.raises(HandshakeError) as exc:
            recv_message(b, timeout=2)
        assert "Connection" in str(exc.value) or "closed" in str(exc.value)

    def test_recv_oversized_length(self):
        import struct

        from hermes_id.handshake import _MAX_MESSAGE_SIZE

        a, b = socket.socketpair()
        a.sendall(struct.pack("!I", _MAX_MESSAGE_SIZE + 1))
        with pytest.raises(HandshakeError) as exc:
            recv_message(b, timeout=2)
        assert "too large" in str(exc.value).lower()
        a.close()
        b.close()

    def test_recv_truncated_payload_closes(self):
        import struct

        a, b = socket.socketpair()
        # declare 100 bytes but send only 2 → connection closed mid-payload
        a.sendall(struct.pack("!I", 100) + b"ab")
        a.close()
        with pytest.raises(HandshakeError):
            recv_message(b, timeout=2)
        b.close()


# ---------------------------------------------------------------------------
# Remaining confirm-path branches + auth-only mode
# ---------------------------------------------------------------------------


class TestConfirmErrorBranches:
    def _initiator_at_auth_sent(self, alice):
        hp = _alice_hp(alice, is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        return hp

    def test_confirm_invalid_self_signature(self, alice, bob):
        """A responder card with a bad self-signature is rejected."""
        hp = self._initiator_at_auth_sent(alice)
        bob_private, bob_card = bob
        data = json.loads(bob_card.to_json())
        data["proof"]["signatureValue"] = data["proof"]["signatureValue"][:-4] + "AAAA"
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": json.dumps(data),
                "signature": "AAAA",
            },
        ))
        assert resp.msg_type == "error"
        assert "invalid self-signature" in resp.payload["error"]

    def test_confirm_card_without_pubkey(self, alice, bob, monkeypatch):
        hp = self._initiator_at_auth_sent(alice)
        bob_private, bob_card = bob
        data = json.loads(bob_card.to_json())
        data["verification_method"][0]["publicKeyMultibase"] = ""
        # Rebuild the card so its self-signature covers the emptied key
        from hermes_id.identity import IdentityCard

        stripped = IdentityCard(**data)
        # Empty-pubkey cards can't self-verify; bypass so the confirm
        # pubkey check is the branch under test (defensive, like the server).
        import hermes_id.handshake as hs_mod

        monkeypatch.setattr(hs_mod, "verify_identity_card", lambda card: True)
        # Sign the confirm payload with bob's key to isolate the pubkey branch
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        payload = {"status": "ok", "peer_did": data["id"], "responder_x25519": ""}
        sig = _sign(bob_private, json.dumps(payload).encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": stripped.to_json(),
                "signature": _c64(sig),
                **payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "missing public key" in resp.payload["error"]

    def test_confirm_unparseable_pubkey(self, alice, bob, monkeypatch):
        hp = self._initiator_at_auth_sent(alice)
        bob_private, bob_card = bob
        data = json.loads(bob_card.to_json())
        data["verification_method"][0]["publicKeyMultibase"] = "u%%%%"
        from hermes_id.identity import IdentityCard

        stripped = IdentityCard(**data)
        import hermes_id.handshake as hs_mod

        monkeypatch.setattr(hs_mod, "verify_identity_card", lambda card: True)
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        payload = {"status": "ok", "peer_did": data["id"], "responder_x25519": ""}
        sig = _sign(bob_private, json.dumps(payload).encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": stripped.to_json(),
                "signature": _c64(sig),
                **payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "Cannot parse responder public key" in resp.payload["error"]

    def test_confirm_peer_did_bound_to_wrong_party(self, alice, bob):
        """Confirm payload peer_did naming someone else is rejected.

        The responder signs {"peer_did": <initiator DID>}; a confirm bound
        to a third party must fail even with a valid signature over it.
        """
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        hp = self._initiator_at_auth_sent(alice)
        bob_private, bob_card = bob
        payload = {
            "status": "ok",
            "peer_did": "did:hermes:someoneelse",
            "responder_x25519": "",
        }
        sig = _sign(bob_private, json.dumps(payload).encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "bound to wrong peer DID" in resp.payload["error"]

    def test_confirm_expected_peer_did_mismatch(self, alice, bob):
        """expected_peer_did pin mismatch rejects before signature checks."""
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        hp = self._initiator_at_auth_sent(alice)
        hp.expected_peer_did = "did:hermes:not-bob"
        bob_private, bob_card = bob
        payload = {
            "status": "ok",
            "peer_did": alice[1].id,
            "responder_x25519": "",
        }
        sig = _sign(bob_private, json.dumps(payload).encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "Peer DID mismatch" in resp.payload["error"]

    def test_confirm_initiator_on_verify_rejection(self, alice, bob):
        """Initiator-side on_verify returning False aborts the handshake."""
        hp = self._initiator_at_auth_sent(alice)
        hp.on_verify = lambda card: False
        bob_private, bob_card = bob
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": "AAAA",
                "peer_did": alice[1].id,
            },
        ))
        assert resp.msg_type == "error"
        assert "rejected by application policy" in resp.payload["error"]

    def test_confirm_bad_confirmation_signature(self, alice, bob):
        """A confirm signed by the WRONG key is rejected."""
        hp = self._initiator_at_auth_sent(alice)
        bob_private, bob_card = bob
        alice_private, _ = alice
        payload = {"status": "ok", "peer_did": alice[1].id, "responder_x25519": ""}  # peer_did = initiator
        # Sign with alice's key instead of bob's
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        sig = _sign(alice_private, json.dumps(payload).encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "confirmation signature invalid" in resp.payload["error"]

    def test_auth_peer_card_without_pubkey(self, alice, bob, monkeypatch):
        """AUTH with a peer card missing its public key → error."""
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign
        from hermes_id.identity import IdentityCard

        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT  # reach the pubkey check
        alice_private, alice_card = alice
        data = json.loads(alice_card.to_json())
        data["verification_method"][0]["publicKeyMultibase"] = ""
        stripped = IdentityCard(**data)

        import hermes_id.handshake as hs_mod

        monkeypatch.setattr(hs_mod, "verify_identity_card", lambda card: True)

        challenge = hp._challenge
        to_verify = challenge + hp.identity_card.id.encode("utf-8")
        sig = _sign(alice_private, to_verify)
        resp = hp.handle_message(HandshakeMessage(
            msg_type="auth",
            payload={
                "identity_card": stripped.to_json(),
                "challenge": _c64(challenge),
                "signature": _c64(sig),
            },
        ))
        assert resp.msg_type == "error"
        assert "missing public key" in resp.payload["error"]

    def test_auth_peer_card_unparseable_pubkey(self, alice, bob, monkeypatch):
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign
        from hermes_id.identity import IdentityCard

        hp = _alice_hp(bob, is_responder=True)
        hp._state = hp._state.__class__.CHALLENGE_SENT  # reach the pubkey check
        alice_private, alice_card = alice
        data = json.loads(alice_card.to_json())
        data["verification_method"][0]["publicKeyMultibase"] = "u%%%%"
        stripped = IdentityCard(**data)

        import hermes_id.handshake as hs_mod

        monkeypatch.setattr(hs_mod, "verify_identity_card", lambda card: True)

        challenge = hp._challenge
        to_verify = challenge + hp.identity_card.id.encode("utf-8")
        sig = _sign(alice_private, to_verify)
        resp = hp.handle_message(HandshakeMessage(
            msg_type="auth",
            payload={
                "identity_card": stripped.to_json(),
                "challenge": _c64(challenge),
                "signature": _c64(sig),
            },
        ))
        assert resp.msg_type == "error"
        assert "Cannot parse peer public key" in resp.payload["error"]


class TestAuthOnlyMode:
    def test_confirm_without_x25519_auth_only(self, alice, bob):
        """A confirm with no responder_x25519 completes in auth-only mode."""
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        confirmed: list = []

        def on_confirm(card, key):
            confirmed.append((card.id, key))

        hp = HandshakeProtocol(
            alice[1], alice[0], is_responder=False, on_confirm=on_confirm
        )
        hp._state = hp._state.__class__.AUTH_SENT
        bob_private, bob_card = bob
        # peer_did in the confirm payload names the initiator (Alice):
        # the responder signs {"peer_did": <initiator id>}.
        confirm_payload = {
            "status": "ok",
            "peer_did": alice[1].id,
            "responder_x25519": "",  # no session key exchange
        }
        # The confirm message must be signed over the exact same JSON shape
        # the protocol re-builds for verification.
        to_sign = json.dumps({
            "status": "ok",
            "peer_did": alice[1].id,
            "responder_x25519": "",
        })
        sig = _sign(bob_private, to_sign.encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **confirm_payload,
            },
        ))
        assert resp.msg_type == "confirm"
        assert resp.payload["status"] == "authenticated"
        assert hp.is_authenticated
        assert hp.session_key is None
        assert confirmed == [(bob_card.id, b"")]

    def test_confirm_without_x25519_auth_only_no_callback(self, alice, bob):
        """Auth-only confirm with NO on_confirm callback — covers the
        `if self.on_confirm:` false branch."""
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        hp = HandshakeProtocol(alice[1], alice[0], is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        bob_private, bob_card = bob
        confirm_payload = {
            "status": "ok",
            "peer_did": alice[1].id,
            "responder_x25519": "",  # no session key exchange
        }
        to_sign = json.dumps({
            "status": "ok",
            "peer_did": alice[1].id,
            "responder_x25519": "",
        })
        sig = _sign(bob_private, to_sign.encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **confirm_payload,
            },
        ))
        assert resp.msg_type == "confirm"
        assert resp.payload["status"] == "authenticated"
        assert hp.is_authenticated

    def test_confirm_out_of_sequence(self, alice, bob):
        """A confirm before AUTH_SENT state is rejected."""
        hp = _alice_hp(alice, is_responder=False)
        # State is HELLO_SENT (fresh) — confirm is out of sequence
        resp = hp.handle_message(HandshakeMessage(msg_type="confirm", payload={}))
        assert resp.msg_type == "error"
        assert "out of sequence" in resp.payload["error"]

    def test_confirm_unparseable_x25519_fails(self, alice, bob):
        """A bad responder_x25519 value fails session key derivation."""
        from hermes_id.crypto import _b64 as _c64
        from hermes_id.crypto import sign as _sign

        hp = _alice_hp(alice, is_responder=False)
        hp._state = hp._state.__class__.AUTH_SENT
        bob_private, bob_card = bob
        confirm_payload = {
            "status": "session_established",
            "peer_did": alice[1].id,
            "responder_x25519": "%%%%not-base64%%%%",  # unparseable
        }
        to_sign = json.dumps({
            "status": "session_established",
            "peer_did": alice[1].id,
            "responder_x25519": "%%%%not-base64%%%%",
        })
        sig = _sign(bob_private, to_sign.encode("utf-8"))
        resp = hp.handle_message(HandshakeMessage(
            msg_type="confirm",
            payload={
                "identity_card": bob_card.to_json(),
                "signature": _c64(sig),
                **confirm_payload,
            },
        ))
        assert resp.msg_type == "error"
        assert "Session key derivation failed" in resp.payload["error"]
