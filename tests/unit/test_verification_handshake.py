"""Verification handshake (firmware 9.75): negotiation, signing, client wiring.

Everything runs against in-process fakes or a loopback listener; no device.
"""

import asyncio
import base64
import json
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from scopinator.seestar import auth
from scopinator.seestar.auth import (
    AuthFailedError,
    ConnectionLimitError,
    InteropKey,
    InteropKeyError,
    Verification,
    VerificationRequiredError,
    negotiate,
)
from scopinator.seestar.client import SeestarClient
from scopinator.seestar.commands.simple import GetDeviceState


@pytest.fixture(scope="module")
def private_key() -> rsa.RSAPrivateKey:
    # Throwaway key generated for the test run; never a real device key.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem_pkcs8(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def pem_pkcs1(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()


def check_signature(key: rsa.RSAPrivateKey, challenge: str, sign_b64: str) -> None:
    key.public_key().verify(
        base64.b64decode(sign_b64),
        challenge.encode(),
        padding.PKCS1v15(),
        hashes.SHA1(),
    )


CHALLENGE_REPLY = {"id": 1001, "code": 0, "result": {"str": "challenge"}}


class FakeWriter:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def write(self, data: bytes) -> None:
        for line in data.decode().split("\r\n"):
            if line:
                self.sent.append(json.loads(line))

    async def drain(self) -> None:
        return None


def reader_with(*lines: str | dict) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    for line in lines:
        text = line if isinstance(line, str) else json.dumps(line)
        reader.feed_data(text.encode() + b"\r\n")
    return reader


# ── InteropKey ────────────────────────────────────────────────────────────────


def test_sign_challenge_verifies_pkcs8_and_pkcs1(private_key):
    for pem in (pem_pkcs8(private_key), pem_pkcs1(private_key)):
        sig = InteropKey.from_pem(pem).sign_challenge("hello-seestar-42")
        check_signature(private_key, "hello-seestar-42", sig)


def test_sign_challenge_is_deterministic_and_wrong_key_fails(private_key):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    assert key.sign_challenge("c") == key.sign_challenge("c")
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(Exception):
        check_signature(other, "c", key.sign_challenge("c"))


def test_load_from_path(tmp_path, private_key):
    path = tmp_path / "k.pem"
    path.write_text(pem_pkcs8(private_key))
    sig = InteropKey.load(str(path)).sign_challenge("x")
    check_signature(private_key, "x", sig)
    sig = InteropKey.load(path).sign_challenge("x")
    check_signature(private_key, "x", sig)


@pytest.mark.parametrize(
    "pem",
    [
        "",
        "-----BEGIN EC PRIVATE KEY-----\ndGVzdA==\n-----END EC PRIVATE KEY-----\n",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\ndGVzdA==\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nbm90YWtleQ==\n-----END PRIVATE KEY-----\n",
    ],
)
def test_bad_pem_rejected(pem):
    with pytest.raises(InteropKeyError):
        InteropKey.from_pem(pem)


def test_missing_key_file(tmp_path):
    with pytest.raises(InteropKeyError):
        InteropKey.load(tmp_path / "nope.pem")


def test_key_not_in_repr(private_key):
    assert "PRIVATE" not in repr(InteropKey.from_pem(pem_pkcs8(private_key)))


# ── negotiate ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "result", [0, {"key_envelope": {"v": 1}}], ids=["6.70-result-0", "9.75-envelope"]
)
async def test_handshake_with_key(private_key, result):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    reader = reader_with(
        {"Event": "Version", "name": "greeting"},
        CHALLENGE_REPLY,
        {"id": 1002, "code": 0, "result": result},
    )
    writer = FakeWriter()
    mode, deferred = await negotiate(reader, writer, key)
    assert mode is Verification.HANDSHAKE
    assert [m["method"] for m in writer.sent] == ["get_verify_str", "verify_client"]
    params = writer.sent[1]["params"]
    assert params["data"] == "challenge"
    check_signature(private_key, "challenge", params["sign"])
    assert deferred == [{"Event": "Version", "name": "greeting"}]


async def test_verify_client_rejected(private_key):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    reader = reader_with(
        CHALLENGE_REPLY, {"id": 1002, "code": 207, "error": "fail to operate"}
    )
    with pytest.raises(AuthFailedError, match="207"):
        await negotiate(reader, FakeWriter(), key)


@pytest.mark.parametrize("has_key", [False, True])
async def test_method_not_found_is_legacy(private_key, has_key):
    key = InteropKey.from_pem(pem_pkcs8(private_key)) if has_key else None
    writer = FakeWriter()
    mode, _ = await negotiate(
        reader_with({"id": 1001, "code": 103, "error": "method not found"}),
        writer,
        key,
    )
    assert mode is Verification.LEGACY
    assert len(writer.sent) == 1  # nothing sent after 103


async def test_no_key_marker_probe_answered(monkeypatch):
    reader = reader_with(
        CHALLENGE_REPLY, {"id": 1003, "code": 0, "result": "server connected!"}
    )
    writer = FakeWriter()
    mode, _ = await negotiate(reader, writer, None)
    assert mode is Verification.MARKER
    assert writer.sent[1]["method"] == "test_connection"
    assert writer.sent[1]["params"] == ["verify"]


async def test_no_key_silent_probe_names_the_cause(monkeypatch):
    monkeypatch.setattr(auth, "PROBE_TIMEOUT", 0.05)
    reader = reader_with(CHALLENGE_REPLY)
    started = time.monotonic()
    with pytest.raises(VerificationRequiredError, match="interop key"):
        await negotiate(reader, FakeWriter(), None)
    assert time.monotonic() - started < 1.0


async def test_no_key_silent_device_is_legacy(monkeypatch):
    monkeypatch.setattr(auth, "PROBE_TIMEOUT", 0.05)
    mode, _ = await negotiate(asyncio.StreamReader(), FakeWriter(), None)
    assert mode is Verification.LEGACY


async def test_key_and_silent_device_fails(monkeypatch, private_key):
    monkeypatch.setattr(auth, "AUTH_TIMEOUT", 0.05)
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    with pytest.raises(AuthFailedError, match="timed out"):
        await negotiate(asyncio.StreamReader(), FakeWriter(), key)


@pytest.mark.parametrize(
    "reply",
    [
        {"id": 1001, "code": 0, "result": {"str": ""}},
        {"id": 1001, "code": 0, "result": {"str": 42}},
        {"id": 1001, "code": 0, "result": "c"},
    ],
)
async def test_unusable_challenge_refused_with_key(private_key, reply):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    writer = FakeWriter()
    with pytest.raises(AuthFailedError, match="result.str"):
        await negotiate(reader_with(reply), writer, key)
    assert len(writer.sent) == 1


async def test_wrong_id_reply_not_accepted(monkeypatch, private_key):
    monkeypatch.setattr(auth, "AUTH_TIMEOUT", 0.05)
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    reader = reader_with({"id": 7, "code": 0, "result": {"str": "c"}})
    with pytest.raises(AuthFailedError):
        await negotiate(reader, FakeWriter(), key)


async def test_malformed_json_fails_immediately(private_key):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    with pytest.raises(AuthFailedError, match="invalid JSON"):
        await negotiate(reader_with("this is not json"), FakeWriter(), key)


async def test_closed_connection_mid_handshake(private_key):
    key = InteropKey.from_pem(pem_pkcs8(private_key))
    reader = asyncio.StreamReader()
    reader.feed_eof()
    with pytest.raises(AuthFailedError, match="closed"):
        await negotiate(reader, FakeWriter(), key)


async def test_connection_limit_alert():
    alert = {"Event": "Alert", "code": 429, "Msg": "Exceed the maximum number"}
    with pytest.raises(ConnectionLimitError):
        await negotiate(reader_with(alert), FakeWriter(), None)


# ── client wiring (loopback fake telescope) ───────────────────────────────────


class FakeTelescope:
    """Loopback listener whose behaviour is chosen per test."""

    def __init__(self, behaviour: str, public_key=None) -> None:
        self.behaviour = behaviour  # "legacy" | "marker" | "v975"
        self.public_key = public_key
        self.requests: list[dict] = []
        self.connections = 0
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()

    async def _handle(self, reader, writer) -> None:
        self.connections += 1
        verified = False
        try:
            while line := await reader.readline():
                req = json.loads(line)
                self.requests.append(req)
                method, rid = req.get("method"), req.get("id")
                reply: dict | None = None
                if method == "get_verify_str":
                    if self.behaviour == "legacy":
                        reply = {"id": rid, "code": 103, "error": "method not found"}
                    else:
                        reply = {"id": rid, "code": 0, "result": {"str": "chal"}}
                elif method == "verify_client":
                    check_signature(self.public_key, "chal", req["params"]["sign"])
                    verified = True
                    reply = {
                        "id": rid,
                        "code": 0,
                        "result": {"key_envelope": {"v": 1}},
                    }
                elif self.behaviour == "marker" and req.get("params") == ["verify"]:
                    reply = {"id": rid, "code": 0, "result": "ok"}
                elif self.behaviour == "v975" and verified:
                    reply = {"id": rid, "code": 0, "result": {}}
                # v975 unverified: silently consumed, marked or not.
                if reply is not None:
                    writer.write((json.dumps(reply) + "\r\n").encode())
                    await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()


async def open_client(port: int, **kw) -> SeestarClient:
    client = SeestarClient("127.0.0.1", port, **kw)
    await client.connection.open()
    return client


def wire_of(client: SeestarClient) -> dict:
    return client._transform_message_for_verify(
        GetDeviceState().model_dump(mode="json", exclude_none=True)
    )


async def test_client_handshake_sends_no_marker(private_key):
    tel = FakeTelescope("v975", private_key)
    port = await tel.start()
    client = await open_client(port, interop_key=pem_pkcs8(private_key))
    try:
        assert client.verification_mode is Verification.HANDSHAKE
        assert "params" not in wire_of(client)
    finally:
        await client.connection.close()
        await tel.stop()


async def test_client_key_from_path_and_env(tmp_path, monkeypatch, private_key):
    path = tmp_path / "k.pem"
    path.write_text(pem_pkcs8(private_key))
    monkeypatch.setenv("SEESTAR_INTEROP_PEM", str(path))
    tel = FakeTelescope("v975", private_key)
    port = await tel.start()
    client = await open_client(port)  # key comes from the environment
    try:
        assert client.verification_mode is Verification.HANDSHAKE
    finally:
        await client.connection.close()
        await tel.stop()


async def test_client_no_key_on_marker_device(monkeypatch):
    monkeypatch.delenv("SEESTAR_INTEROP_PEM", raising=False)
    tel = FakeTelescope("marker")
    port = await tel.start()
    client = await open_client(port)
    try:
        assert client.verification_mode is Verification.MARKER
        assert wire_of(client)["params"] == ["verify"]
    finally:
        await client.connection.close()
        await tel.stop()


async def test_client_key_on_marker_device_uses_handshake(private_key):
    tel = FakeTelescope("marker", private_key)
    port = await tel.start()
    client = await open_client(port, interop_key=pem_pkcs8(private_key))
    try:
        assert client.verification_mode is Verification.HANDSHAKE
    finally:
        await client.connection.close()
        await tel.stop()


@pytest.mark.parametrize("has_key", [False, True])
async def test_client_legacy_device_keeps_version_rule(
    monkeypatch, private_key, has_key
):
    monkeypatch.delenv("SEESTAR_INTEROP_PEM", raising=False)
    tel = FakeTelescope("legacy")
    port = await tel.start()
    client = await open_client(
        port, **({"interop_key": pem_pkcs8(private_key)} if has_key else {})
    )
    try:
        assert client.verification_mode is Verification.LEGACY
        # Unknown firmware version: today's rule injects the marker.
        assert wire_of(client)["params"] == ["verify"]
    finally:
        await client.connection.close()
        await tel.stop()


async def test_client_no_key_on_9_75_fails_with_named_cause(monkeypatch):
    monkeypatch.delenv("SEESTAR_INTEROP_PEM", raising=False)
    monkeypatch.setattr(auth, "PROBE_TIMEOUT", 0.05)
    tel = FakeTelescope("v975")
    port = await tel.start()
    client = SeestarClient("127.0.0.1", port)
    try:
        with pytest.raises(VerificationRequiredError, match="interop key"):
            await client.connection.open()
        assert not client.connection.is_connected()
    finally:
        await tel.stop()


async def test_nothing_but_negotiation_precedes_it(private_key):
    """connect() starts background tasks only after the handshake is done."""
    tel = FakeTelescope("v975", private_key)
    port = await tel.start()
    client = SeestarClient(
        "127.0.0.1", port, interop_key=pem_pkcs8(private_key), read_timeout=0.5
    )
    try:
        # Don't run the full connect() init sequence; just check ordering of
        # what hits the wire first, via the same open() connect() starts with.
        await client.connection.open()
        await asyncio.sleep(0.1)
        assert [r["method"] for r in tel.requests] == [
            "get_verify_str",
            "verify_client",
        ]
        assert client.background_task is None
    finally:
        await client.connection.close()
        await tel.stop()


async def test_reconnect_renegotiates(private_key):
    tel = FakeTelescope("v975", private_key)
    port = await tel.start()
    client = await open_client(port, interop_key=pem_pkcs8(private_key))
    try:
        assert client.verification_mode is Verification.HANDSHAKE
        await client.connection.close()
        client.verification_mode = Verification.MARKER  # stale state
        await client.connection.open()
        assert client.verification_mode is Verification.HANDSHAKE
        assert [r["method"] for r in tel.requests].count("verify_client") == 2
        assert tel.connections == 2
    finally:
        await client.connection.close()
        await tel.stop()


async def test_reconnect_resets_mode_on_failure(monkeypatch, private_key):
    """A failed renegotiation leaves no stale 'verified' mode behind."""
    monkeypatch.setattr(auth, "AUTH_TIMEOUT", 0.05)
    tel = FakeTelescope("v975", private_key)
    port = await tel.start()
    client = await open_client(port, interop_key=pem_pkcs8(private_key))
    try:
        await client.connection.close()
        tel.behaviour = "legacy"
        tel.public_key = None
        await client.connection.open()
        assert client.verification_mode is Verification.LEGACY
    finally:
        await client.connection.close()
        await tel.stop()
