"""Connect-time verification negotiation for the Seestar control socket.

Every control connection starts with ``get_verify_str``; the reply decides how
the rest of the session is framed (see :class:`Verification`):

- code 103 (method not found): a legacy device with no verification gate.
- a challenge and a configured key: sign it (RSA PKCS#1 v1.5 over SHA-1, base64)
  and send ``verify_client``. On success the socket is verified and requests
  carry no ``verify`` marker.
- a challenge and no key: probe one request carrying the ``verify`` marker.
  Firmware 6.70 serves marked requests on an unverified socket; if the probe
  goes unanswered the device needs a key and the connection fails with
  :class:`VerificationRequiredError`.

An unverified socket silently consumes unmarked requests (and on firmware 9.75
marked ones too), so nothing else may be written before this completes.

Ported from scopinator-rs ``crates/scopinator-seestar/src/auth.rs``.

Interoperability notice: the key and the challenge/response handshake are used
for interoperability purposes (17 U.S.C. 1201(f)). The caller supplies the key;
none is shipped here. The legality of key use varies by jurisdiction; you are
solely responsible for compliance with the laws of your region.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import time
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

AUTH_TIMEOUT = 10.0
"""Seconds to wait for each handshake reply when a key is configured."""

PROBE_TIMEOUT = 3.0
"""Seconds to wait for each probe reply with no key (silence is an answer)."""

ID_GET_VERIFY = 1001
ID_VERIFY_CLIENT = 1002
ID_MARKER_PROBE = 1003

METHOD_NOT_FOUND = 103
CONNECTION_LIMIT = 429

INTEROP_PEM_ENV = "SEESTAR_INTEROP_PEM"


class Verification(str, Enum):
    """How a control connection gets its requests past the verification gate."""

    LEGACY = "legacy"
    """No handshake on this device; marker follows the firmware-version rule."""
    HANDSHAKE = "handshake"
    """Socket verified with ``verify_client``; requests carry no marker."""
    MARKER = "marker"
    """Handshake exists, no key configured, device serves marked requests."""


class VerificationError(ConnectionError):
    """Base class for verification negotiation failures."""


class VerificationRequiredError(VerificationError):
    """The device needs a signed handshake but no interop key was configured."""

    def __init__(self) -> None:
        super().__init__(
            "the device requires verification (firmware 9.x) and ignored a "
            "request carrying the 'verify' marker; configure an interop key "
            f"(interop_key=... or the {INTEROP_PEM_ENV} environment variable)"
        )


class AuthFailedError(VerificationError):
    """The handshake was attempted and failed."""


class ConnectionLimitError(VerificationError):
    """The device refused the connection: client limit reached (Alert 429)."""


class InteropKeyError(ValueError):
    """The interop key could not be loaded."""


class InteropKey:
    """An RSA private key used to sign verification challenges."""

    def __init__(self, key: rsa.RSAPrivateKey) -> None:
        self._key = key

    def __repr__(self) -> str:
        return "InteropKey(...)"

    @classmethod
    def from_pem(cls, pem: str | bytes) -> InteropKey:
        """Load an unencrypted PKCS#8 or PKCS#1 RSA PEM."""
        data = pem.encode() if isinstance(pem, str) else pem
        if b"BEGIN ENCRYPTED PRIVATE KEY" in data:
            raise InteropKeyError(
                "encrypted PEM keys are not supported; remove the passphrase "
                "with `openssl pkcs8 -in enc.pem -out plain.pem`"
            )
        if b"BEGIN PRIVATE KEY" not in data and b"BEGIN RSA PRIVATE KEY" not in data:
            raise InteropKeyError(
                "unrecognized PEM header: expected 'BEGIN PRIVATE KEY' (PKCS#8) "
                "or 'BEGIN RSA PRIVATE KEY' (PKCS#1)"
            )
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except Exception as e:
            raise InteropKeyError(f"PEM parse failed: {e}") from e
        if not isinstance(key, rsa.RSAPrivateKey):
            raise InteropKeyError("the key is not an RSA private key")
        return cls(key)

    @classmethod
    def load(cls, source: str | os.PathLike[str] | bytes) -> InteropKey:
        """Load from a PEM string/bytes, or from a path to a PEM file."""
        if isinstance(source, bytes) or (
            isinstance(source, str) and "-----BEGIN" in source
        ):
            return cls.from_pem(source)
        path = Path(os.fspath(source)).expanduser()
        try:
            return cls.from_pem(path.read_bytes())
        except OSError as e:
            raise InteropKeyError(f"cannot read interop key file {path}: {e}") from e

    def sign_challenge(self, challenge: str) -> str:
        """RSA PKCS#1 v1.5 over SHA-1 of the challenge's UTF-8 bytes, base64."""
        sig = self._key.sign(challenge.encode(), padding.PKCS1v15(), hashes.SHA1())  # noqa: S303
        return base64.b64encode(sig).decode()


def extract_challenge(msg: dict[str, Any]) -> str:
    result = msg.get("result")
    challenge = result.get("str") if isinstance(result, dict) else None
    if not isinstance(challenge, str) or not challenge:
        raise AuthFailedError(f"get_verify_str response missing result.str: {msg}")
    return challenge


def check_verify_client(msg: dict[str, Any]) -> None:
    """Accept ``code == 0``; 6.70 replies ``result: 0``, 9.75 a key_envelope."""
    code = msg.get("code")
    if not isinstance(code, int) or isinstance(code, bool):
        result = msg.get("result")
        code = (
            result if isinstance(result, int) and not isinstance(result, bool) else -1
        )
    if code != 0:
        raise AuthFailedError(f"verify_client rejected by telescope (code={code})")


class _HandshakeIo:
    def __init__(self, reader: Any, writer: Any) -> None:
        self.reader = reader
        self.writer = writer
        self.deferred: list[dict[str, Any]] = []

    async def send(self, msg: dict[str, Any]) -> None:
        self.writer.write((json.dumps(msg) + "\r\n").encode())
        await self.writer.drain()

    async def reply(self, msg_id: int, wait: float) -> dict[str, Any] | None:
        """Read lines until the reply with ``msg_id``; None if ``wait`` elapses."""
        deadline = time.monotonic() + wait
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                line = await asyncio.wait_for(self.reader.readline(), remaining)
            except asyncio.TimeoutError:
                return None
            if not line:
                raise AuthFailedError("connection closed during handshake")
            if not line.endswith(b"\n"):
                raise AuthFailedError("connection closed during handshake")
            text = line.decode(errors="replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except ValueError as e:
                raise AuthFailedError(f"invalid JSON in handshake response: {e}") from e
            if not isinstance(msg, dict):
                raise AuthFailedError(f"unexpected handshake message: {text}")
            if msg.get("id") == msg_id and not isinstance(msg.get("id"), bool):
                return msg
            if msg.get("Event") == "Alert" and msg.get("code") == CONNECTION_LIMIT:
                raise ConnectionLimitError(
                    "the device refused the connection: client limit reached"
                )
            self.deferred.append(msg)


async def negotiate(
    reader: Any,  # asyncio.StreamReader (duck-typed: readline())
    writer: Any,  # asyncio.StreamWriter (duck-typed: write(), drain())
    key: InteropKey | None,
) -> tuple[Verification, list[dict[str, Any]]]:
    """Negotiate verification on a freshly opened socket.

    Returns the mode and any non-reply messages (events, greeting) that arrived
    meanwhile. Raises a :class:`VerificationError` when the connection is
    unusable. Nothing else may be written to the socket until this returns.
    """
    io = _HandshakeIo(reader, writer)
    wait = AUTH_TIMEOUT if key is not None else PROBE_TIMEOUT

    await io.send({"id": ID_GET_VERIFY, "method": "get_verify_str"})
    resp = await io.reply(ID_GET_VERIFY, wait)
    if resp is None:
        if key is not None:
            raise AuthFailedError("timed out waiting for handshake response")
        logging.warning("no reply to get_verify_str; treating the device as legacy")
        return Verification.LEGACY, io.deferred

    if resp.get("code") == METHOD_NOT_FOUND:
        logging.debug("get_verify_str unknown to this device (legacy)")
        return Verification.LEGACY, io.deferred

    try:
        challenge = extract_challenge(resp)
    except AuthFailedError as e:
        if key is not None:
            raise
        logging.warning(f"unusable get_verify_str reply ({e}); treating as legacy")
        return Verification.LEGACY, io.deferred

    if key is None:
        await io.send(
            {"id": ID_MARKER_PROBE, "method": "test_connection", "params": ["verify"]}
        )
        if await io.reply(ID_MARKER_PROBE, PROBE_TIMEOUT) is None:
            raise VerificationRequiredError()
        return Verification.MARKER, io.deferred

    # `data` must always be sent; omitting it selects a factory path.
    await io.send(
        {
            "id": ID_VERIFY_CLIENT,
            "method": "verify_client",
            "params": {"sign": key.sign_challenge(challenge), "data": challenge},
        }
    )
    resp = await io.reply(ID_VERIFY_CLIENT, AUTH_TIMEOUT)
    if resp is None:
        raise AuthFailedError("timed out waiting for handshake response")
    check_verify_client(resp)
    return Verification.HANDSHAKE, io.deferred
