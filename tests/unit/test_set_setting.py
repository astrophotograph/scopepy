"""set_setting outcome reporting: marked requests answer 109 though applied."""

from typing import Any

import pytest

from scopinator.seestar.auth import Verification
from scopinator.seestar.client import SeestarClient
from scopinator.seestar.commands.common import CommandResponse
from scopinator.seestar.commands.settings import (
    SettingOutcome,
    SettingParameters,
    setting_matches,
)


def reply(method: str, code: int = 0, result: Any = None, error: str | None = None):
    return CommandResponse(id=1, method=method, code=code, result=result, error=error)


class Fake:
    """Replaces send_and_recv; records what would have gone to the wire."""

    def __init__(self, client: SeestarClient, handler) -> None:
        self.client = client
        self.handler = handler
        self.sent: list[dict] = []

    async def __call__(self, cmd):
        payload = cmd.model_dump(mode="json", exclude_none=True)
        payload = self.client._transform_message_for_verify(payload)
        self.sent.append(payload)
        return self.handler(payload)


def make_client(mode: Verification | None, handler) -> tuple[SeestarClient, Fake]:
    client = SeestarClient("127.0.0.1", 4700)
    client.verification_mode = mode
    fake = Fake(client, handler)
    object.__setattr__(client, "send_and_recv", fake)  # pydantic model
    return client, fake


async def test_verified_socket_sends_one_unmarked_request():
    client, fake = make_client(Verification.HANDSHAKE, lambda p: reply("set_setting"))
    results = await client.set_setting(
        SettingParameters(stack_after_goto=False, lang="en")
    )
    assert len(fake.sent) == 1
    assert fake.sent[0]["method"] == "set_setting"
    assert fake.sent[0]["params"] == {"stack_after_goto": False, "lang": "en"}
    assert "verify" not in fake.sent[0]["params"]
    assert {r.key for r in results} == {"lang", "stack_after_goto"}
    assert all(r.is_applied for r in results)


async def test_verified_socket_error_is_rejected():
    client, _ = make_client(
        Verification.HANDSHAKE,
        lambda p: reply("set_setting", code=207, error="fail to operate"),
    )
    (r,) = await client.set_setting({"lang": "en"})
    assert r.outcome is SettingOutcome.REJECTED
    assert (r.code, r.message) == (207, "fail to operate")


async def test_marker_mode_109_confirmed_by_read_back():
    def handler(p):
        if p["method"] == "set_setting":
            return reply("set_setting", code=109, error="unexpected param")
        return reply(
            "get_setting",
            result={"stack_after_goto": 0, "stack": {"dbe": False, "x": 1}},
        )

    client, fake = make_client(Verification.MARKER, handler)
    results = await client.set_setting(
        {"stack_after_goto": False, "stack": {"dbe": False}}
    )
    sets = [p for p in fake.sent if p["method"] == "set_setting"]
    assert len(sets) == 2  # one member per request
    # marker is the last member of each request
    assert all(list(p["params"])[-1] == "verify" for p in sets)
    assert [p["method"] for p in fake.sent][-1] == "get_setting"
    assert all(r.outcome is SettingOutcome.APPLIED for r in results)


async def test_marker_mode_109_with_different_value_is_unconfirmed():
    def handler(p):
        if p["method"] == "set_setting":
            return reply("set_setting", code=109, error="unexpected param")
        return reply("get_setting", result={"stack_after_goto": True})

    client, _ = make_client(Verification.MARKER, handler)
    (r,) = await client.set_setting({"stack_after_goto": False})
    assert r.outcome is SettingOutcome.UNCONFIRMED
    assert r.code == 109


async def test_marker_mode_109_setting_absent_from_read_back_is_unconfirmed():
    def handler(p):
        if p["method"] == "set_setting":
            return reply("set_setting", code=109, error="unexpected param")
        return reply("get_setting", result={})

    client, _ = make_client(Verification.MARKER, handler)
    (r,) = await client.set_setting({"lang": "en"})
    assert r.outcome is SettingOutcome.UNCONFIRMED


async def test_marker_mode_other_error_rejected_without_read_back():
    client, fake = make_client(
        Verification.MARKER,
        lambda p: reply("set_setting", code=207, error="fail to operate"),
    )
    (r,) = await client.set_setting({"lang": "en"})
    assert r.outcome is SettingOutcome.REJECTED
    assert [p["method"] for p in fake.sent] == ["set_setting"]


async def test_marker_mode_code_0_is_applied_no_read_back():
    client, fake = make_client(Verification.MARKER, lambda p: reply("set_setting"))
    (r,) = await client.set_setting({"lang": "en"})
    assert r.outcome is SettingOutcome.APPLIED
    assert [p["method"] for p in fake.sent] == ["set_setting"]


async def test_marker_injection_disabled_sends_unmarked():
    client, fake = make_client(None, lambda p: reply("set_setting"))
    client.verify_injection = False
    await client.set_setting({"lang": "en", "auto_af": True})
    assert len(fake.sent) == 1
    assert "verify" not in fake.sent[0]["params"]


async def test_empty_set_setting_sends_nothing():
    client, fake = make_client(Verification.MARKER, lambda p: reply("set_setting"))
    assert await client.set_setting({}) == []
    assert fake.sent == []


@pytest.mark.parametrize(
    "actual,expected,ok",
    [
        (1, True, True),
        (0, False, True),
        (0, True, False),
        (True, 1, True),
        (5, 5, True),
        (5.0, 5, True),
        ({"a": 1, "b": 2}, {"a": True}, True),
        ({"a": 1}, {"b": 1}, False),
        ("en", "en", True),
        ("en", "fr", False),
        (None, True, False),
    ],
)
def test_setting_matches(actual, expected, ok):
    assert setting_matches(actual, expected) is ok
