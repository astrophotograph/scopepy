"""Opt-in clock set at connect (pi_set_time), off by default."""

import asyncio
from typing import Any

from scopinator.seestar.client import SeestarClient
from scopinator.seestar.commands.settings import PiSetTime, PiSetTimeParameter


class FakeConnection:
    async def open(self) -> None:
        return None


def make_client(**kwargs: Any) -> tuple[SeestarClient, list[Any]]:
    client = SeestarClient("127.0.0.1", 4700, **kwargs)
    sent: list[Any] = []

    async def fake_send_and_recv(cmd: Any, *a: Any, **k: Any) -> None:
        sent.append(cmd)
        return None

    object.__setattr__(client, "send_and_recv", fake_send_and_recv)
    return client, sent


def test_off_by_default():
    assert SeestarClient("127.0.0.1", 4700).sync_clock is False


async def test_off_sends_nothing():
    client, sent = make_client()
    await client._sync_clock_if_enabled()
    assert sent == []


async def test_on_sends_pi_set_time_list_params_local_zone():
    client, sent = make_client(sync_clock=True)
    await client._sync_clock_if_enabled()
    assert len(sent) == 1 and isinstance(sent[0], PiSetTime)
    wire = sent[0].model_dump(mode="json", exclude_none=True)
    assert wire["method"] == "pi_set_time"
    assert isinstance(wire["params"], list) and len(wire["params"]) == 1
    p = wire["params"][0]
    assert p["year"] >= 2024 and p["time_zone"]


async def test_provider_overrides_and_runs_each_call():
    calls: list[int] = []

    def provider() -> PiSetTimeParameter:
        calls.append(1)
        return PiSetTimeParameter(
            year=2026, mon=11, day=15, hour=1, min=2, sec=3, time_zone="Europe/Paris"
        )

    client, sent = make_client(sync_clock=True, clock_provider=provider)
    await client._sync_clock_if_enabled()
    await client._sync_clock_if_enabled()
    assert len(calls) == 2
    assert sent[0].params[0].time_zone == "Europe/Paris"


async def test_timeout_does_not_fail_connect():
    client = SeestarClient("127.0.0.1", 4700, sync_clock=True)

    async def boom(cmd: Any, *a: Any, **k: Any) -> None:
        raise asyncio.TimeoutError

    object.__setattr__(client, "send_and_recv", boom)
    await client._sync_clock_if_enabled()  # must not raise


async def test_connect_sends_clock_before_device_state():
    client, sent = make_client(sync_clock=True)
    object.__setattr__(client, "connection", FakeConnection())

    async def idle() -> None:
        await asyncio.sleep(3600)

    async def noop(*a: Any, **k: Any) -> None:
        return None

    for name in (
        "_heartbeat",
        "_reader",
        "_pattern_monitor",
        "_view_refresher",
        "_connection_monitor",
    ):
        object.__setattr__(client, name, idle)
    object.__setattr__(client, "refresh_view_state", noop)
    try:
        await client.connect()
        assert isinstance(sent[0], PiSetTime)
    finally:
        for t in (
            client.background_task,
            client.reader_task,
            client.pattern_monitor_task,
            client.view_refresh_task,
            client.connection_monitor_task,
        ):
            if t:
                t.cancel()
