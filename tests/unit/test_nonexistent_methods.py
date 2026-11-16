"""Methods the device answers 103 "method not found" for are gone.

Verified on S50 firmware 6.70 and S30 firmware 9.75 (scopinator-rs
docs/bugs/pyscopinator-wire-forms.md item 4).
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scopinator.seestar.client import SeestarClient
from scopinator.seestar.commands import parameterized, settings, simple
from scopinator.seestar.commands.parameterized import (
    IscopeStartView,
    IscopeStartViewParams,
    IscopeStopView,
)


@pytest.mark.parametrize(
    ("module", "name"),
    [
        (parameterized, "GotoTarget"),
        (parameterized, "GotoTargetParameters"),
        (simple, "GetAnnotatedResult"),
        (simple, "GetStackSetting"),
        (settings, "SetStackSetting"),
        (settings, "SetStackSettingParameters"),
    ],
)
def test_nonexistent_commands_removed(module, name):
    assert not hasattr(module, name)


def test_get_annotate_result_method_name():
    assert simple.GetAnnotateResult().method == "get_annotate_result"


def test_goto_wire_form_is_iscope_start_view():
    cmd = IscopeStartView(
        params=IscopeStartViewParams(
            mode="star",
            target_ra_dec=(5.5, -5.4),
            target_name="M42",
            lp_filter=False,
        )
    )
    dumped = cmd.model_dump(exclude_none=True)
    assert dumped["method"] == "iscope_start_view"
    assert dumped["params"] == {
        "mode": "star",
        "target_ra_dec": (5.5, -5.4),
        "target_name": "M42",
        "lp_filter": False,
    }


def test_cancel_goto_is_stop_view_autogoto():
    cmd = IscopeStopView(params={"stage": "AutoGoto"})
    assert cmd.model_dump(mode="json")["params"] == {"stage": "AutoGoto"}


@pytest.fixture
def client():
    with patch("scopinator.seestar.client.SeestarConnection"):
        c = SeestarClient("192.168.1.100", 4700)
    c.connection = MagicMock()
    return c


async def test_initialize_sets_stack_via_set_setting(client):
    mock = AsyncMock(return_value=None)
    with (
        patch.object(SeestarClient, "send_and_recv", new=mock),
        patch("scopinator.seestar.client.asyncio.sleep", new=AsyncMock()),
    ):
        await client.initialize_telescope()
    sent = [c.args[0] for c in mock.await_args_list]
    methods = [c.method for c in sent]
    assert "set_stack_setting" not in methods
    stack_cmds = [
        c
        for c in sent
        if c.method == "set_setting"
        and c.params is not None
        and c.params.stack
        and "save_discrete_frame" in c.params.stack
    ]
    assert len(stack_cmds) == 1
    assert stack_cmds[0].params.stack == {
        "save_discrete_ok_frame": True,
        "save_discrete_frame": True,
    }
    assert stack_cmds[0].model_dump(exclude_none=True)["params"] == {
        "stack": {"save_discrete_ok_frame": True, "save_discrete_frame": True}
    }
