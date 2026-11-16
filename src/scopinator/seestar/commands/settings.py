from enum import Enum
from typing import Literal, Optional, Any

from pydantic import BaseModel

from scopinator.seestar.commands.common import BaseCommand


class PiSetTimeParameter(BaseModel):
    """Parameters for the PiSetTime command."""

    year: int
    mon: int
    day: int
    hour: int
    min: int
    sec: int
    time_zone: str


class PiSetTime(BaseCommand):
    """Set the time on the Seestar."""

    method: Literal["pi_set_time"] = "pi_set_time"
    params: list[PiSetTimeParameter]


class PiOutputSet2(BaseCommand):
    """Set the output 2 on the Seestar."""

    method: Literal["pi_output_set2"] = "pi_output_set2"
    params: dict[str, Any]


class SetControlValue(BaseCommand):
    """Set the control value from the Seestar."""

    method: Literal["set_control_value"] = "set_control_value"
    params: tuple[str, int]


class SetUserLocationParameters(BaseModel):
    """Parameters for the SetUserLocation command."""

    lat: float
    lon: float
    force: bool = True


class SetUserLocation(BaseCommand):
    """Set the user location on the Seestar."""

    method: Literal["set_user_location"] = "set_user_location"
    params: SetUserLocationParameters


class SettingParameters(BaseModel):
    """Parameters for the SetSetting command."""

    exp_ms: Optional[dict[str, int]] = None  # values: stack_l, continuous
    ae_bri_percent: Optional[int] = None
    stack_dither: Optional[dict[str, Any]] = (
        None  # pix: int, interval: int, enable: bool
    )
    save_discrete_frame: Optional[bool] = None
    save_discrete_ok_frame: Optional[bool] = None
    auto_3ppa_calib: Optional[bool] = None
    stack_lenhance: Optional[bool] = None
    lang: Optional[str] = None
    auto_af: Optional[bool] = None
    stack_after_goto: Optional[bool] = None
    frame_calib: Optional[bool] = None
    stack: Optional[dict[str, bool]] = None
    # stack_l: Optional[int] = None
    # auto_power_off: Optional[bool] = None
    # is_frame_calibrated: Optional[bool] = None
    # drizzle2x: boolean


class SetSetting(BaseCommand):
    """Set the settings from the Seestar."""

    method: Literal["set_setting"] = "set_setting"
    params: SettingParameters | None = None


UNEXPECTED_PARAM_CODE = 109


class SettingOutcome(str, Enum):
    """What happened to one member of a set_setting call."""

    APPLIED = "applied"
    # 109 "unexpected param" that a get_setting read-back could not confirm.
    # Only arises when the verify marker is sent, which itself draws a 109.
    UNCONFIRMED = "unconfirmed"
    REJECTED = "rejected"


class SettingResult(BaseModel):
    """Outcome for one member of a set_setting call."""

    key: str
    outcome: SettingOutcome
    code: int | None = None
    message: str | None = None

    @property
    def is_applied(self) -> bool:
        return self.outcome is SettingOutcome.APPLIED


def setting_matches(actual: Any, expected: Any) -> bool:
    """True if a value read back agrees with the value that was set.

    Objects need only contain the expected members; numbers compare by value;
    a boolean matches a number by truthiness (the firmware takes either).
    """
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            k in actual and setting_matches(actual[k], v) for k, v in expected.items()
        )
    numeric = (int, float, bool)
    if isinstance(actual, numeric) and isinstance(expected, numeric):
        if isinstance(actual, bool) or isinstance(expected, bool):
            return bool(actual) == bool(expected)
        return actual == expected
    return actual == expected


class SequenceSettingParameters(BaseModel):
    """Parameters for the SetSequenceSetting command."""

    group_name: Optional[str]


class SetSequenceSetting(BaseCommand):
    """Set the sequence setting from the Seestar."""

    method: Literal["set_sequence_setting"] = "set_sequence_setting"
    params: list[SequenceSettingParameters]
