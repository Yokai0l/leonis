"""
The form of POST /api/analyze: from its fields to the settings of one analysis.

The form has two files and a number of text fields:

    log               the log to analyse (a file, required)
    ioc               an IOC list (a file, optional)
    <threshold>       one optional field per threshold, under the name the
                      engine gives it: the fields of detection.Thresholds
                      (bf_threshold, spray_threshold, ...)
    year              the year for traditional syslog times, which carry none (optional)
    sweep             "true" or "false": add the threshold sweep (default "false")
    web_login_path    one more login page for the web rules (may be sent several times)

A field that is left out keeps its default. A field that is sent is checked,
by the function the command line uses for the flag of the same name (they
are in src/main.py). So a value the command line refuses is refused here,
for the same reason, and this file holds no second set of rules. The one
check of its own is for "sweep", which on the command line is a flag without
a value.

Nothing here knows about status codes: a value that cannot be used raises
FieldError, and app.py turns that into an answer.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, fields

from starlette.datastructures import FormData, UploadFile

from api import engine

# === The names of the fields ===
LOG_FIELD = "log"
IOC_FIELD = "ioc"
YEAR_FIELD = "year"
SWEEP_FIELD = "sweep"
WEB_LOGIN_PATH_FIELD = "web_login_path"

# What the "sweep" field may hold, and what each text means.
SWEEP_VALUES = {"true": True, "false": False}


class FieldError(Exception):
    """
    One field of the form cannot be used.

    field is the name of the field and reason says what is wrong with it,
    in one line. app.py turns this into the answer 422.
    """

    def __init__(self, field: str, reason: str) -> None:
        """Remember the field at fault and the reason."""
        super().__init__(f"{field}: {reason}")
        self.field = field
        self.reason = reason


@dataclass(frozen=True)
class AnalysisSettings:
    """What the text fields of the form ask for, checked and ready for the engine."""

    thresholds: engine.detection.Thresholds
    # The year for syslog times, or None for the engine's default (the current year).
    year: int | None
    # Whether the answer includes the threshold sweep.
    sweep: bool
    web_login_paths: tuple


# === Reading fields ===
def threshold_field_names() -> list[str]:
    """Return the names of the threshold fields: the fields of the engine's Thresholds, in its order."""
    return [field.name for field in fields(engine.detection.Thresholds)]


def known_field_names() -> set[str]:
    """Return the name of every field the form has."""
    names = set(threshold_field_names())
    names.update([LOG_FIELD, IOC_FIELD, YEAR_FIELD, SWEEP_FIELD, WEB_LOGIN_PATH_FIELD])
    return names


def shown_field_name(name: str) -> str:
    """
    Return the name of an unknown field as an error repeats it.

    The name was chosen by the client, so it is treated like a name from a
    log: cut to a sensible length (the command line's own cut), and every
    control character replaced by "?" (the engine's own cleaning). A line
    break in it would make the error more than the one line it is meant to
    be, and an escape character could recolour a terminal the answer is
    printed in.
    """
    return engine.parsing.replace_control_characters(engine.cli.shortened(name))


def refuse_unknown_fields(form: FormData) -> None:
    """
    Raise FieldError for a field the form does not have.

    A misspelt field would otherwise be dropped without a word, and the
    analysis would run with the default in its place. The command line
    refuses a flag it does not know in the same way.
    """
    known = known_field_names()
    for name in form.keys():
        if name not in known:
            raise FieldError(shown_field_name(name), "the form has no field of this name")


def text_values(form: FormData, name: str) -> list[str]:
    """
    Return every text that was sent under one field name, in the order sent. [] when the field was left out.

    A browser sends a field once. Sent several times, every value is
    checked and the last one counts, as with a flag that is repeated on the
    command line.
    """
    values = form.getlist(name)
    for value in values:
        if not isinstance(value, str):
            raise FieldError(name, "this field takes text, but a file was sent")
    return values


def uploaded_file(form: FormData, name: str) -> UploadFile | None:
    """Return the file that was sent under one field name (the last one, if several). None when none was sent."""
    values = form.getlist(name)
    if not values:
        return None
    value = values[-1]
    if isinstance(value, str):
        raise FieldError(name, "this field takes a file, but text was sent")
    return value


def required_file(form: FormData, name: str) -> UploadFile:
    """Return the file that was sent under one field name, or raise FieldError when there is none."""
    upload = uploaded_file(form, name)
    if upload is None:
        raise FieldError(name, "no file was sent; this field is required")
    return upload


# === Checking values ===
def checked(field: str, check, *arguments):
    """
    Call one of the command line's checking functions and return what it returns.

    Those functions refuse a value by raising argparse.ArgumentTypeError
    with the reason as its text. Here that becomes a FieldError which names
    the field, with the same reason.
    """
    try:
        return check(*arguments)
    except argparse.ArgumentTypeError as error:
        raise FieldError(field, str(error))


def sweep_argument(text: str) -> bool:
    """Read the "sweep" field: "true" or "false". Written like the checking functions of the command line."""
    if text not in SWEEP_VALUES:
        raise argparse.ArgumentTypeError(f"{engine.cli.shortened(text)!r} is not true or false")
    return SWEEP_VALUES[text]


def read_thresholds(form: FormData) -> engine.detection.Thresholds:
    """
    Return the Thresholds the form asks for: the engine's defaults, with every threshold that was sent.

    Each number goes through the command line's own check
    (whole_number_argument) with the smallest value the engine allows for
    that threshold (detection.SMALLEST_ALLOWED, and 1 for those it does not name).
    """
    numbers = {}
    for name in threshold_field_names():
        smallest = engine.detection.SMALLEST_ALLOWED.get(name, 1)
        for text in text_values(form, name):
            numbers[name] = checked(name, engine.cli.whole_number_argument, text, smallest)
    return engine.detection.Thresholds(**numbers)


def read_year(form: FormData) -> int | None:
    """Return the year the form names, checked as the command line checks --year. None when it names none."""
    year = None
    for text in text_values(form, YEAR_FIELD):
        year = checked(YEAR_FIELD, engine.cli.year_argument, text)
    return year


def read_sweep(form: FormData) -> bool:
    """Return whether the form asks for the threshold sweep. False when the field was left out."""
    sweep = False
    for text in text_values(form, SWEEP_FIELD):
        sweep = checked(SWEEP_FIELD, sweep_argument, text)
    return sweep


def read_web_login_paths(form: FormData) -> tuple:
    """Return the extra login pages the form names, each checked as the command line checks --web-login-path."""
    paths = []
    for text in text_values(form, WEB_LOGIN_PATH_FIELD):
        paths.append(checked(WEB_LOGIN_PATH_FIELD, engine.cli.web_login_path_argument, text))
    return tuple(paths)


def read_settings(form: FormData) -> AnalysisSettings:
    """Check every text field of the form and return what it asks for. The first field at fault raises FieldError."""
    refuse_unknown_fields(form)
    return AnalysisSettings(
        thresholds=read_thresholds(form),
        year=read_year(form),
        sweep=read_sweep(form),
        web_login_paths=read_web_login_paths(form),
    )
