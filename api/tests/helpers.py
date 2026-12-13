"""
Shared pieces for the API's tests. Every test file starts with `from api.tests import helpers`.

What is in here:
- `engine`, the API's own way to the engine (api/engine.py), so that a test
  can ask the engine directly and compare.
- Paths to the project folder and its samples.
- `make_client`, which builds an application and a client that sends real
  requests to it, without a server and without the network, and
  `make_client_that_sees_500`, for the tests of unexpected errors. Both use
  `client_for`, which addresses every request to `BASE_URL`.
- `post_log`, which sends one upload to POST /api/analyze, and `post_raw_form`,
  which sends a form whose every byte the test wrote itself.
- `call_as_a_server_does`, which hands the application a request the test
  client cannot send, and `send_half_an_upload`, which uses it to play a
  client that goes away in the middle of its upload.
- `direct_report`, which asks the engine for the same report without the API.
- `write_temp_file`, which writes bytes to a file that is removed when the test ends.
- `RecordingDirectory` and `record_private_folders`, which watch the
  temporary folders the API makes for uploads.
- `SSH_BRUTE_FORCE_LOG`, a small log with one finding, for tests that are
  not about what is found.
- `make_stand_in_dashboard`, which writes a few files that stand in for the
  built dashboard.

Run the tests from the leonis/ folder, with the Python of the virtual environment:
    PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s api/tests -t .
"""

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

# Importing the API and the engine must not leave __pycache__ folders in the repo.
sys.dont_write_bytecode = True

# The imports have to come after the line above.
from fastapi.testclient import TestClient  # noqa: E402

from api import app as app_module  # noqa: E402
from api import engine  # noqa: E402
from api.app import create_app  # noqa: E402

# === Paths ===
PROJECT_DIR = engine.PROJECT_DIR
SRC_DIR = engine.SRC_DIR
CORE_TESTS_DIR = PROJECT_DIR / "tests"


# A folder that does not exist. The tests' applications look for the built
# dashboard here unless a test gives a folder of its own, so that no test
# depends on whether somebody has built the real dashboard on this machine.
NO_DASHBOARD_DIR = PROJECT_DIR / "api" / "tests" / "no-dashboard-built-here"


# === Sending requests ===
# The address the tests' clients say they talk to: the one the server is
# run at. A client puts it into the Host header of every request
# ("127.0.0.1:8000"). The application answers only requests addressed to
# this machine (see NoForeignPages in app.py), and the test client's own
# default, "http://testserver", is not such an address.
BASE_URL = "http://127.0.0.1:8000"


def client_for(application, **options) -> TestClient:
    """
    Return a client that sends its requests to an application, addressed to BASE_URL.

    The client hands each request straight to the application, in this
    process: no server is started and no port is opened. options are the
    test client's own (raise_server_exceptions, or another base_url).
    """
    options.setdefault("base_url", BASE_URL)
    return TestClient(application, **options)


def make_client(**settings) -> TestClient:
    """Build an application (see create_app for the settings) and return a client for it (see client_for)."""
    settings.setdefault("dashboard_dir", NO_DASHBOARD_DIR)
    return client_for(create_app(**settings))


def make_client_that_sees_500(**settings) -> TestClient:
    """
    Build an application and a client that is given the answer 500 when the application fails.

    The ordinary test client raises an error of the application inside the
    test itself, so that a failing test shows the traceback. A test about
    the answer 500 needs to see that answer, as a real client would.
    """
    settings.setdefault("dashboard_dir", NO_DASHBOARD_DIR)
    return client_for(create_app(**settings), raise_server_exceptions=False)


def post_log(client, log, ioc=None, fields=None, log_name="some.log", ioc_name="some.txt"):
    """
    Send one upload to POST /api/analyze and return the response.

    log and ioc are the bytes of the two files (ioc may be left out).
    fields are the text fields of the form: {name: text}, or {name: [text,
    text]} for a field that is sent several times. log_name and ioc_name
    are the file names the client claims.
    """
    files = {"log": (log_name, log)}
    if ioc is not None:
        files["ioc"] = (ioc_name, ioc)
    return client.post("/api/analyze", files=files, data=fields or {})


# The line that separates the parts of a form written by raw_form.
FORM_BOUNDARY = "leonis-test-boundary"


def raw_form(parts: list) -> bytes:
    """
    Write the body of a multipart form by hand, byte for byte.

    parts is a list of (field name, file name or None, content). A part
    with a file name is a file, also when that name is b"" (which is what a
    browser sends for a file input that was left empty). The file name is
    given as bytes and written between the quotes exactly as given, so a
    test can send what the test client itself would tidy up first.
    """
    body = b""
    for field, file_name, content in parts:
        body += f"--{FORM_BOUNDARY}\r\n".encode("ascii")
        body += f'Content-Disposition: form-data; name="{field}"'.encode("ascii")
        if file_name is not None:
            body += b'; filename="' + file_name + b'"'
        body += b"\r\n\r\n" + content + b"\r\n"
    body += f"--{FORM_BOUNDARY}--\r\n".encode("ascii")
    return body


def post_raw_form(client, parts: list):
    """Send a form written by raw_form to POST /api/analyze and return the response."""
    headers = {"Content-Type": f"multipart/form-data; boundary={FORM_BOUNDARY}"}
    return client.post("/api/analyze", content=raw_form(parts), headers=headers)


# The Host header of a request to BASE_URL.
LOCAL_HOST = "127.0.0.1:8000"


def call_as_a_server_does(application, method: str, path: str, headers: list, pieces: list) -> tuple:
    """
    Hand an application one request the way a server (uvicorn) does.

    Returns two things: the messages the application sent as its answer,
    and how many times it asked for a piece of the request's body.

    The test client always sends a whole, well-formed request and never
    says what the application did with it on the way. Some tests need
    more: a client that leaves half way, a request without a Host header,
    or the proof that no byte of a body was asked for. Those call the
    application directly, with the three things a server gives it: the
    facts of the request (`scope`), a function that delivers the body piece
    by piece (`receive`), and a function that takes the answer (`send`).

    headers is a list of (name, value), sent exactly as given: nothing is
    added, not even a Host header. pieces are the messages `receive`
    delivers, one per call; after the last one it has only the news that
    the client has gone away.
    """
    pieces = list(pieces)
    sent = []
    asked = 0

    async def receive() -> dict:
        """Deliver the next piece of the body, and after the last only the news that the client is gone."""
        nonlocal asked
        asked += 1
        if pieces:
            return pieces.pop(0)
        return {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        """Keep one message of the answer."""
        sent.append(message)

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        # A server hands the names over in lower case, as bytes.
        "headers": [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in headers],
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(application(scope, receive, send))
    return sent, asked


def send_half_an_upload(application, body: bytes) -> list:
    """
    Hand an application the first half of a form written by raw_form, then the news that the client has gone away.

    Returns the messages the application sent as its answer (see call_as_a_server_does).
    """
    headers = [("Host", LOCAL_HOST), ("Content-Type", f"multipart/form-data; boundary={FORM_BOUNDARY}")]
    first_half = [{"type": "http.request", "body": body[:len(body) // 2], "more_body": True}]
    sent, asked = call_as_a_server_does(application, "POST", "/api/analyze", headers, first_half)
    return sent


# === Asking the engine directly ===
def direct_report(log_path, ioc_path=None, numbers=None, year=None, sweep=False, web_login_paths=()) -> dict:
    """
    Return the report the engine gives for a log without the API: json_report(analyze(...)).

    numbers are thresholds by name ({"bf_threshold": 3}); the ones left out
    keep their defaults. The report is written as JSON and read back once,
    as an answer of the API is, so that the two can be compared value for
    value (JSON has no tuples, and its object keys are always text).
    """
    thresholds = engine.detection.Thresholds(**(numbers or {}))
    ioc_list = None
    if ioc_path is not None:
        ioc_list = engine.detection.load_iocs(ioc_path)
    analysis = engine.detection.analyze(
        log_path, ioc_list, thresholds, assume_year=year, web_login_paths=web_login_paths,
    )
    report = engine.reporting.json_report(analysis, include_sweep=sweep)
    return json.loads(json.dumps(report))


# === Temporary files ===
def write_temp_file(test, content: bytes) -> Path:
    """Write bytes to a file in a temporary folder that is removed when the test ends."""
    folder = tempfile.TemporaryDirectory()
    test.addCleanup(folder.cleanup)
    path = Path(folder.name) / "input.txt"
    path.write_bytes(content)
    return path


# === Watching the private folders of the API ===
class RecordingDirectory(tempfile.TemporaryDirectory):
    """
    A TemporaryDirectory that notes where it was made and what it held when it was removed.

    Put in the place of tempfile.TemporaryDirectory (see
    record_private_folders), it shows a test the folders the API made for
    uploads: `made` lists their paths, and `held` the names of the files in
    each at the moment it was cleaned up.
    """

    made: list = []
    held: list = []

    def __init__(self, *arguments, **named_arguments) -> None:
        """Make the folder as usual and note its path."""
        super().__init__(*arguments, **named_arguments)
        RecordingDirectory.made.append(self.name)

    def cleanup(self) -> None:
        """Note the names of the files in the folder, then remove it as usual."""
        if os.path.isdir(self.name):
            RecordingDirectory.held.append(sorted(os.listdir(self.name)))
        super().cleanup()


def record_private_folders(test) -> type:
    """
    Make the API use RecordingDirectory for its private folders until the test ends. Returns that class.

    The API makes those folders with tempfile.TemporaryDirectory(), looked
    up in the tempfile module at the moment of the call, so the stand-in is
    put there. Only that one name is replaced; the web framework's own
    temporary files do not use it.
    """
    RecordingDirectory.made = []
    RecordingDirectory.held = []
    patcher = mock.patch.object(app_module.tempfile, "TemporaryDirectory", RecordingDirectory)
    patcher.start()
    test.addCleanup(patcher.stop)
    return RecordingDirectory


# === A small log ===
def ssh_failure(second: int, address: str = "203.0.113.5", user: str = "admin") -> str:
    """Build one sshd "Failed password" line in the modern format, which carries its own year."""
    return (
        f"2026-07-10T08:00:{second:02d}.000000+00:00 server sshd-session[1234]: "
        f"Failed password for {user} from {address} port 50000 ssh2"
    )


# Five failed logins for one user from one address within 40 seconds: one Brute Force finding.
SSH_BRUTE_FORCE_LINES = [ssh_failure(second) for second in (0, 10, 20, 30, 40)]
SSH_BRUTE_FORCE_LOG = ("\n".join(SSH_BRUTE_FORCE_LINES) + "\n").encode("utf-8")


# === A stand-in for the built dashboard ===
# The content of each stand-in file, by its path inside the folder. Each
# carries a mark of its own, so that a test can tell which file an answer is.
STAND_IN_FILES = {
    "index.html": b"<!doctype html><title>stand-in dashboard</title><p>INDEX-MARK</p>",
    "main-ABC123.js": b"console.log('SCRIPT-MARK');",
    "styles-DEF456.css": b"body { color: black; } /* STYLE-MARK */",
    "favicon.ico": b"\x00\x00\x01\x00ICON-MARK",
    "assets/logo.svg": b"<svg xmlns='http://www.w3.org/2000/svg'><!-- SVG-MARK --></svg>",
    "assets/notes.xyz": b"NOTES-MARK",
}
# A file next to the dashboard folder, not inside it. No request may ever be answered with it.
OUTSIDE_FILE_NAME = "outside.txt"
OUTSIDE_MARK = b"OUTSIDE-MARK"


def make_stand_in_dashboard(test) -> Path:
    """
    Write a few files that stand in for the built dashboard and return their folder.

    The folder is called "browser" and lies in a temporary folder that is
    removed when the test ends. Next to it (outside it) lies one more file,
    outside.txt, for the tests that try to get out of the dashboard folder.
    """
    parent = tempfile.TemporaryDirectory()
    test.addCleanup(parent.cleanup)
    folder = Path(parent.name) / "browser"
    for relative_path, content in STAND_IN_FILES.items():
        path = folder / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    (Path(parent.name) / OUTSIDE_FILE_NAME).write_bytes(OUTSIDE_MARK)
    return folder
