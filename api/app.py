"""
The application: the endpoints of the API and the answers they give.

Run it from the leonis/ folder:
    .venv/bin/python -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --timeout-graceful-shutdown 5

It must stay on 127.0.0.1 (this machine only): there are no accounts and no
passwords, so anybody who can reach the port can use it.

The last option is for stopping the server (Ctrl+C). Without it the server
waits for every open request to end, and a client that stopped in the middle
of an upload without closing its connection never ends. With it the server
waits 5 seconds at most.

Every path of the API starts with /api and every answer of the API is JSON:
    GET  /api/health    says the server is up
    GET  /api/rules     what a dashboard needs to label things: the rules, the
                        default thresholds, the upload limits, the demo logs
    POST /api/analyze   analyses an uploaded log and answers the report, exactly
                        as "python3 src/main.py --json" prints it
    GET  /api/samples/{name}   analyses one of the built-in demo logs, with the sweep
    GET  /api/self-test        runs the evasion self-test at the default thresholds
                               and answers what "--self-test --json" prints

The work itself is the engine's (see engine.py). Nothing here detects
anything or shapes a report, and nothing is kept: the copy of an upload is
gone before its answer is sent.

Every other path belongs to the dashboard. Once the Angular app in
dashboard/ has been built, this application serves its files itself, so the
dashboard and the API come from one address and the browser needs no
permission to let one talk to the other. Requests from pages of other
addresses are not enabled (there is no CORS setting anywhere), and a
request that a browser sends for such a page is refused before any of it is
read (see NoForeignPages).

An error has one shape: {"error": "<one line>"}, with "field": "<name>" as
well when one field of the upload form is at fault. The statuses:
    400  the engine could not read an upload (its own message), or the form is broken
    403  the request is not addressed to this machine, or a page of another site sent it
    404  nothing answers at this path, or there is no demo log of that name
    405  the path does not take this method
    413  an upload is over its limit
    415  the log is a raw .evtx file
    422  a field of the form cannot be used
    500  anything unexpected: one fixed line, the details go to the server's log
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from starlette.datastructures import FormData, Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect

from api import engine, forms, uploads

# The version of the tool this API belongs to. CHANGELOG.md names the same one.
VERSION = "1.0"

# === The demo logs ===
# The built-in logs a dashboard can show without an upload: the name a
# request asks for, a title for people, the files, and the year the log
# needs. Only auth.log needs one: its lines are in the traditional syslog
# format, which carries no year, and the others carry their own.
SAMPLES = {
    "auth": {
        "title": "SSH logins, traditional syslog format",
        "log": engine.PROJECT_DIR / "sample_logs" / "auth.log",
        "ioc": engine.PROJECT_DIR / "iocs" / "bad_ips.txt",
        "year": 2026,
    },
    "windows": {
        "title": "Windows logon events, JSON lines",
        "log": engine.PROJECT_DIR / "sample_logs" / "windows_auth.jsonl",
        "ioc": engine.PROJECT_DIR / "iocs" / "bad_ips.txt",
        "year": None,
    },
    "modern": {
        "title": "SSH logins on four servers, modern format",
        "log": engine.PROJECT_DIR / "sample_logs" / "modern_auth.log",
        "ioc": engine.PROJECT_DIR / "iocs" / "demo_iocs.txt",
        "year": None,
    },
    "web": {
        "title": "Access log of a web shop",
        "log": engine.PROJECT_DIR / "sample_logs" / "web_access.log",
        "ioc": engine.PROJECT_DIR / "iocs" / "demo_iocs.txt",
        "year": None,
    },
}


# === Headers ===
# Every answer carries these two.
STANDARD_HEADERS = {
    # The browser must take an answer as the kind it is declared to be, and
    # never guess from its content: a report holds text an attacker chose.
    "X-Content-Type-Options": "nosniff",
    # Nothing is kept by a browser or anything on the way: a report is about one upload.
    "Cache-Control": "no-store",
}

# What a page of the dashboard may load and do, as the browser enforces it.
# Everything comes from this server itself ('self') and from nowhere else.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    # Angular writes the styles of its components into the page itself,
    # which a policy calls "inline". That is allowed for styles only:
    # scripts stay limited to the files of this server.
    "style-src 'self' 'unsafe-inline'",
    # "data:" lets a page or a style sheet carry a small image inside itself.
    "img-src 'self' data:",
    # The page may only call this server: the API.
    "connect-src 'self'",
    "base-uri 'self'",
    "form-action 'self'",
    # No other page may show the dashboard inside a frame.
    "frame-ancestors 'none'",
])

# Every answer that serves the dashboard carries these two as well.
DASHBOARD_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    # A link from the dashboard to another site (an ATT&CK page) does not tell that site where it came from.
    "Referrer-Policy": "no-referrer",
}

# === The built dashboard ===
# Where "npm run build" in dashboard/ puts the files a browser loads: the
# Angular build writes them to dist/<name of the project>/browser.
DASHBOARD_DIR = engine.PROJECT_DIR / "dashboard" / "dist" / "dashboard" / "browser"
# The page of the dashboard. It is also the answer for every path that is
# no file: those paths are pages inside the app (/results, /rules), which
# the app draws itself once it is loaded.
INDEX_FILE_NAME = "index.html"
# What "/" answers while the dashboard has not been built.
DASHBOARD_HINT = (
    "The dashboard is not built yet. In the dashboard/ folder run 'npm ci' and "
    "'npm run build', then load this page again. The API is at /api/health."
)
# The one line for a path that neither the API nor the dashboard answers.
NO_SUCH_PATH_TEXT = "Nothing answers a GET request at this path."

# The kind of content of a dashboard file, by the ending of its name.
# Python could guess it, but it guesses from settings of the machine it runs
# on, and with "nosniff" a browser refuses a script or a style sheet that
# arrives under the wrong kind. An ending that is not listed is sent as
# plain bytes, which a browser saves and does not show.
DASHBOARD_CONTENT_TYPES = {
    ".html": "text/html",
    ".js": "text/javascript",
    ".css": "text/css",
    ".json": "application/json",
    ".map": "application/json",
    ".webmanifest": "application/manifest+json",
    ".txt": "text/plain",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}
OTHER_CONTENT_TYPE = "application/octet-stream"


# === What one running API was set up with ===
@dataclass(frozen=True)
class Settings:
    """
    What one application was created with (see create_app).

    create_app stores it on the application, and an endpoint reads it from
    there. A test can so create an application with small limits, or with a
    dashboard folder of its own, without changing anything for the others.
    """

    max_log_bytes: int
    max_ioc_bytes: int
    # The folder of the built dashboard (see DASHBOARD_DIR).
    dashboard_dir: Path


def settings_of(request: Request) -> Settings:
    """Return the settings of the application that received this request."""
    return request.app.state.settings


# === Answers ===
def json_answer(content: object, status: int = 200) -> Response:
    """
    Return content as an answer in JSON.

    json.dumps is called the way the command line calls it for --json, apart
    from the line breaks: every character outside ASCII is written as an
    escape such as "\\u00e9". A name in a log can hold characters that no
    UTF-8 text can carry (half of a surrogate pair, written as an escape in
    a Windows JSON line). As an escape, any character can be sent.
    """
    return Response(content=json.dumps(content), status_code=status, media_type="application/json")


# === GET /api/health ===
def health() -> Response:
    """Say that the server is up. It touches neither the engine nor any file."""
    return json_answer({"status": "ok", "version": VERSION})


# === GET /api/rules ===
def rule_list() -> list[dict]:
    """
    Return every rule with its ATT&CK label, in the engine's own order.

    Both come from the engine's tables (detection.RULE_ORDER and
    detection.MITRE_ATTACK), so a rule added there appears here by itself.
    """
    rules = []
    for name in engine.detection.RULE_ORDER:
        rules.append({"name": name, "mitre": engine.detection.MITRE_ATTACK[name]})
    return rules


def sample_list() -> list[dict]:
    """Return the name and the title of every demo log, in the order of SAMPLES."""
    samples = []
    for name, sample in SAMPLES.items():
        samples.append({"name": name, "title": sample["title"]})
    return samples


def rules(request: Request) -> Response:
    """
    Return what a dashboard needs to label things and to fill in its form.

    The rules, the default of every threshold (the fields of
    detection.Thresholds, by their own names), the upload limits of this
    application, and the demo logs.
    """
    settings = settings_of(request)
    return json_answer({
        "rules": rule_list(),
        "thresholds": asdict(engine.detection.Thresholds()),
        "limits": {
            "max_log_bytes": settings.max_log_bytes,
            "max_ioc_bytes": settings.max_ioc_bytes,
        },
        "samples": sample_list(),
    })


# === Errors ===
def error_answer(status: int, message: str, field: str | None = None) -> Response:
    """
    Return an error in the one shape every error of this API has.

    {"error": "<one line>"}, and "field": "<name>" as well when one field
    of the upload form is at fault. The line then starts with that name, so
    that it can be shown as it is.
    """
    if field is None:
        return json_answer({"error": message}, status)
    return json_answer({"error": f"{field}: {message}", "field": field}, status)


def field_error_answer(request: Request, error: forms.FieldError) -> Response:
    """Answer a form field that cannot be used (see forms.py): 422, naming the field."""
    return error_answer(422, error.reason, error.field)


def upload_too_large_answer(request: Request, error: uploads.UploadTooLarge) -> Response:
    """Answer an upload over its limit (see uploads.py): 413, naming the file's field when one file was too large."""
    if error.field is None:
        return error_answer(413, f"The request is {error}")
    return error_answer(413, f"the file is {error}", error.field)


def raw_evtx_answer(request: Request, error: uploads.RawEvtxUpload) -> Response:
    """Answer a raw .evtx file sent as the log (see uploads.py): 415."""
    return error_answer(415, str(error), forms.LOG_FIELD)


def http_error_answer(request: Request, error: HTTPException) -> Response:
    """
    Answer an error the web framework found itself, in the shape of this API.

    The framework raises HTTPException for a path nothing answers (404),
    for a method a path does not take (405) and for a form it cannot read
    (400). Left alone it would answer {"detail": ...}. The status and the
    line stay the framework's; only the shape is changed. Its headers are
    kept: with a 405 they name the methods the path does take.
    """
    answer = error_answer(error.status_code, str(error.detail))
    if error.headers:
        answer.headers.update(error.headers)
    return answer


# The one line for a client that went away. Nobody reads it (see client_gone_answer).
CLIENT_GONE_TEXT = "The client went away before its request was complete."


def client_gone_answer(request: Request, error: ClientDisconnect) -> Response:
    """
    Answer a client that went away in the middle of its request.

    The web framework raises ClientDisconnect when the connection ends
    before the whole form has arrived: a browser tab that was closed during
    an upload, for example. Nobody is left to read an answer, and the server
    drops this one.

    It is made all the same, because of what would happen without it. An
    error that has no answer of its own counts as "anything unexpected"
    (see unexpected_error_answer), and the server writes those to its log
    with a traceback. A client that left is no fault of the application,
    and the log should not say so.
    """
    return error_answer(400, CLIENT_GONE_TEXT)


def validation_error_answer(request: Request, error: RequestValidationError) -> Response:
    """
    Answer a request that FastAPI itself found invalid, in the shape of this API: 422.

    FastAPI checks what an endpoint declares about its parameters. It lists
    every problem it finds, each with a place ("loc", such as ("body",
    "log")) and a message ("msg"). The answer carries the first of them:
    the message as its line, and the last part of the place as the field.
    """
    problems = error.errors()
    if not problems:
        return error_answer(422, "The request is not valid.")
    place = problems[0].get("loc", ())
    field = None
    if place and isinstance(place[-1], str):
        field = place[-1]
    return error_answer(422, str(problems[0].get("msg", "not valid")), field)


# The one line of an answer 500.
UNEXPECTED_ERROR_TEXT = "The analysis failed unexpectedly."


def unexpected_error_answer(request: Request, error: Exception) -> Response:
    """
    Answer anything nobody expected: 500 with one fixed line.

    The line says nothing about what went wrong. The text of an error can
    hold a path of this machine or a line of an uploaded log, and neither
    belongs in an answer. The framework passes the error on after this
    answer is made, and the server (uvicorn) writes it to its own log with
    the traceback, where the person who runs the server can read it.

    The framework deals with an unexpected error in its outermost layer,
    outside StandardHeaders, so this one answer puts the headers on itself.
    """
    answer = error_answer(500, UNEXPECTED_ERROR_TEXT)
    answer.headers.update(STANDARD_HEADERS)
    return answer


# The engine starts the message of an AnalyzerError with this mark. It is
# for a terminal, where it sets an error apart from the report.
ENGINE_ERROR_MARK = "[!] "
# What a message says in place of the path of an upload's private copy.
LOG_COPY_NAME = "the uploaded log"
IOC_COPY_NAME = "the uploaded IOC list"


def engine_error_text(error: Exception, folder: Path) -> str:
    """
    Return the message of an AnalyzerError about an upload as an answer shows it.

    That is the engine's own text without the leading "[!] ". The engine
    names the file it could not read by its path. For an upload that is the
    path of a private copy in `folder`, which is gone by the time anybody
    reads the message and would tell the user nothing: it is replaced by
    "the uploaded log" or "the uploaded IOC list".
    """
    text = str(error)
    if text.startswith(ENGINE_ERROR_MARK):
        text = text[len(ENGINE_ERROR_MARK):]
    text = text.replace(str(folder / uploads.LOG_FILE_NAME), LOG_COPY_NAME)
    text = text.replace(str(folder / uploads.IOC_FILE_NAME), IOC_COPY_NAME)
    return text


# === Calling the engine ===
def run_engine(log_path: Path, ioc_path: Path | None, asked: forms.AnalysisSettings) -> dict:
    """
    Run the engine on a log (and an IOC list, when there is one) and return its analysis.

    These are the two calls the command line makes: detection.load_iocs for
    the list and detection.analyze for the log. The engine reports a problem
    with a file by raising parsing.AnalyzerError.
    """
    ioc_list = None
    if ioc_path is not None:
        ioc_list = engine.detection.load_iocs(ioc_path)
    return engine.detection.analyze(
        log_path, ioc_list, asked.thresholds,
        assume_year=asked.year, web_login_paths=asked.web_login_paths,
    )


# === POST /api/analyze ===
async def uploaded_form(request: Request):
    """
    Read the form of a request (its fields and its files) for an endpoint, and close it afterwards.

    FastAPI calls this before the endpoint (see Depends in analyze_upload)
    and hands the endpoint what is yielded here. It is "async" because the
    form is read from the network as it arrives; the endpoint itself is not.

    While the request lasts, the web framework keeps each uploaded file in a
    temporary file of its own. Leaving the "async with" closes the form,
    which removes them.
    """
    async with request.form() as form:
        yield form


def analyze_upload(request: Request, form: FormData = Depends(uploaded_form)) -> Response:
    """
    Analyse an uploaded log and answer the report, exactly as the command line gives it with --json.

    The fields of the form are described in forms.py. They are checked
    before a byte of the files is copied. The files are then copied into a
    folder made for this request (see uploads.py), and the engine reads
    them there. Leaving the "with" block removes the folder and everything
    in it, whether the analysis worked or not, so nothing of an upload is
    left when the answer goes out.
    """
    settings = settings_of(request)
    asked = forms.read_settings(form)
    log_upload = forms.required_file(form, forms.LOG_FIELD)
    ioc_upload = forms.uploaded_file(form, forms.IOC_FIELD)

    with tempfile.TemporaryDirectory() as folder_name:
        folder = Path(folder_name)
        log_path = folder / uploads.LOG_FILE_NAME
        uploads.save_upload(log_upload.file, log_path, settings.max_log_bytes, forms.LOG_FIELD)
        uploads.refuse_raw_evtx(log_path)

        ioc_path = None
        if ioc_upload is not None:
            ioc_path = folder / uploads.IOC_FILE_NAME
            uploads.save_upload(ioc_upload.file, ioc_path, settings.max_ioc_bytes, forms.IOC_FIELD)

        # A problem the user can fix, such as a file that is not text. The
        # command line prints the engine's message and ends with exit code
        # 1; here the message is the answer 400.
        try:
            analysis = run_engine(log_path, ioc_path, asked)
        except engine.parsing.AnalyzerError as error:
            return error_answer(400, engine_error_text(error, folder))

    return json_answer(engine.reporting.json_report(analysis, include_sweep=asked.sweep))


# === GET /api/samples/{name} ===
def sample_report(name: str) -> Response:
    """
    Analyse one of the demo logs with its IOC list and answer the report, with the threshold sweep.

    name is the last part of the path. It is looked up in SAMPLES and used
    for nothing else: no part of it reaches the file system, and the answer
    does not repeat it. A name that is not in the table is 404.
    """
    sample = SAMPLES.get(name)
    if sample is None:
        return error_answer(404, "There is no demo log of this name.")

    asked = forms.AnalysisSettings(
        thresholds=engine.detection.Thresholds(), year=sample["year"], sweep=True, web_login_paths=(),
    )
    analysis = run_engine(sample["log"], sample["ioc"], asked)
    return json_answer(engine.reporting.json_report(analysis, include_sweep=asked.sweep))


# === GET /api/self-test ===
def self_test() -> Response:
    """
    Run the evasion self-test at the default thresholds and answer its result.

    The result is the document "python3 src/main.py --self-test --json"
    prints: selftest.run_self_test builds it, for the command line and for
    this endpoint alike.
    """
    return json_answer(engine.selftest.run_self_test(engine.detection.Thresholds()))


# === The dashboard ===
def dashboard_file(dashboard_dir: Path, requested_path: str) -> Path | None:
    """
    Return the file of the built dashboard that a path asks for. None when it asks for no such file.

    The path comes from a request, so it may say anything: "../../etc/passwd",
    an absolute path, the name of a link that points elsewhere. It is
    therefore resolved first (every ".." applied and every link followed),
    and the result is only accepted when it still lies inside the dashboard
    folder and is a file.
    """
    try:
        folder = dashboard_dir.resolve()
        candidate = (folder / requested_path).resolve()
        if candidate.is_relative_to(folder) and candidate.is_file():
            return candidate
    except (OSError, ValueError):
        # A path no file system can hold: one with a zero byte in it, or a name that is too long.
        pass
    return None


def dashboard(request: Request, requested_path: str) -> Response:
    """
    Answer every GET request that none of the endpoints above answers.

    - A path under /api that reached this function is one the API does not have: 404.
    - While the dashboard has not been built, "/" answers a hint on how to
      build it and every other path is 404. This is looked up for each
      request, so the server need not be started again after a build.
    - Otherwise the answer is the file of the dashboard the path names, or
      its index.html for every path that names no file. The file is always
      sent whole, whatever the request says about parts of it.
    """
    if requested_path == "api" or requested_path.startswith("api/"):
        return error_answer(404, NO_SUCH_PATH_TEXT)

    dashboard_dir = settings_of(request).dashboard_dir
    index_file = dashboard_file(dashboard_dir, INDEX_FILE_NAME)
    if index_file is None:
        if requested_path == "":
            return json_answer({"hint": DASHBOARD_HINT})
        return error_answer(404, NO_SUCH_PATH_TEXT)

    file_path = dashboard_file(dashboard_dir, requested_path)
    if file_path is None:
        file_path = index_file
    content_type = DASHBOARD_CONTENT_TYPES.get(file_path.suffix.lower(), OTHER_CONTENT_TYPE)
    # The file is read whole and sent like every other answer. The web
    # framework has an answer of its own for files (FileResponse). It is not
    # used: it also sends parts of a file to a request that asks for some
    # (a "Range" header), and it refuses a range it cannot read in plain
    # text, outside the one shape of this API's errors. It also starts its
    # answer before it opens the file, so a file that cannot be read gave
    # "200" and then nothing. The files of a dashboard are small, and a
    # browser never needs a part of one.
    return Response(content=file_path.read_bytes(), media_type=content_type, headers=DASHBOARD_HEADERS)


class StandardHeaders:
    """
    Stands in front of the application and puts STANDARD_HEADERS on every answer.

    A middleware, like uploads.RequestSizeLimit, but for the way out: the
    application sends an answer in messages (`send`), and the first of them
    ("http.response.start") carries the status and the headers. Here the
    application is given a `send` that adds the headers to that message
    before it passes it on. So no endpoint, present or future, can forget them.
    """

    def __init__(self, app) -> None:
        """Remember the application this stands in front of."""
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        """Hand one request on to the application, and add the headers to its answer."""
        async def send_with_headers(message: dict) -> None:
            """Pass one message of the answer on; the one that starts the answer gets the headers."""
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in STANDARD_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


# === Who may ask ===
# While the server runs, every web page that is open in a browser on this
# machine can make that browser send a request to it: a form that posts an
# upload to http://127.0.0.1:8000/api/analyze needs no permission. The page
# cannot read the answer, but the server would do the work. NoForeignPages
# refuses such requests. It goes by three headers that the browser writes
# itself and that no page can set or change: Host, Origin and Sec-Fetch-Site.

# The names by which a browser on this machine reaches the server. The Host
# header of a request is one of them, alone or with ":" and a port behind it.
LOCAL_HOST_NAMES = ("127.0.0.1", "localhost", "[::1]")
# What Sec-Fetch-Site says when no other site caused a request: a page of
# this server sent it ("same-origin"), or the user did, with the address bar
# or a bookmark ("none"). The other two values, "same-site" and "cross-site",
# both mean a page of another address. Another port of this machine is one.
OWN_FETCH_SITES = ("same-origin", "none")

# The one line of each refusal. Neither repeats anything the request said.
FOREIGN_HOST_TEXT = "This server answers only at an address of this machine (127.0.0.1 or localhost)."
FOREIGN_PAGE_TEXT = "The API answers only its own dashboard, not a request that a page of another site sent."


def names_this_machine(host: str) -> bool:
    """
    Say whether the Host header of a request names this machine, with or without a port.

    The header holds the address the browser was told to open, such as
    "127.0.0.1:8000". Upper and lower case are the same in a host name. The
    port can be any number: what matters is the machine that was asked for.
    """
    host = host.lower()
    for name in LOCAL_HOST_NAMES:
        if host == name:
            return True
        port = host[len(name) + 1:]
        # isdigit alone also accepts digits of other scripts, hence isascii.
        if host.startswith(name + ":") and port.isascii() and port.isdigit():
            return True
    return False


def is_api_path(path: str) -> bool:
    """Say whether the path of a request belongs to the API: "/api" itself and everything under "/api/"."""
    return path == "/api" or path.startswith("/api/")


def sent_by_another_page(headers: Headers, host: str) -> bool:
    """
    Say whether the browser marked a request as one that a page of another site sent.

    host is the request's Host header. Two headers can carry the mark:

    - Sec-Fetch-Site says where the page that sent the request is, seen from
      this server (see OWN_FETCH_SITES).
    - Origin is the address of the page that sent the request. For a page
      of this server that is "http://" and the request's own Host header,
      and nothing else. The browser writes "null" for a page without such
      an address (a file opened from the disk) and when it keeps the
      address to itself. That is refused too.

    A request with neither header carries no mark and passes. That is what
    a program on this machine sends (curl, a script), and the check is not
    meant to stop those: whoever can start a program here can also read the
    logs directly. The browsers of today send at least one of the two with
    every request that a page of another site caused. A browser too old to
    know Sec-Fetch-Site sends neither with a plain GET, and is not stopped.
    An upload is a POST, and with those browsers have sent an Origin for longer.
    """
    for fetch_site in headers.getlist("sec-fetch-site"):
        if fetch_site not in OWN_FETCH_SITES:
            return True
    for origin in headers.getlist("origin"):
        if origin != "http://" + host:
            return True
    return False


def reason_to_refuse(scope) -> str | None:
    """
    Return the line a request is refused with. None when it may pass.

    scope is what the server knows about a request before its body arrives:
    among other things its path and its headers. Two rules, in this order:

    1. Every path: the Host header must name this machine. A page of
       another site can point its own name at 127.0.0.1 ("DNS rebinding").
       The browser then takes this server for a part of that site and lets
       the page read every answer. The Host header gives it away: it
       carries the other site's name. No Host header, or more than one, is
       refused as well.
    2. The paths of the API only: a request that the browser marked as sent
       by a page of another site is refused (see sent_by_another_page).

    The second rule leaves the dashboard's own paths out on purpose. A link
    to the dashboard on another page, such as a README shown on a code
    hosting site, must still open it, and opening a page of the dashboard
    starts no analysis.
    """
    headers = Headers(scope=scope)
    hosts = headers.getlist("host")
    if len(hosts) != 1 or not names_this_machine(hosts[0]):
        return FOREIGN_HOST_TEXT
    if is_api_path(scope["path"]) and sent_by_another_page(headers, hosts[0]):
        return FOREIGN_PAGE_TEXT
    return None


class NoForeignPages:
    """
    Stands in front of the application and answers 403 to what a page of another site made a browser send.

    A middleware like StandardHeaders, but for the way in. It decides by
    the path and the headers alone (see reason_to_refuse), and those arrive
    before the body of a request. A refused request is answered at once,
    and the application never sees it: nothing of an upload is read, stored
    or analysed, so a refusal costs the server nothing.
    """

    def __init__(self, app) -> None:
        """Remember the application this stands in front of."""
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        """Answer one request with 403, or hand it on to the application."""
        # Only a request has a path and headers to go by. The server also
        # calls with "lifespan" (its own start and stop), which is passed on.
        if scope["type"] == "http":
            reason = reason_to_refuse(scope)
            if reason is not None:
                # An answer sends itself when it is called like this.
                # `receive`, which would fetch the body, is never called.
                answer = error_answer(403, reason)
                await answer(scope, receive, send)
                return
        await self.app(scope, receive, send)


# === Building the application ===
def create_app(
    max_log_bytes: int = uploads.MAX_LOG_BYTES,
    max_ioc_bytes: int = uploads.MAX_IOC_BYTES,
    dashboard_dir: Path = DASHBOARD_DIR,
) -> FastAPI:
    """
    Build the application.

    max_log_bytes and max_ioc_bytes are the largest log and the largest IOC
    list it accepts. They can be given so that a test can try a limit with a
    file of a few bytes. A whole request may be as large as the two together
    plus uploads.FORM_ALLOWANCE_BYTES for the rest of the form.

    dashboard_dir is the folder of the built dashboard. A test gives a
    stand-in folder of its own.

    FastAPI's own pages (/docs, /redoc, /openapi.json) are switched off:
    every path of this API starts with /api, and the documentation pages
    load their scripts from another server, which this tool never does.
    """
    app = FastAPI(title="Leonis API", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = Settings(
        max_log_bytes=max_log_bytes, max_ioc_bytes=max_ioc_bytes, dashboard_dir=Path(dashboard_dir),
    )

    # The endpoint functions are plain "def", not "async def". FastAPI runs
    # such a function in a worker thread, so a long analysis in one request
    # does not keep the health check of another waiting.
    app.add_api_route("/api/health", health, methods=["GET"])
    app.add_api_route("/api/rules", rules, methods=["GET"])
    app.add_api_route("/api/analyze", analyze_upload, methods=["POST"])
    app.add_api_route("/api/samples/{name}", sample_report, methods=["GET"])
    app.add_api_route("/api/self-test", self_test, methods=["GET"])
    # Last, because it takes every path: the routes are tried in this order.
    app.add_api_route("/{requested_path:path}", dashboard, methods=["GET"])

    # What forms.py and uploads.py raise, and the answer each becomes.
    app.add_exception_handler(forms.FieldError, field_error_answer)
    app.add_exception_handler(uploads.UploadTooLarge, upload_too_large_answer)
    app.add_exception_handler(uploads.RawEvtxUpload, raw_evtx_answer)
    # What the web framework raises itself, and everything nobody expected.
    # Without the first two and the last, the framework would answer in
    # shapes of its own. Without the third, a client that left during its
    # upload would be logged as an error of the application.
    app.add_exception_handler(HTTPException, http_error_answer)
    app.add_exception_handler(RequestValidationError, validation_error_answer)
    app.add_exception_handler(ClientDisconnect, client_gone_answer)
    app.add_exception_handler(Exception, unexpected_error_answer)

    # Every request passes through these three. The one added last is the
    # first a request meets, so the order on the way in is: StandardHeaders
    # (adds the headers to the answer on its way out), NoForeignPages
    # (refuses what a page of another site sent), uploads.RequestSizeLimit
    # (counts the body as it is read). StandardHeaders has to be the
    # outermost, so that a refusal of NoForeignPages carries the headers too.
    # No CORS middleware is added: pages of other addresses get no permission
    # to read an answer of this API.
    max_request_bytes = max_log_bytes + max_ioc_bytes + uploads.FORM_ALLOWANCE_BYTES
    app.add_middleware(uploads.RequestSizeLimit, max_bytes=max_request_bytes)
    app.add_middleware(NoForeignPages)
    app.add_middleware(StandardHeaders)
    return app


# The application uvicorn is pointed at (api.app:app).
app = create_app()
