"""
Uploaded files: how large they may be, and copying one into a private temporary file.

An upload is a file somebody else wrote, possibly an attacker. So:

- The API takes at most a fixed number of bytes, and it counts them itself
  while it reads them. What a request says about its own size (the
  Content-Length header) is never used.
- The file is copied under a fixed name into a folder made for this one
  request. The name the client gave the file is never used: not for a path,
  and not to choose how the file is read.
- A raw Windows event log (.evtx) is recognised by its first bytes and
  refused: those files stay with the command line.

Two things count bytes, for two reasons:

- RequestSizeLimit stands in front of the application and counts the whole
  request as it comes in. The web framework stores every uploaded file in a
  temporary file of its own before an endpoint gets to see it. Without this
  limit a request of any size would be stored first and refused afterwards.
- save_upload counts each file once more while it copies it, so that the log
  and the IOC list each keep to their own limit, to the byte.
"""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO

# === Size limits ===
# The largest log the API accepts: 20 MiB, which the engine reads and
# analyses in a few seconds. A request cannot be stopped once the engine has
# started on it, so the size of the log is what bounds how long one request
# can keep the server busy.
MAX_LOG_BYTES = 20 * 1024 * 1024
# The largest IOC list the API accepts: 1 MiB, which is tens of thousands of entries.
MAX_IOC_BYTES = 1024 * 1024
# A request is more than its two files: the form around them has the other
# fields, and lines that separate one part from the next. This much is
# allowed for all of that, on top of the two file limits.
FORM_ALLOWANCE_BYTES = 64 * 1024

# An upload is copied in pieces of this size, so that a large file is never held in memory whole.
COPY_PIECE_BYTES = 64 * 1024

# === The names of the private copies ===
# Fixed, whatever the client called its files. The log's name must not end
# in ".evtx": the engine chooses its .evtx reader by that ending.
LOG_FILE_NAME = "uploaded.log"
IOC_FILE_NAME = "uploaded_iocs.txt"

# === Raw Windows event logs ===
# Every .evtx file starts with these eight bytes: "ElfFile" and a zero byte.
EVTX_SIGNATURE = b"ElfFile\x00"


# === What can be wrong with an upload ===
class UploadTooLarge(Exception):
    """
    More bytes arrived than the limit allows.

    field is the form field of the file that was too large ("log" or
    "ioc"), or None when the request as a whole was. app.py turns this into
    the answer 413.
    """

    def __init__(self, field: str | None, max_bytes: int) -> None:
        """Remember which upload was too large and what its limit is."""
        super().__init__(f"larger than the limit of {max_bytes} bytes")
        self.field = field
        self.max_bytes = max_bytes


class RawEvtxUpload(Exception):
    """The uploaded log is a raw .evtx file. app.py turns this into the answer 415."""


# === Copying an upload ===
def save_upload(source: BinaryIO, destination: Path, max_bytes: int, field: str) -> None:
    """
    Copy an uploaded file to `destination`, piece by piece, and refuse it when it is larger than max_bytes.

    source is the open file the web framework holds the upload in. The
    bytes are counted as they are read, so the copy stops at the first piece
    that goes over the limit: a file of exactly max_bytes is accepted, one
    byte more raises UploadTooLarge. field ("log" or "ioc") only names the
    upload in that error.
    """
    copied_bytes = 0
    with open(destination, "wb") as target:
        while True:
            piece = source.read(COPY_PIECE_BYTES)
            if not piece:
                break
            copied_bytes += len(piece)
            if copied_bytes > max_bytes:
                raise UploadTooLarge(field, max_bytes)
            target.write(piece)


def refuse_raw_evtx(log_path: Path) -> None:
    """
    Raise RawEvtxUpload when the saved log starts with the signature of an .evtx file.

    Read as text, such a file would only give "could not read as text".
    Saying what it is, and where it can be read, helps more.
    """
    with open(log_path, "rb") as log_file:
        first_bytes = log_file.read(len(EVTX_SIGNATURE))
    if first_bytes == EVTX_SIGNATURE:
        raise RawEvtxUpload("a raw .evtx file is read by the command line only (python3 src/main.py -l FILE)")


# === Counting a request as it comes in ===
class RequestSizeLimit:
    """
    Stands in front of the application and stops a request whose body grows larger than max_bytes.

    This is a "middleware": the server hands every request to it, and it
    hands the request on to the application. The server delivers the body
    of a request in pieces, each time the application asks for the next one
    (`receive`). Here the application is given a `receive` that counts what
    it passes on. Once the count is over the limit, the piece is not passed
    on: UploadTooLarge is raised in its place, inside whatever was reading
    the request, and app.py turns it into the answer 413.

    FastAPI has a limit of this kind built in (max_body_size). It is not
    used, because in some cases it answers in plain text, and every answer
    of this API is JSON in one shape.
    """

    def __init__(self, app, max_bytes: int) -> None:
        """Remember the application this stands in front of, and the limit."""
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        """Hand one request on to the application, counting the bytes of its body as they are read."""
        received_bytes = 0

        async def counting_receive() -> dict:
            """Return the next piece of the request, unless the body has grown over the limit."""
            nonlocal received_bytes
            message = await receive()
            # "http.request" is the kind of message that carries a piece of the body.
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_bytes:
                    raise UploadTooLarge(None, self.max_bytes)
            return message

        await self.app(scope, counting_receive, send)
