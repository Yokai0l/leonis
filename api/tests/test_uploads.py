"""
Tests for what POST /api/analyze does with the uploaded files themselves:
the size limits, raw .evtx files, encodings and odd contents, the file names
a client claims, and the private temporary folder.
"""

import asyncio
import io
import os
import random
import unittest

from api.tests import helpers

from api import uploads

engine = helpers.engine

# A small application for the limit tests: a log of 200 bytes, an IOC list of 40.
SMALL_LOG_LIMIT = 200
SMALL_IOC_LIMIT = 40


def filler(size: int) -> bytes:
    """Return exactly `size` bytes of text that no reader recognises: lines of dots."""
    line = b"." * 19 + b"\n"
    return (line * (size // len(line) + 1))[:size]


class Limits(unittest.TestCase):
    """Each upload keeps to its own limit, to the byte, and the limit counts what really arrives."""

    @classmethod
    def setUpClass(cls):
        """Build one application with the two small limits, for all the tests of this class."""
        cls.client = helpers.make_client(max_log_bytes=SMALL_LOG_LIMIT, max_ioc_bytes=SMALL_IOC_LIMIT)

    def test_a_log_exactly_at_the_limit_is_analysed(self):
        response = helpers.post_log(self.client, filler(SMALL_LOG_LIMIT))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["input"]["read"], 10)

    def test_a_log_one_byte_over_the_limit_is_refused(self):
        response = helpers.post_log(self.client, filler(SMALL_LOG_LIMIT + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            response.json(),
            {"error": "log: the file is larger than the limit of 200 bytes", "field": "log"},
        )

    def test_an_ioc_list_exactly_at_the_limit_is_used(self):
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG[:SMALL_LOG_LIMIT], b"#" * SMALL_IOC_LIMIT)
        self.assertEqual(response.status_code, 200, response.text)

    def test_an_ioc_list_one_byte_over_the_limit_is_refused(self):
        response = helpers.post_log(self.client, filler(10), b"#" * (SMALL_IOC_LIMIT + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            response.json(),
            {"error": "ioc: the file is larger than the limit of 40 bytes", "field": "ioc"},
        )

    def test_a_request_larger_than_both_files_and_the_form_may_be_is_refused_as_a_whole(self):
        too_much = SMALL_LOG_LIMIT + SMALL_IOC_LIMIT + uploads.FORM_ALLOWANCE_BYTES + 1
        response = helpers.post_log(self.client, filler(too_much))
        self.assertEqual(response.status_code, 413)
        limit = SMALL_LOG_LIMIT + SMALL_IOC_LIMIT + uploads.FORM_ALLOWANCE_BYTES
        self.assertEqual(response.json(), {"error": f"The request is larger than the limit of {limit} bytes"})

    def test_a_client_that_claims_a_small_size_and_sends_a_large_log_is_refused(self):
        response = self.client.post(
            "/api/analyze",
            files={"log": ("some.log", filler(SMALL_LOG_LIMIT + 1))},
            headers={"Content-Length": "10"},
        )
        self.assertEqual(response.request.headers["content-length"], "10")
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["field"], "log")

    def test_a_client_that_claims_a_small_size_and_sends_a_huge_request_is_refused(self):
        too_much = SMALL_LOG_LIMIT + SMALL_IOC_LIMIT + uploads.FORM_ALLOWANCE_BYTES + 1
        response = self.client.post(
            "/api/analyze",
            files={"log": ("some.log", filler(too_much))},
            headers={"Content-Length": "10"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertNotIn("field", response.json())

    def test_a_client_that_claims_a_huge_size_and_sends_a_small_log_is_served(self):
        # The claimed size is not what is counted, in either direction.
        response = self.client.post(
            "/api/analyze",
            files={"log": ("some.log", filler(SMALL_LOG_LIMIT))},
            headers={"Content-Length": "99999999999"},
        )
        self.assertEqual(response.status_code, 200, response.text)

    def test_the_default_application_takes_more_than_the_small_one(self):
        response = helpers.post_log(helpers.make_client(), filler(SMALL_LOG_LIMIT + 1))
        self.assertEqual(response.status_code, 200, response.text)


class EndlessZeros:
    """A file that never ends: every read gives as many zero bytes as were asked for."""

    def __init__(self) -> None:
        """Start with nothing handed out."""
        self.handed_out = 0

    def read(self, size: int) -> bytes:
        """Return `size` zero bytes and count them."""
        self.handed_out += size
        return b"\x00" * size


class CountingWhileReading(unittest.TestCase):
    """The limits are enforced while the bytes are read, not after everything has been taken in."""

    def test_copying_stops_soon_after_the_limit(self):
        source = EndlessZeros()
        destination = helpers.write_temp_file(self, b"")
        with self.assertRaises(uploads.UploadTooLarge) as raised:
            uploads.save_upload(source, destination, 100_000, "log")
        self.assertEqual(raised.exception.field, "log")
        self.assertEqual(raised.exception.max_bytes, 100_000)
        # At most one piece was read beyond the limit, and nothing over the limit was written.
        self.assertLessEqual(source.handed_out, 100_000 + uploads.COPY_PIECE_BYTES)
        self.assertLessEqual(destination.stat().st_size, 100_000)

    def test_a_file_of_exactly_the_limit_is_copied_whole(self):
        content = bytes(range(256)) * 1000
        destination = helpers.write_temp_file(self, b"")
        uploads.save_upload(io.BytesIO(content), destination, len(content), "log")
        self.assertEqual(destination.read_bytes(), content)

    def test_a_request_that_never_ends_is_stopped_at_the_limit(self):
        pieces_asked_for = []

        async def endless_receive() -> dict:
            """Deliver one more piece of 1000 bytes and say that more will follow."""
            pieces_asked_for.append(1)
            return {"type": "http.request", "body": b"x" * 1000, "more_body": True}

        async def reading_application(scope, receive, send) -> None:
            """Read the body for as long as the request says there is more."""
            while True:
                message = await receive()
                if not message.get("more_body"):
                    break

        async def unused_send(message) -> None:
            """Never called: the application above sends no answer."""

        limited = uploads.RequestSizeLimit(reading_application, max_bytes=10_000)
        with self.assertRaises(uploads.UploadTooLarge) as raised:
            asyncio.run(limited({"type": "http"}, endless_receive, unused_send))
        self.assertIsNone(raised.exception.field)
        # Ten pieces fit exactly; the eleventh goes over and is not passed on.
        self.assertEqual(len(pieces_asked_for), 11)


class RawEvtxFiles(unittest.TestCase):
    """A raw Windows event log is refused by its first bytes, whatever it is called."""

    @classmethod
    def setUpClass(cls):
        """Build one application and one client for all the tests of this class."""
        cls.client = helpers.make_client()

    def test_the_evtx_signature_is_refused_with_415(self):
        response = helpers.post_log(self.client, b"ElfFile\x00" + b"\x00" * 4088, log_name="security.log")
        self.assertEqual(response.status_code, 415)
        self.assertEqual(response.json(), {
            "error": "log: a raw .evtx file is read by the command line only (python3 src/main.py -l FILE)",
            "field": "log",
        })

    def test_a_text_log_that_is_only_called_evtx_is_analysed_as_text(self):
        # The engine picks its .evtx reader by the file name. The client's name never reaches it.
        named = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, log_name="Security.EVTX")
        plain = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG)
        self.assertEqual(named.status_code, 200, named.text)
        self.assertEqual(named.json(), plain.json())
        self.assertEqual(named.json()["input"]["unit"], "line")

    def test_text_that_starts_with_the_word_elffile_is_not_refused(self):
        response = helpers.post_log(self.client, b"ElfFile is not an event log\n")
        self.assertEqual(response.status_code, 200, response.text)

    def test_an_ioc_list_is_not_checked_for_the_signature(self):
        # The IOC list is read as text; a binary one is the engine's own error.
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, b"ElfFile\x00\xff\xfe\xfd")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Could not read the uploaded IOC list as text (expected UTF-8 or UTF-16)"})


class EncodingsAndOddContents(unittest.TestCase):
    """Whatever the bytes are, the answer is the engine's report or the engine's own error, never a crash."""

    @classmethod
    def setUpClass(cls):
        """Build one application, and analyse the plain log once to compare the others with."""
        cls.client = helpers.make_client()
        cls.plain = helpers.post_log(cls.client, helpers.SSH_BRUTE_FORCE_LOG).json()

    def test_the_plain_log_of_these_tests_has_its_finding(self):
        self.assertEqual(self.plain["summary"]["findings_by_severity"], {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0})

    def test_utf16_with_a_byte_order_mark_gives_the_same_report(self):
        text = helpers.SSH_BRUTE_FORCE_LOG.decode("utf-8")
        response = helpers.post_log(self.client, text.encode("utf-16"))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), self.plain)

    def test_utf16_without_a_byte_order_mark_gives_the_same_report(self):
        text = helpers.SSH_BRUTE_FORCE_LOG.decode("utf-8")
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                response = helpers.post_log(self.client, text.encode(encoding))
                self.assertEqual(response.json(), self.plain)

    def test_utf8_with_a_byte_order_mark_gives_the_same_report(self):
        response = helpers.post_log(self.client, b"\xef\xbb\xbf" + helpers.SSH_BRUTE_FORCE_LOG)
        self.assertEqual(response.json(), self.plain)

    def test_windows_line_endings_give_the_same_report(self):
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG.replace(b"\n", b"\r\n"))
        self.assertEqual(response.json(), self.plain)

    def test_utf32_is_the_engines_own_error(self):
        text = helpers.SSH_BRUTE_FORCE_LOG.decode("utf-8")
        response = helpers.post_log(self.client, text.encode("utf-32"))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json(),
            {"error": "Could not read the uploaded log: UTF-32 text is not supported (save it as UTF-8)"},
        )

    def test_an_empty_upload_is_a_report_with_nothing_read(self):
        response = helpers.post_log(self.client, b"")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json(), helpers.direct_report(helpers.write_temp_file(self, b"")))
        self.assertEqual(response.json()["input"]["read"], 0)
        self.assertEqual(response.json()["input"]["events"], 0)
        self.assertEqual(response.json()["results"], {})

    def test_an_empty_ioc_list_is_the_same_as_none(self):
        with_empty_list = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, b"")
        self.assertEqual(with_empty_list.json(), self.plain)

    def test_binary_noise_is_a_clean_answer(self):
        # Seeded, so that a failure can be repeated. Most noise is not text at
        # all (400, in the engine's words); noise that happens to decode is a
        # report with no events (200).
        generator = random.Random(20261212)
        for size in (1, 2, 3, 64, 65, 1000, 70_000):
            for attempt in range(4):
                noise = bytes(generator.getrandbits(8) for _ in range(size))
                # The two inputs that have an answer of their own are tested elsewhere.
                if noise.startswith(uploads.EVTX_SIGNATURE):
                    continue
                with self.subTest(size=size, attempt=attempt):
                    response = helpers.post_log(self.client, noise)
                    self.assertIn(response.status_code, (200, 400), response.text)
                    if response.status_code == 200:
                        self.assertEqual(response.json()["input"]["events"], 0)
                        self.assertEqual(response.json()["results"], {})
                    else:
                        self.assertEqual(list(response.json()), ["error"])
                        self.assertTrue(response.json()["error"].startswith("Could not read the uploaded log"))

    def test_zero_bytes_and_control_characters_are_a_clean_answer(self):
        for content in (b"\x00" * 500, b"\x00\n" * 500, bytes(range(32)) * 20, b"\x1b[2J\x1b[31m" * 50, b"\n" * 5000):
            with self.subTest(content=content[:12]):
                response = helpers.post_log(self.client, content)
                self.assertIn(response.status_code, (200, 400), response.text)

    def test_noise_as_an_ioc_list_is_a_clean_answer(self):
        generator = random.Random(8)
        noise = bytes(generator.getrandbits(8) for _ in range(5000))
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, noise)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Could not read the uploaded IOC list as text (expected UTF-8 or UTF-16)"})

    def test_an_error_names_no_folder_of_the_server(self):
        folders = helpers.record_private_folders(self)
        response = helpers.post_log(self.client, b"\xff\xff\xff not text \xff")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(folders.made), 1)
        self.assertNotIn(folders.made[0], response.text)
        self.assertNotIn(uploads.LOG_FILE_NAME, response.text)
        self.assertNotIn("[!]", response.text)


class FileNamesOfTheClient(unittest.TestCase):
    """The name a client gives its file is never used: not for a path, and not to choose a reader."""

    HOSTILE_NAMES = [
        "../../etc/passwd",
        "/etc/passwd",
        "..\\..\\windows\\system32\\config",
        "name\r\nwith\x00control\x1bcharacters",
        "a" * 3000,
        "report.evtx",
        "CON",
        "caf\u00e9.log",
    ]

    def test_the_answer_is_the_same_whatever_the_files_are_called(self):
        client = helpers.make_client()
        ioc = b"203.0.113.5\n"
        ordinary = helpers.post_log(client, helpers.SSH_BRUTE_FORCE_LOG, ioc)
        self.assertEqual(ordinary.status_code, 200, ordinary.text)
        for name in self.HOSTILE_NAMES:
            with self.subTest(name=name[:40]):
                response = helpers.post_log(client, helpers.SSH_BRUTE_FORCE_LOG, ioc, log_name=name, ioc_name=name)
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json(), ordinary.json())

    def test_the_private_folder_only_ever_holds_the_two_fixed_names(self):
        folders = helpers.record_private_folders(self)
        client = helpers.make_client()
        for name in self.HOSTILE_NAMES:
            helpers.post_log(client, helpers.SSH_BRUTE_FORCE_LOG, b"203.0.113.5\n", log_name=name, ioc_name=name)
        self.assertEqual(len(folders.held), len(self.HOSTILE_NAMES))
        for held in folders.held:
            self.assertEqual(held, [uploads.LOG_FILE_NAME, uploads.IOC_FILE_NAME])

    def test_names_written_into_the_request_byte_for_byte(self):
        # The test client tidies a file name up before it sends it. Here the
        # bytes of the request are written by hand: an empty name (what a
        # browser sends for a file input that was left empty), a name of raw
        # control characters, one that is not valid UTF-8, and a few more.
        client = helpers.make_client()
        ordinary = helpers.post_log(client, helpers.SSH_BRUTE_FORCE_LOG)
        content = helpers.SSH_BRUTE_FORCE_LOG.rstrip(b"\n")
        for name in (b"", b"\x1b[2J\x00\x07name", b"\xff\xfe\xfd", b"../../../../tmp/x", b"a b;c=d"):
            with self.subTest(name=name):
                response = helpers.post_raw_form(client, [("log", name, content)])
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json(), ordinary.json())

    def test_a_file_name_too_long_for_the_form_reader_is_refused_cleanly(self):
        # The reader of the form allows a header line of about 4 KiB. A
        # longer name never reaches the API's own code: the form is refused.
        response = helpers.post_log(helpers.make_client(), helpers.SSH_BRUTE_FORCE_LOG, log_name="a" * 5000)
        self.assertEqual(response.status_code, 400)

    def test_the_fixed_name_of_the_log_does_not_end_in_evtx(self):
        self.assertFalse(uploads.LOG_FILE_NAME.lower().endswith(".evtx"))


class ThePrivateFolder(unittest.TestCase):
    """The copy of an upload is gone when the answer is there, whether the request worked or not."""

    def setUp(self):
        """Watch the private folders, and build an application with small limits."""
        self.folders = helpers.record_private_folders(self)
        self.client = helpers.make_client(max_log_bytes=2000, max_ioc_bytes=40)

    def assert_one_folder_made_and_gone(self):
        """Check that the request made exactly one private folder and that nothing is left of it."""
        self.assertEqual(len(self.folders.made), 1)
        self.assertFalse(os.path.exists(self.folders.made[0]))

    def test_gone_after_a_report(self):
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, b"203.0.113.5\n")
        self.assertEqual(response.status_code, 200, response.text)
        self.assert_one_folder_made_and_gone()
        # It did hold the two copies while the engine read them.
        self.assertEqual(self.folders.held, [[uploads.LOG_FILE_NAME, uploads.IOC_FILE_NAME]])

    def test_gone_after_the_engines_error(self):
        response = helpers.post_log(self.client, b"\xff\xff not text")
        self.assertEqual(response.status_code, 400)
        self.assert_one_folder_made_and_gone()

    def test_gone_after_a_log_over_the_limit(self):
        response = helpers.post_log(self.client, filler(2001))
        self.assertEqual(response.status_code, 413)
        self.assert_one_folder_made_and_gone()

    def test_gone_after_an_ioc_list_over_the_limit(self):
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, b"#" * 41)
        self.assertEqual(response.status_code, 413)
        self.assert_one_folder_made_and_gone()

    def test_gone_after_a_raw_evtx_file(self):
        response = helpers.post_log(self.client, b"ElfFile\x00" + b"\x00" * 100)
        self.assertEqual(response.status_code, 415)
        self.assert_one_folder_made_and_gone()

    def test_never_made_for_a_field_that_is_refused(self):
        # The text fields are checked before a byte of the files is copied.
        response = helpers.post_log(self.client, helpers.SSH_BRUTE_FORCE_LOG, fields={"bf_threshold": "0"})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.folders.made, [])

    def test_never_made_for_a_request_that_is_too_large_as_a_whole(self):
        response = helpers.post_log(self.client, filler(2000 + 40 + uploads.FORM_ALLOWANCE_BYTES + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.folders.made, [])


if __name__ == "__main__":
    unittest.main()
