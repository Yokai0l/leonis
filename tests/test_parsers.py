"""
Reading input, as it behaves today: files into lines, timestamps, SSH lines,
Windows JSON lines and raw .evtx records. The IOC list has its own file,
test_ioc_list.py.

The functions print nothing themselves. A caller that wants to hear about a
skipped line passes a function as on_skip and gets one message per line. The
command line passes print; what it then prints is checked through the real
command line in test_cli_golden.py.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

import helpers
from helpers import SkipCounter, detection, parsing, write_temp_file


def assert_event_has(test: unittest.TestCase, event: dict, expected: dict) -> None:
    """
    Check the listed keys of one event.

    Only the listed keys are compared, so an event may gain new keys later
    without these tests having to change.
    """
    for key, value in expected.items():
        with test.subTest(key=key):
            test.assertEqual(event[key], value)


# The same two lines of text in the encodings a Windows machine may save them
# in. The second line has a letter outside ASCII (e with an acute accent,
# U+00E9), and the lines end the Windows way, with a carriage return and a
# line feed. The first two or three bytes of each are the byte order mark.
TWO_LINES = "first line\r\ncaf\u00e9 login\r\n"
TWO_LINES_READ = ["first line", "caf\u00e9 login"]
TWO_LINES_WITH_A_MARK = {
    "UTF-16, low byte first (FF FE), as Windows PowerShell 5 writes it": b"\xff\xfe" + TWO_LINES.encode("utf-16-le"),
    "UTF-16, high byte first (FE FF)": b"\xfe\xff" + TWO_LINES.encode("utf-16-be"),
    "UTF-8 with a mark (EF BB BF), as some Windows editors write it": b"\xef\xbb\xbf" + TWO_LINES.encode("utf-8"),
}

# The same two lines as UTF-16 without a byte order mark. Nothing at the start
# of such a file names its encoding; the zero byte in every pair of bytes does.
TWO_LINES_WITHOUT_A_MARK = {
    "UTF-16 without a mark, low byte first": TWO_LINES.encode("utf-16-le"),
    "UTF-16 without a mark, high byte first": TWO_LINES.encode("utf-16-be"),
}

# Bytes that are neither UTF-8 nor UTF-16.
NOT_TEXT = {
    "Latin-1 (E9 is the letter e with an acute accent)": b"caf\xe9 login\n",
    "UTF-8 that stops in the middle of a letter": b"caf\xc3",
    "a UTF-16 mark followed by half a letter": b"\xff\xfea",
    "UTF-16 without a mark that stops in the middle of a letter": "first line".encode("utf-16-le") + b"a",
}

# The two byte order marks of UTF-32, each followed by the letters "ab".
UTF32_FILES = {
    "UTF-32, low byte first (FF FE 00 00)": b"\xff\xfe\x00\x00" + "ab".encode("utf-32-le"),
    "UTF-32, high byte first (00 00 FE FF)": b"\x00\x00\xfe\xff" + "ab".encode("utf-32-be"),
}

# Every way a Windows log says "this logon was made on the machine itself":
# a hyphen in place of the source address, or a loopback address. Both Windows
# readers (JSON lines and .evtx) leave such a logon out without a message.
LOCAL_LOGON_ADDRESSES = (
    "-",
    "::1",
    "127.0.0.1",
    # The same two addresses with the zeros written out, in capital letters,
    # and 127.0.0.1 written the IPv6 way.
    "0:0:0:0:0:0:0:1",
    "0000:0000:0000:0000:0000:0000:0000:0001",
    "::ffff:127.0.0.1",
    "::FFFF:7F00:1",
    # Every address that starts with 127 is loopback, from the first to the last.
    "127.0.0.0",
    "127.0.0.2",
    "127.1.2.3",
    "127.255.255.255",
    "::ffff:127.255.255.255",
    # With spaces around the value.
    " - ",
    "  127.0.0.1 ",
)

# The nearest addresses that are not loopback, each with the spelling the tool
# stores. A logon from one of them is an event like any other.
NOT_LOCAL_ADDRESSES = (
    ("126.255.255.255", "126.255.255.255"),
    ("128.0.0.0", "128.0.0.0"),
    ("::2", "::2"),
    ("::ffff:128.0.0.0", "128.0.0.0"),
)

# Windows event IDs in the forms both Windows readers refuse when the ID is
# written as text. Python's own int() would read every one of them as 4625,
# so a reader that simply called int() would take them.
FULL_WIDTH_4625 = "\uff14\uff16\uff12\uff15"   # the digits 4 6 2 5 as East Asian full-width characters
EVENT_ID_TEXTS_THAT_INT_WOULD_READ = (FULL_WIDTH_4625, "+4625", "4_625")


class ClockIn1999(datetime):
    """
    Python's datetime class with a clock that stands still in 1999.

    A test puts it in the engine in the place of datetime. "The current year"
    is then 1999 on whatever day the test runs, so the test can name the year
    it expects without looking at the real calendar.
    """

    @classmethod
    def now(cls, tz=None):
        """Return a fixed moment in place of the real time."""
        return datetime(1999, 6, 15, 12, 0, 0)


class ClockThatJumpsAYear(datetime):
    """
    A clock that says 1999 the first time it is asked and a year later every time after.

    It stands for a log that is read while the year changes. `times_asked`
    counts how often the engine looked at the clock.
    """

    times_asked = 0

    @classmethod
    def now(cls, tz=None):
        """Return a moment in 1999 at the first call, in 2000 at the second, and so on."""
        cls.times_asked += 1
        return datetime(1998 + cls.times_asked, 6, 15, 12, 0, 0)


def call_and_capture(function, *args, **kwargs) -> tuple:
    """Call a function; return (its result, what it wrote to stdout, what it wrote to stderr)."""
    printed = io.StringIO()
    errors = io.StringIO()
    with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(errors):
        result = function(*args, **kwargs)
    return result, printed.getvalue(), errors.getvalue()


class LoadLinesTests(unittest.TestCase):
    def test_lines_are_stripped_and_blank_ones_dropped(self):
        path = write_temp_file(self, b"  first line  \n\n\t\nsecond line\r\n   \nthird line")
        self.assertEqual(parsing.load_lines(path), ["first line", "second line", "third line"])

    def test_empty_file_gives_no_lines(self):
        path = write_temp_file(self, b"")
        self.assertEqual(parsing.load_lines(path), [])

    def test_utf8_text_is_read(self):
        # The two bytes C3 A9 are the letter e with an acute accent (U+00E9) in UTF-8.
        path = write_temp_file(self, b"caf\xc3\xa9 login\n")
        self.assertEqual(parsing.load_lines(path), ["caf\u00e9 login"])

    def test_both_sample_logs_are_read_line_for_line(self):
        self.assertEqual(len(parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "auth.log")), 26)
        self.assertEqual(len(parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "windows_auth.jsonl")), 36)

    def test_only_a_line_ending_ends_a_line(self):
        # A form feed (the byte 0C) and the Unicode line separator U+2028 (the
        # bytes E2 80 A8) are ordinary characters inside a line. Python's
        # str.splitlines() would cut a line at both. A carriage return on its
        # own does end a line, as it did in files from old Mac systems.
        path = write_temp_file(self, b"one\x0cstill one\ntwo\xe2\x80\xa8still two\nthree\rfour\n")
        self.assertEqual(
            parsing.load_lines(path),
            ["one\x0cstill one", "two\u2028still two", "three", "four"],
        )

    def test_numbered_lines_come_as_pairs_with_the_number_an_editor_shows(self):
        # Blank lines are left out but still counted, so a number points at
        # the same line as it does in an editor.
        path = write_temp_file(self, b"\n  first line  \n\n\t\nsecond line\r\n   \nthird line")
        self.assertEqual(
            parsing.load_lines(path, numbered=True),
            [(2, "first line"), (5, "second line"), (7, "third line")],
        )
        # Without the flag the same lines come as plain texts, as before.
        self.assertEqual(parsing.load_lines(path), ["first line", "second line", "third line"])
        self.assertEqual(parsing.load_lines(path, numbered=False), ["first line", "second line", "third line"])

    def test_numbered_lines_of_the_windows_sample_start_at_line_3(self):
        # The sample starts with two blank lines.
        numbered = parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "windows_auth.jsonl", numbered=True)
        self.assertEqual([line_no for line_no, text in numbered], list(range(3, 39)))

    def test_missing_file_raises_an_analyzer_error(self):
        path = Path("no_such_folder") / "missing.log"
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(parsing.AnalyzerError) as caught:
                parsing.load_lines(path)
        self.assertEqual(str(caught.exception), f"[!] File Not Found: {path}")
        # The message travels in the error. Printing it is left to the command line.
        self.assertEqual(printed.getvalue(), "")

    def test_a_byte_order_mark_is_not_part_of_the_first_line(self):
        # The mark is invisible in an editor. Left in front of the first line it
        # would keep the parsers from recognising that line.
        path = write_temp_file(self, b"\xef\xbb\xbffirst line\nsecond line\n")
        self.assertEqual(parsing.load_lines(path), ["first line", "second line"])

    def test_utf16_and_utf8_files_with_a_byte_order_mark_are_read(self):
        for description, content in TWO_LINES_WITH_A_MARK.items():
            with self.subTest(encoding=description):
                path = write_temp_file(self, content)
                self.assertEqual(parsing.load_lines(path), TWO_LINES_READ)

    def test_utf16_files_without_a_byte_order_mark_are_read(self):
        # Such a file used to be read as UTF-8 without any error: every zero
        # byte became an invisible character, no line was recognised, and the
        # log was reported as clean.
        for description, content in TWO_LINES_WITHOUT_A_MARK.items():
            with self.subTest(encoding=description):
                path = write_temp_file(self, content)
                self.assertEqual(parsing.load_lines(path), TWO_LINES_READ)

    def test_which_first_bytes_look_like_utf16_without_a_mark(self):
        for sample, encoding in (
            ("Jul 10".encode("utf-16-le"), "utf-16-le"),
            ("Jul 10".encode("utf-16-be"), "utf-16-be"),
            # One character is enough, and a last byte without a partner is not looked at.
            (b"a\x00", "utf-16-le"),
            (b"\x00a", "utf-16-be"),
            (b"a\x00b\x00c", "utf-16-le"),
            # Plain text, an empty file, a single byte, and zero bytes only.
            (b"Jul 10 22:11:03 server", None),
            (b"", None),
            (b"a", None),
            (b"\x00\x00\x00\x00", None),
            # A zero byte in some pairs only, or on both sides.
            (b"a\x00bc", None),
            (b"a\x00\x00b", None),
        ):
            with self.subTest(sample=sample):
                self.assertEqual(parsing.utf16_without_a_mark(sample), encoding)

    def test_only_the_first_64_bytes_decide_the_encoding(self):
        # 32 plain letters as UTF-16, then a letter that needs both bytes of
        # its pair (U+0142, an l with a stroke): the file is still UTF-16.
        text = "a" * 32 + "\u0142\n"
        path = write_temp_file(self, text.encode("utf-16-le"))
        self.assertEqual(parsing.load_lines(path), ["a" * 32 + "\u0142"])

    def test_a_utf32_file_is_refused_with_a_message_that_says_what_to_do(self):
        # Its first mark starts with the two bytes of a UTF-16 mark. Read as
        # UTF-16, the file would give nonsense and no error.
        for description, content in UTF32_FILES.items():
            with self.subTest(encoding=description):
                path = write_temp_file(self, content)
                with self.assertRaises(parsing.AnalyzerError) as caught:
                    parsing.load_lines(path)
                self.assertEqual(
                    str(caught.exception),
                    f"[!] Could not read {path}: UTF-32 text is not supported (save it as UTF-8)",
                )

    def test_a_mark_further_down_in_the_file_is_left_alone(self):
        # Only the start of a file is looked at. U+FEFF anywhere else is an
        # ordinary (invisible) character of that line.
        path = write_temp_file(self, b"first line\n\xef\xbb\xbfsecond line\n")
        self.assertEqual(parsing.load_lines(path), ["first line", "\ufeff" + "second line"])

    def test_a_file_that_is_not_text_raises_an_analyzer_error(self):
        for description, content in NOT_TEXT.items():
            with self.subTest(content=description):
                path = write_temp_file(self, content)
                with self.assertRaises(parsing.AnalyzerError) as caught:
                    parsing.load_lines(path)
                self.assertEqual(
                    str(caught.exception),
                    f"[!] Could not read {path} as text (expected UTF-8 or UTF-16)",
                )

    def test_a_bad_byte_far_into_the_file_raises_the_same_error(self):
        # The file is read piece by piece, so a byte that is not text may only
        # be met long after the file was opened without any trouble.
        path = write_temp_file(self, b"a good line\n" * 20000 + b"caf\xe9 login\n")
        with self.assertRaises(parsing.AnalyzerError) as caught:
            parsing.load_lines(path)
        self.assertEqual(
            str(caught.exception),
            f"[!] Could not read {path} as text (expected UTF-8 or UTF-16)",
        )

    def test_a_folder_in_place_of_a_file_raises_an_analyzer_error(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)
        # The words behind the colon are the operating system's ("Is a directory").
        reason = helpers.why_opening_fails(path, "rb")
        self.assertTrue(reason)

        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(parsing.AnalyzerError) as caught:
                parsing.load_lines(path)
        self.assertEqual(str(caught.exception), f"[!] Could not read {path}: {reason}")
        self.assertEqual(printed.getvalue(), "")

    def test_the_path_may_be_given_as_text(self):
        path = write_temp_file(self, b"first line\nsecond line\n")
        self.assertEqual(parsing.load_lines(str(path)), ["first line", "second line"])

    def test_error_messages_repeat_a_path_given_as_text_as_it_was_given(self):
        with self.assertRaises(parsing.AnalyzerError) as caught:
            parsing.load_lines("no_such_folder/missing.log")
        self.assertEqual(str(caught.exception), "[!] File Not Found: no_such_folder/missing.log")

        path = write_temp_file(self, b"caf\xe9 login\n")
        with self.assertRaises(parsing.AnalyzerError) as caught:
            parsing.load_lines(str(path))
        self.assertEqual(
            str(caught.exception),
            f"[!] Could not read {path} as text (expected UTF-8 or UTF-16)",
        )

    def test_a_log_that_arrives_through_a_pipe_is_read_whole(self):
        # A pipe carries the output of another program, for example a
        # compressed log that is unpacked on the way:
        #     python3 src/main.py -l <(gunzip -c auth.log.gz)
        # It can be read only once, from the start. Looking at the first bytes
        # to choose the encoding must not use them up.
        if not Path("/dev/fd").is_dir():
            self.skipTest("this system has no /dev/fd folder to reach a pipe by name")
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        os.write(write_end, b"first line\nsecond line\n")
        os.close(write_end)
        self.assertEqual(parsing.load_lines(f"/dev/fd/{read_end}"), ["first line", "second line"])

    def test_a_path_that_is_neither_text_nor_a_path_is_a_mistake_of_the_caller(self):
        # Python's open() would take most of these: 0 is the keyboard, and
        # bytes are a path too. The tool wants a path it can name in a message.
        for not_a_path in (0, 7, None, True, 1.5, b"auth.log", ["auth.log"]):
            with self.subTest(file_path=not_a_path):
                with self.assertRaises(TypeError) as caught:
                    parsing.load_lines(not_a_path)
                self.assertEqual(
                    str(caught.exception),
                    f"file_path must be a str or a Path, not {type(not_a_path).__name__}",
                )
        # The IOC list is read through the same function.
        with self.assertRaises(TypeError):
            detection.load_iocs(0)

    def test_a_path_with_a_nul_character_raises_an_analyzer_error(self):
        # open() answers such a path with a ValueError, which nothing caught.
        for path in ("auth\x00.log", Path("logs") / "auth\x00.log"):
            with self.subTest(path=path):
                with self.assertRaises(parsing.AnalyzerError) as caught:
                    parsing.load_lines(path)
                message = str(caught.exception)
                self.assertTrue(message.startswith("[!] Could not read "))
                self.assertTrue(message.endswith(": a file path cannot contain a NUL character"))
                # The message shows where the NUL is, and does not carry one itself.
                self.assertIn("auth\\x00.log", message)
                self.assertNotIn("\x00", message)

        with self.assertRaises(parsing.AnalyzerError):
            detection.analyze("auth\x00.log")
        with self.assertRaises(parsing.AnalyzerError):
            detection.load_iocs("iocs\x00.txt")


class NormalizeIpTests(unittest.TestCase):
    """
    normalize_ip gives every IP address one standard spelling.

    The tool compares addresses as text: with the IOC list, and to collect the
    events of one source. The parsers and load_iocs therefore pass every
    address through this function first. Without it, a source could keep out
    of the IOC list, split its failures over two spellings, or pass for
    external, only by the way its address is written.

    Text that is not an address comes back exactly as it went in.
    """

    maxDiff = None

    # (the address as written, its standard spelling)
    ADDRESSES = [
        # IPv4 has one spelling, and that is the standard one.
        ("203.0.113.5", "203.0.113.5"),
        ("10.0.0.5", "10.0.0.5"),
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("255.255.255.255", "255.255.255.255"),
        # IPv6 that is in the standard spelling already: small letters, no
        # zeros in front of a number, the longest run of zero groups as "::".
        ("2001:db8::5", "2001:db8::5"),
        ("::1", "::1"),
        ("::", "::"),
        ("fe80::1", "fe80::1"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"),
        # Capital letters.
        ("2001:DB8::5", "2001:db8::5"),
        ("FE80::ABCD", "fe80::abcd"),
        ("2001:dB8::aBcD", "2001:db8::abcd"),
        # Zeros written out, all of them or some.
        ("2001:db8:0:0:0:0:0:5", "2001:db8::5"),
        ("2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5"),
        ("2001:db8:0::5", "2001:db8::5"),
        ("2001:0DB8:0:0:0:0:0:0005", "2001:db8::5"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("0000:0000:0000:0000:0000:0000:0000:0001", "::1"),
        ("0:0:0:0:0:0:0:0", "::"),
        # An IPv4 address in IPv6 form (::ffff: and the address) becomes the
        # IPv4 address. A server that listens on both protocols logs its IPv4
        # clients in this form.
        ("::ffff:10.0.0.5", "10.0.0.5"),
        ("::ffff:203.0.113.5", "203.0.113.5"),
        ("::ffff:127.0.0.1", "127.0.0.1"),
        ("::ffff:0.0.0.0", "0.0.0.0"),
        ("::ffff:255.255.255.255", "255.255.255.255"),
        # The same with the wrapping in capital letters, in hexadecimal, or written out.
        ("::FFFF:10.0.0.5", "10.0.0.5"),
        ("::ffff:a00:5", "10.0.0.5"),
        ("::FFFF:A00:5", "10.0.0.5"),
        ("::ffff:0a00:0005", "10.0.0.5"),
        ("0:0:0:0:0:ffff:10.0.0.5", "10.0.0.5"),
        ("0000:0000:0000:0000:0000:ffff:0a00:0005", "10.0.0.5"),
        ("::ffff:cb00:7105", "203.0.113.5"),
        # Other IPv6 addresses that hold an IPv4 address stay IPv6: only the
        # ::ffff: form is another way of writing the IPv4 address itself.
        ("::10.0.0.5", "::a00:5"),
        ("64:ff9b::203.0.113.5", "64:ff9b::cb00:7105"),
        ("2002:cb00:7105::1", "2002:cb00:7105::1"),
        ("::ffff:0:10.0.0.5", "::ffff:0:a00:5"),
        ("1::ffff:10.0.0.5", "1::ffff:a00:5"),
        # An IPv6 address may name the network interface it belongs to behind
        # a per cent sign. The name is kept as it is.
        ("fe80::1%eth0", "fe80::1%eth0"),
        ("FE80::1%eth0", "fe80::1%eth0"),
    ]

    # Text that is not one IP address.
    NOT_ADDRESSES = [
        "",
        "-",
        "scanner.example",
        "Scanner.Example",
        "localhost",
        "None",
        # Nearly an IPv4 address.
        "999.1.1.1",
        "10.0.0",
        "10.0.0.5.6",
        "10.0.0.-5",
        "10.0.0.0/8",
        "10.0.0.5:22",
        # Spaces and line breaks are not removed here. The parsers do that
        # themselves where the format allows them.
        "10.0.0.5 ",
        " 10.0.0.5",
        "10.0.0.5\n",
        # A zero in front of a number means "octal" to some programs (010 is
        # then 8) and nothing to others. Python does not guess, nor does the tool.
        "010.0.0.5",
        "10.0.0.05",
        # An address written as one number.
        "167772165",
        "0x0a000005",
        "0xa.0.0.5",
        # Digits of another script (here Arabic-Indic for 10).
        "\u0661\u0660.0.0.5",
        # Nearly an IPv6 address.
        "2001:db8::g",
        "2001:db8:::5",
        "2001:db8::5::1",
        "1:2:3:4:5:6:7:8:9",
        "12345::1",
        "[2001:db8::5]",
        "2001:db8::5/64",
        "::ffff:10.0.0.999",
        "::ffff:10.0.0",
        "::ffff:010.0.0.5",
        "fe80::1%",
    ]

    # Values that are not text. Python's ipaddress module would read the
    # number 167772165 and the four bytes 0A 00 00 05 as the address 10.0.0.5,
    # and True as 0.0.0.1. A log never holds an address in such a form.
    NOT_TEXT = [None, 167772165, 0, True, False, 10.5, b"\x0a\x00\x00\x05", b"10.0.0.5", ("10.0.0.5",)]

    def test_every_address_gets_its_standard_spelling(self):
        for as_written, standard in self.ADDRESSES:
            with self.subTest(as_written=as_written):
                result = parsing.normalize_ip(as_written)
                self.assertEqual(result, standard)
                self.assertIs(type(result), str)

    def test_a_standard_spelling_is_left_as_it_is(self):
        # Doing it twice must change nothing: the parsers and analyze_events
        # may both pass the same address through.
        for as_written, standard in self.ADDRESSES:
            with self.subTest(standard=standard):
                self.assertEqual(parsing.normalize_ip(standard), standard)

    def test_text_that_is_not_an_address_comes_back_unchanged(self):
        for text in self.NOT_ADDRESSES:
            with self.subTest(text=text):
                self.assertEqual(parsing.normalize_ip(text), text)

    def test_a_value_that_is_not_text_comes_back_unchanged(self):
        for value in self.NOT_TEXT:
            with self.subTest(value=value):
                self.assertIs(parsing.normalize_ip(value), value)

    def test_the_tables_do_not_contradict_each_other(self):
        as_written = [row[0] for row in self.ADDRESSES]
        self.assertEqual(len(as_written), len(set(as_written)), "an address stands in ADDRESSES twice")
        self.assertEqual(len(self.NOT_ADDRESSES), len(set(self.NOT_ADDRESSES)), "a text stands in NOT_ADDRESSES twice")
        self.assertEqual(set(as_written) & set(self.NOT_ADDRESSES), set())


class AddressOrderTests(unittest.TestCase):
    """address_order puts addresses in the order of their numbers, where sorting their text would not."""

    def test_addresses_are_ordered_by_number_ipv4_first_and_names_last(self):
        mixed = ["scanner.example", "2001:db8::5", "203.0.113.5", "10.0.0.5", "admin@server", "::1", "9.9.9.9"]
        self.assertEqual(
            sorted(mixed, key=parsing.address_order),
            ["9.9.9.9", "10.0.0.5", "203.0.113.5", "::1", "2001:db8::5", "admin@server", "scanner.example"],
        )
        # Sorting the text puts 10.0.0.5 before 9.9.9.9.
        self.assertLess("10.0.0.5", "9.9.9.9")
        self.assertLess(parsing.address_order("9.9.9.9"), parsing.address_order("10.0.0.5"))


class TimestampTests(unittest.TestCase):
    def test_ssh_timestamp(self):
        parsed = parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh")
        # The log line carries no year, so the year the tool adds is not checked here.
        self.assertEqual((parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second), (7, 10, 22, 11, 3))
        self.assertIsNone(parsed.tzinfo)

    def test_ssh_timestamp_with_a_one_digit_day(self):
        parsed = parsing.parse_event_timestamp("Jul  5 09:01:02", "ssh")
        self.assertEqual((parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second), (7, 5, 9, 1, 2))

    def test_two_ssh_timestamps_keep_their_distance(self):
        first = parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh")
        second = parsing.parse_event_timestamp("Jul 10 22:16:03", "ssh")
        self.assertEqual((second - first).total_seconds(), 300)

    def test_ssh_timestamp_that_is_not_a_real_date_gives_none(self):
        self.assertIsNone(parsing.parse_event_timestamp("Jul 32 22:11:03", "ssh"))
        self.assertIsNone(parsing.parse_event_timestamp("Feb 30 22:11:03", "ssh"))
        self.assertIsNone(parsing.parse_event_timestamp("Jul 10 25:11:03", "ssh"))
        self.assertIsNone(parsing.parse_event_timestamp("yesterday", "ssh"))

    def test_windows_timestamp(self):
        self.assertEqual(
            parsing.parse_event_timestamp("2026-07-10T22:11:03", "windows"),
            datetime(2026, 7, 10, 22, 11, 3),
        )

    def test_windows_timestamp_with_a_fraction(self):
        self.assertEqual(
            parsing.parse_event_timestamp("2026-07-10T22:11:03.250000", "windows"),
            datetime(2026, 7, 10, 22, 11, 3, 250000),
        )

    def test_windows_timestamp_ending_in_z_is_accepted(self):
        parsed = parsing.parse_event_timestamp("2026-07-10T22:11:03Z", "windows")
        self.assertEqual(parsed, datetime(2026, 7, 10, 22, 11, 3))

    # A time with Z used to come back knowing its timezone, and a time without
    # Z not. Python refuses to put the two kinds in order, so a log that had
    # both for one source crashed the rules with a TypeError. Now no parsed
    # time carries a timezone.
    def test_a_time_ending_in_z_is_utc_and_carries_no_timezone(self):
        with_z = parsing.parse_event_timestamp("2026-07-10T22:11:03Z", "windows")
        self.assertEqual(with_z, datetime(2026, 7, 10, 22, 11, 3))
        self.assertIsNone(with_z.tzinfo)
        without_z = parsing.parse_event_timestamp("2026-07-10T22:11:03", "windows")
        self.assertIsNone(without_z.tzinfo)
        # Both can be put in order, and here they are the same moment.
        self.assertEqual(sorted([with_z, without_z]), [without_z, with_z])

    # A time written with another offset used to keep that offset. Now it is
    # converted to UTC: 22:11 on a clock two hours ahead of UTC is 20:11 UTC.
    def test_a_time_with_an_offset_is_converted_to_utc(self):
        parsed = parsing.parse_event_timestamp("2026-07-10T22:11:03+02:00", "windows")
        self.assertEqual(parsed, datetime(2026, 7, 10, 20, 11, 3))
        self.assertIsNone(parsed.tzinfo)

    def test_ssh_timestamp_gets_the_year_it_is_told_to_assume(self):
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", 2019),
            datetime(2019, 7, 10, 22, 11, 3),
        )
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", assume_year=2031),
            datetime(2031, 7, 10, 22, 11, 3),
        )

    def test_ssh_timestamp_in_the_first_and_the_last_year_there_is(self):
        # Python's datetime holds the years 1 to 9999. A year below 1000 is a
        # special case inside: it has to be written with four digits to be read.
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", 1), datetime(1, 7, 10, 22, 11, 3))
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", 987), datetime(987, 7, 10, 22, 11, 3))
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", 9999), datetime(9999, 7, 10, 22, 11, 3))

    def test_feb_29_is_read_in_a_leap_year_and_unreadable_in_any_other(self):
        self.assertEqual(
            parsing.parse_event_timestamp("Feb 29 10:00:00", "ssh", 2024),
            datetime(2024, 2, 29, 10, 0, 0),
        )
        self.assertIsNone(parsing.parse_event_timestamp("Feb 29 10:00:00", "ssh", 2025))
        # 1900 could be divided by 4 and still was no leap year; 2000 was one.
        self.assertIsNone(parsing.parse_event_timestamp("Feb 29 10:00:00", "ssh", 1900))
        self.assertEqual(
            parsing.parse_event_timestamp("Feb 29 10:00:00", "ssh", 2000),
            datetime(2000, 2, 29, 10, 0, 0),
        )

    def test_without_a_year_to_assume_the_ssh_timestamp_gets_the_current_year(self):
        self.addCleanup(setattr, parsing, "datetime", parsing.datetime)
        parsing.datetime = ClockIn1999
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh"), datetime(1999, 7, 10, 22, 11, 3))
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 22:11:03", "ssh", None), datetime(1999, 7, 10, 22, 11, 3))

    def test_the_year_to_assume_does_not_touch_a_windows_timestamp(self):
        self.assertEqual(
            parsing.parse_event_timestamp("2026-07-10T22:11:03", "windows", 2019),
            datetime(2026, 7, 10, 22, 11, 3),
        )

    def test_windows_timestamp_that_is_not_a_date_gives_none(self):
        self.assertIsNone(parsing.parse_event_timestamp("yesterday", "windows"))
        self.assertIsNone(parsing.parse_event_timestamp("2026-13-45T00:00:00", "windows"))

    def test_evtx_timestamps_are_read_like_windows_ones(self):
        self.assertEqual(
            parsing.parse_event_timestamp("2026-07-10T22:11:03", "windows_evtx"),
            datetime(2026, 7, 10, 22, 11, 3),
        )

    def test_missing_timestamp_gives_none(self):
        self.assertIsNone(parsing.parse_event_timestamp("", "ssh"))
        self.assertIsNone(parsing.parse_event_timestamp("", "windows"))
        self.assertIsNone(parsing.parse_event_timestamp(None, "windows"))


class IsoTimestampTests(unittest.TestCase):
    """
    parse_iso_timestamp reads the timestamps of Windows events.

    The two tables below say what is read, as which moment, and what is not
    read. They are the whole contract: the suite runs on Python 3.10 and on
    the newest Python, and every row must come out the same on both. (Python's
    own datetime.fromisoformat reads different texts in different versions,
    which is why the tool does not use it.)

    A result never carries a timezone. A time with a zone is given in UTC.
    """

    maxDiff = None

    # (text, the moment it stands for as year, month, day, hour, minute, second, microsecond)
    ACCEPTED = [
        # Date and time, with each of the three separators.
        ("2026-07-10T22:11:03", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10t22:11:03", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10 22:11:03", (2026, 7, 10, 22, 11, 3, 0)),
        # Without seconds, and a date alone (midnight at the start of the day).
        ("2026-07-10T22:11", (2026, 7, 10, 22, 11, 0, 0)),
        ("2026-07-10", (2026, 7, 10, 0, 0, 0, 0)),
        # The first and the last second of a day.
        ("2026-07-10T00:00:00", (2026, 7, 10, 0, 0, 0, 0)),
        ("2026-07-10T23:59:59", (2026, 7, 10, 23, 59, 59, 0)),
        # Fractions of a second: 1, 3, 6, 7 and 9 digits. Fewer than six are
        # filled up with zeros. More than six are cut off, not rounded.
        ("2026-07-10T22:11:03.5", (2026, 7, 10, 22, 11, 3, 500000)),
        ("2026-07-10T22:11:03.123", (2026, 7, 10, 22, 11, 3, 123000)),
        ("2026-07-10T22:11:03.123456", (2026, 7, 10, 22, 11, 3, 123456)),
        ("2026-07-10T22:11:03.000001", (2026, 7, 10, 22, 11, 3, 1)),
        ("2026-07-10T22:11:03.1234567", (2026, 7, 10, 22, 11, 3, 123456)),
        ("2026-07-10T22:11:03.1234569", (2026, 7, 10, 22, 11, 3, 123456)),
        ("2026-07-10T22:11:03.123456789", (2026, 7, 10, 22, 11, 3, 123456)),
        ("2026-07-10T22:11:03.9999999", (2026, 7, 10, 22, 11, 3, 999999)),
        ("2026-07-10T22:11:03.000000", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11:03.12345678901234567890", (2026, 7, 10, 22, 11, 3, 123456)),
        # Z means UTC, in either letter case.
        ("2026-07-10T22:11:03Z", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11:03z", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11Z", (2026, 7, 10, 22, 11, 0, 0)),
        # As Windows itself writes the time of an event: seven digits and Z.
        ("2026-07-10T22:11:03.1234567Z", (2026, 7, 10, 22, 11, 3, 123456)),
        ("2026-07-10T22:11:03.123456700Z", (2026, 7, 10, 22, 11, 3, 123456)),
        # An offset says how far the clock is ahead of UTC (+) or behind it (-).
        # It may be written +02:00, +0200 or +02.
        ("2026-07-10T22:11:03+02:00", (2026, 7, 10, 20, 11, 3, 0)),
        ("2026-07-10T22:11:03+0200", (2026, 7, 10, 20, 11, 3, 0)),
        ("2026-07-10T22:11:03+02", (2026, 7, 10, 20, 11, 3, 0)),
        ("2026-07-10T22:11:03-05:00", (2026, 7, 11, 3, 11, 3, 0)),
        ("2026-07-10T22:11:03-0500", (2026, 7, 11, 3, 11, 3, 0)),
        ("2026-07-10T22:11:03-05", (2026, 7, 11, 3, 11, 3, 0)),
        ("2026-07-10 22:11:03+02:00", (2026, 7, 10, 20, 11, 3, 0)),
        ("2026-07-10T22:11+02:00", (2026, 7, 10, 20, 11, 0, 0)),
        ("2026-07-10T22:11:03.5+02:00", (2026, 7, 10, 20, 11, 3, 500000)),
        # Offsets that are not whole hours (India, Nepal, Newfoundland).
        ("2026-07-10T22:11:03+05:30", (2026, 7, 10, 16, 41, 3, 0)),
        ("2026-07-10T22:11:03+0545", (2026, 7, 10, 16, 26, 3, 0)),
        ("2026-07-10T22:11:03-03:30", (2026, 7, 11, 1, 41, 3, 0)),
        # An offset of nothing, written four ways.
        ("2026-07-10T22:11:03+00:00", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11:03-00:00", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11:03+0000", (2026, 7, 10, 22, 11, 3, 0)),
        ("2026-07-10T22:11:03+00", (2026, 7, 10, 22, 11, 3, 0)),
        # The largest offsets that are accepted.
        ("2026-07-10T22:11:03+23:59", (2026, 7, 9, 22, 12, 3, 0)),
        ("2026-07-10T22:11:03-23:59", (2026, 7, 11, 22, 10, 3, 0)),
        # A negative offset late in the evening: in UTC it is already the next day.
        ("2026-07-10T23:30:00-05:00", (2026, 7, 11, 4, 30, 0, 0)),
        # A positive offset just after midnight: in UTC it is still the day before.
        ("2026-07-10T00:30:00+02:00", (2026, 7, 9, 22, 30, 0, 0)),
        # The same across the end of a month and of a year.
        ("2026-07-31T23:30:00-01:00", (2026, 8, 1, 0, 30, 0, 0)),
        ("2026-12-31T23:30:00-01:00", (2027, 1, 1, 0, 30, 0, 0)),
        ("2027-01-01T00:30:00+01:00", (2026, 12, 31, 23, 30, 0, 0)),
        # Feb 29 exists in a leap year.
        ("2024-02-29T10:00:00", (2024, 2, 29, 10, 0, 0, 0)),
        ("2024-02-28T23:30:00-01:00", (2024, 2, 29, 0, 30, 0, 0)),
        # The first and the last moment Python's datetime can hold.
        ("0001-01-01T00:00:00", (1, 1, 1, 0, 0, 0, 0)),
        ("9999-12-31T23:59:59.999999", (9999, 12, 31, 23, 59, 59, 999999)),
    ]

    REJECTED = [
        # Not a timestamp at all.
        "",
        "yesterday",
        "Jul 10 22:11:03",
        "1783721463",
        # A date or a time that does not exist.
        "2026-13-45T00:00:00",
        "2026-00-10T22:11:03",
        "2026-07-00T22:11:03",
        "2026-07-32T22:11:03",
        "2026-02-30",
        "2025-02-29T10:00:00",
        "2026-07-10T24:00:00",
        "2026-07-10T22:60:00",
        "2026-07-10T22:11:60",
        "0000-01-01T00:00:00",
        # Parts that are missing or too short.
        "2026-07-10T",
        "2026-07-10T22",
        "2026-07-10T22:",
        "2026-07-10T22:11:",
        "2026-07-10T22:11:03.",
        "2026-07-10T22:11.5",
        "2026-7-10T22:11:03",
        "2026-07-1T22:11:03",
        "2026-07-10T2:11:03",
        "2026-07-10T22:1:03",
        "2026-07-10T22:11:3",
        "26-07-10T22:11:03",
        "2026-07",
        # Parts that are too long.
        "02026-07-10T22:11:03",
        "2026-07-100T22:11:03",
        "2026-07-10T22:11:030",
        # Other ways of writing a date and time.
        "20260710T221103",
        "2026-07-10T221103",
        "2026/07/10T22:11:03",
        "2026-07-10T22.11.03",
        "2026-07-10T22:11:03,5",
        "10-07-2026T22:11:03",
        # Another separator, or more than one.
        "2026-07-10_22:11:03",
        "2026-07-10x22:11:03",
        "2026-07-10  22:11:03",
        "2026-07-10TT22:11:03",
        "2026-07-10\t22:11:03",
        # Anything in front of or behind the timestamp, a space or line break included.
        " 2026-07-10T22:11:03",
        "2026-07-10T22:11:03 ",
        "2026-07-10T22:11:03\n",
        "2026-07-10\n",
        "2026-07-10T22:11:03Z\n",
        "x2026-07-10T22:11:03",
        "2026-07-10T22:11:03x",
        "+2026-07-10T22:11:03",
        "-2026-07-10T22:11:03",
        # A zone in a form that is not accepted.
        "2026-07-10T22:11:03ZZ",
        "2026-07-10T22:11:03 Z",
        "2026-07-10T22:11:03UTC",
        "2026-07-10T22:11:03 +02:00",
        "2026-07-10T22:11:03+2",
        "2026-07-10T22:11:03+2:00",
        "2026-07-10T22:11:03+02:0",
        "2026-07-10T22:11:03+020",
        "2026-07-10T22:11:03+02:000",
        "2026-07-10T22:11:03+02000",
        "2026-07-10T22:11:03+02:00:00",
        "2026-07-10T22:11:03+02:00Z",
        "2026-07-10T22:11:03Z+02:00",
        "2026-07-10T22:11:03+",
        "2026-07-10T22:11:03-",
        "2026-07-10T22:11:03+:00",
        "2026-07-10T22:11:03++02:00",
        # An offset of a whole day or more, or with more than 59 minutes.
        "2026-07-10T22:11:03+24:00",
        "2026-07-10T22:11:03-24:00",
        "2026-07-10T22:11:03+99:00",
        "2026-07-10T22:11:03+02:60",
        "2026-07-10T22:11:03+0260",
        # A zone without a time.
        "2026-07-10Z",
        "2026-07-10+02:00",
        # In UTC these two fall outside the years 1 to 9999.
        "0001-01-01T00:00:00+01:00",
        "9999-12-31T23:59:59-01:00",
        # Digits of another script (here Arabic-Indic for 2026) and a minus
        # sign that is not the ASCII one. Python's int() would read such digits.
        "\u0662\u0660\u0662\u0666-07-10T22:11:03",
        "2026-07-10T22:11:0\u0663",
        "2026-07-10T22:11:03\u221202:00",
    ]

    NOT_TEXT = [None, 20260710, 2026.0710, b"2026-07-10T22:11:03", ["2026-07-10T22:11:03"], True]

    def test_every_accepted_text_is_read_as_the_moment_it_stands_for(self):
        for text, expected_parts in self.ACCEPTED:
            with self.subTest(text=text):
                parsed = parsing.parse_iso_timestamp(text)
                self.assertEqual(parsed, datetime(*expected_parts))
                self.assertIsNone(parsed.tzinfo)

    def test_every_rejected_text_gives_none(self):
        for text in self.REJECTED:
            with self.subTest(text=text):
                self.assertIsNone(parsing.parse_iso_timestamp(text))

    def test_a_value_that_is_not_text_gives_none(self):
        for value in self.NOT_TEXT:
            with self.subTest(value=value):
                self.assertIsNone(parsing.parse_iso_timestamp(value))

    def test_the_tables_hold_the_cases_they_are_meant_to_hold(self):
        # Guards the tables themselves: a row lost in an edit should be noticed.
        accepted_texts = [text for text, expected_parts in self.ACCEPTED]
        for needed in (
            "2026-07-10T22:11:03.5",            # 1 digit behind the dot
            "2026-07-10T22:11:03.123",          # 3 digits
            "2026-07-10T22:11:03.123456",       # 6 digits
            "2026-07-10T22:11:03.1234567",      # 7 digits
            "2026-07-10T22:11:03.123456789",    # 9 digits
            "2026-07-10T22:11:03Z",
            "2026-07-10T22:11:03+02:00",
            "2026-07-10T22:11:03+0200",
            "2026-07-10T22:11:03+02",
            "2026-07-10T23:30:00-05:00",        # a negative offset that crosses midnight
            "2026-07-10",                       # a date alone
        ):
            with self.subTest(needed=needed):
                self.assertIn(needed, accepted_texts)
        self.assertEqual(len(accepted_texts), len(set(accepted_texts)), "a text stands in ACCEPTED twice")
        self.assertEqual(len(self.REJECTED), len(set(self.REJECTED)), "a text stands in REJECTED twice")
        self.assertEqual(set(accepted_texts) & set(self.REJECTED), set())

    def test_windows_and_evtx_timestamps_go_through_the_same_reader(self):
        for log_type in ("windows", "windows_evtx"):
            for text, expected_parts in self.ACCEPTED:
                with self.subTest(log_type=log_type, text=text):
                    self.assertEqual(parsing.parse_event_timestamp(text, log_type), datetime(*expected_parts))
            for text in self.REJECTED:
                with self.subTest(log_type=log_type, text=text):
                    self.assertIsNone(parsing.parse_event_timestamp(text, log_type))

    def test_times_with_and_without_a_zone_can_be_put_in_order(self):
        # Written in the order they happened. Sorting a shuffled copy must
        # bring that order back, and must not raise the TypeError that Python
        # gives when one time knows its zone and another does not.
        in_order = [
            "2026-07-10T22:00:00",
            "2026-07-11T00:00:01+02:00",
            "2026-07-10T17:00:02-05:00",
            "2026-07-10T22:00:03Z",
            "2026-07-10T22:00:03.5",
            "2026-07-11T03:30:04+0530",
        ]
        shuffled = [in_order[3], in_order[5], in_order[0], in_order[4], in_order[2], in_order[1]]
        parsed_in_order = [parsing.parse_iso_timestamp(text) for text in in_order]
        parsed_shuffled = [parsing.parse_iso_timestamp(text) for text in shuffled]
        self.assertEqual(sorted(parsed_shuffled), parsed_in_order)


class AssumedYearTests(unittest.TestCase):
    """
    SSH timestamps carry no year. parse_logs gives them the year it is told to
    assume, or the current year. Windows events carry their own year.
    """

    maxDiff = None

    SSH_LINE = "Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 203.0.113.5 port 49200 ssh2"
    SSH_SUCCESS_LINE = "Jul 10 22:11:09 server sshd[1234]: Accepted password for admin from 203.0.113.5 port 49200 ssh2"
    WINDOWS_LINE = (
        '{"EventID": 4625, "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01", '
        '"IpAddress": "203.0.113.5", "TargetUserName": "admin"}'
    )

    def put_clock_in_the_engine(self, clock) -> None:
        """Replace the engine's datetime class with a stand-in clock for the length of one test."""
        self.addCleanup(setattr, parsing, "datetime", parsing.datetime)
        parsing.datetime = clock

    def test_failed_and_accepted_lines_both_get_the_assumed_year(self):
        events = parsing.parse_logs([self.SSH_LINE, self.SSH_SUCCESS_LINE], assume_year=2019)
        self.assertEqual(
            [event["parsed_time"] for event in events],
            [datetime(2019, 7, 10, 22, 11, 3), datetime(2019, 7, 10, 22, 11, 9)],
        )

    def test_the_year_can_be_passed_as_the_third_argument(self):
        events = parsing.parse_logs([self.SSH_LINE], None, 2019)
        self.assertEqual(events[0]["parsed_time"], datetime(2019, 7, 10, 22, 11, 3))

    def test_the_text_of_the_timestamp_is_kept_as_the_log_wrote_it(self):
        events = parsing.parse_logs([self.SSH_LINE], assume_year=2019)
        self.assertEqual(events[0]["timestamp"], "Jul 10 22:11:03")

    def test_windows_events_keep_their_own_year(self):
        events = parsing.parse_logs([self.WINDOWS_LINE], assume_year=2019)
        self.assertEqual(events[0]["parsed_time"], datetime(2026, 7, 10, 22, 11, 3))

    def test_feb_29_lines_have_a_time_in_2024_and_none_in_2025(self):
        in_leap_year = parsing.parse_logs(helpers.LEAP_DAY_BRUTE_FORCE_LINES, assume_year=2024)
        self.assertEqual(
            [event["parsed_time"] for event in in_leap_year],
            [datetime(2024, 2, 29, 10, 0, second) for second in (0, 10, 20, 30, 40)],
        )
        # In 2025 the lines are still events, as any line with an impossible
        # date is. They only have no time, so no time-window rule can use them.
        in_other_year = parsing.parse_logs(helpers.LEAP_DAY_BRUTE_FORCE_LINES, assume_year=2025)
        self.assertEqual(len(in_other_year), 5)
        self.assertEqual([event["parsed_time"] for event in in_other_year], [None] * 5)

    def test_feb_29_brute_force_is_found_in_2024_and_not_in_2025(self):
        in_leap_year = parsing.parse_logs(helpers.LEAP_DAY_BRUTE_FORCE_LINES, assume_year=2024)
        self.assertEqual(
            helpers.flat_findings(helpers.detect_events(in_leap_year)), helpers.LEAP_DAY_BRUTE_FORCE_FINDINGS)
        in_other_year = parsing.parse_logs(helpers.LEAP_DAY_BRUTE_FORCE_LINES, assume_year=2025)
        self.assertEqual(helpers.detect_events(in_other_year), {})

    def test_without_a_year_the_current_year_is_assumed(self):
        self.put_clock_in_the_engine(ClockIn1999)
        for events in (
            parsing.parse_logs([self.SSH_LINE, self.SSH_SUCCESS_LINE]),
            parsing.parse_logs([self.SSH_LINE, self.SSH_SUCCESS_LINE], assume_year=None),
        ):
            self.assertEqual(
                [event["parsed_time"] for event in events],
                [datetime(1999, 7, 10, 22, 11, 3), datetime(1999, 7, 10, 22, 11, 9)],
            )

    def test_the_clock_is_read_once_for_a_whole_log(self):
        # A log read while the year changes must not get two different years:
        # two lines seconds apart would then look a year apart to the rules.
        ClockThatJumpsAYear.times_asked = 0
        self.put_clock_in_the_engine(ClockThatJumpsAYear)
        events = parsing.parse_logs([self.SSH_LINE, self.SSH_SUCCESS_LINE, self.SSH_LINE])
        self.assertEqual([event["parsed_time"].year for event in events], [1999, 1999, 1999])
        self.assertEqual(ClockThatJumpsAYear.times_asked, 1)

    def test_the_clock_is_not_read_when_a_year_is_given(self):
        ClockThatJumpsAYear.times_asked = 0
        self.put_clock_in_the_engine(ClockThatJumpsAYear)
        parsing.parse_logs([self.SSH_LINE, self.WINDOWS_LINE], assume_year=2019)
        self.assertEqual(ClockThatJumpsAYear.times_asked, 0)

    def test_a_value_that_is_not_a_year_is_refused(self):
        # Refused loudly. Passed on, it would only make every SSH timestamp
        # unreadable, and the three time-window rules would never fire.
        for not_a_year in (0, -1, 10000, 2024.0, "2024", True, False, [2024]):
            with self.subTest(not_a_year=not_a_year):
                with self.assertRaises(ValueError) as caught:
                    parsing.parse_logs([self.SSH_LINE], assume_year=not_a_year)
                self.assertEqual(
                    str(caught.exception),
                    f"assume_year must be a whole number from 1 to 9999, not {not_a_year!r}",
                )

    def test_a_value_that_is_not_a_year_is_refused_even_for_an_empty_log(self):
        with self.assertRaises(ValueError):
            parsing.parse_logs([], assume_year=0)

    def test_the_first_and_the_last_year_are_accepted(self):
        for year in (1, 9999):
            with self.subTest(year=year):
                events = parsing.parse_logs([self.SSH_LINE], assume_year=year)
                self.assertEqual(events[0]["parsed_time"], datetime(year, 7, 10, 22, 11, 3))

    def test_the_year_does_not_change_what_the_samples_give(self):
        # The sample has no Feb 29 and stays inside one day, so the findings
        # must be the same whichever year is assumed.
        lines = parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "auth.log")
        ioc_ips = detection.load_iocs(helpers.PROJECT_DIR / "iocs" / "bad_ips.txt")
        expected = helpers.flat_findings(helpers.detect_events(parsing.parse_logs(lines, assume_year=2024), ioc_ips))
        self.assertTrue(expected, "a comparison of two empty results proves nothing")
        for year in (1, 1999, 2025, 2031, 9999):
            with self.subTest(year=year):
                found = helpers.detect_events(parsing.parse_logs(lines, assume_year=year), ioc_ips)
                self.assertEqual(helpers.flat_findings(found), expected)


class SshLineTests(unittest.TestCase):
    def parse_one(self, line: str) -> dict:
        """Parse one line that must be a supported one and return its event."""
        events = helpers.parse([line])
        return events[0]

    def test_failed_password_line(self):
        event = self.parse_one(
            "Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 203.0.113.5 port 49200 ssh2")
        assert_event_has(self, event, {
            "timestamp": "Jul 10 22:11:03",
            "status": "FAIL",
            "ip": "203.0.113.5",
            "username": "admin",
            "service": "sshd",
            "host": "server",
            "log_type": "ssh",
            "ip_context": "external",
        })
        parsed = event["parsed_time"]
        self.assertEqual((parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second), (7, 10, 22, 11, 3))

    def test_accepted_password_line(self):
        event = self.parse_one(
            "Jul 10 22:10:12 web01 sshd[1201]: Accepted password for analyst from 192.168.1.10 port 49100 ssh2")
        assert_event_has(self, event, {
            "timestamp": "Jul 10 22:10:12",
            "status": "SUCCESS",
            "ip": "192.168.1.10",
            "username": "analyst",
            "service": "sshd",
            "host": "web01",
            "log_type": "ssh",
            "ip_context": "internal",
        })
        parsed = event["parsed_time"]
        self.assertEqual((parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second), (7, 10, 22, 10, 12))

    def test_invalid_user_is_not_part_of_the_username(self):
        event = self.parse_one(
            "Jul 10 22:12:20 web01 sshd[1248]: Failed password for invalid user root from 198.51.100.23 port 51000 ssh2")
        assert_event_has(self, event, {"status": "FAIL", "username": "root", "ip": "198.51.100.23", "host": "web01"})

    def test_names_with_dots_hyphens_and_other_signs_are_read_whole(self):
        # Real account and machine names are not made of letters and digits only.
        host = "web-01.example"
        for user in ("svc-backup", "john.doe", "web01$", "ops@corp.example"):
            with self.subTest(user=user, line="failed"):
                event = self.parse_one(helpers.ssh_fail(0, "203.0.113.5", user, host))
                assert_event_has(self, event, {"status": "FAIL", "username": user, "host": host})
            with self.subTest(user=user, line="failed, invalid user"):
                event = self.parse_one(helpers.ssh_fail(0, "203.0.113.5", user, host, invalid_user=True))
                assert_event_has(self, event, {"status": "FAIL", "username": user, "host": host})
            with self.subTest(user=user, line="accepted"):
                event = self.parse_one(helpers.ssh_ok(0, "203.0.113.5", user, host))
                assert_event_has(self, event, {"status": "SUCCESS", "username": user, "host": host})

    def test_user_and_host_names_keep_their_letter_case(self):
        # On Linux, Admin and admin are two different accounts.
        event = self.parse_one(helpers.ssh_fail(0, "203.0.113.5", "Admin", "Server"))
        assert_event_has(self, event, {"status": "FAIL", "username": "Admin", "host": "Server"})
        event = self.parse_one(helpers.ssh_ok(0, "203.0.113.5", "Admin", "Server"))
        assert_event_has(self, event, {"status": "SUCCESS", "username": "Admin", "host": "Server"})

    def test_one_digit_day_padded_with_a_space(self):
        event = self.parse_one(
            "Jul  5 09:01:02 server sshd[77]: Failed password for admin from 203.0.113.5 port 40000 ssh2")
        assert_event_has(self, event, {"timestamp": "Jul  5 09:01:02", "status": "FAIL", "username": "admin"})
        self.assertEqual(event["parsed_time"].day, 5)

        event = self.parse_one(
            "Jul  5 09:01:09 server sshd[78]: Accepted password for admin from 203.0.113.5 port 40001 ssh2")
        assert_event_has(self, event, {"timestamp": "Jul  5 09:01:09", "status": "SUCCESS", "username": "admin"})
        self.assertEqual(event["parsed_time"].day, 5)

    def test_each_kind_of_source_gets_its_label(self):
        for source, label in (
            ("203.0.113.5", "external"),
            ("10.0.0.5", "internal"),
            ("127.0.0.1", "loopback"),
            ("scanner.example", "unknown"),
            ("2001:db8::7", "external"),
        ):
            with self.subTest(source=source):
                event = self.parse_one(helpers.ssh_fail(0, source, "admin"))
                assert_event_has(self, event, {"ip": source, "ip_context": label})

    def test_the_address_is_written_in_its_standard_spelling(self):
        # The rules are in NormalizeIpTests. The label is the label of the
        # address itself: 10.0.0.5 in IPv6 form is still an internal address.
        for as_logged, ip, label in (
            ("::ffff:10.0.0.5", "10.0.0.5", "internal"),
            ("::FFFF:203.0.113.5", "203.0.113.5", "external"),
            ("::ffff:127.0.0.1", "127.0.0.1", "loopback"),
            ("2001:DB8:0:0:0:0:0:7", "2001:db8::7", "external"),
            ("0:0:0:0:0:0:0:1", "::1", "loopback"),
            # A host name is not an address and stays as the log wrote it.
            ("Scanner.Example", "Scanner.Example", "unknown"),
        ):
            with self.subTest(as_logged=as_logged, line="failed"):
                event = self.parse_one(helpers.ssh_fail(0, as_logged, "admin"))
                assert_event_has(self, event, {"status": "FAIL", "ip": ip, "ip_context": label})
            with self.subTest(as_logged=as_logged, line="accepted"):
                event = self.parse_one(helpers.ssh_ok(0, as_logged, "admin"))
                assert_event_has(self, event, {"status": "SUCCESS", "ip": ip, "ip_context": label})

    def test_line_with_an_impossible_date_is_kept_without_a_time(self):
        event = self.parse_one(
            "Feb 30 10:00:00 server sshd[1]: Failed password for admin from 203.0.113.5 port 40000 ssh2")
        assert_event_has(self, event, {"timestamp": "Feb 30 10:00:00", "parsed_time": None, "status": "FAIL"})

    def test_the_line_builders_write_lines_the_parser_reads(self):
        events = helpers.parse([
            helpers.ssh_fail(5, "203.0.113.5", "alice", "web01"),
            helpers.ssh_fail(6, "203.0.113.5", "bob", "web01", invalid_user=True),
            helpers.ssh_ok(7, "203.0.113.5", "carol", "db01"),
        ])
        self.assertEqual(
            [(event["status"], event["username"], event["host"]) for event in events],
            [("FAIL", "alice", "web01"), ("FAIL", "bob", "web01"), ("SUCCESS", "carol", "db01")],
        )
        self.assertEqual([event["timestamp"] for event in events],
                         ["Jul 10 08:00:05", "Jul 10 08:00:06", "Jul 10 08:00:07"])

    def test_the_line_builders_pad_a_one_digit_day_with_a_space(self):
        # Five days before BASE_TIME is Jul 5; syslog writes that day as " 5", not "05".
        line = helpers.ssh_ok(-5 * helpers.SECONDS_PER_DAY, "203.0.113.5", "alice")
        self.assertEqual(
            line, "Jul  5 08:00:00 server sshd[1234]: Accepted password for alice from 203.0.113.5 port 50000 ssh2")
        event = self.parse_one(line)
        assert_event_has(self, event, {"timestamp": "Jul  5 08:00:00", "status": "SUCCESS", "username": "alice"})
        self.assertEqual(event["parsed_time"].day, 5)

    def test_both_sample_logs_parse_without_a_skipped_line(self):
        auth_lines = parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "auth.log")
        windows_lines = parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / "windows_auth.jsonl")
        self.assertEqual(len(helpers.parse(auth_lines)), 26)
        self.assertEqual(len(helpers.parse(windows_lines)), 36)

    # Changed on purpose. A line used to be read as far as the address, and
    # whatever stood behind the address was not looked at. Now the message has
    # to END the way sshd ends it, because that end is the one part of the
    # line a client cannot write (see SshForgedSourceTests).
    def test_what_may_stand_behind_the_address(self):
        start = "Jul 10 22:11:03 server sshd[1234]: "
        for ending in (
            "", " port 49200", " ssh2", " port 49200 ssh2", " port 49200 ssh2 [preauth]",
            " port 49200 ssh2: RSA SHA256:AbCdEf0123",
        ):
            with self.subTest(ending=ending, line="failed"):
                event = self.parse_one(start + "Failed password for admin from 203.0.113.5" + ending)
                assert_event_has(self, event, {"status": "FAIL", "username": "admin", "ip": "203.0.113.5"})
            with self.subTest(ending=ending, line="accepted"):
                event = self.parse_one(start + "Accepted password for admin from 203.0.113.5" + ending)
                assert_event_has(self, event, {"status": "SUCCESS", "username": "admin", "ip": "203.0.113.5"})

        for ending in (
            " port 49200 ssh2 and more text", " and more text", " port", " port abc ssh2", " port 49200 ssh1",
            " port 49200 ssh2:", " port \uff14\uff19 ssh2",
        ):
            for result in ("Failed", "Accepted"):
                with self.subTest(ending=ending, result=result):
                    line = start + result + " password for admin from 203.0.113.5" + ending
                    self.assertEqual(helpers.parse_quietly([line]), [])

    def test_a_line_handed_over_with_its_line_break_is_read(self):
        line = "Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 203.0.113.5 port 49200 ssh2"
        for line_break in ("\n", "\r\n"):
            with self.subTest(line_break=line_break):
                self.assertEqual(helpers.parse([line + line_break]), helpers.parse([line]))


def parse_and_listen(lines: list) -> tuple:
    """Parse lines; return (the events, the messages about lines that were not recognised)."""
    messages = []
    events = parsing.parse_logs(lines, on_skip=messages.append, assume_year=helpers.BASE_TIME.year)
    return events, messages


# The front part of an sshd line, for tests that are about the message.
SSHD = "Jul 10 09:00:40 bastion sshd[2013]: "


class SshFrontPartTests(unittest.TestCase):
    """What stands in front of the message of an sshd line: the time, the host, the program and its process ID."""

    MESSAGE = "Failed password for root from 203.0.113.50 port 40004 ssh2"

    def test_the_parts_of_a_line(self):
        self.assertEqual(
            parsing.split_ssh_line("Jul  5 09:00:40 bastion sshd[2013]: " + self.MESSAGE),
            {"timestamp": "Jul  5 09:00:40", "host": "bastion", "pid": 2013, "message": self.MESSAGE},
        )
        self.assertIsNone(parsing.split_ssh_line("this is plain text"))

    def test_all_three_program_names_of_openssh_are_read(self):
        # OpenSSH 9.8 moved most of its logging to sshd-session, 10.0 some of it to sshd-auth.
        for program in ("sshd", "sshd-session", "sshd-auth"):
            with self.subTest(program=program):
                events = helpers.parse([f"Jul 10 09:00:40 bastion {program}[80932]: {self.MESSAGE}"])
                assert_event_has(self, events[0], {
                    "status": "FAIL", "username": "root", "ip": "203.0.113.50", "host": "bastion",
                    # One service, whichever of its programs wrote the line.
                    "service": "sshd", "log_type": "ssh", "pid": 80932,
                })

    def test_a_line_without_the_front_part_of_sshd_is_not_read(self):
        for front in (
            "Jul 10 09:00:40 bastion login[2013]: ",
            "Jul 10 09:00:40 bastion sshd-agent[2013]: ",
            "Jul 10 09:00:40 bastion xsshd[2013]: ",
            "Jul 10 09:00:40 bastion sshd: ",
            "Jul 10 09:00:40 bastion sshd[]: ",
            "Jul 10 09:00:40 bastion sshd[12345678901]: ",
            "Jul 10 09:00:40 sshd[2013]: ",
            "2026 Jul 10 09:00:40 bastion sshd[2013]: ",
            "10 Jul 09:00:40 bastion sshd[2013]: ",
            "2026-07-10 09:00:40 bastion sshd[2013]: ",
        ):
            with self.subTest(front=front):
                events, messages = parse_and_listen([front + self.MESSAGE])
                self.assertEqual(events, [])
                self.assertEqual(len(messages), 1)

    def test_digits_of_another_script_are_not_digits_here(self):
        # The 4 and the 0 of the seconds, and the process ID, in East Asian
        # full-width characters. Python's \d and int() would take both.
        for line in (
            "Jul 10 09:00:\uff14\uff10 bastion sshd[2013]: " + self.MESSAGE,
            "Jul 10 09:00:40 bastion sshd[\uff12\uff10\uff11\uff13]: " + self.MESSAGE,
        ):
            with self.subTest(line=line):
                self.assertEqual(helpers.parse_quietly([line]), [])

    def test_a_time_with_year_and_zone_is_read_and_becomes_utc(self):
        for timestamp, moment in (
            # As Ubuntu 24.04 writes it: six digits and the offset of the machine's clock.
            ("2026-07-10T09:00:40.123456+00:00", datetime(2026, 7, 10, 9, 0, 40, 123456)),
            ("2026-07-10T09:00:40.123456-05:00", datetime(2026, 7, 10, 14, 0, 40, 123456)),
            # A Z, no fraction, an offset without a colon.
            ("2026-07-10T09:00:40Z", datetime(2026, 7, 10, 9, 0, 40)),
            ("2026-07-10T09:00:40+0200", datetime(2026, 7, 10, 7, 0, 40)),
            # No zone at all: kept as written.
            ("2026-07-10T09:00:40", datetime(2026, 7, 10, 9, 0, 40)),
            # A zone that changes the date, and one that changes the year.
            ("2026-07-10T23:30:00-05:00", datetime(2026, 7, 11, 4, 30, 0)),
            ("2026-01-01T00:30:00+02:00", datetime(2025, 12, 31, 22, 30, 0)),
        ):
            with self.subTest(timestamp=timestamp):
                # The year to assume is for times without one. It must not touch these.
                events = parsing.parse_logs([f"{timestamp} bastion sshd[2013]: {self.MESSAGE}"], assume_year=1999)
                self.assertEqual(len(events), 1)
                assert_event_has(self, events[0], {
                    "timestamp": timestamp, "parsed_time": moment, "host": "bastion", "username": "root"})
                self.assertIsNone(events[0]["parsed_time"].tzinfo)

    def test_a_time_with_a_year_that_is_no_real_time_keeps_the_event_without_a_time(self):
        # Like "Feb 30" in the old form (SshLineTests): the login happened, only when is unknown.
        for timestamp in ("2026-13-45T09:00:40+00:00", "2026-07-10T25:00:00Z", "2026-07-10T09:00:40+99:00"):
            with self.subTest(timestamp=timestamp):
                events = helpers.parse([f"{timestamp} bastion sshd[2013]: {self.MESSAGE}"])
                assert_event_has(self, events[0], {"timestamp": timestamp, "parsed_time": None, "status": "FAIL"})

    def test_both_kinds_of_time_through_parse_event_timestamp(self):
        self.assertEqual(
            parsing.parse_event_timestamp("2026-07-10T23:30:00-05:00", "ssh", 1999), datetime(2026, 7, 11, 4, 30, 0))
        self.assertEqual(
            parsing.parse_event_timestamp("Jul 10 23:30:00", "ssh", 1999), datetime(1999, 7, 10, 23, 30, 0))


class SshResultLineTests(unittest.TestCase):
    """The message of a login result: "Accepted" or "Failed", the method, the user, the source."""

    def parse_message(self, message: str) -> dict:
        """Parse one sshd line with this message, which must give exactly one event, and return the event."""
        return helpers.parse([SSHD + message])[0]

    def test_every_method_is_read_and_kept_as_auth_method(self):
        for method in ("password", "publickey", "none", "keyboard-interactive/pam", "hostbased", "gssapi-with-mic"):
            for result, status in (("Failed", "FAIL"), ("Accepted", "SUCCESS")):
                with self.subTest(method=method, result=result):
                    event = self.parse_message(f"{result} {method} for deploy from 203.0.113.50 port 40004 ssh2")
                    assert_event_has(self, event, {
                        "status": status, "auth_method": method, "username": "deploy", "ip": "203.0.113.50",
                        "user_exists": None, "failure_reason": None, "injected_from": None, "pid": 2013,
                    })

    def test_invalid_user_says_that_the_account_does_not_exist(self):
        for message, user_exists in (
            ("Failed password for invalid user guest from 203.0.113.50 port 40004 ssh2", False),
            ("Failed none for invalid user guest from 203.0.113.50 port 40004 ssh2", False),
            ("Failed publickey for invalid user guest from 203.0.113.50 port 40004 ssh2: RSA SHA256:AbCd", False),
            # Without the two words the log does not say it. None means "not said", not "it exists".
            ("Failed password for guest from 203.0.113.50 port 40004 ssh2", None),
            ("Accepted password for guest from 203.0.113.50 port 40004 ssh2", None),
        ):
            with self.subTest(message=message):
                assert_event_has(self, self.parse_message(message), {"username": "guest", "user_exists": user_exists})

    def test_details_about_the_key_behind_ssh2_are_not_part_of_user_or_address(self):
        for message, status in (
            ("Accepted publickey for deploy from 203.0.113.50 port 40004 ssh2: ED25519 SHA256:AbCdEf0123", "SUCCESS"),
            ("Failed publickey for deploy from 203.0.113.50 port 40004 ssh2: ED25519 SHA256:AbCdEf0123", "FAIL"),
            ("Accepted publickey for deploy from 203.0.113.50 port 40004 ssh2: ED25519-CERT SHA256:AbCd "
             "ID deploy-key (serial 2) CA ED25519 SHA256:EfGh", "SUCCESS"),
            ("Accepted publickey for deploy from 203.0.113.50 port 40004 ssh2: RSA e8:31:68:c7:01:2d", "SUCCESS"),
        ):
            with self.subTest(message=message):
                assert_event_has(self, self.parse_message(message), {
                    "status": status, "auth_method": "publickey", "username": "deploy", "ip": "203.0.113.50"})

    def test_a_scanner_that_sends_no_user_name_at_all_is_still_an_event(self):
        # sshd then writes two spaces in a row. The attempt happened, so it is kept, with an empty name.
        event = self.parse_message("Failed password for invalid user  from 203.0.113.50 port 40004 ssh2")
        assert_event_has(self, event, {"status": "FAIL", "username": "", "ip": "203.0.113.50", "user_exists": False})

    def test_messages_that_only_start_like_a_result_are_not_read(self):
        for message in (
            "Failed password", "Failed password for", "Failed password for root", "Failed  for root from 203.0.113.50",
            "Failed password root from 203.0.113.50 port 40004 ssh2", "failed password for root from 203.0.113.50",
            "Rejected password for root from 203.0.113.50 port 40004 ssh2",
        ):
            with self.subTest(message=message):
                events, messages = parse_and_listen([SSHD + message])
                self.assertEqual((events, len(messages)), ([], 1))

    def test_the_example_lines_from_real_logs(self):
        # Lines as OpenSSH 9.8 and later write them, with documentation addresses put in.
        events = helpers.parse([
            "Apr  5 12:44:43 server sshd-session[80932]: Failed password for root from 203.0.113.121 port 58164 ssh2",
            "Mar 23 14:20:21 server sshd-session[5613]: Failed password for invalid user cloud from ::1 port 57404 ssh2",
            "Oct 23 00:23:59 server sshd-session[91524]: Accepted password for fred from 198.51.100.135 port 16135 ssh2",
        ])
        self.assertEqual(
            [(event["status"], event["auth_method"], event["username"], event["user_exists"], event["ip"],
              event["ip_context"], event["pid"]) for event in events],
            [
                ("FAIL", "password", "root", None, "203.0.113.121", "external", 80932),
                ("FAIL", "password", "cloud", False, "::1", "loopback", 5613),
                ("SUCCESS", "password", "fred", None, "198.51.100.135", "external", 91524),
            ],
        )

    def test_failed_keys_and_the_first_probe_are_events_that_no_rule_counts(self):
        # A client offers its keys one after the other, and starts every
        # connection with a try without any proof ("none"). Neither is a
        # guessed password, however many there are.
        source = "from 203.0.113.50 port 40004 ssh2"
        lines = [
            helpers.ssh_line(second, f"Failed publickey for root {source}: ED25519 SHA256:AbCdEf0123")
            for second in range(0, 100, 10)
        ]
        lines += [
            helpers.ssh_line(100 + number, f"Failed none for invalid user user{number} {source}", "web0" + str(number))
            for number in range(5)
        ]
        lines.append(helpers.ssh_line(200, f"Accepted publickey for root {source}: ED25519 SHA256:AbCdEf0123"))
        events = helpers.parse(lines)
        self.assertEqual([event["status"] for event in events], ["FAIL"] * 15 + ["SUCCESS"])
        self.assertEqual([detection.counts_as_guess(event) for event in events], [False] * 16)

        analysis = detection.analyze_events(events)
        self.assertEqual(
            (analysis["ip_results"], analysis["account_results"], analysis["near_misses"]), ({}, {}, []))
        # They are events all the same: an address on the IOC list is reported with all sixteen.
        listed = detection.analyze_events(events, ["203.0.113.50"])["ip_results"]["203.0.113.50"]["findings"]
        self.assertEqual([(finding["type"], finding["count"]) for finding in listed], [("IOC Match", 16)])


class SshForgedSourceTests(unittest.TestCase):
    """
    The user name of an SSH login is chosen by whoever connects, and sshd logs
    it as it came, spaces included. A name can therefore hold the very words
    that sshd writes behind it: " from 10.0.0.5 port 22 ssh2". A reader that
    takes the first " from " then blames an address the attacker picked.

    The tool takes the LAST " from ", which must stand at the end of the
    message: the one place the client cannot write to. The address inside the
    name is kept as "injected_from" and never becomes a source.
    """

    maxDiff = None

    FORGED_NAME = "admin from 10.0.0.5 port 22 ssh2"
    REAL_SOURCE = "203.0.113.9"

    def test_a_name_with_a_forged_source_on_failed_and_accepted_lines(self):
        for message, status in (
            (f"Failed password for invalid user {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000 ssh2", "FAIL"),
            (f"Failed password for {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000 ssh2", "FAIL"),
            (f"Failed none for invalid user {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000 ssh2", "FAIL"),
            (f"Failed publickey for invalid user {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000 ssh2: "
             "ED25519 SHA256:AbCdEf0123", "FAIL"),
            (f"Accepted password for {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000 ssh2", "SUCCESS"),
        ):
            with self.subTest(message=message):
                events = helpers.parse([SSHD + message])
                assert_event_has(self, events[0], {
                    "status": status,
                    "ip": self.REAL_SOURCE,
                    "ip_context": "external",
                    "username": self.FORGED_NAME,
                    "injected_from": "10.0.0.5",
                })
                # One line, one event, and it belongs to the real source.
                self.assertEqual([event["ip"] for event in events], [self.REAL_SOURCE])

    def test_the_failed_line_of_the_published_attack_of_2007(self):
        # The user name was "myfakeuser from 10.1.1.1 port 123 ssh2". The
        # second line is the first as the article prints it, with the space
        # behind "invalid user" missing. Either way the source is the real one.
        for line, username, user_exists in (
            ("Jun 2 14:54:03 gateway sshd[5870]: Failed password for invalid user myfakeuser from 10.1.1.1 "
             "port 123 ssh2 from 192.168.50.65 port 34813 ssh2",
             "myfakeuser from 10.1.1.1 port 123 ssh2", False),
            ("Jun 2 14:54:03 gateway sshd[5870]: Failed password for invalid usermyfakeuser from 10.1.1.1 "
             "port 123 ssh2 from 192.168.50.65 port 34813 ssh2",
             "invalid usermyfakeuser from 10.1.1.1 port 123 ssh2", None),
        ):
            with self.subTest(line=line):
                events = helpers.parse([line])
                assert_event_has(self, events[0], {
                    "status": "FAIL",
                    "ip": "192.168.50.65",
                    "username": username,
                    "user_exists": user_exists,
                    "injected_from": "10.1.1.1",
                    "auth_method": "password",
                    "host": "gateway",
                    "pid": 5870,
                })
                self.assertNotIn("10.1.1.1", [event["ip"] for event in events])

    def test_a_name_with_a_forged_source_on_an_invalid_user_line(self):
        for message in (
            f"Invalid user {self.FORGED_NAME} from {self.REAL_SOURCE} port 40000",
            # As old versions wrote the line, without a port of its own.
            f"Invalid user {self.FORGED_NAME} from {self.REAL_SOURCE}",
        ):
            with self.subTest(message=message):
                events = helpers.parse([SSHD + message])
                assert_event_has(self, events[0], {
                    "status": "FAIL",
                    "ip": self.REAL_SOURCE,
                    "username": self.FORGED_NAME,
                    "user_exists": False,
                    "injected_from": "10.0.0.5",
                })
                self.assertEqual([event["ip"] for event in events], [self.REAL_SOURCE])

    def test_both_lines_of_the_published_attack_of_2007(self):
        # The two lines the article shows, with the host renamed. The first
        # is the notice, the second the failed password of the same
        # connection. No event belongs to 10.1.1.1, the address in the name.
        notice = ("Jun 2 14:54:00 gateway sshd[5870]: Invalid user myfakeuser from 10.1.1.1 port 123 ssh2 "
                  "from 192.168.50.65")
        failed = ("Jun 2 14:54:03 gateway sshd[5870]: Failed password for invalid user myfakeuser from 10.1.1.1 "
                  "port 123 ssh2 from 192.168.50.65 port 34813 ssh2")
        forged_name = "myfakeuser from 10.1.1.1 port 123 ssh2"

        events = helpers.parse([notice])
        assert_event_has(self, events[0], {
            "status": "FAIL", "ip": "192.168.50.65", "ip_context": "internal", "username": forged_name,
            "user_exists": False, "injected_from": "10.1.1.1", "auth_method": None, "pid": 5870,
        })

        # Together they are one attempt, so one event: the failed password.
        events, messages = parse_and_listen([notice, failed])
        self.assertEqual(messages, [])
        self.assertEqual(
            [(event["line_no"], event["ip"], event["username"], event["injected_from"]) for event in events],
            [(2, "192.168.50.65", forged_name, "10.1.1.1")],
        )

        # The second line as the article prints it has lost the space behind
        # "invalid user", so its name differs and both lines stay. Still no
        # event belongs to the forged address.
        failed_as_printed = failed.replace("invalid user myfakeuser", "invalid usermyfakeuser")
        events = helpers.parse([notice, failed_as_printed])
        self.assertEqual([event["ip"] for event in events], ["192.168.50.65", "192.168.50.65"])
        self.assertEqual([event["injected_from"] for event in events], ["10.1.1.1", "10.1.1.1"])

    def test_text_behind_ssh2_that_names_another_address_is_not_the_source(self):
        # What follows "ssh2: " describes the key, and parts of it come from
        # the client too: the ID inside a certificate, the user and host name
        # a client claims for itself. So "the last from of the whole line"
        # would be as wrong as "the first".
        for tail in (
            "ED25519-CERT SHA256:AbCd ID backup from 198.51.100.9 port 22 ssh2 (serial 2) CA ED25519 SHA256:EfGh",
            "ED25519-CERT SHA256:AbCd ID backup from 198.51.100.9 port 22 ssh2",
            "ED25519-CERT SHA256:AbCd ID backup from 198.51.100.9",
            'RSA SHA256:AbCd, client user "x from 198.51.100.9 port 22", client host "h"',
            "x ssh2: y from 198.51.100.9 port 22 ssh2",
        ):
            for result, status in (("Accepted", "SUCCESS"), ("Failed", "FAIL")):
                with self.subTest(tail=tail, result=result):
                    events = helpers.parse(
                        [SSHD + f"{result} publickey for deploy from 203.0.113.50 port 40004 ssh2: {tail}"])
                    assert_event_has(self, events[0], {
                        "status": status, "ip": "203.0.113.50", "username": "deploy", "injected_from": None})
                    self.assertEqual(len(events), 1)

    def test_split_user_and_source(self):
        for text, expected in (
            ("admin from 203.0.113.5 port 49200 ssh2", ("admin", "203.0.113.5")),
            ("admin from 203.0.113.5 port 49200", ("admin", "203.0.113.5")),
            ("admin from 203.0.113.5", ("admin", "203.0.113.5")),
            ("admin from 203.0.113.5 port 49200 ssh2 [preauth]", ("admin", "203.0.113.5")),
            ("admin from 2001:db8::7 port 49200 ssh2", ("admin", "2001:db8::7")),
            ("admin from UNKNOWN port 65535 ssh2", ("admin", "UNKNOWN")),
            # The last " from " wins, whatever the name holds.
            ("a from 10.0.0.5 port 22 ssh2 from 203.0.113.5 port 49200 ssh2",
             ("a from 10.0.0.5 port 22 ssh2", "203.0.113.5")),
            ("a from 10.0.0.5 from 203.0.113.5", ("a from 10.0.0.5", "203.0.113.5")),
            ("a ssh2 from 203.0.113.5 port 1 ssh2", ("a ssh2", "203.0.113.5")),
            ("a from from 203.0.113.5 port 1 ssh2", ("a from", "203.0.113.5")),
            ("a  from 203.0.113.5 port 1 ssh2", ("a ", "203.0.113.5")),
            (" from 203.0.113.5 port 1 ssh2", ("", "203.0.113.5")),
            # Everything from the first " ssh2: " on is cut off.
            ("admin from 203.0.113.5 port 1 ssh2: x from 198.51.100.9 port 2 ssh2", ("admin", "203.0.113.5")),
            ("admin from 203.0.113.5 port 1 ssh2: x ssh2: y from 198.51.100.9", ("admin", "203.0.113.5")),
        ):
            with self.subTest(text=text):
                self.assertEqual(parsing.split_user_and_source(text), expected)

        for text in (
            "", "admin", "admin from", "admin from ", "from 203.0.113.5", "admin from 203.0.113.5 port",
            "admin from 203.0.113.5 port x", "admin from 203.0.113.5 port 1 ssh2 more",
            "admin from 203.0.113.5 extra", "admin from 203.0.113.5 port 1 port 2",
        ):
            with self.subTest(text=text):
                self.assertIsNone(parsing.split_user_and_source(text))

    def test_forged_address_in(self):
        for username, forged in (
            ("a from 10.0.0.5 port 22 ssh2", "10.0.0.5"),
            ("a from 10.0.0.5", "10.0.0.5"),
            ("from 10.0.0.5", "10.0.0.5"),
            ("a from 2001:DB8::7", "2001:db8::7"),
            # Of several, the first that is an address.
            ("a from 10.0.0.5 from 10.0.0.6", "10.0.0.5"),
            ("a from nowhere from 10.0.0.6", "10.0.0.6"),
            # Ordinary names, and names that only come close.
            ("admin", None), ("", None), ("from", None), ("a from", None), ("a from nowhere", None),
            ("a from 10.0.0", None), ("a from 999.1.1.1", None), ("afrom 10.0.0.5", None),
            ("a from10.0.0.5", None), ("a From 10.0.0.5", None), ("a from  10.0.0.5", None),
            ("10.0.0.5", None), ("svc-from-10.0.0.5", None),
        ):
            with self.subTest(username=username):
                self.assertEqual(parsing.forged_address_in(username), forged)


class SshInvalidUserLineTests(unittest.TestCase):
    """
    "Invalid user <user> from <address> port <number>": sshd writes it once
    per connection when the account does not exist, before the client has
    tried anything. On a server that accepts keys only, it is all that a
    password-guessing scanner leaves behind, so it is read as one failed
    login. Where a "Failed password" line of the same connection reports
    the same attempt, the notice is left out, so that one guess is one event.
    """

    NOTICE = "Invalid user guest from 203.0.113.50 port 40004"
    FAILED = "Failed password for invalid user guest from 203.0.113.50 port 40004 ssh2"

    def test_the_line_alone_is_one_failed_login_without_a_method(self):
        events, messages = parse_and_listen([SSHD + self.NOTICE])
        self.assertEqual((len(events), messages), (1, []))
        assert_event_has(self, events[0], {
            "status": "FAIL",
            "username": "guest",
            "ip": "203.0.113.50",
            "ip_context": "external",
            "host": "bastion",
            "auth_method": None,
            "user_exists": False,
            "failure_reason": None,
            "injected_from": None,
            "pid": 2013,
            "log_type": "ssh",
            "service": "sshd",
            "line_no": 1,
        })
        self.assertTrue(detection.counts_as_guess(events[0]))
        self.assertTrue(parsing.is_invalid_user_notice(events[0]))

    def test_the_forms_of_the_line(self):
        for message, username, ip in (
            # As OpenSSH 9.8 and later write it (documentation address put in).
            ("Invalid user ad1tz from 203.0.113.121 port 55778", "ad1tz", "203.0.113.121"),
            # Old versions leave the port out.
            ("Invalid user guest from 192.168.50.65", "guest", "192.168.50.65"),
            ("Invalid user guest from 2001:DB8::7 port 40004", "guest", "2001:db8::7"),
            ("Invalid user guest from ::ffff:203.0.113.50 port 40004", "guest", "203.0.113.50"),
            # A name with spaces, and a scanner that sends no name at all.
            ("Invalid user the guest from 203.0.113.50 port 40004", "the guest", "203.0.113.50"),
            ("Invalid user  from 203.0.113.50 port 40004", "", "203.0.113.50"),
        ):
            for program in ("sshd", "sshd-session", "sshd-auth"):
                with self.subTest(message=message, program=program):
                    events = helpers.parse([f"Apr  3 10:25:59 server {program}[78513]: {message}"])
                    assert_event_has(self, events[0], {
                        "status": "FAIL", "username": username, "ip": ip, "user_exists": False,
                        "auth_method": None, "pid": 78513,
                    })

    def test_a_message_that_only_starts_like_it_is_not_read(self):
        for message in (
            "Invalid user", "Invalid user guest", "Invalid user guest from", "Invalid user guest from ",
            "Invalid user guest from 203.0.113.50 port", "Invalid user guest from 203.0.113.50 port x",
            "Invalid user guest from 203.0.113.50 port 40004 and more", "invalid user guest from 203.0.113.50",
            "Invalid userguest from 203.0.113.50 port 40004",
        ):
            with self.subTest(message=message):
                events, messages = parse_and_listen([SSHD + message])
                self.assertEqual((events, len(messages)), ([], 1))

    def test_with_a_failed_password_line_of_the_same_connection_only_that_line_counts(self):
        lines = [
            helpers.ssh_line(0, self.NOTICE, pid=501),
            helpers.ssh_line(2, self.FAILED, pid=501),
            helpers.ssh_line(4, self.FAILED, pid=501),
        ]
        events, messages = parse_and_listen(lines)
        # The notice gives no event, and it is not reported as a line that was not recognised.
        self.assertEqual(messages, [])
        self.assertEqual(
            [(event["line_no"], event["auth_method"], event["user_exists"]) for event in events],
            [(2, "password", False), (3, "password", False)],
        )

    def test_the_order_of_the_two_lines_does_not_matter(self):
        lines = [helpers.ssh_line(2, self.FAILED, pid=501), helpers.ssh_line(0, self.NOTICE, pid=501)]
        self.assertEqual([event["line_no"] for event in helpers.parse_quietly(lines)], [1])

    def test_a_keyboard_interactive_failure_counts_the_attempt_as_well(self):
        lines = [
            helpers.ssh_line(0, self.NOTICE, pid=501),
            helpers.ssh_line(2, self.FAILED.replace("password", "keyboard-interactive/pam"), pid=501),
        ]
        self.assertEqual(
            [event["auth_method"] for event in helpers.parse_quietly(lines)], ["keyboard-interactive/pam"])

    def test_behind_a_failure_that_is_no_guess_the_notice_stays(self):
        # "Failed none" and "Failed publickey" are events that no rule
        # counts. The notice is then the one countable trace of the attempt.
        for method in ("none", "publickey", "hostbased", "gssapi-with-mic"):
            with self.subTest(method=method):
                lines = [
                    helpers.ssh_line(0, self.NOTICE, pid=501),
                    helpers.ssh_line(2, self.FAILED.replace("password", method), pid=501),
                ]
                events = helpers.parse(lines)
                self.assertEqual([event["auth_method"] for event in events], [None, method])
                self.assertEqual([detection.counts_as_guess(event) for event in events], [True, False])

    def test_a_failed_line_of_another_connection_user_or_address_leaves_the_notice_in(self):
        notice = helpers.ssh_line(0, self.NOTICE, host="bastion", pid=501)
        for description, failed in (
            ("another process ID", helpers.ssh_line(2, self.FAILED, host="bastion", pid=502)),
            ("another host", helpers.ssh_line(2, self.FAILED, host="web01", pid=501)),
            ("another user", helpers.ssh_line(2, self.FAILED.replace("guest", "visitor"), host="bastion", pid=501)),
            ("another address",
             helpers.ssh_line(2, self.FAILED.replace("203.0.113.50", "203.0.113.51"), host="bastion", pid=501)),
            ("a successful login",
             helpers.ssh_line(2, "Accepted password for guest from 203.0.113.50 port 40004 ssh2", "bastion", 501)),
        ):
            with self.subTest(failed_line=description):
                self.assertEqual(len(helpers.parse([notice, failed])), 2)

    def test_the_address_is_compared_in_its_standard_spelling(self):
        lines = [
            helpers.ssh_line(0, "Invalid user guest from ::ffff:203.0.113.50 port 40004", pid=501),
            helpers.ssh_line(2, self.FAILED, pid=501),
        ]
        self.assertEqual([event["line_no"] for event in helpers.parse_quietly(lines)], [2])

    def test_each_connection_is_judged_on_its_own(self):
        # Three connections. Only the second got as far as a password.
        lines = [
            helpers.ssh_line(0, self.NOTICE, pid=501),
            helpers.ssh_line(10, self.NOTICE, pid=502),
            helpers.ssh_line(12, self.FAILED, pid=502),
            helpers.ssh_line(20, self.NOTICE, pid=503),
        ]
        events = helpers.parse_quietly(lines)
        self.assertEqual(
            [(event["line_no"], event["pid"], event["auth_method"]) for event in events],
            [(1, 501, None), (3, 502, "password"), (4, 503, None)],
        )

    def test_windows_events_are_never_taken_for_notices(self):
        # A Windows event has no method either, but it is not an sshd line.
        lines = [
            helpers.win_fail(0, "203.0.113.50", "guest", "bastion"),
            helpers.ssh_line(2, self.FAILED, host="bastion", pid=501),
            helpers.win_fail(4, "203.0.113.50", "guest", "bastion"),
        ]
        events = helpers.parse(lines)
        self.assertEqual([parsing.is_invalid_user_notice(event) for event in events], [False, False, False])

    def test_every_login_result_names_its_method_so_only_a_notice_has_none(self):
        events = helpers.parse([
            SSHD + self.NOTICE.replace("guest", "first"),
            SSHD + self.FAILED,
            SSHD + "Accepted publickey for deploy from 203.0.113.50 port 40004 ssh2: ED25519 SHA256:AbCdEf0123",
            SSHD + "Failed none for invalid user other from 203.0.113.50 port 40004 ssh2",
        ])
        self.assertEqual([parsing.is_invalid_user_notice(event) for event in events], [True, False, False, False])

    def test_the_counts_of_the_analysis(self):
        # Four lines: a notice that stays, a notice and the failed line that
        # stands for it, and a line of plain text.
        lines = [
            helpers.ssh_line(0, self.NOTICE, pid=501),
            helpers.ssh_line(10, self.NOTICE, pid=502),
            helpers.ssh_line(12, self.FAILED, pid=502),
            "this line is plain text",
        ]
        path = write_temp_file(self, ("\n".join(lines) + "\n").encode("utf-8"))
        self.assertEqual(detection.analyze(path, assume_year=2026)["input"], {
            "unit": "line",
            "read": 4,
            "events": 2,
            "web_requests": 0,
            "not_recognised": 1,
            "ioc_rejected": [],
        })

    def test_method_counts_as_guess(self):
        for method in (None, "password", "keyboard-interactive", "keyboard-interactive/pam"):
            with self.subTest(method=method):
                self.assertTrue(parsing.method_counts_as_guess(method))
        for method in ("publickey", "none", "hostbased", "gssapi-with-mic", "", "Password"):
            with self.subTest(method=method):
                self.assertFalse(parsing.method_counts_as_guess(method))


class SshRepeatedMessageTests(unittest.TestCase):
    """
    "message repeated N times: [ <message>]" is written by rsyslog, the
    service that writes the log file, in place of N lines that repeat the
    line before. The tool reads the message in the brackets and makes N
    events of it, all with the time and the line number of that one line.
    """

    FAILED = "Failed password for root from 203.0.113.221 port 50954 ssh2"

    def repeated(self, count, message: str) -> str:
        """Build the sshd line that says `message` was repeated `count` times."""
        return SSHD + f"message repeated {count} times: [ {message}]"

    def test_message_repeated_3_times_gives_three_events(self):
        events, messages = parse_and_listen(["noise", self.repeated(3, self.FAILED)])
        self.assertEqual(len(messages), 1)   # the line of noise
        self.assertEqual(len(events), 3)
        for event in events:
            assert_event_has(self, event, {
                "status": "FAIL", "auth_method": "password", "username": "root", "ip": "203.0.113.221",
                "host": "bastion", "pid": 2013, "timestamp": "Jul 10 09:00:40",
                "parsed_time": datetime(2026, 7, 10, 9, 0, 40), "line_no": 2,
            })
        # Three dicts, not one dict three times: changing one leaves the others alone.
        events[0]["username"] = "changed"
        self.assertEqual([event["username"] for event in events], ["changed", "root", "root"])

    def test_the_example_from_a_real_log(self):
        # Three wrong passwords on one connection, as rsyslog and PAM wrote
        # them (host renamed, documentation address put in). The first line
        # is one failure, the second stands for two more, and PAM's summary
        # of the same three is left out.
        lines = [
            "Aug 12 10:16:13 server sshd[18580]: " + self.FAILED,
            "Aug 12 10:16:18 server sshd[18580]: message repeated 2 times: [ " + self.FAILED + "]",
            "Aug 12 10:16:19 server sshd[18580]: PAM 2 more authentication failures; logname= uid=0 euid=0 "
            "tty=ssh ruser= rhost=203.0.113.221  user=root",
        ]
        events, messages = parse_and_listen(lines)
        self.assertEqual(messages, [])
        self.assertEqual(
            [(event["line_no"], event["timestamp"], event["status"], event["username"]) for event in events],
            [(1, "Aug 12 10:16:13", "FAIL", "root"), (2, "Aug 12 10:16:18", "FAIL", "root"),
             (2, "Aug 12 10:16:18", "FAIL", "root")],
        )

    def test_a_count_of_100000_is_cut_down_to_1000(self):
        for count in (1000, 1001, 100000, 4294967295):
            with self.subTest(count=count):
                self.assertEqual(len(helpers.parse_quietly([self.repeated(count, self.FAILED)])), 1000)
        self.assertEqual(len(helpers.parse_quietly([self.repeated(999, self.FAILED)])), 999)
        self.assertEqual(parsing.SSH_REPEAT_LIMIT, 1000)

    def test_the_limit_is_for_each_line_on_its_own(self):
        events = helpers.parse_quietly([self.repeated(100000, self.FAILED), self.repeated(100000, self.FAILED)])
        self.assertEqual([event["line_no"] for event in events], [1] * 1000 + [2] * 1000)

    def test_small_counts(self):
        # rsyslog never writes 0 or 1, but the number is taken at its word.
        self.assertEqual(parse_and_listen([self.repeated(0, self.FAILED)]), ([], []))
        self.assertEqual(len(helpers.parse_quietly([self.repeated(1, self.FAILED)])), 1)
        self.assertEqual(len(helpers.parse_quietly([self.repeated(2, self.FAILED)])), 2)

    def test_every_kind_of_message_can_stand_in_the_brackets(self):
        accepted = "Accepted password for root from 203.0.113.221 port 50954 ssh2"
        notice = "Invalid user guest from 203.0.113.221 port 50954"
        closed = "Connection closed by 203.0.113.221 port 50954 [preauth]"
        for message, expected in (
            (accepted, [("SUCCESS", "root")] * 2),
            (notice, [("FAIL", "guest")] * 2),
            (self.FAILED + " [preauth]", [("FAIL", "root")] * 2),
            # A message that is left out on purpose is left out here as well.
            (closed, []),
            ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
             "rhost=203.0.113.221  user=root", []),
        ):
            with self.subTest(message=message):
                events, messages = parse_and_listen([self.repeated(2, message)])
                self.assertEqual(messages, [])
                self.assertEqual([(event["status"], event["username"]) for event in events], expected)

    def test_a_forged_source_in_the_brackets_is_not_believed_either(self):
        message = "Failed password for invalid user x from 10.0.0.5 port 22 ssh2 from 203.0.113.9 port 40000 ssh2"
        events = helpers.parse_quietly([self.repeated(2, message)])
        self.assertEqual(
            [(event["ip"], event["injected_from"]) for event in events],
            [("203.0.113.9", "10.0.0.5"), ("203.0.113.9", "10.0.0.5")],
        )

    def test_repeated_notices_are_left_out_like_single_ones(self):
        # The repeated line carries the process ID of the connection it is about.
        notice = "Invalid user root from 203.0.113.221 port 50954"
        lines = [
            self.repeated(2, notice),
            SSHD + self.FAILED.replace("for root", "for invalid user root"),
        ]
        self.assertEqual([event["line_no"] for event in helpers.parse_quietly(lines)], [2])

    def test_lines_that_only_look_like_it_are_reported_as_not_recognised(self):
        for message in (
            # Something the tool does not read stays unread when it is repeated.
            "message repeated 2 times: [ Server listening on 0.0.0.0 port 22.]",
            "message repeated 2 times: [ ]",
            # Not the form rsyslog writes.
            f"message repeated 2 times: {self.FAILED}",
            f"message repeated 2 times: [ {self.FAILED}",
            f"message repeated two times: [ {self.FAILED}]",
            f"message repeated -2 times: [ {self.FAILED}]",
            f"message repeated 12345678901 times: [ {self.FAILED}]",
            f"message repeated \uff12 times: [ {self.FAILED}]",
            f"Message repeated 2 times: [ {self.FAILED}]",
            "last message repeated 2 times",
            # One inside the other is not something rsyslog writes.
            f"message repeated 2 times: [ message repeated 2 times: [ {self.FAILED}]]",
        ):
            with self.subTest(message=message):
                events, messages = parse_and_listen([SSHD + message])
                self.assertEqual((events, len(messages)), ([], 1))

    def test_read_repeated_message(self):
        self.assertEqual(
            parsing.read_repeated_message("message repeated 2 times: [ Failed password for root]"),
            (2, "Failed password for root"),
        )
        # A bracket inside the message does not end it: the LAST bracket does.
        self.assertEqual(
            parsing.read_repeated_message("message repeated 7 times: [ Connection closed by x [preauth]]"),
            (7, "Connection closed by x [preauth]"),
        )
        self.assertEqual(parsing.read_repeated_message("message repeated 5000 times: [ x]"), (1000, "x"))
        self.assertIsNone(parsing.read_repeated_message("Failed password for root"))


class SshIgnoredLineTests(unittest.TestCase):
    """
    sshd lines about a login that are recognised and left out on purpose: no
    event, and no message about a line that was not recognised. Each repeats
    what a result line says, or says nothing about a login attempt.
    """

    # One or two messages for every entry of parsing.SSH_IGNORED_MESSAGE_STARTS,
    # as real logs have them, with documentation addresses put in.
    MESSAGES = (
        "Postponed publickey for fred from 198.51.100.135 port 29007 ssh2 [preauth]",
        "Partial publickey for fred from 198.51.100.135 port 29007 ssh2: ED25519 SHA256:AbCdEf0123",
        "User root from 203.0.113.50 not allowed because listed in DenyUsers",
        "User backup not allowed because account is locked",
        "Connection closed by authenticating user root 203.0.113.121 port 58164 [preauth]",
        "Connection closed by invalid user cloud 198.51.100.7 port 17271 [preauth]",
        "Connection closed by 192.0.2.4 port 5555 [preauth]",
        "Connection reset by authenticating user root 192.0.2.4 port 5 [preauth]",
        "Disconnected from invalid user ad1tz 203.0.113.121 port 55778 [preauth]",
        "Received disconnect from 203.0.113.121 port 55778:11: Bye Bye [preauth]",
        "error: Received disconnect from 203.0.113.121 port 55778:3: Auth fail [preauth]",
        "Disconnecting authenticating user root 192.0.2.4 port 5: Too many authentication failures [preauth]",
        "Disconnecting: Too many authentication failures for root [preauth]",
        "error: maximum authentication attempts exceeded for invalid user ubnt from 198.51.100.231 "
        "port 52471 ssh2 [preauth]",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
        "rhost=198.51.100.221  user=root",
        "pam_unix(sshd:auth): check pass; user unknown",
        "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.221  user=root",
        "PAM 1 more authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.221  user=root",
    )

    def test_every_entry_of_the_table_has_a_message_here(self):
        for start in parsing.SSH_IGNORED_MESSAGE_STARTS:
            with self.subTest(start=start):
                with_this_start = [
                    message for message in self.MESSAGES
                    if message.startswith(start) or message.startswith("error: " + start)
                ]
                self.assertTrue(with_this_start)

    def test_each_of_them_gives_no_event_and_no_message(self):
        for message in self.MESSAGES:
            for program in ("sshd", "sshd-session"):
                with self.subTest(message=message, program=program):
                    line = f"Aug 12 10:16:19 server {program}[18580]: {message}"
                    self.assertEqual(parse_and_listen([line]), ([], []))

    def test_they_are_in_neither_count_of_the_analysis(self):
        lines = [helpers.ssh_fail(0, "203.0.113.5", "alice")]
        lines += [helpers.ssh_line(10, message) for message in self.MESSAGES]
        lines += ["this line is plain text", helpers.ssh_ok(20, "203.0.113.5", "bob")]
        path = write_temp_file(self, ("\n".join(lines) + "\n").encode("utf-8"))
        self.assertEqual(detection.analyze(path)["input"], {
            "unit": "line",
            "read": len(self.MESSAGES) + 3,
            "events": 2,
            "web_requests": 0,
            "not_recognised": 1,
            "ioc_rejected": [],
        })

    def test_other_sshd_lines_are_still_reported_as_not_recognised(self):
        for message in (
            "Server listening on 0.0.0.0 port 22.",
            "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)",
            "Did not receive identification string from 203.0.113.50 port 40002",
            "fatal: Timeout before authentication for 203.0.113.50 port 40002",
            "Userauth banner sent",
            "postponed publickey for fred from 198.51.100.135 port 29007 ssh2 [preauth]",
        ):
            with self.subTest(message=message):
                line = SSHD + message
                self.assertEqual(parse_and_listen([line]), ([], ["[!] Unsupported log line skipped: " + line]))


class WindowsLineTests(unittest.TestCase):
    def parse_record(self, record: dict) -> list:
        """Parse one JSON line built from a dict; returns the list of events (empty when skipped)."""
        return helpers.parse_quietly([json.dumps(record)])

    def test_failed_logon_4625(self):
        events = helpers.parse([
            '{"EventID": 4625, "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01", '
            '"IpAddress": "203.0.113.5", "TargetUserName": "admin"}'
        ])
        assert_event_has(self, events[0], {
            "timestamp": "2026-07-10T22:11:03",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3),
            "status": "FAIL",
            "ip": "203.0.113.5",
            "username": "admin",
            "service": "winlogon",
            "host": "dc01",
            "log_type": "windows",
            "ip_context": "external",
        })

    def test_successful_logon_4624(self):
        events = helpers.parse([
            '{"EventID": 4624, "TimeCreated": "2026-07-10T22:11:08", "Computer": "dc01", '
            '"IpAddress": "192.168.1.10", "TargetUserName": "analyst"}'
        ])
        assert_event_has(self, events[0], {
            "timestamp": "2026-07-10T22:11:08",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 8),
            "status": "SUCCESS",
            "ip": "192.168.1.10",
            "username": "analyst",
            "service": "winlogon",
            "host": "dc01",
            "log_type": "windows",
            "ip_context": "internal",
        })

    def test_the_line_builders_write_lines_the_parser_reads(self):
        events = helpers.parse([
            helpers.win_fail(5, "203.0.113.5", "alice", "dc01"),
            helpers.win_ok(65, "203.0.113.5", "bob", "fs01"),
        ])
        self.assertEqual(
            [(event["status"], event["username"], event["host"], event["parsed_time"]) for event in events],
            [("FAIL", "alice", "dc01", helpers.at(5)), ("SUCCESS", "bob", "fs01", helpers.at(65))],
        )

    def test_host_key_is_used_when_computer_is_missing(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "host": "fs01"}
        self.assertEqual(self.parse_record(record)[0]["host"], "fs01")

    def test_computer_wins_over_host(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "host": "fs01", "Computer": "dc01"}
        self.assertEqual(self.parse_record(record)[0]["host"], "dc01")

    def test_default_host_name_when_neither_is_given(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03"}
        self.assertEqual(self.parse_record(record)[0]["host"], "windows-host")

    def test_spaces_around_values_are_removed(self):
        record = {"EventID": 4624, "IpAddress": " 203.0.113.5 ", "TargetUserName": " admin ",
                  "TimeCreated": " 2026-07-10T22:11:03 ", "Computer": " dc01 "}
        assert_event_has(self, self.parse_record(record)[0], {
            "ip": "203.0.113.5",
            "username": "admin",
            "timestamp": "2026-07-10T22:11:03",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3),
            "host": "dc01",
        })

    def test_the_address_is_written_in_its_standard_spelling(self):
        # As for SSH lines: the rules are in NormalizeIpTests.
        for as_logged, ip, label in (
            ("::ffff:10.0.0.5", "10.0.0.5", "internal"),
            ("::FFFF:203.0.113.5", "203.0.113.5", "external"),
            ("2001:DB8:0:0:0:0:0:7", "2001:db8::7", "external"),
            ("  ::ffff:192.168.1.25  ", "192.168.1.25", "internal"),
            ("WORKSTATION7", "WORKSTATION7", "unknown"),
        ):
            for event_id, status in ((4625, "FAIL"), (4624, "SUCCESS")):
                with self.subTest(as_logged=as_logged, status=status):
                    record = {"EventID": event_id, "IpAddress": as_logged, "TargetUserName": "admin",
                              "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                    assert_event_has(self, self.parse_record(record)[0], {
                        "status": status, "ip": ip, "ip_context": label})

    def test_event_without_a_readable_time_is_kept_without_one(self):
        for time_text in ("not a time", ""):
            with self.subTest(time_text=time_text):
                record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                          "TimeCreated": time_text, "Computer": "dc01"}
                assert_event_has(self, self.parse_record(record)[0], {
                    "timestamp": time_text, "parsed_time": None, "status": "FAIL"})

    def test_event_without_time_created_is_kept_without_a_time(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin", "Computer": "dc01"}
        assert_event_has(self, self.parse_record(record)[0], {"timestamp": "", "parsed_time": None})

    def test_other_event_ids_are_skipped(self):
        for event_id in (4634, 4648, 4776, 0):
            with self.subTest(event_id=event_id):
                record = {"EventID": event_id, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                          "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                self.assertEqual(self.parse_record(record), [])

    def test_event_without_an_event_id_is_skipped(self):
        record = {"IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
        self.assertEqual(self.parse_record(record), [])

    def test_event_without_an_address_is_skipped(self):
        for record in (
            {"EventID": 4625, "TargetUserName": "admin", "TimeCreated": "2026-07-10T22:11:03"},
            {"EventID": 4625, "IpAddress": "", "TargetUserName": "admin", "TimeCreated": "2026-07-10T22:11:03"},
            {"EventID": 4625, "IpAddress": "   ", "TargetUserName": "admin", "TimeCreated": "2026-07-10T22:11:03"},
        ):
            with self.subTest(record=record):
                self.assertEqual(self.parse_record(record), [])

    def test_event_without_a_user_name_is_skipped(self):
        for record in (
            {"EventID": 4625, "IpAddress": "203.0.113.5", "TimeCreated": "2026-07-10T22:11:03"},
            {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "", "TimeCreated": "2026-07-10T22:11:03"},
        ):
            with self.subTest(record=record):
                self.assertEqual(self.parse_record(record), [])

    def test_event_id_written_with_a_decimal_point_is_accepted(self):
        # JSON has only one kind of number, and some tools write 4625 as 4625.0.
        base = {"IpAddress": "203.0.113.5", "TargetUserName": "admin",
                "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
        failed = dict(base, EventID=4625.0)
        succeeded = dict(base, EventID=4624.0)
        self.assertIn('"EventID": 4625.0', json.dumps(failed))
        self.assertEqual([event["status"] for event in self.parse_record(failed)], ["FAIL"])
        self.assertEqual([event["status"] for event in self.parse_record(succeeded)], ["SUCCESS"])

    def test_event_id_written_as_text_is_accepted(self):
        # Some export tools write every value as text. Spaces around the digits do no harm.
        base = {"IpAddress": "203.0.113.5", "TargetUserName": "admin",
                "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
        for event_id, status in (("4625", "FAIL"), ("4624", "SUCCESS"), (" 4625 ", "FAIL"), ("\t4624 ", "SUCCESS")):
            with self.subTest(event_id=event_id):
                record = dict(base, EventID=event_id)
                self.assertEqual([event["status"] for event in self.parse_record(record)], [status])

    def event_line(self, event_id_as_json: str) -> str:
        """
        Build a JSON line that is a good logon in every part but its EventID.

        The EventID is put into the line exactly as given, so a test can write
        what json.dumps would never write: 4625.0, true, NaN, a bare word.
        """
        return (
            '{"EventID": ' + event_id_as_json + ', "IpAddress": "203.0.113.5", "TargetUserName": "admin", '
            '"TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}'
        )

    def parse_and_listen(self, line: str) -> tuple:
        """Parse one line; return (the events, the messages about skipped lines)."""
        messages = []
        events = parsing.parse_logs([line], on_skip=messages.append)
        return events, messages

    def test_every_form_of_event_id_that_is_read(self):
        # A whole number, a number with a decimal point, text, and text with spaces around it.
        for event_id_as_json, status in (
            ("4625", "FAIL"), ("4625.0", "FAIL"), ('"4625"', "FAIL"), ('" 4625 "', "FAIL"),
            ("4624", "SUCCESS"), ("4624.0", "SUCCESS"), ('"4624"', "SUCCESS"), ('" 4624 "', "SUCCESS"),
        ):
            with self.subTest(event_id=event_id_as_json):
                events, messages = self.parse_and_listen(self.event_line(event_id_as_json))
                self.assertEqual([event["status"] for event in events], [status])
                self.assertEqual(messages, [])

    def test_an_event_id_in_any_other_form_makes_the_line_unsupported(self):
        # None of these may crash the reader, and none may count as a logon.
        # Before, a list or an object in this place ended the program with a
        # traceback, and so did a number with thousands of digits.
        many_digits = "9" * 5000
        for description, event_id_as_json in (
            ("a number with a fraction", "4625.5"),
            ("text with a decimal point", '"4625.0"'),
            ("true", "true"),
            ("false", "false"),
            ("null", "null"),
            ("a list", "[4625]"),
            ("an object", '{"id": 4625}'),
            # The digits 4625 in full-width characters, written as JSON escapes.
            ("text in full-width digits", '"\\uff14\\uff16\\uff12\\uff15"'),
            ("text with a plus sign", '"+4625"'),
            ("text with an underscore", '"4_625"'),
            ("two numbers in one text", '"4625 4624"'),
            ("empty text", '""'),
            ("text of spaces only", '"   "'),
            ("a negative number", "-4625"),
            ("not a number (NaN)", "NaN"),
            ("infinity", "Infinity"),
            ("a number too large for a decimal fraction", "1e999"),
            ("a number of 5000 digits", many_digits),
            ("text of 5000 digits", '"' + many_digits + '"'),
        ):
            with self.subTest(event_id=description):
                line = self.event_line(event_id_as_json)
                events, messages = self.parse_and_listen(line)
                self.assertEqual(events, [])
                self.assertEqual(messages, ["[!] Unsupported log line skipped: " + line])

    def test_the_refused_event_id_texts_are_ones_that_int_would_read(self):
        # This is why the reader checks the text itself before it calls int().
        for text in EVENT_ID_TEXTS_THAT_INT_WOULD_READ:
            with self.subTest(text=text):
                self.assertEqual(int(text), 4625)
                record = {"EventID": text, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                          "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                self.assertEqual(self.parse_record(record), [])

    def test_a_number_with_too_many_digits_anywhere_makes_the_line_unsupported(self):
        # Python refuses to read a whole number of more than a few thousand
        # digits, and says so with an error that is not the usual "this is not
        # JSON" one. The reader must take both as "unsupported line".
        line = (
            '{"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin", '
            '"TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01", "ProcessId": ' + "9" * 5000 + "}"
        )
        events, messages = self.parse_and_listen(line)
        self.assertEqual(events, [])
        self.assertEqual(messages, ["[!] Unsupported log line skipped: " + line])

    def test_a_value_that_is_not_text_makes_the_line_unsupported(self):
        # JSON knows null, numbers, true and false, lists and objects besides
        # text. The reader used to turn such a value into text: null became a
        # user called "None", from an address called "None". Now every value
        # the tool reads must be text when it is there, or the line is not read.
        # ("host" is checked even next to a "Computer".)
        for key in ("IpAddress", "TargetUserName", "TimeCreated", "Computer", "host"):
            for value in (None, 12345, 1.5, True, False, ["203.0.113.5"], [], {"value": "203.0.113.5"}):
                with self.subTest(key=key, value=value):
                    record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                              "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                    record[key] = value
                    line = json.dumps(record)
                    events, messages = self.parse_and_listen(line)
                    self.assertEqual(events, [])
                    self.assertEqual(messages, ["[!] Unsupported log line skipped: " + line])

    def test_host_that_is_not_text_makes_the_line_unsupported_when_computer_is_missing(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "host": None}
        self.assertEqual(self.parse_record(record), [])

    def test_a_value_the_tool_does_not_read_may_be_anything(self):
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01",
                  "LogonType": 3, "SubjectUserName": None, "Keywords": ["Audit Failure"], "Extra": {"a": [1, 2]}}
        assert_event_has(self, self.parse_record(record)[0], {"status": "FAIL", "username": "admin"})

    def test_json_that_is_not_an_object_is_unsupported(self):
        # Valid JSON, but not one event: a list (even one that holds an event),
        # a text, a number, a bare word.
        event = helpers.win_fail(0, "203.0.113.5", "admin")
        self.assertEqual(len(helpers.parse([event])), 1)
        for line in ("[" + event + "]", json.dumps(event), "4625", "4625.0", "true", "false", "null", "[]", '""'):
            with self.subTest(line=line):
                events, messages = self.parse_and_listen(line)
                self.assertEqual(events, [])
                self.assertEqual(messages, ["[!] Unsupported log line skipped: " + line])

    def test_brackets_nested_very_deep_do_not_crash_the_reader(self):
        # Python gives up on JSON that is nested too deep with a RecursionError.
        # How deep is too deep differs: about a thousand levels on Python 3.10,
        # more than a hundred thousand on Python 3.14. Whether Python gives up
        # or reads the line, the reader must carry on and find no logon in it.
        for depth in (2000, 100000, 2000000):
            deep_list = "[" * depth + "]" * depth
            lines = {
                "lists in lists": deep_list,
                "objects in objects": '{"a":' * depth + "1" + "}" * depth,
                "in the place of the EventID": self.event_line(deep_list),
                "in the place of the address": (
                    '{"EventID": 4625, "IpAddress": ' + deep_list + ', "TargetUserName": "admin", '
                    '"TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}'
                ),
            }
            for description, line in lines.items():
                with self.subTest(depth=depth, nesting=description):
                    events, messages = self.parse_and_listen(line)
                    self.assertEqual(events, [])
                    self.assertEqual(len(messages), 1)
                    # The line after it is still read.
                    after = helpers.parse([helpers.win_fail(0, "203.0.113.5", "admin")])
                    self.assertEqual(len(after), 1)

    def test_local_logons_give_no_event_and_no_message(self):
        # The .evtx reader always left these out; the JSON reader kept them, and
        # a busy server's own services then looked like one very active source.
        for address in LOCAL_LOGON_ADDRESSES:
            for event_id in (4625, 4624):
                with self.subTest(address=address, event_id=event_id):
                    record = {"EventID": event_id, "IpAddress": address, "TargetUserName": "admin",
                              "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                    events, messages = self.parse_and_listen(json.dumps(record))
                    self.assertEqual(events, [])
                    # Left out on purpose, so not reported as a line the tool could not read.
                    self.assertEqual(messages, [])

    def test_a_local_logon_without_a_user_name_gives_no_message_either(self):
        record = {"EventID": 4624, "IpAddress": "-", "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
        events, messages = self.parse_and_listen(json.dumps(record))
        self.assertEqual((events, messages), ([], []))

    def test_an_event_that_is_no_logon_is_reported_even_with_a_local_address(self):
        # 4634 is a logoff. The tool does not read it, wherever it came from.
        record = {"EventID": 4634, "IpAddress": "-", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
        line = json.dumps(record)
        events, messages = self.parse_and_listen(line)
        self.assertEqual(events, [])
        self.assertEqual(messages, ["[!] Unsupported log line skipped: " + line])

    def test_addresses_next_to_the_loopback_range_are_events(self):
        for as_logged, ip in NOT_LOCAL_ADDRESSES:
            with self.subTest(as_logged=as_logged):
                record = {"EventID": 4625, "IpAddress": as_logged, "TargetUserName": "admin",
                          "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01"}
                assert_event_has(self, self.parse_record(record)[0], {"ip": ip, "ip_context": "external"})

    def test_names_are_stored_in_small_letters(self):
        # Windows itself does not tell Administrator from administrator, nor DC01 from dc01.
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "Administrator",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "DC01"}
        assert_event_has(self, self.parse_record(record)[0], {"username": "administrator", "host": "dc01"})

        del record["Computer"]
        record["host"] = "FS01"
        assert_event_has(self, self.parse_record(record)[0], {"username": "administrator", "host": "fs01"})

    def test_names_with_letters_outside_ascii_are_stored_in_small_letters_too(self):
        # ZOE with two dots on the E, and BURO with two dots on the U.
        record = {"EventID": 4624, "IpAddress": "203.0.113.5", "TargetUserName": "ZO\u00cb",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "B\u00dcRO01"}
        assert_event_has(self, self.parse_record(record)[0], {"username": "zo\u00eb", "host": "b\u00fcro01"})

    def test_a_source_that_is_a_name_keeps_its_letter_case(self):
        # Only user and computer names are changed. What stands in the place
        # of the source address is kept as written when it is not an address.
        record = {"EventID": 4625, "IpAddress": "WORKSTATION7", "TargetUserName": "Admin",
                  "TimeCreated": "2026-07-10T22:11:03", "Computer": "DC01"}
        assert_event_has(self, self.parse_record(record)[0], {
            "ip": "WORKSTATION7", "username": "admin", "host": "dc01"})

    def test_the_time_is_kept_as_written(self):
        # Small letters are for names only: the T and the Z of a time stay.
        record = {"EventID": 4625, "IpAddress": "203.0.113.5", "TargetUserName": "admin",
                  "TimeCreated": "2026-07-10T22:11:03Z", "Computer": "dc01"}
        assert_event_has(self, self.parse_record(record)[0], {
            "timestamp": "2026-07-10T22:11:03Z", "parsed_time": datetime(2026, 7, 10, 22, 11, 3)})


class WindowsHelperTests(unittest.TestCase):
    """The small functions that the JSON-lines reader and the .evtx reader share."""

    def test_read_event_id_gives_a_whole_number(self):
        for value, expected in (
            (4625, 4625), (4624, 4624), (4634, 4634), (0, 0),
            (4625.0, 4625), (4624.0, 4624),
            ("4625", 4625), (" 4625 ", 4625), ("\t4624\n", 4624), ("0", 0),
        ):
            with self.subTest(value=value):
                event_id = parsing.read_event_id(value)
                self.assertEqual(event_id, expected)
                self.assertIs(type(event_id), int)

    def test_read_event_id_gives_none_for_anything_else(self):
        # True and False are numbers to Python (1 and 0); neither is an event ID.
        for value in (
            True, False, None, 4625.5, float("nan"), float("inf"), float("-inf"),
            "4625.0", "", "   ", "-4625", "4625 4624", "four", "9" * 5000,
            [4625], (4625,), {"id": 4625},
        ) + EVENT_ID_TEXTS_THAT_INT_WOULD_READ:
            # repr() cut short, so the 5000 digits do not fill the screen when a case fails.
            with self.subTest(value=repr(value)[:30]):
                self.assertIsNone(parsing.read_event_id(value))

    def test_windows_logon_status(self):
        for value, status in (
            (4625, "FAIL"), (4625.0, "FAIL"), ("4625", "FAIL"), (" 4625 ", "FAIL"),
            (4624, "SUCCESS"), (4624.0, "SUCCESS"), ("4624", "SUCCESS"),
        ):
            with self.subTest(value=value):
                self.assertEqual(parsing.windows_logon_status(value), status)
        for value in (4634, 4648, 0, 1, True, False, None, "logon", "", 4625.5, [4625]):
            with self.subTest(value=value):
                self.assertIsNone(parsing.windows_logon_status(value))

    def test_is_local_logon(self):
        # The function is handed the address after spaces were removed.
        for address in LOCAL_LOGON_ADDRESSES:
            with self.subTest(address=address):
                self.assertIs(parsing.is_local_logon(address.strip()), True)
        for address in ("203.0.113.5", "10.0.0.5", "192.168.1.25", "2001:db8::5", "WORKSTATION7", "", "--"):
            with self.subTest(address=address):
                self.assertIs(parsing.is_local_logon(address), False)
        for address, _ in NOT_LOCAL_ADDRESSES:
            with self.subTest(address=address):
                self.assertIs(parsing.is_local_logon(address), False)

    def test_normalize_windows_name(self):
        for name, expected in (
            ("Administrator", "administrator"),
            ("ADMINISTRATOR", "administrator"),
            ("administrator", "administrator"),
            ("  DC01\n", "dc01"),
            ("CORP\\Svc_Backup$", "corp\\svc_backup$"),
            ("ZO\u00cb", "zo\u00eb"),
            ("", ""),
            ("   ", ""),
        ):
            with self.subTest(name=name):
                self.assertEqual(parsing.normalize_windows_name(name), expected)

    def test_read_status_code(self):
        for value, code in (
            # As Windows writes it, as its messages write it, as its documentation sometimes writes it.
            ("0xc000006a", 0xC000006A), ("0xC000006A", 0xC000006A), ("0XC000006A", 0xC000006A),
            ("0Xc000006a", 0xC000006A),
            # Zero, short and as the python-evtx library writes it.
            ("0x0", 0), ("0x00000000", 0),
            (" 0xC0000064 ", 0xC0000064), ("0x1", 1), ("0xFFFFFFFF", 0xFFFFFFFF),
        ):
            with self.subTest(value=value):
                self.assertEqual(parsing.read_status_code(value), code)

        for value in (
            None, "", "   ", "0x", "0xZZ", "garbage", "wrong password", "-0xC000006A", "0x-1",
            # Without "0x" in front it is not the form any Windows tool writes.
            "C000006A", "3221225578", "0",
            # Nine digits, and what Python's int() would read as well.
            "0x1C000006A", "+0xC000006A", "0xC000_006A", "0x\uff11\uff12", "0xC000006A\x1b[31m",
            # JSON values that are not text.
            3221225578, -1073741718, 0, 1.5, True, ["0xC000006A"], {"code": "0xC000006A"},
        ):
            with self.subTest(value=value):
                self.assertIsNone(parsing.read_status_code(value))

    def test_windows_failure_code_is_substatus_unless_that_says_nothing(self):
        for status, sub_status, code in (
            ("0xC000006D", "0xC000006A", 0xC000006A),
            ("0xC000006D", "0xC0000064", 0xC0000064),
            # The locked-out example in Microsoft's documentation: the reason is in Status.
            ("0xc0000234", "0x0", 0xC0000234),
            ("0xc0000234", "0x00000000", 0xC0000234),
            # One of the two is missing or cannot be read.
            ("0xC0000072", None, 0xC0000072),
            (None, "0xC000006A", 0xC000006A),
            ("0xC000006A", "garbage", 0xC000006A),
            ("garbage", "0xC000006A", 0xC000006A),
            ("0xC000006D", 3221225578, 0xC000006D),
            # Neither says anything.
            (None, None, None), ("0x0", "0x0", None), ("", "", None), ("garbage", "0xZZ", None), ("0x0", None, None),
        ):
            with self.subTest(status=status, sub_status=sub_status):
                self.assertEqual(parsing.windows_failure_code(status, sub_status), code)

    def test_windows_failure_reason(self):
        for code, reason in (
            (0xC000006A, "wrong_password"),
            (0xC0000064, "no_such_user"),
            (0xC0000234, "account_locked"),
            (0xC0000072, "account_disabled"),
            # Every other code comes back as text, in one spelling.
            (0xC000006D, "0xC000006D"),
            (0xC000006F, "0xC000006F"),
            (0xC0000193, "0xC0000193"),
            (0x12, "0x00000012"),
            (None, None),
        ):
            with self.subTest(code=code):
                self.assertEqual(parsing.windows_failure_reason(code), reason)

    def test_make_windows_event_gives_an_event_a_marker_or_none(self):
        event = parsing.make_windows_event(
            "FAIL", " ::ffff:203.0.113.5 ", " Administrator ", " 2026-07-10T22:11:03 ", " DC01 ", "windows")
        assert_event_has(self, event, {
            "timestamp": "2026-07-10T22:11:03",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3),
            "status": "FAIL",
            "ip": "203.0.113.5",
            "username": "administrator",
            "service": "winlogon",
            "host": "dc01",
            "log_type": "windows",
            "ip_context": "external",
        })

        # A logon made on the machine itself: the marker, whatever else the record says.
        for address in ("-", "::1", "127.0.0.1"):
            for username in ("admin", ""):
                with self.subTest(address=address, username=username):
                    result = parsing.make_windows_event("SUCCESS", address, username, "", "dc01", "windows")
                    self.assertEqual(result, parsing.LOCAL_LOGON)

        # No address, or no user name: nothing.
        self.assertIsNone(parsing.make_windows_event("FAIL", "", "admin", "", "dc01", "windows"))
        self.assertIsNone(parsing.make_windows_event("FAIL", "   ", "admin", "", "dc01", "windows"))
        self.assertIsNone(parsing.make_windows_event("FAIL", "203.0.113.5", "", "", "dc01", "windows"))
        self.assertIsNone(parsing.make_windows_event("FAIL", "203.0.113.5", "  ", "", "dc01", "windows"))


class ControlCharacterTests(unittest.TestCase):
    """
    A control character is not a letter but an order to a terminal: ring the
    bell, move the cursor, change the colour. The names in a log are chosen
    by whoever tried to log in, so a name could carry one and change what
    the reader of a report sees. Every reader replaces them by "?" in user
    names, host names and source addresses, before the event is made.
    """

    def test_replace_control_characters(self):
        for code_point in list(range(32)) + [127]:
            with self.subTest(code_point=code_point):
                self.assertEqual(parsing.replace_control_characters("a" + chr(code_point) + "b"), "a?b")
        # The neighbours of the replaced code points (also of the ones in the
        # three tests below), a letter outside ASCII, and text without any.
        for text in ("a b", "a~b", "a\u00a0b", "a\u2027b", "caf\u00e9", "admin", "", "?"):
            with self.subTest(text=text):
                self.assertEqual(parsing.replace_control_characters(text), text)
        self.assertEqual(parsing.replace_control_characters("\x1b[31mred\x1b[0m\x07"), "?[31mred?[0m?")

    def test_the_second_block_of_control_characters_is_replaced(self):
        # U+0080 to U+009F. Many terminals obey them like the first block:
        # U+009B alone starts a colour or a cursor movement, as the escape
        # character and "[" do together, and U+0085 is "next line".
        for code_point in range(0x80, 0xA0):
            with self.subTest(code_point=hex(code_point)):
                self.assertEqual(parsing.replace_control_characters("a" + chr(code_point) + "b"), "a?b")
        self.assertEqual(parsing.replace_control_characters("\u009b31mred\u009b0m"), "?31mred?0m")

    def test_the_line_separator_is_replaced(self):
        # U+2028 is no control character by name, but it ends a line where a
        # text is shown: a name with it would break a line of a report in two.
        self.assertEqual(parsing.replace_control_characters("one\u2028two"), "one?two")

    def test_the_paragraph_separator_is_replaced(self):
        # U+2029, the line separator's neighbour, does the same.
        self.assertEqual(parsing.replace_control_characters("one\u2029two"), "one?two")

    def test_an_ssh_line_is_cleaned_of_the_second_block_and_the_separators(self):
        line = (
            "Jul 10 09:00:40 bas\u2029tion sshd[2013]: "
            "Failed password for adm\u009b31min\u2028x\u0085y from 203.0.113.50\u009b port 40004 ssh2"
        )
        assert_event_has(self, helpers.parse([line])[0], {
            "host": "bas?tion",
            "username": "adm?31min?x?y",
            "ip": "203.0.113.50?",
            "ip_context": "unknown",
        })

    def test_a_windows_line_is_cleaned_of_the_second_block_and_the_separators(self):
        line = json.dumps({
            "EventID": 4625,
            "TimeCreated": "2026-07-10T09:00:40",
            "Computer": "DC\u008501",
            "IpAddress": "203.0.113.50\u009b1",
            "TargetUserName": "Ad\u2028m\u2029in",
        })
        assert_event_has(self, helpers.parse([line])[0], {
            "host": "dc?01",
            "username": "ad?m?in",
            "ip": "203.0.113.50?1",
            "ip_context": "unknown",
        })

    def test_an_ssh_line_gives_a_clean_user_host_and_address(self):
        for result, status in (("Failed", "FAIL"), ("Accepted", "SUCCESS")):
            with self.subTest(result=result):
                line = (
                    "Jul 10 09:00:40 bas\x1b[31mtion sshd[2013]: "
                    f"{result} password for ad\x07min\x7f from 203.0.113.50\x1b port 40004 ssh2"
                )
                assert_event_has(self, helpers.parse([line])[0], {
                    "status": status,
                    "host": "bas?[31mtion",
                    "username": "ad?min?",
                    # With a sign behind it this is no address any more, and it is labelled so.
                    "ip": "203.0.113.50?",
                    "ip_context": "unknown",
                })

    def test_a_windows_line_gives_a_clean_user_host_and_address(self):
        # JSON writes a control character as an escape (\u001b), and reading
        # the line turns the escape back into the character.
        line = json.dumps({
            "EventID": 4625,
            "TimeCreated": "2026-07-10T09:00:40",
            "Computer": "DC\x0701",
            "IpAddress": "203.0.113.50\x7f",
            "TargetUserName": "Ad\x1b[2Jmin",
        })
        self.assertIn("\\u001b", line)
        assert_event_has(self, helpers.parse([line])[0], {
            "host": "dc?01",
            "username": "ad?[2jmin",
            "ip": "203.0.113.50?",
            "ip_context": "unknown",
        })

    def test_spaces_around_a_windows_value_are_removed_before_anything_is_replaced(self):
        # A tab is a control character, and at the end of a value it is also
        # a space to be removed. "admin" stays the account it was.
        line = json.dumps({
            "EventID": 4625,
            "TimeCreated": "2026-07-10T09:00:40",
            "Computer": "\tdc01 ",
            "IpAddress": " 203.0.113.50\t",
            "TargetUserName": "\tadmin\t",
        })
        assert_event_has(self, helpers.parse([line])[0], {
            "host": "dc01", "username": "admin", "ip": "203.0.113.50", "ip_context": "external"})

    def test_an_address_with_a_zone_name_is_cleaned_too(self):
        # "%" and a zone name may follow an IPv6 address, and Python's
        # ipaddress accepts any character in that name.
        event = helpers.parse([helpers.ssh_fail(0, "fe80::1%\x1b[31m", "admin")])[0]
        assert_event_has(self, event, {"ip": "fe80::1%?[31m", "ip_context": "internal"})

    def test_no_text_of_any_event_carries_a_control_character(self):
        # A control character in every place a reader takes text from: the
        # time (a tab between its parts, and anything at all in a Windows
        # time), the host, the method, the user, the address, the status codes.
        lines = [
            "Jul\t10 09:00:40 bas\x1btion sshd[2013]: Failed pass\x07word for ad\x1bmin "
            "from 203.0.113.50\x7f port 40004 ssh2",
            "Jul 10 09:00:41 bas\x1btion sshd[2013]: Invalid user ad\x1bmin from 203.0.113.51\x7f port 40004",
            "Jul 10 09:00:42 bas\x1btion sshd[2013]: message repeated 2 times: [ Accepted pass\x07word "
            "for ad\x1bmin from 203.0.113.52\x7f port 40004 ssh2]",
            json.dumps({
                "EventID": 4625, "TimeCreated": "2026-07-10\x1b[2J", "Computer": "DC\x0701",
                "IpAddress": "203.0.113.53\x7f", "TargetUserName": "Ad\x1bmin",
                "Status": "0xC000006D\x1b", "SubStatus": "0xC000006A\x07",
            }),
        ]
        events = helpers.parse_quietly(lines)
        self.assertEqual(len(events), 5)
        for event in events:
            for key, value in event.items():
                if isinstance(value, str):
                    with self.subTest(line_no=event["line_no"], key=key):
                        self.assertEqual(parsing.replace_control_characters(value), value)

        # The time with a tab in it was still read, and is shown with a "?".
        self.assertEqual(
            (events[0]["timestamp"], events[0]["parsed_time"]),
            ("Jul?10 09:00:40", datetime(2026, 7, 10, 9, 0, 40)),
        )
        self.assertEqual(events[0]["auth_method"], "pass?word")
        self.assertEqual((events[4]["timestamp"], events[4]["parsed_time"]), ("2026-07-10?[2J", None))

    def test_ordinary_names_are_left_as_they_are(self):
        event = helpers.parse([helpers.ssh_fail(0, "203.0.113.5", "caf\u00e9?", "h\u00f4te")])[0]
        assert_event_has(self, event, {"username": "caf\u00e9?", "host": "h\u00f4te", "ip": "203.0.113.5"})


class UnsupportedLineTests(unittest.TestCase):
    def test_lines_that_are_not_login_events_give_no_event(self):
        for line in (
            "this is plain text",
            "timestamp,host,user,source_ip,result",
            "Jul 10 09:00:01 bastion sshd[2001]: Server listening on 0.0.0.0 port 22.",
            "Jul 10 09:00:10 bastion sshd[2003]: Connection closed by 203.0.113.50 port 40002 [preauth]",
            "Jul 10 09:00:20 bastion CRON[2010]: pam_unix(cron:session): session opened for user root by (uid=0)",
            "Jul 10 09:00:30 bastion login[2011]: Failed password for root from 203.0.113.50 port 40001 ssh2",
            "Jul 10 09:00:31 bastion sshd: Failed password for root from 203.0.113.50 port 40001 ssh2",
            "2026 Jul 10 09:00:32 bastion sshd[2012]: Failed password for root from 203.0.113.50 port 40001 ssh2",
            '["this", "is", "JSON", "but", "not", "an", "event"]',
            '"4625"',
            "4625",
            "null",
            "{}",
            '{"EventID": 4625, "IpAddress": "203.0.113.5"',
        ):
            with self.subTest(line=line):
                self.assertEqual(helpers.parse_quietly([line]), [])

    def test_supported_lines_around_unsupported_ones_are_all_read_in_order(self):
        lines = [
            "noise before",
            helpers.ssh_fail(0, "203.0.113.5", "alice"),
            "noise between",
            helpers.win_ok(10, "10.0.0.5", "bob", "dc01"),
            helpers.ssh_ok(20, "203.0.113.5", "carol"),
            "noise after",
        ]
        events = helpers.parse_quietly(lines)
        self.assertEqual(
            [(event["log_type"], event["status"], event["username"]) for event in events],
            [("ssh", "FAIL", "alice"), ("windows", "SUCCESS", "bob"), ("ssh", "SUCCESS", "carol")],
        )

    def test_no_lines_give_no_events(self):
        self.assertEqual(helpers.parse_quietly([]), [])


class LineNumberTests(unittest.TestCase):
    """Every event carries the number of the line it was read from, as "line_no"."""

    LINES = [
        "noise before",
        helpers.ssh_fail(0, "203.0.113.5", "alice"),
        helpers.win_ok(10, "10.0.0.5", "bob", "dc01"),
        "noise between",
        helpers.ssh_ok(20, "203.0.113.5", "carol"),
        helpers.win_fail(30, "10.0.0.5", "dave", "dc01"),
    ]

    def test_plain_texts_are_numbered_from_1_and_skipped_lines_are_counted(self):
        events = parsing.parse_logs(self.LINES)
        self.assertEqual(
            [(event["line_no"], event["username"]) for event in events],
            [(2, "alice"), (3, "bob"), (5, "carol"), (6, "dave")],
        )

    def test_pairs_keep_the_number_they_came_with(self):
        pairs = [(10 * position, line) for position, line in enumerate(self.LINES, start=1)]
        events = parsing.parse_logs(pairs)
        self.assertEqual(
            [(event["line_no"], event["username"]) for event in events],
            [(20, "alice"), (30, "bob"), (50, "carol"), (60, "dave")],
        )

    def test_a_skipped_pair_is_reported_with_its_text_only(self):
        messages = []
        parsing.parse_logs([(7, "noise")], on_skip=messages.append)
        self.assertEqual(messages, ["[!] Unsupported log line skipped: noise"])

    def test_events_of_a_file_point_at_the_lines_of_the_file(self):
        # Blank lines are counted: the Windows sample starts with two of them.
        path = helpers.PROJECT_DIR / "sample_logs" / "windows_auth.jsonl"
        events = parsing.parse_logs(parsing.load_lines(path, numbered=True))
        self.assertEqual([event["line_no"] for event in events], list(range(3, 39)))

    def test_number_lines_numbers_texts_and_leaves_pairs_alone(self):
        self.assertEqual(parsing.number_lines(["a", "b"]), [(1, "a"), (2, "b")])
        self.assertEqual(parsing.number_lines([(4, "a"), (9, "b")]), [(4, "a"), (9, "b")])
        self.assertEqual(parsing.number_lines([]), [])


class SkippedLogLineTests(unittest.TestCase):
    """What parse_logs says about lines it cannot read: nothing, unless on_skip is given."""

    maxDiff = None

    # Three supported lines and three that are reported: one of those is
    # there twice, and one is a Windows event with an ID the tool does not
    # read. The last line is an sshd line that is recognised and left out on
    # purpose (see SshIgnoredLineTests): no event, and no message either.
    LOGOFF_EVENT = helpers.win_event(4634, 15, "10.0.0.5", "bob", "dc01")
    LINES = [
        "noise",
        helpers.ssh_fail(0, "203.0.113.5", "alice"),
        LOGOFF_EVENT,
        helpers.win_ok(10, "10.0.0.5", "bob", "dc01"),
        "noise",
        helpers.ssh_ok(20, "203.0.113.5", "carol"),
        "Jul 10 09:00:10 bastion sshd[2003]: Connection closed by 203.0.113.50 port 40002 [preauth]",
    ]
    USERS_READ = ["alice", "bob", "carol"]
    MESSAGES = [
        "[!] Unsupported log line skipped: noise",
        "[!] Unsupported log line skipped: " + LOGOFF_EVENT,
        "[!] Unsupported log line skipped: noise",
    ]

    def test_without_on_skip_nothing_is_printed(self):
        events, printed, errors = call_and_capture(parsing.parse_logs, self.LINES)
        self.assertEqual([event["username"] for event in events], self.USERS_READ)
        self.assertEqual((printed, errors), ("", ""))

    def test_on_skip_none_is_the_same_as_leaving_it_out(self):
        events, printed, errors = call_and_capture(parsing.parse_logs, self.LINES, on_skip=None)
        self.assertEqual([event["username"] for event in events], self.USERS_READ)
        self.assertEqual((printed, errors), ("", ""))

    def test_on_skip_is_called_once_for_every_skipped_line_in_file_order(self):
        # Once per line, not once per different line: "noise" is there twice.
        messages = []
        events, printed, errors = call_and_capture(parsing.parse_logs, self.LINES, on_skip=messages.append)
        self.assertEqual(messages, self.MESSAGES)
        # The engine itself still printed nothing: the messages went to on_skip only.
        self.assertEqual((printed, errors), ("", ""))
        self.assertEqual([event["username"] for event in events], self.USERS_READ)

    def test_on_skip_can_be_passed_as_the_second_argument(self):
        by_position = []
        parsing.parse_logs(self.LINES, by_position.append)
        self.assertEqual(by_position, self.MESSAGES)

    def test_the_events_are_the_same_with_and_without_on_skip(self):
        messages = []
        self.assertEqual(
            parsing.parse_logs(self.LINES, on_skip=messages.append),
            parsing.parse_logs(self.LINES),
        )

    def test_on_skip_is_not_called_when_every_line_is_read(self):
        for sample in ("auth.log", "windows_auth.jsonl"):
            with self.subTest(sample=sample):
                lines = parsing.load_lines(helpers.PROJECT_DIR / "sample_logs" / sample)
                messages = []
                events = parsing.parse_logs(lines, on_skip=messages.append)
                self.assertEqual(len(events), len(lines))
                self.assertEqual(messages, [])

    def test_an_on_skip_that_counts_as_false_is_still_called(self):
        counter = SkipCounter()
        self.assertFalse(counter)
        parsing.parse_logs(self.LINES, on_skip=counter)
        self.assertEqual(counter.count, 3)


# === Raw .evtx records, through a stand-in for the python-evtx library ===
EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"


def record_xml(
    event_id="4625",
    ip="203.0.113.5",
    user="admin",
    system_time="2026-07-10T22:11:03",
    computer="dc01",
    record_id=None,
    status=None,
    sub_status=None,
) -> str:
    """
    Build the XML text of one Security record, in the layout python-evtx returns.

    Pass None for a part to leave that element out of the record. The number
    Windows gives a record (EventRecordID) is left out unless record_id is
    given, and so are the two codes that say why a logon failed (Status and
    SubStatus) unless status or sub_status is given.
    """
    parts = [f'<Event xmlns="{EVENT_NAMESPACE}">', "<System>"]
    if event_id is not None:
        parts.append(f"<EventID>{event_id}</EventID>")
    if record_id is not None:
        parts.append(f"<EventRecordID>{record_id}</EventRecordID>")
    if system_time is not None:
        parts.append(f'<TimeCreated SystemTime="{system_time}"/>')
    if computer is not None:
        parts.append(f"<Computer>{computer}</Computer>")
    parts.append("</System>")
    parts.append("<EventData>")
    parts.append('<Data Name="SubjectUserName">-</Data>')
    if user is not None:
        parts.append(f'<Data Name="TargetUserName">{user}</Data>')
    if status is not None:
        parts.append(f'<Data Name="Status">{status}</Data>')
    if sub_status is not None:
        parts.append(f'<Data Name="SubStatus">{sub_status}</Data>')
    if ip is not None:
        parts.append(f'<Data Name="IpAddress">{ip}</Data>')
    parts.append("<Data>a value without a name</Data>")
    parts.append("</EventData>")
    parts.append("</Event>")
    return "".join(parts)


class FakeRecord:
    """Stands in for one python-evtx record: all the tool uses is its xml() text."""

    def __init__(self, xml_text):
        """Remember the XML text this record will hand out, or the exception it will raise instead."""
        self.xml_text = xml_text

    def xml(self) -> str:
        """Return the record as XML text, as a python-evtx record does. A damaged record fails here."""
        if isinstance(self.xml_text, Exception):
            raise self.xml_text
        return self.xml_text


class FakeEvtx:
    """
    Stands in for python-evtx's Evtx class, which is not installed here.

    The tool uses it as `with Evtx(path) as log: for record in log.records(): record.xml()`,
    so that is all this class offers. Each test sets the class attributes first.
    """

    xml_records = []     # the XML text of each record the "file" holds; an exception stands for a damaged record
    open_error = None    # an exception to raise when the "file" is opened
    opened_paths = []    # every path the tool asked for

    def __init__(self, path):
        """Note which path was asked for; nothing is read from disk."""
        FakeEvtx.opened_paths.append(path)

    def __enter__(self):
        """Open the pretend file, or fail the way the test asked for."""
        if FakeEvtx.open_error is not None:
            raise FakeEvtx.open_error
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        """Close the pretend file. Returning False lets any error carry on to the tool."""
        return False

    def records(self):
        """Return the records of the pretend file."""
        return [FakeRecord(xml_text) for xml_text in FakeEvtx.xml_records]


class EvtxTests(unittest.TestCase):
    def setUp(self):
        """Put the stand-in where the engine looks for python-evtx, for the length of one test."""
        FakeEvtx.xml_records = []
        FakeEvtx.open_error = None
        FakeEvtx.opened_paths = []
        self.real_evtx = parsing.Evtx
        parsing.Evtx = FakeEvtx
        self.addCleanup(self.put_real_evtx_back)

    def put_real_evtx_back(self):
        """Undo setUp, so no other test file sees the stand-in."""
        parsing.Evtx = self.real_evtx

    def parse_records(self, xml_records: list) -> list:
        """Run parse_evtx on a pretend file that holds these records."""
        FakeEvtx.xml_records = xml_records
        return parsing.parse_evtx(Path("pretend.evtx"))

    def error_message(self, path: str) -> str:
        """Run parse_evtx where it is expected to give up; return the message of the AnalyzerError it raises."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(parsing.AnalyzerError) as caught:
                parsing.parse_evtx(Path(path))
        # The message travels in the error. Printing it is left to the command line.
        self.assertEqual(printed.getvalue(), "")
        return str(caught.exception)

    def test_failed_logon_record(self):
        events = self.parse_records([record_xml(event_id="4625")])
        self.assertEqual(len(events), 1)
        assert_event_has(self, events[0], {
            "timestamp": "2026-07-10T22:11:03",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3),
            "status": "FAIL",
            "ip": "203.0.113.5",
            "username": "admin",
            "service": "winlogon",
            "host": "dc01",
            "log_type": "windows_evtx",
            "ip_context": "external",
        })

    def test_successful_logon_record(self):
        events = self.parse_records([record_xml(event_id="4624", ip="10.0.0.5", user="analyst", computer="fs01")])
        self.assertEqual(len(events), 1)
        assert_event_has(self, events[0], {
            "status": "SUCCESS",
            "ip": "10.0.0.5",
            "username": "analyst",
            "host": "fs01",
            "log_type": "windows_evtx",
            "ip_context": "internal",
        })

    def test_the_path_is_handed_to_the_library_as_text(self):
        self.parse_records([])
        self.assertEqual(FakeEvtx.opened_paths, ["pretend.evtx"])

    def test_file_without_records_gives_no_events(self):
        self.assertEqual(self.parse_records([]), [])

    def test_records_keep_their_order(self):
        events = self.parse_records([
            record_xml(user="alice"), record_xml(event_id="4624", user="bob"), record_xml(user="carol"),
        ])
        self.assertEqual(
            [(event["status"], event["username"]) for event in events],
            [("FAIL", "alice"), ("SUCCESS", "bob"), ("FAIL", "carol")],
        )

    def test_other_event_ids_are_dropped(self):
        events = self.parse_records([
            record_xml(event_id="4634"), record_xml(event_id="4648"), record_xml(event_id="4625", user="kept"),
        ])
        self.assertEqual([event["username"] for event in events], ["kept"])

    def test_line_no_is_the_number_windows_gave_the_record(self):
        events = self.parse_records([
            record_xml(user="alice", record_id="81234"),
            record_xml(user="bob", record_id=" 81240 "),
        ])
        self.assertEqual(
            [(event["line_no"], event["username"]) for event in events],
            [(81234, "alice"), (81240, "bob")],
        )

    def test_line_no_is_the_position_in_the_file_when_the_record_has_no_usable_number(self):
        # Positions count every record of the file from 1, also the ones that
        # give no event: the logoff (4634) is record 2 here.
        events = self.parse_records([
            record_xml(user="alice"),
            record_xml(event_id="4634"),
            record_xml(user="bob", record_id="not a number"),
            record_xml(user="carol", record_id=""),
            record_xml(user="dave", record_id="9" * 5000),
        ])
        self.assertEqual(
            [(event["line_no"], event["username"]) for event in events],
            [(1, "alice"), (3, "bob"), (4, "carol"), (5, "dave")],
        )

    def test_read_record_number(self):
        self.assertEqual(parsing.read_record_number("81234", 7), 81234)
        self.assertEqual(parsing.read_record_number("  81234\n", 7), 81234)
        for unusable in (None, "", "abc", "-5", "12.0", FULL_WIDTH_4625):
            with self.subTest(unusable=unusable):
                self.assertEqual(parsing.read_record_number(unusable, 7), 7)

    def test_records_the_tool_cannot_use_are_dropped(self):
        unusable = {
            "broken XML": "<Event><System>",
            "no EventID": record_xml(event_id=None),
            "EventID that is not a number": record_xml(event_id="logon"),
            "EventID with a decimal point": record_xml(event_id="4625.0"),
            "EventID in full-width digits": record_xml(event_id=FULL_WIDTH_4625),
            "EventID with a plus sign": record_xml(event_id="+4625"),
            "EventID with an underscore": record_xml(event_id="4_625"),
            "EventID of 5000 digits": record_xml(event_id="9" * 5000),
            "no IpAddress": record_xml(ip=None),
            "empty IpAddress": record_xml(ip=""),
            "no TargetUserName": record_xml(user=None),
            "empty TargetUserName": record_xml(user=""),
        }
        for reason, xml_text in unusable.items():
            with self.subTest(reason=reason):
                events = self.parse_records([xml_text, record_xml(user="kept")])
                self.assertEqual([event["username"] for event in events], ["kept"])

    def test_records_the_tool_cannot_use_are_never_reported_to_on_skip(self):
        # on_skip is about lines of a text log. A .evtx file has records, and
        # the ones the tool cannot use were always dropped without a message.
        FakeEvtx.xml_records = ["<Event><System>", record_xml(event_id="4634"), record_xml(ip=None)]
        messages = []
        analysis, printed, errors = call_and_capture(
            detection.analyze, Path("pretend.evtx"), on_skip=messages.append)
        self.assertEqual(FakeEvtx.opened_paths, ["pretend.evtx"])
        self.assertEqual(analysis["ip_results"], {})
        self.assertEqual(messages, [])
        self.assertEqual((printed, errors), ("", ""))

    def test_local_logons_are_dropped(self):
        for address in ("-", "::1", "127.0.0.1"):
            with self.subTest(address=address):
                events = self.parse_records([record_xml(ip=address), record_xml(user="kept")])
                self.assertEqual([event["username"] for event in events], ["kept"])

    def test_local_logons_are_dropped_however_the_address_is_written(self):
        # The same list as for JSON lines (WindowsLineTests): the hyphen, and
        # every loopback address in every spelling. This reader used to know
        # three spellings only: "-", "::1" and "127.0.0.1".
        for address in LOCAL_LOGON_ADDRESSES:
            for event_id in ("4625", "4624"):
                with self.subTest(address=address, event_id=event_id):
                    events = self.parse_records(
                        [record_xml(event_id=event_id, ip=address), record_xml(user="kept")])
                    self.assertEqual([event["username"] for event in events], ["kept"])

    def test_addresses_next_to_the_loopback_range_are_events(self):
        for as_recorded, ip in NOT_LOCAL_ADDRESSES:
            with self.subTest(as_recorded=as_recorded):
                events = self.parse_records([record_xml(ip=as_recorded)])
                self.assertEqual(len(events), 1)
                assert_event_has(self, events[0], {"ip": ip, "ip_context": "external"})

    def test_spaces_around_address_and_user_are_removed(self):
        events = self.parse_records([record_xml(ip="  203.0.113.5\n", user="\n  admin  ")])
        assert_event_has(self, events[0], {"ip": "203.0.113.5", "username": "admin"})

    def test_spaces_around_event_id_time_and_computer_are_removed(self):
        # As in a JSON line (WindowsLineTests.test_spaces_around_values_are_removed).
        # This reader used to keep the spaces around the time and the computer
        # name, and a time with a space in front of it could not be read.
        events = self.parse_records([record_xml(
            event_id=" 4624 ", system_time=" 2026-07-10T22:11:03 ", computer="  dc01\n")])
        self.assertEqual(len(events), 1)
        assert_event_has(self, events[0], {
            "status": "SUCCESS",
            "timestamp": "2026-07-10T22:11:03",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3),
            "host": "dc01",
        })

    def test_the_address_is_written_in_its_standard_spelling(self):
        # As for SSH lines and JSON lines: the rules are in NormalizeIpTests.
        for as_recorded, ip, label in (
            ("::ffff:10.0.0.5", "10.0.0.5", "internal"),
            ("::FFFF:203.0.113.5", "203.0.113.5", "external"),
            ("2001:DB8:0:0:0:0:0:7", "2001:db8::7", "external"),
            ("  ::ffff:192.168.1.25\n", "192.168.1.25", "internal"),
            ("WORKSTATION7", "WORKSTATION7", "unknown"),
        ):
            for event_id, status in (("4625", "FAIL"), ("4624", "SUCCESS")):
                with self.subTest(as_recorded=as_recorded, status=status):
                    events = self.parse_records([record_xml(event_id=event_id, ip=as_recorded)])
                    self.assertEqual(len(events), 1)
                    assert_event_has(self, events[0], {"status": status, "ip": ip, "ip_context": label})

    def test_default_host_name_when_computer_is_missing(self):
        events = self.parse_records([record_xml(computer=None)])
        assert_event_has(self, events[0], {"host": "windows-host"})

    # Like the test of the same name in WindowsLineTests.
    def test_control_characters_in_names_are_replaced(self):
        # XML allows few control characters. A tab, written &#9;, is one of them.
        events = self.parse_records([record_xml(user="ad&#9;min", computer="dc&#9;01", ip="203.0.113.5&#9;x")])
        assert_event_has(self, events[0], {"username": "ad?min", "host": "dc?01", "ip": "203.0.113.5?x"})

    def test_names_are_stored_in_small_letters(self):
        events = self.parse_records([record_xml(user="Administrator", computer="DC01")])
        assert_event_has(self, events[0], {"username": "administrator", "host": "dc01"})

    def test_a_source_that_is_a_name_keeps_its_letter_case(self):
        events = self.parse_records([record_xml(ip="WORKSTATION7", user="Admin", computer="DC01")])
        assert_event_has(self, events[0], {"ip": "WORKSTATION7", "username": "admin", "host": "dc01"})

    def test_record_without_a_time_is_kept_without_one(self):
        events = self.parse_records([record_xml(system_time=None)])
        assert_event_has(self, events[0], {"timestamp": "", "parsed_time": None})

    def test_record_whose_time_element_has_no_value_is_kept_without_a_time(self):
        with_time = record_xml(system_time="2026-07-10T22:11:03")
        without_value = with_time.replace(' SystemTime="2026-07-10T22:11:03"', "")
        self.assertIn("<TimeCreated/>", without_value)
        events = self.parse_records([without_value])
        assert_event_has(self, events[0], {"timestamp": "", "parsed_time": None})

    def test_record_time_ending_in_z_is_accepted(self):
        events = self.parse_records([record_xml(system_time="2026-07-10T22:11:03.500000Z")])
        assert_event_has(self, events[0], {
            "timestamp": "2026-07-10T22:11:03.500000Z",
            "parsed_time": datetime(2026, 7, 10, 22, 11, 3, 500000),
        })

    def test_record_times_in_the_forms_windows_tools_write_are_read(self):
        # Windows keeps the time of an event in UTC to a ten-millionth of a
        # second. Its own tools print seven digits and a Z; python-evtx prints
        # a space between date and time, six digits and no Z.
        for system_time in ("2026-07-10T22:11:03.1234567Z", "2026-07-10 22:11:03.123456"):
            with self.subTest(system_time=system_time):
                events = self.parse_records([record_xml(system_time=system_time)])
                assert_event_has(self, events[0], {
                    "timestamp": system_time,
                    "parsed_time": datetime(2026, 7, 10, 22, 11, 3, 123456),
                })

    def test_evtx_events_feed_the_same_rules(self):
        times = ["2026-07-10T22:11:00", "2026-07-10T22:11:10", "2026-07-10T22:11:20",
                 "2026-07-10T22:11:30", "2026-07-10T22:16:00"]
        events = self.parse_records([record_xml(system_time=time_text) for time_text in times])
        self.assertEqual(helpers.flat_findings(helpers.detect_events(events)), [
            ("203.0.113.5", "Brute Force", "HIGH",
             "5 failed logins against user 'admin' on host 'dc01' within 5 minutes"),
        ])

    def test_missing_library_raises_an_error_that_says_how_to_install_it(self):
        parsing.Evtx = None
        # One message of two lines: printed, it reads as the two lines it always was.
        self.assertEqual(
            self.error_message("pretend.evtx"),
            "[!] Raw .evtx parsing requires the python-evtx package.\n"
            "[!] Install it with: pip install python-evtx",
        )

    def test_missing_library_does_not_end_the_program(self):
        # SystemExit is not an Exception, so a caller's `except Exception` would
        # not catch it and the whole program would stop. AnalyzerError is one.
        parsing.Evtx = None
        try:
            parsing.parse_evtx(Path("pretend.evtx"))
        except Exception as error:
            self.assertIs(type(error), parsing.AnalyzerError)
        else:
            self.fail("parse_evtx did not raise an error")

    def test_missing_file_raises_an_error_that_names_the_file(self):
        # The same wording as for a text log that does not exist (LoadLinesTests).
        FakeEvtx.open_error = FileNotFoundError("no such file")
        self.assertEqual(self.error_message("logs/missing.evtx"), "[!] File Not Found: logs/missing.evtx")
        self.assertEqual(
            parsing.file_not_found_message(Path("logs") / "missing.evtx"), "[!] File Not Found: logs/missing.evtx")

    def test_any_other_error_while_reading_raises_an_error_with_the_reason(self):
        FakeEvtx.open_error = ValueError("this is not an evtx file")
        self.assertEqual(
            self.error_message("pretend.evtx"),
            "[!] Failed to parse .evtx file: this is not an evtx file",
        )

    def test_a_record_the_library_cannot_read_raises_an_error_with_the_reason(self):
        # The file opens and its first record is fine; the library fails on the second.
        FakeEvtx.xml_records = [record_xml(), KeyError("damaged record"), record_xml()]
        self.assertEqual(self.error_message("pretend.evtx"), "[!] Failed to parse .evtx file: 'damaged record'")

    def test_a_bug_in_the_tools_own_code_is_not_reported_as_a_damaged_file(self):
        # Only what the library does may become "Failed to parse .evtx file".
        # The code that builds the events is the tool's own. An error there
        # is a mistake to repair, so it must stay a crash with a traceback.
        def make_windows_event_with_a_bug(*arguments):
            """Stand in for make_windows_event and fail the way a programming mistake would."""
            raise KeyError("a bug inside the tool")

        self.addCleanup(setattr, parsing, "make_windows_event", parsing.make_windows_event)
        parsing.make_windows_event = make_windows_event_with_a_bug

        FakeEvtx.xml_records = [record_xml()]
        with self.assertRaises(KeyError):
            parsing.parse_evtx(Path("pretend.evtx"))


def logon_time(seconds: int) -> str:
    """Return the moment `seconds` after BASE_TIME as a Windows event writes it: 2026-07-10T08:00:05."""
    return helpers.at(seconds).isoformat()


class WindowsFailureReasonTests(unittest.TestCase):
    """
    A failed logon (event 4625) says why it failed in two status codes,
    Status and SubStatus. The more exact one is normally SubStatus; when
    that is 0 or missing, Status is used. Both Windows readers give the
    event the same "failure_reason", and "user_exists" False when the code
    says that the account does not exist.
    """

    # (Status, SubStatus, failure_reason, user_exists). None leaves the value out of the record.
    CASES = (
        # Wrong password, in capital and in small letters, and with the 0X the documentation sometimes has.
        ("0xC000006D", "0xC000006A", "wrong_password", None),
        ("0xc000006d", "0xc000006a", "wrong_password", None),
        ("0XC000006D", "0XC000006A", "wrong_password", None),
        # No such account.
        ("0xC000006D", "0xC0000064", "no_such_user", False),
        ("0xc000006d", "0xc0000064", "no_such_user", False),
        # A SubStatus of zero falls back to Status (Microsoft's own example of a locked account).
        ("0xc0000234", "0x0", "account_locked", None),
        ("0xC0000234", "0x00000000", "account_locked", None),
        ("0xC0000064", "0x0", "no_such_user", False),
        # One of the two is missing.
        ("0xC0000072", None, "account_disabled", None),
        (None, "0xC0000064", "no_such_user", False),
        # A code without a name comes back as text, in one spelling.
        ("0xC000006D", "0x0", "0xC000006D", None),
        ("0xc000006d", None, "0xC000006D", None),
        ("0xC000006E", "0xc000006f", "0xC000006F", None),
        # A value that is not a hexadecimal number says nothing: the other one is used.
        ("0xC000006A", "not a code", "wrong_password", None),
        ("not a code", "0xC0000064", "no_such_user", False),
        # Nothing usable at all.
        (None, None, None, None),
        ("0x0", "0x0", None, None),
        ("not a code", "0xZZ", None, None),
        ("", "", None, None),
    )

    def setUp(self):
        """Put the stand-in where the engine looks for python-evtx, for the length of one test."""
        FakeEvtx.xml_records = []
        FakeEvtx.open_error = None
        FakeEvtx.opened_paths = []
        self.addCleanup(setattr, parsing, "Evtx", parsing.Evtx)
        parsing.Evtx = FakeEvtx

    def test_a_json_line_gives_the_reason(self):
        for status, sub_status, reason, user_exists in self.CASES:
            with self.subTest(status=status, sub_status=sub_status):
                line = helpers.win_fail(0, "203.0.113.5", "Admin", "DC01", status, sub_status)
                assert_event_has(self, helpers.parse([line])[0], {
                    "status": "FAIL", "username": "admin", "failure_reason": reason, "user_exists": user_exists,
                    "auth_method": None, "injected_from": None, "pid": None,
                })

    def test_an_evtx_record_gives_the_same_reason(self):
        for status, sub_status, reason, user_exists in self.CASES:
            with self.subTest(status=status, sub_status=sub_status):
                FakeEvtx.xml_records = [record_xml(status=status, sub_status=sub_status)]
                assert_event_has(self, parsing.parse_evtx(Path("pretend.evtx"))[0], {
                    "status": "FAIL", "failure_reason": reason, "user_exists": user_exists,
                })

    def test_a_code_that_is_not_text_leaves_the_event_without_a_reason(self):
        # Some export tools write the code as a JSON number. The logon still
        # happened, so the line stays an event; only the reason is unknown.
        for value in (3221225578, -1073741718, None, True, ["0xC000006A"]):
            with self.subTest(value=value):
                line = json.dumps({
                    "EventID": 4625, "TimeCreated": "2026-07-10T22:11:03", "Computer": "dc01",
                    "IpAddress": "203.0.113.5", "TargetUserName": "admin", "Status": value, "SubStatus": value,
                })
                assert_event_has(self, helpers.parse([line])[0], {
                    "status": "FAIL", "failure_reason": None, "user_exists": None})

    def test_a_code_never_carries_text_from_the_log_into_the_event(self):
        # The reason of a code without a name is written by the tool, not copied from the log.
        line = helpers.win_fail(0, "203.0.113.5", "admin", "dc01", " 0xc000006d ", "0xC000006A\x1b[31m")
        self.assertEqual(helpers.parse([line])[0]["failure_reason"], "0xC000006D")

    def test_a_successful_logon_has_no_failure_reason(self):
        line = helpers.win_event(4624, 0, "203.0.113.5", "admin", "dc01", "0xC000006D", "0xC0000064")
        assert_event_has(self, helpers.parse([line])[0], {
            "status": "SUCCESS", "failure_reason": None, "user_exists": None})
        FakeEvtx.xml_records = [record_xml(event_id="4624", status="0xC000006D", sub_status="0xC0000064")]
        assert_event_has(self, parsing.parse_evtx(Path("pretend.evtx"))[0], {
            "status": "SUCCESS", "failure_reason": None, "user_exists": None})

    def test_an_ssh_event_has_no_failure_reason(self):
        self.assertIsNone(helpers.parse([helpers.ssh_fail(0, "203.0.113.5", "admin")])[0]["failure_reason"])

    def test_every_failed_logon_is_a_guess_whatever_its_reason(self):
        # Also against a locked or disabled account: the event says nothing
        # about the password then, but a burst of them is an attack going on.
        for status, sub_status, reason, user_exists in self.CASES:
            with self.subTest(reason=reason):
                event = helpers.parse([helpers.win_fail(0, "203.0.113.5", "admin", "dc01", status, sub_status)])[0]
                self.assertTrue(detection.counts_as_guess(event))


class ExamplesFromTheFormatNotesTests(unittest.TestCase):
    """
    The readers were written from notes on the log formats, taken from the
    OpenSSH source, the rsyslog and PAM sources and Microsoft's
    documentation. The notes quote lines from real logs and end with a
    table of what a reader should make of each kind of line. Here every
    quoted line is read, and the result is compared with that table.

    The lines are as quoted, with two changes the project's rules ask for:
    public addresses are replaced by documentation addresses, and the host
    names of other people's machines by "server" and "gateway".

    In two places the tool decides differently from the table, on purpose:
    - An "Invalid user" line on its own is counted as one failed login
      (the table says to ignore it), because on a server that accepts keys
      only it is all a scanner leaves (see SshInvalidUserLineTests).
    - A failed Windows logon counts as a guess whatever its reason (the
      table says "not a guess" for a locked account and the like), because
      a burst of failures against a locked account is still an attack.
    """

    # What a line can give: nothing and no complaint, or events of one kind.
    IGNORED = []
    SUCCESS = [("SUCCESS", False)]
    GUESS = [("FAIL", True)]
    FAILURE_BUT_NO_GUESS = [("FAIL", False)]

    SSH_EXAMPLES = (
        # Results of a login, as OpenSSH 9.8 and later write them.
        ("Apr  5 12:44:43 server sshd-session[80932]: Failed password for root from 203.0.113.121 port 58164 ssh2",
         GUESS),
        ("Mar 23 14:20:21 server sshd-session[5613]: Failed password for invalid user cloud from ::1 port 57404 ssh2",
         GUESS),
        ("Oct 23 00:23:59 server sshd-session[91524]: Accepted password for fred from 198.51.100.135 port 16135 ssh2",
         SUCCESS),
        ("Oct 23 00:50:13 server sshd-session[41047]: Postponed publickey for fred from 198.51.100.135 "
         "port 29007 ssh2 [preauth]", IGNORED),
        # The notice for an account that does not exist.
        ("Apr  3 10:25:59 server sshd-session[78513]: Invalid user ad1tz from 203.0.113.121 port 55778", GUESS),
        # The end of a connection, in the forms the source of sshd can write.
        ("Apr  5 12:44:45 server sshd-session[80932]: Connection closed by authenticating user root "
         "203.0.113.121 port 58164 [preauth]", IGNORED),
        ("Apr  5 12:44:45 server sshd-session[80932]: Connection closed by invalid user cloud 198.51.100.7 "
         "port 17271 [preauth]", IGNORED),
        ("Apr  5 12:44:45 server sshd-session[80932]: Connection closed by 192.0.2.4 port 5555 [preauth]", IGNORED),
        # One part of sshd writes "authenticatinguser" without the space.
        ("Apr  5 12:44:45 server sshd-session[80932]: Connection closed by authenticatinguser root "
         "203.0.113.121 port 58164 [preauth]", IGNORED),
        ("Apr  5 12:44:45 server sshd-session[80932]: Connection reset by authenticating user root "
         "192.0.2.4 port 5 [preauth]", IGNORED),
        ("Apr  3 10:26:01 server sshd-session[78513]: Disconnected from invalid user ad1tz 203.0.113.121 "
         "port 55778 [preauth]", IGNORED),
        ("Apr  3 10:26:01 server sshd-session[78513]: Received disconnect from 203.0.113.121 port 55778:11: "
         "Bye Bye [preauth]", IGNORED),
        ("Apr  5 12:44:45 server sshd-session[80932]: Disconnecting authenticating user root 192.0.2.4 port 5: "
         "Too many authentication failures [preauth]", IGNORED),
        ("Apr  5 12:44:45 server sshd-session[80932]: error: maximum authentication attempts exceeded for "
         "invalid user ubnt from 198.51.100.231 port 52471 ssh2 [preauth]", IGNORED),
        # PAM reports the same failures in its own words.
        ("Aug 12 10:16:11 server sshd[18580]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
         "tty=ssh ruser= rhost=203.0.113.221  user=root", IGNORED),
        ("Aug 12 10:16:19 server sshd[18580]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh "
         "ruser= rhost=203.0.113.221  user=root", IGNORED),
        # One failure, and the line rsyslog writes for two more of the same.
        ("Aug 12 10:16:13 server sshd[18580]: Failed password for root from 203.0.113.221 port 50954 ssh2", GUESS),
        ("Aug 12 10:16:18 server sshd[18580]: message repeated 2 times: [ Failed password for root from "
         "203.0.113.221 port 50954 ssh2]", GUESS + GUESS),
        # The two lines of the log-injection article of 2007 (the second as the article prints it).
        ("Jun 2 14:54:00 gateway sshd[5870]: Invalid user myfakeuser from 10.1.1.1 port 123 ssh2 from 192.168.50.65",
         GUESS),
        ("Jun 2 14:54:03 gateway sshd[5870]: Failed password for invalid usermyfakeuser from 10.1.1.1 port 123 ssh2 "
         "from 192.168.50.65 port 34813 ssh2", GUESS),
        # The time as Ubuntu 24.04 writes it.
        ("2025-01-05T00:10:34.660356-05:00 server sshd[123]: Failed password for root from 203.0.113.121 "
         "port 58164 ssh2", GUESS),
        # Kinds of line the table names without quoting one.
        ("Oct 23 00:50:14 server sshd-session[41047]: Partial publickey for fred from 198.51.100.135 "
         "port 29007 ssh2: ED25519 SHA256:AbCdEf0123", IGNORED),
        ("Oct 23 00:50:14 server sshd-session[41047]: Failed keyboard-interactive/pam for root from 198.51.100.135 "
         "port 29007 ssh2", GUESS),
        ("Oct 23 00:50:14 server sshd-session[41047]: Failed none for invalid user admin from 198.51.100.135 "
         "port 29007 ssh2", FAILURE_BUT_NO_GUESS),
        ("Oct 23 00:50:14 server sshd-session[41047]: Failed publickey for fred from 198.51.100.135 "
         "port 29007 ssh2: ED25519 SHA256:AbCdEf0123", FAILURE_BUT_NO_GUESS),
        ("Oct 23 00:50:14 server sshd-session[41047]: Failed hostbased for fred from 198.51.100.135 "
         "port 29007 ssh2", FAILURE_BUT_NO_GUESS),
        ("Oct 23 00:50:14 server sshd-session[41047]: Failed gssapi-with-mic for fred from 198.51.100.135 "
         "port 29007 ssh2", FAILURE_BUT_NO_GUESS),
        ("Oct 23 00:50:14 server sshd-session[41047]: User fred from 198.51.100.135 not allowed because "
         "not listed in AllowUsers", IGNORED),
    )

    def setUp(self):
        """Put the stand-in where the engine looks for python-evtx, for the length of one test."""
        FakeEvtx.xml_records = []
        FakeEvtx.open_error = None
        FakeEvtx.opened_paths = []
        self.addCleanup(setattr, parsing, "Evtx", parsing.Evtx)
        parsing.Evtx = FakeEvtx

    def test_each_ssh_line_gives_what_the_table_says(self):
        for line, expected in self.SSH_EXAMPLES:
            with self.subTest(line=line):
                events, messages = parse_and_listen([line])
                # Not one of them is reported as "not recognised".
                self.assertEqual(messages, [])
                self.assertEqual(
                    [(event["status"], detection.counts_as_guess(event)) for event in events], expected)

    def test_the_source_of_every_ssh_example_is_the_address_at_the_end_of_its_message(self):
        lines = [line for line, expected in self.SSH_EXAMPLES]
        sources = {event["ip"] for event in helpers.parse_quietly(lines)}
        self.assertEqual(
            sources, {"203.0.113.121", "::1", "198.51.100.135", "203.0.113.221", "192.168.50.65"})
        # 10.1.1.1 only ever stood inside a user name.
        self.assertNotIn("10.1.1.1", sources)

    def test_the_time_of_the_ubuntu_example_becomes_utc(self):
        line = ("2025-01-05T00:10:34.660356-05:00 server sshd[123]: Failed password for root from 203.0.113.121 "
                "port 58164 ssh2")
        # The year to assume is for times without one, and must not touch this one.
        event = parsing.parse_logs([line], assume_year=1999)[0]
        self.assertEqual(event["parsed_time"], datetime(2025, 1, 5, 5, 10, 34, 660356))

    def test_lines_of_the_listening_process_give_no_event(self):
        # The table says to ignore them. The tool has no entry for them, so
        # they are counted as "not recognised", which gives no event either.
        for message in (
            "Server listening on 0.0.0.0 port 22.",
            "drop connection #10 from [203.0.113.121]:58164 on [192.0.2.1]:22 past MaxStartups",
            "Timeout before authentication for 203.0.113.121 port 58164",
        ):
            with self.subTest(message=message):
                events, messages = parse_and_listen(["Apr  5 12:44:43 server sshd[800]: " + message])
                self.assertEqual((events, len(messages)), ([], 1))

    def test_the_windows_rows_of_the_table(self):
        # (event ID, Status, SubStatus) -> (status, failure reason, does the account exist)
        for event_id, status, sub_status, expected in (
            (4624, None, None, ("SUCCESS", None, None)),
            (4625, "0xC000006D", "0xC000006A", ("FAIL", "wrong_password", None)),
            (4625, "0xC000006D", "0xC0000064", ("FAIL", "no_such_user", False)),
            (4625, "0xC000006D", "0x0", ("FAIL", "0xC000006D", None)),
            (4625, "0xC0000234", "0x0", ("FAIL", "account_locked", None)),
            (4625, "0xC000006E", "0xC0000072", ("FAIL", "account_disabled", None)),
            (4625, "0xC000006E", "0xC000006F", ("FAIL", "0xC000006F", None)),
        ):
            with self.subTest(event_id=event_id, status=status, sub_status=sub_status):
                event = helpers.parse(
                    [helpers.win_event(event_id, 0, "203.0.113.5", "admin", "dc01", status, sub_status)])[0]
                self.assertEqual((event["status"], event["failure_reason"], event["user_exists"]), expected)
                # Every failed logon is a guess to this tool (see the note at the top).
                self.assertEqual(detection.counts_as_guess(event), event_id == 4625)

    def test_a_record_as_microsofts_documentation_shows_it(self):
        # The number of the record, a time with nine digits behind the dot
        # and a Z, status codes in small letters with a short zero, and the
        # address of an IPv4 client written the IPv6 way.
        FakeEvtx.xml_records = [record_xml(
            event_id="4625", record_id="229977", system_time="2015-09-08T22:54:54.962511700Z",
            computer="DC01.contoso.local", user="Auditor", ip="::ffff:203.0.113.5",
            status="0xc0000234", sub_status="0x0",
        )]
        events = parsing.parse_evtx(Path("pretend.evtx"))
        assert_event_has(self, events[0], {
            "line_no": 229977,
            "parsed_time": datetime(2015, 9, 8, 22, 54, 54, 962511),
            "status": "FAIL",
            "ip": "203.0.113.5",
            "username": "auditor",
            "host": "dc01.contoso.local",
            "failure_reason": "account_locked",
            "user_exists": None,
        })
        # The same record with the documentation's own source address is a
        # logon at the machine itself, which is left out.
        FakeEvtx.xml_records = [record_xml(ip="127.0.0.1", status="0xc0000234", sub_status="0x0")]
        self.assertEqual(parsing.parse_evtx(Path("pretend.evtx")), [])


class SameLogonsAsJsonLinesAndAsEvtxTests(unittest.TestCase):
    """
    One list of logons, written once as JSON lines and once as .evtx records.

    Both readers must make the same events of it, and the rules must then find
    the same things. The two readers used to disagree: the JSON reader kept
    local logons and the .evtx reader dropped three spellings of them, and
    they did not read the same forms of event ID. Now both hand the texts
    they find to the same functions of the engine (see WindowsHelperTests).
    """

    maxDiff = None

    # Each logon: (event ID, time, source address, user, computer), all as text.
    USABLE_LOGONS = [
        # Five failed logons for one account from one source. The account,
        # the computer, the address and the time are written in several ways.
        ("4625", logon_time(0), "203.0.113.5", "Administrator", "DC01"),
        ("4625", logon_time(10), "203.0.113.5", "ADMINISTRATOR", "dc01"),
        ("4625", logon_time(20) + "Z", "::ffff:203.0.113.5", "administrator", "Dc01"),
        ("4625", " " + logon_time(30) + " ", " 203.0.113.5 ", " Administrator ", " DC01 "),
        (" 4625 ", logon_time(40) + ".1234567Z", "::FFFF:CB00:7105", "aDMINISTRATOR", "dc01"),
        # ... and then a successful one.
        ("4624", logon_time(50), "203.0.113.5", "Administrator", "DC01"),
        # Three accounts tried from an internal source, which then logs in on a second computer.
        ("4625", logon_time(100), "10.0.0.5", "Alice", "FS01"),
        ("4625", logon_time(110), "::ffff:10.0.0.5", "BOB", "fs01"),
        ("4625", logon_time(120), "10.0.0.5", "carol", "Fs01"),
        ("4624", logon_time(130), "10.0.0.5", "alice", "DC01"),
    ]
    # Neither reader makes an event of these. The JSON reader reports each one
    # as an unsupported line; the .evtx reader has nobody to tell.
    UNREADABLE_LOGONS = [
        ("4634", logon_time(200), "198.51.100.23", "admin", "dc01"),              # a logoff
        ("4625.0", logon_time(210), "198.51.100.23", "admin", "dc01"),            # event IDs that are refused
        ("+4625", logon_time(220), "198.51.100.23", "admin", "dc01"),
        ("4_625", logon_time(230), "198.51.100.23", "admin", "dc01"),
        (FULL_WIDTH_4625, logon_time(240), "198.51.100.23", "admin", "dc01"),
        ("4625", logon_time(250), "", "admin", "dc01"),                           # no address
        ("4625", logon_time(260), "198.51.100.23", "", "dc01"),                   # no user name
    ]
    # Logons made on the machine itself: five failures in 40 seconds for every
    # way of writing "local". Kept, each group would be reported as brute force.
    LOCAL_LOGONS = [
        ("4625", logon_time(300 + second), address, "svc_backup", "dc01")
        for address in LOCAL_LOGON_ADDRESSES
        for second in (0, 10, 20, 30, 40)
    ]
    LOGONS = USABLE_LOGONS + UNREADABLE_LOGONS + LOCAL_LOGONS

    # The internal source tried three names on fs01 and then got in on dc01 as
    # one of them: a spray that ended in a successful login.
    FINDINGS = [
        ("203.0.113.5", "Suspicious Login Success", "CRITICAL",
         "Login as 'administrator' on host 'dc01' succeeded after 5 failed logins from this source "
         "within 5 minutes (5 against this account; 1 username and 1 host tried)"),
        ("203.0.113.5", "Brute Force", "HIGH",
         "5 failed logins against user 'administrator' on host 'dc01' within 5 minutes"),
        ("10.0.0.5", "Suspicious Login Success", "CRITICAL",
         "Login as 'alice' on host 'dc01' succeeded after 3 failed logins from this source "
         "within 5 minutes (0 against this account; 3 usernames and 1 host tried)"),
        ("10.0.0.5", "Password Spraying", "HIGH",
         "Tried 3 usernames on 1 host within 5 minutes: alice, bob, carol"),
    ]

    def setUp(self):
        """Put the stand-in where the engine looks for python-evtx, for the length of one test."""
        FakeEvtx.xml_records = []
        FakeEvtx.open_error = None
        FakeEvtx.opened_paths = []
        self.addCleanup(setattr, parsing, "Evtx", parsing.Evtx)
        parsing.Evtx = FakeEvtx

    def as_json_lines(self, logons: list, event_id_as_number: bool = False) -> list:
        """
        Write each logon as one JSON line.

        With event_id_as_number, an event ID that is plain digits is written as
        a JSON number (4625), the way most export tools write it, not as text.
        """
        lines = []
        for event_id, time_text, address, user, computer in logons:
            if event_id_as_number and event_id in ("4624", "4625", "4634"):
                event_id = int(event_id)
            lines.append(json.dumps({
                "EventID": event_id,
                "TimeCreated": time_text,
                "Computer": computer,
                "IpAddress": address,
                "TargetUserName": user,
            }))
        return lines

    def as_evtx_records(self, logons: list) -> list:
        """Write each logon as the XML text of one .evtx record."""
        records = []
        for event_id, time_text, address, user, computer in logons:
            records.append(record_xml(
                event_id=event_id, ip=address, user=user, system_time=time_text, computer=computer))
        return records

    def without_log_type(self, events: list) -> list:
        """
        Return copies of the events without their "log_type".

        That key says which reader made the event ("windows" or
        "windows_evtx"), so it is the one key that has to differ.
        """
        copies = []
        for event in events:
            copy = dict(event)
            del copy["log_type"]
            copies.append(copy)
        return copies

    def test_both_readers_make_the_same_events(self):
        from_json = parsing.parse_logs(self.as_json_lines(self.LOGONS))
        FakeEvtx.xml_records = self.as_evtx_records(self.LOGONS)
        from_evtx = parsing.parse_evtx(Path("pretend.evtx"))

        self.assertEqual({event["log_type"] for event in from_json}, {"windows"})
        self.assertEqual({event["log_type"] for event in from_evtx}, {"windows_evtx"})
        self.assertEqual(self.without_log_type(from_evtx), self.without_log_type(from_json))

        # The ten usable logons, in file order, under one spelling of each name and address.
        self.assertEqual(
            [(event["status"], event["ip"], event["username"], event["host"]) for event in from_json],
            [("FAIL", "203.0.113.5", "administrator", "dc01")] * 5
            + [("SUCCESS", "203.0.113.5", "administrator", "dc01"),
               ("FAIL", "10.0.0.5", "alice", "fs01"),
               ("FAIL", "10.0.0.5", "bob", "fs01"),
               ("FAIL", "10.0.0.5", "carol", "fs01"),
               ("SUCCESS", "10.0.0.5", "alice", "dc01")],
        )
        # Every time was read, whichever way it was written.
        self.assertEqual(
            [event["parsed_time"].replace(microsecond=0) for event in from_json],
            [helpers.at(seconds) for seconds in (0, 10, 20, 30, 40, 50, 100, 110, 120, 130)],
        )

    def test_the_rules_find_the_same_in_both(self):
        # The whole way, as the command line goes it: from a file to findings.
        json_text = "\n".join(self.as_json_lines(self.LOGONS)) + "\n"
        from_json = detection.analyze(write_temp_file(self, json_text.encode("utf-8")))
        FakeEvtx.xml_records = self.as_evtx_records(self.LOGONS)
        from_evtx = detection.analyze(Path("pretend.evtx"))

        self.assertEqual(FakeEvtx.opened_paths, ["pretend.evtx"])
        self.assertEqual(from_evtx["ip_results"], from_json["ip_results"])
        self.assertEqual(helpers.flat_findings(from_json["ip_results"]), self.FINDINGS)

        # What each analysis says about its input. Both found the ten usable
        # logons. Only the line reader can say how many lines it was given
        # and how many of them it did not recognise.
        self.assertEqual(from_json["input"], {
            "unit": "line",
            "read": len(self.LOGONS),
            "events": len(self.USABLE_LOGONS),
            "web_requests": 0,
            "not_recognised": len(self.UNREADABLE_LOGONS),
            "ioc_rejected": [],
        })
        self.assertEqual(from_evtx["input"], {
            "unit": "record",
            "read": None,
            "events": len(self.USABLE_LOGONS),
            "web_requests": 0,
            "not_recognised": None,
            "ioc_rejected": [],
        })

    def test_an_event_id_written_as_a_json_number_gives_the_same_events(self):
        as_text = parsing.parse_logs(self.as_json_lines(self.LOGONS))
        as_number = parsing.parse_logs(self.as_json_lines(self.LOGONS, event_id_as_number=True))
        self.assertEqual(as_number, as_text)
        self.assertEqual(len(as_number), len(self.USABLE_LOGONS))

    def test_the_json_reader_reports_what_it_cannot_read_and_nothing_else(self):
        # One message for each unreadable logon. None for a local logon, which
        # is left out on purpose, and none for a logon that became an event.
        messages = []
        parsing.parse_logs(self.as_json_lines(self.LOGONS), on_skip=messages.append)
        self.assertEqual(
            messages,
            ["[!] Unsupported log line skipped: " + line for line in self.as_json_lines(self.UNREADABLE_LOGONS)],
        )

    def test_each_part_of_the_list_alone(self):
        # The same three groups, one at a time and through each reader, so a
        # mistake in one group cannot hide behind another.
        for name, logons, expected_count in (
            ("usable", self.USABLE_LOGONS, len(self.USABLE_LOGONS)),
            ("unreadable", self.UNREADABLE_LOGONS, 0),
            ("local", self.LOCAL_LOGONS, 0),
        ):
            with self.subTest(logons=name, reader="JSON lines"):
                self.assertEqual(len(parsing.parse_logs(self.as_json_lines(logons))), expected_count)
            with self.subTest(logons=name, reader=".evtx"):
                FakeEvtx.xml_records = self.as_evtx_records(logons)
                self.assertEqual(len(parsing.parse_evtx(Path("pretend.evtx"))), expected_count)


if __name__ == "__main__":
    unittest.main()
