"""
The banner: the artwork and the name that a terminal shows in front of the report.

What is checked:
- the two pictures in src/banner.py are what they should be (braille and
  spaces, no space at the end of a line);
- banner.banner_for and banner.can_be_written decide rightly what a
  terminal of a given width and encoding gets;
- the command line shows the banner in a terminal and nowhere else: not in
  a pipe, not in a file, not with --json, not with --no-banner;
- the colours: the artwork in one, the emblem in another, and none at all
  where they are not wanted;
- the README shows the same two pictures, so a picture cannot change in one
  place and stay as it was in the other.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers
from helpers import banner, cli

THE_LOG = "sample_logs/windows_auth.jsonl"

# The first and the last character of the block of braille characters.
FIRST_BRAILLE = 0x2800
LAST_BRAILLE = 0x28FF

ARTWORK_LINES = banner.ARTWORK.splitlines()
NAME_LINES = banner.NAME_IN_LARGE_LETTERS.splitlines()
ARTWORK_WIDTH = max(len(line) for line in ARTWORK_LINES)
NAME_WIDTH = max(len(line) for line in NAME_LINES)


# A colour code as the banner writes it: ESC, "[", a number, "m".
COLOUR_CODE = re.compile(r"\x1b\[[0-9]+m")
ESCAPE = "\x1b"


def without_colours(text: str) -> str:
    """Return a text with every colour code taken out."""
    return COLOUR_CODE.sub("", text)


def colour_of_each_character(coloured_line: str) -> list:
    """
    Return the characters of a coloured line with the colour each one is shown in: [(character, colour code), ...].

    The colour of a character is the last colour code in front of it.
    """
    characters = []
    colour = ""
    position = 0
    while position < len(coloured_line):
        code = COLOUR_CODE.match(coloured_line, position)
        if code is not None:
            colour = code.group()
            position = code.end()
        else:
            characters.append((coloured_line[position], colour))
            position += 1
    return characters


def is_braille(character: str) -> bool:
    """Say whether a character is one of the 256 braille characters."""
    return FIRST_BRAILLE <= ord(character) <= LAST_BRAILLE


def has_braille(text: str) -> bool:
    """Say whether a text holds at least one braille character, as the artwork does."""
    return any(is_braille(character) for character in text)


class TerminalStandIn(io.StringIO):
    """
    A text buffer that says it is a terminal, in the place of sys.stdout.

    An io.StringIO answers isatty() with False and names no encoding. This
    one answers True and names the encoding it is given, so cli.show_banner
    can be asked what it would print into a terminal, on every system.
    With terminal=False it is a file or a pipe that writes in that encoding.
    """

    def __init__(self, encoding: str = "utf-8", terminal: bool = True):
        super().__init__()
        self.terminal_encoding = encoding
        self.terminal = terminal

    @property
    def encoding(self):
        return self.terminal_encoding

    def isatty(self) -> bool:
        return self.terminal


class WriteOnlyStandIn:
    """An output that can be written to and nothing more: no isatty(), no encoding."""

    def __init__(self):
        self.written = []

    def write(self, text: str) -> int:
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        pass


# What the environment says about colours, for the two kinds of test. mock.patch.dict
# cannot take a variable away, so "no NO_COLOR" is written as an empty one, which means the same.
PLAIN = {"NO_COLOR": "1", "TERM": "xterm-256color"}
COLOURS = {"NO_COLOR": "", "TERM": "xterm-256color"}


def shown_by_show_banner(
    stdout, columns: int = 100, json_mode: bool = False, switched_off: bool = False, environment: dict = PLAIN
) -> str:
    """
    Call cli.show_banner with `stdout` in the place of sys.stdout and a terminal `columns` wide; return what it printed.

    The environment asks for plain text unless a test passes another one, so
    most tests can compare with the pictures as they stand in src/banner.py.
    """
    size = os.terminal_size((columns, 50))
    with mock.patch.dict(os.environ, environment):
        with mock.patch.object(cli.shutil, "get_terminal_size", return_value=size):
            with contextlib.redirect_stdout(stdout):
                cli.show_banner(json_mode, switched_off)
    return stdout.getvalue()


class PictureTests(unittest.TestCase):
    def test_the_artwork_is_made_of_braille_characters_and_spaces(self):
        for number, line in enumerate(ARTWORK_LINES, start=1):
            for character in line:
                with self.subTest(line=number, character=character):
                    self.assertTrue(character == " " or is_braille(character))
        self.assertTrue(has_braille(banner.ARTWORK))

    def test_no_line_of_a_picture_ends_with_a_space(self):
        # An editor that removes spaces at the ends of lines then changes nothing.
        for line in ARTWORK_LINES + NAME_LINES:
            with self.subTest(line=line):
                self.assertEqual(line, line.rstrip())

    def test_neither_picture_starts_or_ends_with_an_empty_line(self):
        for lines in (ARTWORK_LINES, NAME_LINES):
            self.assertNotEqual(lines[0].strip(), "")
            self.assertNotEqual(lines[-1].strip(), "")

    def test_every_line_of_the_name_is_equally_long(self):
        # The letters are drawn in a grid; a line of another length is a letter that lost a character.
        self.assertEqual({len(line) for line in NAME_LINES}, {NAME_WIDTH})

    def test_the_name_has_no_braille_and_the_caption_is_plain_ascii(self):
        self.assertFalse(has_braille(banner.NAME_IN_LARGE_LETTERS))
        self.assertTrue(banner.CAPTION.isascii())
        self.assertTrue(banner.NAME.isascii())


class BannerForTests(unittest.TestCase):
    def test_a_wide_terminal_gets_the_artwork_then_the_name_and_the_caption_in_the_middle(self):
        lines = banner.banner_for(120).split("\n")
        artwork_end = len(ARTWORK_LINES)
        self.assertEqual(lines[:artwork_end], ARTWORK_LINES)
        self.assertEqual(lines[artwork_end], "")

        # The name: every line moved right by the same amount, to the middle of the artwork.
        margin = " " * ((ARTWORK_WIDTH - NAME_WIDTH) // 2)
        name_end = artwork_end + 1 + len(NAME_LINES)
        self.assertEqual(lines[artwork_end + 1:name_end], [margin + line for line in NAME_LINES])

        # The caption: the last line, and as far from the left edge as from the right one (give or take one column).
        self.assertEqual(len(lines), name_end + 1)
        caption_line = lines[-1]
        self.assertEqual(caption_line.strip(), banner.CAPTION)
        space_left = len(caption_line) - len(banner.CAPTION)
        space_right = ARTWORK_WIDTH - len(caption_line)
        self.assertLessEqual(abs(space_left - space_right), 1)

    def test_the_artwork_is_shown_only_when_one_column_stays_free(self):
        self.assertIn(ARTWORK_LINES[0], banner.banner_for(ARTWORK_WIDTH + 1))
        self.assertFalse(has_braille(banner.banner_for(ARTWORK_WIDTH)))

    def test_a_terminal_too_narrow_for_the_artwork_gets_the_name_at_the_left_edge(self):
        for columns in (ARTWORK_WIDTH, 60, NAME_WIDTH + 1):
            with self.subTest(columns=columns):
                lines = banner.banner_for(columns).split("\n")
                self.assertEqual(lines[:-1], NAME_LINES)
                # The caption stands under the middle of the name.
                margin = " " * ((NAME_WIDTH - len(banner.CAPTION)) // 2)
                self.assertEqual(lines[-1], margin + banner.CAPTION)

    def test_a_terminal_too_narrow_for_the_name_gets_nothing(self):
        for columns in (NAME_WIDTH, 40, 1, 0):
            with self.subTest(columns=columns):
                self.assertEqual(banner.banner_for(columns), "")

    def test_no_line_is_as_wide_as_the_terminal_or_ends_with_a_space(self):
        for columns in range(0, 130):
            text = banner.banner_for(columns)
            if text == "":
                continue
            with self.subTest(columns=columns):
                self.assertFalse(text.endswith("\n"))
                for line in text.split("\n"):
                    self.assertLess(len(line), columns)
                    self.assertEqual(line, line.rstrip())


class CanBeWrittenTests(unittest.TestCase):
    def test_a_utf8_output_can_hold_the_banner(self):
        for encoding in ("utf-8", "UTF-8", "utf8", "utf-16"):
            with self.subTest(encoding=encoding):
                self.assertTrue(banner.can_be_written(banner.banner_for(120), encoding))
                self.assertTrue(banner.can_be_written(banner.banner_for(60), encoding))

    def test_an_output_that_cannot_hold_the_characters_is_told_apart(self):
        # ASCII holds neither picture. cp1252 and latin-1 are what a Windows console and
        # an old Unix terminal use; cp437, of the oldest Windows consoles, knows the box
        # characters of the name but not the braille of the artwork.
        for encoding in ("ascii", "cp1252", "latin-1", "cp437"):
            with self.subTest(encoding=encoding):
                self.assertFalse(banner.can_be_written(banner.banner_for(120), encoding))
        for encoding in ("ascii", "cp1252", "latin-1"):
            with self.subTest(encoding=encoding, part="name"):
                self.assertFalse(banner.can_be_written(banner.banner_for(60), encoding))

    def test_no_encoding_or_an_unknown_one_counts_as_cannot(self):
        for encoding in (None, "", "no-such-encoding"):
            with self.subTest(encoding=encoding):
                self.assertFalse(banner.can_be_written("plain text", encoding))


class ShowBannerTests(unittest.TestCase):
    """What cli.show_banner prints, asked with a stand-in for the terminal."""

    def test_a_terminal_gets_the_banner_and_one_line_break(self):
        self.assertEqual(shown_by_show_banner(TerminalStandIn()), banner.banner_for(100) + "\n")

    def test_the_width_of_the_terminal_decides_what_is_shown(self):
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), columns=60), banner.banner_for(60) + "\n")
        self.assertFalse(has_braille(shown_by_show_banner(TerminalStandIn(), columns=60)))
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), columns=30), "")

    def test_the_width_is_handed_on_exactly_at_the_edges(self):
        # One column more or less than the terminal has would show a picture that does not fit, or hide one that does.
        self.assertTrue(has_braille(shown_by_show_banner(TerminalStandIn(), columns=ARTWORK_WIDTH + 1)))
        at_the_width_of_the_artwork = shown_by_show_banner(TerminalStandIn(), columns=ARTWORK_WIDTH)
        self.assertFalse(has_braille(at_the_width_of_the_artwork))
        self.assertIn(NAME_LINES[0], at_the_width_of_the_artwork)
        self.assertIn(NAME_LINES[0], shown_by_show_banner(TerminalStandIn(), columns=NAME_WIDTH + 1))
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), columns=NAME_WIDTH), "")

    def test_a_terminal_that_does_not_know_its_width_is_taken_as_80_columns(self):
        # Such a terminal reports 0 columns. Python 3.10 hands the 0 on, newer versions answer 80 themselves.
        self.assertEqual(cli.UNKNOWN_TERMINAL_WIDTH, 80)
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), columns=0), banner.banner_for(80) + "\n")

    def test_json_mode_gets_no_banner(self):
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), json_mode=True), "")

    def test_no_banner_switches_it_off(self):
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), switched_off=True), "")

    def test_an_output_that_is_not_a_terminal_gets_no_banner(self):
        # It writes UTF-8 and is wide enough: only "not a terminal" keeps the banner away.
        self.assertEqual(shown_by_show_banner(TerminalStandIn(terminal=False)), "")
        # A plain text buffer, which is what the tests of the other files collect the output in.
        self.assertEqual(shown_by_show_banner(io.StringIO()), "")

    def test_no_stdout_at_all_is_not_a_terminal(self):
        # A shell can close stdout (>&-): Python then has None in the place of sys.stdout.
        size = os.terminal_size((100, 50))
        with mock.patch.object(cli.shutil, "get_terminal_size", return_value=size):
            with contextlib.redirect_stdout(None):
                cli.show_banner(False, False)

    def test_an_output_that_can_only_write_is_not_a_terminal(self):
        stand_in = WriteOnlyStandIn()
        size = os.terminal_size((100, 50))
        with mock.patch.object(cli.shutil, "get_terminal_size", return_value=size):
            with contextlib.redirect_stdout(stand_in):
                cli.show_banner(False, False)
        self.assertEqual(stand_in.written, [])

    def test_main_writes_the_whole_report_into_an_output_that_can_only_write(self):
        # Not even flush(): main() must not ask for more than write().
        class OnlyWrite:
            def __init__(self):
                self.written = []

            def write(self, text: str) -> int:
                self.written.append(text)
                return len(text)

        stand_in = OnlyWrite()
        log = str(helpers.PROJECT_DIR / THE_LOG)
        with mock.patch.object(cli.sys, "argv", ["main.py", "-l", log]):
            with contextlib.redirect_stdout(stand_in):
                cli.main()
        self.assertEqual("".join(stand_in.written), helpers.run_cli(["-l", THE_LOG])[1])

    def test_a_message_for_stderr_is_dropped_when_stderr_is_closed(self):
        # With 2>&- Python has None in the place of sys.stderr, and print(file=None) would write to stdout.
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with mock.patch.object(cli.sys, "stderr", None):
                cli.print_to_stderr("a message")
        self.assertEqual(stdout.getvalue(), "")

    def test_a_terminal_that_cannot_show_the_characters_gets_no_banner(self):
        for encoding in ("ascii", "cp1252", None):
            with self.subTest(encoding=encoding):
                self.assertEqual(shown_by_show_banner(TerminalStandIn(encoding)), "")

    def test_an_output_that_can_hold_the_name_but_not_the_artwork_gets_no_banner_at_any_width(self):
        # cp437 knows the box characters of the name and no braille. The answer must not depend on the width.
        self.assertTrue(banner.can_be_written(banner.NAME_IN_LARGE_LETTERS, "cp437"))
        self.assertFalse(banner.can_be_written(banner.ARTWORK, "cp437"))
        for columns in (100, 60):
            with self.subTest(columns=columns):
                self.assertEqual(shown_by_show_banner(TerminalStandIn("cp437"), columns=columns), "")


class PipedCommandLineTests(unittest.TestCase):
    """The real script with its output in a pipe, which is how every other test of the suite runs it."""

    def test_a_pipe_gets_the_report_without_the_banner(self):
        for args in (["-l", THE_LOG], ["-l", THE_LOG, "--no-banner"], ["--self-test"]):
            with self.subTest(args=args):
                rc, stdout, stderr = helpers.run_cli(args)
                self.assertEqual((rc, stderr), (0, ""))
                self.assertFalse(has_braille(stdout))
                self.assertNotIn(NAME_LINES[0], stdout)

    def test_no_banner_changes_nothing_else(self):
        for more in ([], ["--json"], ["--sweep"]):
            with self.subTest(more=more):
                self.assertEqual(
                    helpers.run_cli(["-l", THE_LOG, "--no-banner"] + more),
                    helpers.run_cli(["-l", THE_LOG] + more),
                )


@unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
class TerminalCommandLineTests(unittest.TestCase):
    """The real script with its output going to a terminal."""

    maxDiff = None

    def test_in_a_terminal_the_banner_stands_in_front_of_the_same_report(self):
        piped = helpers.run_cli(["-l", THE_LOG])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(output, banner.banner_for(100) + "\n" + piped[1])

    def test_the_self_test_gets_the_banner_too(self):
        piped = helpers.run_cli(["--self-test"])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["--self-test"])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(output, banner.banner_for(100) + "\n" + piped[1])

    def test_no_banner_leaves_the_report_alone_in_a_terminal(self):
        piped = helpers.run_cli(["-l", THE_LOG])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG, "--no-banner"])
        self.assertEqual((rc, output, stderr), piped)

    def test_json_in_a_terminal_is_the_json_document_and_nothing_else(self):
        piped = helpers.run_cli(["-l", THE_LOG, "--json"])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG, "--json"])
        self.assertEqual((rc, output, stderr), piped)
        self.assertIn("results", json.loads(output))

    def test_a_narrow_terminal_gets_the_name_alone_and_a_very_narrow_one_nothing(self):
        piped = helpers.run_cli(["-l", THE_LOG])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG], columns=60)
        self.assertEqual(output, banner.banner_for(60) + "\n" + piped[1])
        self.assertFalse(has_braille(output))
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG], columns=30)
        self.assertEqual((rc, output, stderr), piped)

    def test_a_terminal_set_to_ascii_gets_the_report_without_the_banner(self):
        piped = helpers.run_cli(["-l", THE_LOG], output_encoding="ascii")
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG], output_encoding="ascii")
        self.assertEqual((rc, output, stderr), piped)

    def test_an_error_still_comes_after_the_banner_with_exit_code_1(self):
        piped = helpers.run_cli(["-l", "no-such-file.log"])
        self.assertEqual(piped[0], 1)
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", "no-such-file.log"])
        self.assertEqual((rc, stderr), (1, ""))
        self.assertEqual(output, banner.banner_for(100) + "\n" + piped[1])

    def test_a_report_sent_into_a_file_has_no_banner_while_the_messages_stay_on_the_screen(self):
        # `main.py ... > report.txt`: stdout is a file, stderr is still the terminal.
        piped = helpers.run_cli(["-l", THE_LOG])
        rc, stdout, on_the_screen = helpers.run_cli_in_a_terminal(["-l", THE_LOG], terminal_for="stderr")
        self.assertEqual((rc, stdout, on_the_screen), piped)
        self.assertFalse(has_braille(stdout))

    def test_with_stdout_closed_there_is_no_traceback_and_the_output_file_is_written(self):
        # `main.py ... --output report.json >&-`: nothing can be printed, the file is still wanted.
        with tempfile.TemporaryDirectory() as folder:
            saved = Path(folder) / "report.json"
            rc, stderr = helpers.run_cli_with_stdout_closed(["-l", THE_LOG, "--output", str(saved)])
            self.assertEqual((rc, stderr), (0, ""))
            piped = helpers.run_cli(["-l", THE_LOG, "--json"])
            self.assertEqual(json.loads(saved.read_text(encoding="utf-8")), json.loads(piped[1]))

    def test_the_help_page_and_a_usage_error_come_without_the_banner(self):
        # argparse prints these and ends the program while it reads the
        # arguments, which is before the banner's turn.
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-h"])
        self.assertEqual(rc, 0)
        self.assertFalse(has_braille(output))
        self.assertNotIn(NAME_LINES[0], output)
        rc, output, stderr = helpers.run_cli_in_a_terminal(["--sweep"])
        self.assertEqual((rc, output), (2, ""))


class ColourTests(unittest.TestCase):
    """The colour codes of the banner: where they stand, and when they are left out."""

    def test_the_coloured_artwork_is_the_artwork_with_codes_added(self):
        self.assertEqual(without_colours(banner.coloured_artwork()), banner.ARTWORK.rstrip("\n"))

    def test_every_line_of_the_artwork_starts_in_its_colour_and_ends_without_colour(self):
        for line in banner.coloured_artwork().split("\n"):
            with self.subTest(line=line):
                self.assertTrue(line.startswith(banner.ARTWORK_COLOUR))
                self.assertTrue(line.endswith(banner.NO_COLOUR))

    def test_exactly_the_characters_of_the_emblem_are_shown_in_its_colour(self):
        of_the_emblem = banner.emblem_characters()
        self.assertGreater(len(of_the_emblem), 0)
        for line_number, coloured_line in enumerate(banner.coloured_artwork().split("\n")):
            shown = colour_of_each_character(coloured_line)
            # Without its codes, the line is the line of the artwork.
            self.assertEqual("".join(character for character, colour in shown), ARTWORK_LINES[line_number])
            for column, (character, colour) in enumerate(shown):
                expected = banner.ARTWORK_COLOUR
                if (line_number, column) in of_the_emblem:
                    expected = banner.EMBLEM_COLOUR
                with self.subTest(line=line_number, column=column):
                    self.assertEqual(colour, expected)

    def test_the_emblem_lies_inside_the_artwork_and_starts_and_ends_on_a_drawn_cell(self):
        seen_cells = set()
        for line_number, first, last, rows in banner.EMBLEM:
            with self.subTest(line=line_number, first=first):
                # A line may have several entries, but no cell is named twice.
                cells = {(line_number, column) for column in range(first, last + 1)}
                self.assertEqual(cells & seen_cells, set())
                seen_cells |= cells
                line = ARTWORK_LINES[line_number]
                self.assertTrue(0 <= first <= last < len(line))
                self.assertTrue(is_braille(line[first]))
                self.assertTrue(is_braille(line[last]))
                # A line of dots is four rows high; an entry takes at least one of them.
                self.assertTrue(1 <= rows <= 4)

    def test_raised_dots_counts_the_dots_of_the_first_rows_of_a_character(self):
        # U+28FF has all eight dots, two in each of its four rows.
        self.assertEqual([banner.raised_dots("\u28ff", rows) for rows in (0, 1, 2, 3, 4)], [0, 2, 4, 6, 8])
        # U+2801 is the top left dot alone, U+2880 the bottom right one alone.
        self.assertEqual([banner.raised_dots("\u2801", rows) for rows in (1, 4)], [1, 1])
        self.assertEqual([banner.raised_dots("\u2880", rows) for rows in (1, 2, 3, 4)], [0, 0, 0, 1])
        # The empty braille character, a space and a letter raise no dot.
        for character in ("\u2800", " ", "a"):
            self.assertEqual(banner.raised_dots(character, 4), 0)

    def test_a_character_the_emblem_shares_goes_to_whichever_has_more_of_its_dots(self):
        # One line of four characters, of which the upper two rows of dots are the emblem:
        #   U+281B  four dots, all in the upper two rows        -> the emblem's
        #   U+28DB  four dots above and two below               -> the emblem's (4 of 6)
        #   U+28ED  two dots above and four below               -> not the emblem's (2 of 6)
        #   U+2836  two dots above and two below: a tie         -> not the emblem's
        with mock.patch.object(banner, "ARTWORK", "\u281b\u28db\u28ed\u2836\n"):
            with mock.patch.object(banner, "EMBLEM", [(0, 0, 3, 2)]):
                self.assertEqual(banner.emblem_characters(), {(0, 0), (0, 1)})
            # With all four rows, every drawn character of the range is the emblem's.
            with mock.patch.object(banner, "EMBLEM", [(0, 0, 3, 4)]):
                self.assertEqual(banner.emblem_characters(), {(0, 0), (0, 1), (0, 2), (0, 3)})
            # A range of columns is taken as it is written, first and last included.
            with mock.patch.object(banner, "EMBLEM", [(0, 1, 2, 4)]):
                self.assertEqual(banner.emblem_characters(), {(0, 1), (0, 2)})

    def test_the_three_colours_are_ordinary_colour_codes_and_differ(self):
        for code in (banner.ARTWORK_COLOUR, banner.EMBLEM_COLOUR, banner.NO_COLOUR):
            self.assertIsNotNone(COLOUR_CODE.fullmatch(code))
        self.assertEqual(len({banner.ARTWORK_COLOUR, banner.EMBLEM_COLOUR, banner.NO_COLOUR}), 3)

    def test_colours_change_nothing_but_the_codes_at_any_width(self):
        for columns in (120, ARTWORK_WIDTH + 1, ARTWORK_WIDTH, 60, NAME_WIDTH + 1, NAME_WIDTH, 0):
            with self.subTest(columns=columns):
                self.assertEqual(
                    without_colours(banner.banner_for(columns, colours=True)), banner.banner_for(columns)
                )
        self.assertIn(ESCAPE, banner.banner_for(120, colours=True))
        self.assertNotIn(ESCAPE, banner.banner_for(120))

    def test_the_coloured_banner_is_the_coloured_artwork_above_a_name_and_a_caption_without_colour(self):
        lines = banner.banner_for(120, colours=True).split("\n")
        artwork_end = len(ARTWORK_LINES)
        self.assertEqual(lines[:artwork_end], banner.coloured_artwork().split("\n"))
        for line in lines[artwork_end:]:
            self.assertNotIn(ESCAPE, line)

    def test_the_artwork_is_blue_and_the_emblem_yellow_as_the_owner_asked(self):
        # 94 is the code for bright blue and 93 the one for bright yellow.
        self.assertEqual(banner.ARTWORK_COLOUR, "\x1b[94m")
        self.assertEqual(banner.EMBLEM_COLOUR, "\x1b[93m")
        self.assertIn(banner.EMBLEM_COLOUR, banner.coloured_artwork())

    def test_the_emblem_is_the_lion_on_the_jacket_of_this_artwork(self):
        # Two lines of the picture, the first character under them, and the first row of
        # dots of the character behind that one (a single dot).
        # With another artwork, or after moving the emblem on purpose, change both lists.
        self.assertEqual(
            banner.EMBLEM, [(22, 54, 58, 4), (23, 53, 58, 4), (24, 55, 55, 4), (24, 56, 56, 1)]
        )
        shown_in_yellow = {}
        for line_number, column in sorted(banner.emblem_characters()):
            shown_in_yellow.setdefault(line_number, []).append(ARTWORK_LINES[line_number][column])
        self.assertEqual(
            {line_number: "".join(characters) for line_number, characters in shown_in_yellow.items()},
            {22: "⢠⢾⣩⣟⢦", 23: "⠘⠯⢝⣯⢺⡕", 24: "⢛"},
        )

    def test_the_lines_of_the_jacket_around_the_emblem_keep_the_colour_of_the_artwork(self):
        # The line above the lion, the one at its right and the one that runs on from
        # under it towards the hand belong to the jacket. Earlier versions coloured
        # them too, and the owner saw yellow on the jacket.
        of_the_emblem = banner.emblem_characters()
        # Above: nothing of line 21 is the emblem's.
        self.assertEqual([column for line_number, column in of_the_emblem if line_number == 21], [])
        # At its right: columns 59 and 60 of lines 22 and 23 are drawn, and not the emblem's.
        for line_number in (22, 23):
            for column in (59, 60):
                self.assertTrue(is_braille(ARTWORK_LINES[line_number][column]))
                self.assertNotIn((line_number, column), of_the_emblem)
        # Under it: of the four characters of line 24, the owner named the first as the
        # lion's and the three behind it as the jacket's, but for one dot: the top left
        # dot of the second character is the lion's too. A terminal colours whole
        # characters, and five of that character's six dots are the jacket's, so in a
        # terminal it keeps the colour of the artwork. Nothing below that line is the emblem's.
        self.assertEqual(ARTWORK_LINES[24][55:59], "⢛⣵⣟⠁")
        self.assertIn((24, 55), of_the_emblem)
        self.assertEqual(banner.raised_dots(ARTWORK_LINES[24][56], 1), 1)
        self.assertEqual(banner.raised_dots(ARTWORK_LINES[24][56], 4), 6)
        for column in (56, 57, 58):
            self.assertNotIn((24, column), of_the_emblem)
        self.assertEqual(max(line_number for line_number, column in of_the_emblem), 24)
        # In the coloured line: yellow for the one character, then back to the artwork's colour.
        self.assertIn(
            banner.EMBLEM_COLOUR + "⢛" + banner.ARTWORK_COLOUR + "⣵⣟⠁",
            banner.coloured_artwork().split("\n")[24],
        )

    def test_the_name_is_only_coloured_when_a_colour_is_set_for_it(self):
        self.assertEqual(banner.NAME_COLOUR, "")
        self.assertEqual(banner.banner_for(60, colours=True), banner.banner_for(60))
        with mock.patch.object(banner, "NAME_COLOUR", "\x1b[96m"):
            lines = banner.banner_for(60, colours=True).split("\n")
            for plain_line, line in zip(NAME_LINES, lines):
                self.assertEqual(line, "\x1b[96m" + plain_line + banner.NO_COLOUR)
            # The caption keeps the terminal's own colour.
            self.assertNotIn(ESCAPE, lines[-1])

    def test_colours_are_wanted_unless_the_environment_or_the_system_says_no(self):
        with mock.patch.dict(os.environ, COLOURS):
            self.assertTrue(cli.colours_wanted())
        for name, value in (("NO_COLOR", "1"), ("NO_COLOR", "true"), ("NO_COLOR", "0"), ("TERM", "dumb")):
            with self.subTest(variable=name, value=value):
                with mock.patch.dict(os.environ, dict(COLOURS, **{name: value})):
                    self.assertFalse(cli.colours_wanted())
        with mock.patch.dict(os.environ, COLOURS):
            with mock.patch.object(cli, "ON_WINDOWS", True):
                self.assertFalse(cli.colours_wanted())
        # NO_COLOR set but empty asks for nothing: that is how https://no-color.org words it.
        with mock.patch.dict(os.environ, dict(COLOURS, NO_COLOR="")):
            self.assertTrue(cli.colours_wanted())

    def test_show_banner_colours_a_terminal_that_wants_colours_and_no_other(self):
        self.assertEqual(
            shown_by_show_banner(TerminalStandIn(), environment=COLOURS),
            banner.banner_for(100, colours=True) + "\n",
        )
        self.assertEqual(shown_by_show_banner(TerminalStandIn(), environment=PLAIN), banner.banner_for(100) + "\n")
        self.assertEqual(
            shown_by_show_banner(TerminalStandIn(), environment=dict(COLOURS, TERM="dumb")),
            banner.banner_for(100) + "\n",
        )


@unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
class TerminalColourTests(unittest.TestCase):
    """The real script in a terminal that takes colours."""

    maxDiff = None

    def test_a_terminal_that_takes_colours_gets_the_coloured_banner_and_the_plain_report(self):
        piped = helpers.run_cli(["-l", THE_LOG])
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG], colours=True)
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(output, banner.banner_for(100, colours=True) + "\n" + piped[1])
        self.assertNotIn(ESCAPE, piped[1])

    def test_no_colour_code_reaches_json_a_file_or_a_run_without_the_banner(self):
        for args, terminal_for in (
            (["-l", THE_LOG, "--json"], "stdout"),
            (["-l", THE_LOG, "--no-banner"], "stdout"),
            (["-l", THE_LOG], "stderr"),
        ):
            with self.subTest(args=args, terminal_for=terminal_for):
                rc, stdout, stderr = helpers.run_cli_in_a_terminal(args, terminal_for=terminal_for, colours=True)
                self.assertEqual(rc, 0)
                self.assertNotIn(ESCAPE, stdout + stderr)

    def test_with_no_color_set_the_terminal_gets_the_banner_without_colours(self):
        # colours=False makes the helper set NO_COLOR for the script.
        rc, output, stderr = helpers.run_cli_in_a_terminal(["-l", THE_LOG], colours=False)
        self.assertTrue(output.startswith(banner.banner_for(100) + "\n"))
        self.assertNotIn(ESCAPE, output)


class ReadmeTests(unittest.TestCase):
    """
    The README shows both pictures. They are compared with src/banner.py.

    So the pictures are held in place: a character that changes in
    src/banner.py alone, or in the README alone, fails here. Whoever
    replaces a picture on purpose replaces it in both.
    """

    README = (helpers.PROJECT_DIR / "README.md").read_text(encoding="utf-8")
    BLOCK_START = "```text\n"
    BLOCK_END = "\n```"

    def first_block_after(self, heading: str) -> str:
        """Return the text of the first ```text block that follows a heading of the README."""
        after_heading = self.README.split(heading + "\n", 1)[1]
        block = after_heading.split(self.BLOCK_START, 1)[1]
        return block.split(self.BLOCK_END, 1)[0]

    def test_the_block_under_the_title_is_the_name_in_large_letters(self):
        self.assertEqual(self.first_block_after("# " + banner.NAME), banner.NAME_IN_LARGE_LETTERS.rstrip("\n"))

    def test_the_block_of_the_banner_section_is_what_a_wide_terminal_shows(self):
        self.assertEqual(self.first_block_after("### The banner"), banner.banner_for(100))


if __name__ == "__main__":
    unittest.main()
