"""
Starting the tool by its name: the introduction it shows without arguments, and the launcher file `leonis`.

Two things are checked:
- started with no argument at all, the tool says what it is (and shows its
  banner in a terminal) with exit code 0, in the words of cli.introduction;
- the file `leonis` next to src/ runs the same command line as
  `python3 src/main.py`, from any folder and through a link.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import helpers
from helpers import banner, cli

THE_LOG = "sample_logs/windows_auth.jsonl"

# How the tests start the script: the full path of main.py is given to the interpreter.
SCRIPT_COMMAND = f"python3 {helpers.MAIN_SCRIPT}"


class IntroductionTextTests(unittest.TestCase):
    """The text itself, as cli.introduction builds it."""

    def test_it_names_the_tool_says_what_it_reads_and_points_at_the_help(self):
        text = cli.introduction("leonis")
        self.assertTrue(text.startswith(banner.NAME + " reads a log file"))
        for word in ("SSH", "Windows", "web server"):
            self.assertIn(word, text)
        self.assertTrue(text.endswith("Help: leonis -h lists every option.\n"))

    def test_it_says_that_there_is_a_web_interface_and_points_at_a_section_the_readme_has(self):
        text = cli.introduction("leonis")
        self.assertIn('Web interface: the same report in a browser, on this machine only.', text)
        self.assertIn('see "Web interface" in README.md.', text)
        readme = (helpers.PROJECT_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("\n## Web interface\n", readme)

    def test_every_usage_line_starts_with_the_command_and_names_a_flag_that_exists(self):
        text = cli.introduction("leonis")
        usage_lines = [line for line in text.split("\n") if line.startswith("  ")]
        self.assertEqual(len(usage_lines), 4)
        rc, help_page, stderr = helpers.run_cli(["-h"])
        for line in usage_lines:
            with self.subTest(line=line):
                self.assertTrue(line.startswith("  leonis -"))
                for word in line.split():
                    if word.startswith("-"):
                        self.assertIn(word, help_page)

    def test_every_line_that_shows_a_command_shows_the_one_it_was_given(self):
        for command in ("./x", "python3 src/main.py", "'with space/leonis'"):
            with self.subTest(command=command):
                text = cli.introduction(command)
                usage_lines = [line for line in text.split("\n") if line.startswith("  ")]
                self.assertEqual(len(usage_lines), 4)
                for line in usage_lines:
                    self.assertTrue(line.startswith(f"  {command} -"))
                self.assertTrue(text.endswith(f"Help: {command} -h lists every option.\n"))
                # No other command is written anywhere in the text.
                self.assertEqual(text.count(command), 5)

    def test_the_explanations_of_the_usage_lines_start_in_the_same_column(self):
        for command in ("leonis", "./leonis", "python3 src/main.py"):
            with self.subTest(command=command):
                usage_lines = [line for line in cli.introduction(command).split("\n") if line.startswith("  ")]
                columns = set()
                for line in usage_lines:
                    # The explanation is what follows the three spaces behind the padded arguments.
                    arguments, explanation = line.rstrip().rsplit("   ", 1)
                    columns.add(len(line) - len(explanation))
                self.assertEqual(len(columns), 1)

    def test_it_fits_a_terminal_of_80_columns_when_the_command_is_the_bare_name(self):
        for line in cli.introduction("leonis").split("\n"):
            self.assertLess(len(line), 80)

    def test_it_is_plain_ascii_so_every_output_can_hold_it(self):
        self.assertTrue(cli.introduction("leonis").isascii())


class ReadmeTests(unittest.TestCase):
    def test_the_readme_shows_the_introduction_as_the_tool_prints_it(self):
        # The first ```text block under the heading of the README's section on the command.
        readme = (helpers.PROJECT_DIR / "README.md").read_text(encoding="utf-8")
        section = readme.split("### The `leonis` command\n", 1)[1]
        block = section.split("```text\n", 1)[1].split("\n```", 1)[0]
        self.assertEqual(block + "\n", cli.introduction("leonis"))


class CommandNameTests(unittest.TestCase):
    """cli.command_name: a command that starts the tool again, worked out from how it was started."""

    def command_for(self, started_as: str, found_on_path=None, on_windows: bool = False) -> str:
        """Ask command_name as if the tool had been started by `started_as`, with the shell finding `found_on_path` for its name."""
        with mock.patch.object(cli.sys, "argv", [started_as]):
            with mock.patch.object(cli.shutil, "which", return_value=found_on_path):
                with mock.patch.object(cli, "ON_WINDOWS", on_windows):
                    return cli.command_name()

    def test_a_script_is_python3_and_its_path_as_typed(self):
        for started_as in ("src/main.py", "./src/main.py", "/somewhere/leonis/src/main.py", "main.py"):
            with self.subTest(started_as=started_as):
                self.assertEqual(self.command_for(started_as), f"python3 {started_as}")

    def test_a_script_under_another_name_is_still_a_script(self):
        self.assertEqual(self.command_for("src/analyze.py"), "python3 src/analyze.py")

    def test_a_launcher_the_shell_finds_by_its_name_is_called_by_its_name(self):
        launcher = str(helpers.LAUNCHER)
        self.assertEqual(self.command_for(launcher, found_on_path=launcher), "leonis")

    def test_a_launcher_started_by_its_path_is_called_by_that_path(self):
        for started_as in ("./leonis", "../leonis/leonis", "/somewhere/leonis/leonis"):
            with self.subTest(started_as=started_as):
                self.assertEqual(self.command_for(started_as), started_as)

    def test_a_bare_file_name_the_shell_does_not_find_was_handed_to_python(self):
        # `python3 leonis` in the tool's folder: "leonis" alone would be "command not found".
        self.assertEqual(self.command_for("leonis"), "python3 leonis")

    def test_another_program_of_the_same_name_on_the_path_does_not_count(self):
        launcher = str(helpers.LAUNCHER)
        self.assertEqual(self.command_for(launcher, found_on_path="/usr/bin/leonis"), launcher)
        self.assertEqual(self.command_for("leonis", found_on_path="/usr/bin/leonis"), "python3 leonis")

    def test_a_path_the_shell_would_cut_in_two_is_put_in_quotes(self):
        self.assertEqual(self.command_for("with space/leonis"), "'with space/leonis'")
        self.assertEqual(self.command_for("with space/src/main.py"), "python3 'with space/src/main.py'")
        self.assertEqual(self.command_for("/a path/with $dollar/leonis"), "'/a path/with $dollar/leonis'")

    def test_on_windows_every_file_is_handed_to_python(self):
        self.assertEqual(self.command_for("leonis", on_windows=True), "python leonis")
        self.assertEqual(self.command_for("src/main.py", on_windows=True), "python src/main.py")


class NoArgumentTests(unittest.TestCase):
    """The real script, started with no argument at all."""

    maxDiff = None

    def test_in_a_pipe_it_prints_the_introduction_alone_with_exit_code_0(self):
        self.assertEqual(helpers.run_cli([]), (0, cli.introduction(SCRIPT_COMMAND), ""))

    @unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
    def test_in_a_terminal_the_banner_stands_above_it_with_an_empty_line_between(self):
        rc, output, stderr = helpers.run_cli_in_a_terminal([])
        self.assertEqual((rc, stderr), (0, ""))
        self.assertEqual(output, banner.banner_for(100) + "\n\n" + cli.introduction(SCRIPT_COMMAND))

    @unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
    def test_in_a_terminal_that_takes_colours_the_banner_is_coloured_and_the_text_is_not(self):
        rc, output, stderr = helpers.run_cli_in_a_terminal([], colours=True)
        self.assertEqual(output, banner.banner_for(100, colours=True) + "\n\n" + cli.introduction(SCRIPT_COMMAND))

    @unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
    def test_a_terminal_too_narrow_for_the_banner_gets_the_introduction_alone(self):
        rc, output, stderr = helpers.run_cli_in_a_terminal([], columns=30)
        self.assertEqual((rc, output, stderr), (0, cli.introduction(SCRIPT_COMMAND), ""))

    @unittest.skipUnless(helpers.TERMINAL_AVAILABLE, "needs a pseudo-terminal, which only Unix has")
    def test_a_terminal_that_cannot_show_the_banner_gets_the_introduction_without_an_empty_line_in_front(self):
        rc, output, stderr = helpers.run_cli_in_a_terminal([], output_encoding="ascii")
        self.assertEqual((rc, output, stderr), (0, cli.introduction(SCRIPT_COMMAND), ""))

    def test_one_argument_is_enough_to_leave_the_introduction(self):
        # Arguments without a log stay a usage error; the help page stays the help page.
        rc, stdout, stderr = helpers.run_cli(["--json"])
        self.assertEqual((rc, stdout), (2, ""))
        rc, stdout, stderr = helpers.run_cli(["-h"])
        self.assertEqual(rc, 0)
        self.assertNotEqual(stdout, cli.introduction(SCRIPT_COMMAND))


class LauncherTests(unittest.TestCase):
    """The file `leonis`."""

    maxDiff = None

    def test_it_gives_the_same_report_as_the_script(self):
        for args in (["-l", THE_LOG], ["-l", THE_LOG, "--json"], ["--self-test"]):
            with self.subTest(args=args):
                self.assertEqual(helpers.run_launcher(args), helpers.run_cli(args))

    def test_its_help_page_and_usage_errors_call_the_program_leonis(self):
        rc, stdout, stderr = helpers.run_launcher(["-h"])
        self.assertEqual(rc, 0)
        self.assertTrue(stdout.startswith("usage: leonis "))
        rc, stdout, stderr = helpers.run_launcher(["--sweep"])
        self.assertEqual((rc, stdout), (2, ""))
        self.assertIn("leonis: error:", stderr)

    def test_without_arguments_its_introduction_shows_the_path_it_was_started_by(self):
        # A PATH that holds no leonis, whatever the person who runs the tests has set up.
        with tempfile.TemporaryDirectory() as empty_folder:
            rc, stdout, stderr = helpers.run_launcher([], path=empty_folder)
        self.assertEqual((rc, stdout, stderr), (0, cli.introduction(str(helpers.LAUNCHER)), ""))

    def test_found_on_the_path_its_introduction_shows_the_bare_name(self):
        rc, stdout, stderr = helpers.run_launcher([], path=helpers.PROJECT_DIR)
        self.assertEqual((rc, stdout, stderr), (0, cli.introduction("leonis"), ""))

    def test_started_by_its_bare_name_through_python_its_introduction_says_python3(self):
        # `python3 leonis` in the tool's folder, with no leonis on PATH.
        with tempfile.TemporaryDirectory() as empty_folder:
            rc, stdout, stderr = helpers.run_launcher([], path=empty_folder, started_as="leonis")
        self.assertEqual((rc, stdout, stderr), (0, cli.introduction("python3 leonis"), ""))

    def test_a_reader_that_leaves_ends_it_quietly_as_it_does_the_script(self):
        # The launcher calls main.main(), which is where a closed pipe is caught.
        self.assertEqual(helpers.run_cli_for_a_reader_that_left(["-l", THE_LOG], script=helpers.LAUNCHER), (0, ""))

    def test_it_passes_the_exit_codes_on(self):
        self.assertEqual(helpers.run_launcher(["-l", "no-such-file.log"])[0], 1)
        self.assertEqual(helpers.run_launcher(["--no-such-flag"])[0], 2)

    def test_it_works_from_another_folder(self):
        with tempfile.TemporaryDirectory() as elsewhere:
            rc, stdout, stderr = helpers.run_launcher(["--self-test", "--json"], cwd=elsewhere)
            self.assertEqual((rc, stderr), (0, ""))
            self.assertIn("scenarios", json.loads(stdout))
            # A relative path is read from the folder the person is in, as for every program.
            log = helpers.PROJECT_DIR / THE_LOG
            rc, stdout, stderr = helpers.run_launcher(["-l", str(log), "--json"], cwd=elsewhere)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(stdout), json.loads(helpers.run_cli(["-l", THE_LOG, "--json"])[1]))

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs links, as Unix has them")
    def test_it_works_through_a_link_in_a_folder_of_the_path(self):
        with tempfile.TemporaryDirectory() as folder:
            link = Path(folder) / "leonis"
            os.symlink(helpers.LAUNCHER, link)
            # Started by the link: src/ is still found, and the bare name is the command.
            rc, stdout, stderr = helpers.run_launcher([], path=folder, started_as=link, cwd=folder)
            self.assertEqual((rc, stdout, stderr), (0, cli.introduction("leonis"), ""))
            rc, stdout, stderr = helpers.run_launcher(["--self-test", "--json"], started_as=link, cwd=folder)
            self.assertEqual((rc, stderr), (0, ""))

    def test_it_leaves_no_pycache_folder_behind(self):
        # A copy of the launcher and of src/, started without -B and without the variable the other tests set.
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "leonis"
            copy.mkdir()
            shutil.copy(helpers.LAUNCHER, copy / "leonis")
            shutil.copytree(helpers.SRC_DIR, copy / "src", ignore=shutil.ignore_patterns("__pycache__"))
            environment = helpers.cli_environment()
            del environment["PYTHONDONTWRITEBYTECODE"]
            completed = subprocess.run(
                [sys.executable, str(copy / "leonis"), "--self-test", "--json"],
                cwd=folder, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
            )
            self.assertEqual((completed.returncode, completed.stderr), (0, b""))
            self.assertEqual([str(path) for path in copy.rglob("__pycache__")], [])

    def test_a_copy_without_src_next_to_it_says_so_in_one_line(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "leonis"
            shutil.copy(helpers.LAUNCHER, copy)
            # Another main.py lies next to the copy: it must not be started in the tool's place.
            (Path(folder) / "main.py").write_text("print('some other program')\n", encoding="utf-8")
            rc, stdout, stderr = helpers.run_launcher(["--self-test"], started_as=copy, cwd=folder)
            self.assertEqual((rc, stdout), (1, ""))
            self.assertEqual(len(stderr.splitlines()), 1)
            self.assertTrue(stderr.startswith("leonis: "))
            self.assertIn("was not found", stderr)

    @unittest.skipUnless(os.name == "posix" and shutil.which("python3"), "needs a Unix shell that finds python3")
    def test_it_can_be_started_as_a_program_of_its_own(self):
        # Its first line names the interpreter, and the file is marked as a program.
        self.assertTrue(helpers.LAUNCHER.read_text(encoding="utf-8").startswith("#!/usr/bin/env python3\n"))
        self.assertTrue(os.access(helpers.LAUNCHER, os.X_OK))
        completed = subprocess.run(
            [str(helpers.LAUNCHER), "-l", THE_LOG, "--json"],
            cwd=str(helpers.PROJECT_DIR),
            env=helpers.cli_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
        self.assertEqual((completed.returncode, completed.stderr), (0, b""))
        self.assertEqual(json.loads(completed.stdout), json.loads(helpers.run_cli(["-l", THE_LOG, "--json"])[1]))


if __name__ == "__main__":
    unittest.main()
