"""
The IOC list: single addresses and CIDR ranges, comments, rejected lines, and reading it from a file.

detection.IocList takes the lines of a list and answers one question with
match(ip): which entry of the list does this address fall under, if any?
detection.load_iocs reads the lines from a file first.

Run from the leonis/ folder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import ipaddress
import random
import tempfile
import unittest
from pathlib import Path

import helpers
from helpers import detection, parsing

THE_IOC_LIST = helpers.PROJECT_DIR / "iocs" / "bad_ips.txt"


class SingleAddressTests(unittest.TestCase):
    def test_a_listed_address_matches_and_the_entry_comes_back(self):
        ioc = detection.IocList(["203.0.113.5", "198.51.100.23"])
        self.assertEqual(ioc.match("203.0.113.5"), "203.0.113.5")
        self.assertEqual(ioc.match("198.51.100.23"), "198.51.100.23")

    def test_an_address_that_is_not_listed_does_not_match(self):
        ioc = detection.IocList(["203.0.113.5"])
        # One digit off on either side, and something that is no address at all.
        for other in ("203.0.113.4", "203.0.113.6", "2001:db8::5", "scanner.example", "", "-"):
            with self.subTest(other=other):
                self.assertIsNone(ioc.match(other))

    def test_an_empty_list_matches_nothing(self):
        for ioc in (detection.IocList(), detection.IocList([])):
            self.assertIsNone(ioc.match("203.0.113.5"))
            self.assertEqual(ioc.rejected, [])

    def test_list_and_question_may_write_one_address_differently(self):
        # The list keeps every address in the standard spelling of
        # parsing.normalize_ip and puts the question into it too. What comes
        # back is the entry as the list wrote it.
        ioc = detection.IocList(["::ffff:10.0.0.5", "2001:DB8:0:0:0:0:0:5"])
        for asked in ("10.0.0.5", "::ffff:10.0.0.5", "::FFFF:A00:5"):
            with self.subTest(asked=asked):
                self.assertEqual(ioc.match(asked), "::ffff:10.0.0.5")
        for asked in ("2001:db8::5", "2001:DB8::5", "2001:0db8:0000:0000:0000:0000:0000:0005"):
            with self.subTest(asked=asked):
                self.assertEqual(ioc.match(asked), "2001:DB8:0:0:0:0:0:5")

    def test_an_address_written_twice_is_one_entry_and_the_first_spelling_is_kept(self):
        ioc = detection.IocList(["10.0.0.5", "::ffff:10.0.0.5", "10.0.0.5"])
        self.assertEqual(ioc.addresses, {"10.0.0.5": "10.0.0.5"})


class RangeTests(unittest.TestCase):
    def test_every_address_of_a_range_matches_and_its_neighbours_do_not(self):
        # 198.51.100.0/24 is 198.51.100.0 to 198.51.100.255.
        ioc = detection.IocList(["198.51.100.0/24"])
        for inside in ("198.51.100.0", "198.51.100.1", "198.51.100.23", "198.51.100.255"):
            with self.subTest(inside=inside):
                self.assertEqual(ioc.match(inside), "198.51.100.0/24")
        for outside in ("198.51.99.255", "198.51.101.0", "203.0.113.5"):
            with self.subTest(outside=outside):
                self.assertIsNone(ioc.match(outside))

    def test_an_address_in_ipv6_form_is_found_in_an_ipv4_range(self):
        ioc = detection.IocList(["198.51.100.0/24"])
        self.assertEqual(ioc.match("::ffff:198.51.100.23"), "198.51.100.0/24")

    def test_an_ipv4_range_written_the_ipv6_way_holds_ipv4_addresses(self):
        # "::ffff:198.51.100.0/120" is 198.51.100.0/24 in the IPv6 spelling of
        # IPv4 addresses. Events carry plain IPv4 addresses, so kept as an
        # IPv6 range the entry would sit on the list and never match.
        ioc = detection.IocList(["::ffff:198.51.100.0/120", "::ffff:203.0.113.5/128"])
        for inside in ("198.51.100.0", "198.51.100.255", "::ffff:198.51.100.23"):
            with self.subTest(inside=inside):
                self.assertEqual(ioc.match(inside), "::ffff:198.51.100.0/120")
        self.assertEqual(ioc.match("203.0.113.5"), "::ffff:203.0.113.5/128")
        for outside in ("198.51.99.255", "198.51.101.0", "203.0.113.4", "203.0.113.6", "2001:db8::5"):
            with self.subTest(outside=outside):
                self.assertIsNone(ioc.match(outside))
        self.assertEqual(ioc.rejected, [])
        self.assertEqual(ioc.ranges[6], [])

        # "::ffff:0:0/96" is every IPv4 address there is.
        self.assertEqual(detection.IocList(["::ffff:0:0/96"]).match("192.0.2.1"), "::ffff:0:0/96")
        # A shorter prefix also holds IPv6 addresses that are no IPv4 address. It stays an IPv6 range.
        self.assertEqual(detection.IocList(["::ffff:0:0/95"]).match("::fffe:0:1"), "::ffff:0:0/95")

    def test_an_entry_that_does_not_name_the_first_address_means_the_same_range(self):
        ioc = detection.IocList(["198.51.100.7/24"])
        self.assertEqual(ioc.match("198.51.100.200"), "198.51.100.7/24")
        self.assertIsNone(ioc.match("198.51.101.7"))
        self.assertEqual(ioc.rejected, [])

    def test_a_range_of_one_address(self):
        ioc = detection.IocList(["203.0.113.5/32"])
        self.assertEqual(ioc.match("203.0.113.5"), "203.0.113.5/32")
        self.assertIsNone(ioc.match("203.0.113.6"))

    def test_an_ipv6_range(self):
        ioc = detection.IocList(["2001:db8:aa::/48"])
        self.assertEqual(ioc.match("2001:db8:aa::1"), "2001:db8:aa::/48")
        self.assertEqual(ioc.match("2001:DB8:AA:ffff:ffff:ffff:ffff:ffff"), "2001:db8:aa::/48")
        self.assertIsNone(ioc.match("2001:db8:ab::1"))
        self.assertIsNone(ioc.match("2001:db8:a9:ffff:ffff:ffff:ffff:ffff"))

    def test_ipv4_and_ipv6_ranges_are_kept_apart(self):
        # As plain numbers 0.0.0.5 and ::5 are both 5. They are still
        # different addresses, so a range of one kind never holds the other.
        self.assertIsNone(detection.IocList(["::/64"]).match("0.0.0.5"))
        self.assertIsNone(detection.IocList(["0.0.0.0/8"]).match("::5"))

    def test_the_right_one_of_several_ranges_is_found(self):
        entries = ["203.0.113.0/28", "192.0.2.0/25", "198.51.100.64/26", "10.0.0.0/8"]
        ioc = detection.IocList(entries)
        self.assertEqual(ioc.match("10.200.3.4"), "10.0.0.0/8")
        self.assertEqual(ioc.match("192.0.2.127"), "192.0.2.0/25")
        self.assertEqual(ioc.match("198.51.100.64"), "198.51.100.64/26")
        self.assertEqual(ioc.match("203.0.113.15"), "203.0.113.0/28")
        # In the gaps between them, before the first and after the last.
        for outside in ("9.255.255.255", "11.0.0.0", "192.0.2.128", "198.51.100.63", "198.51.100.128",
                        "203.0.113.16", "224.0.0.1"):
            with self.subTest(outside=outside):
                self.assertIsNone(ioc.match(outside))

    def test_a_range_inside_a_bigger_one_is_dropped_and_the_bigger_one_answers(self):
        ioc = detection.IocList(["10.1.2.0/24", "10.0.0.0/8", "10.1.0.0/16", "10.0.0.0/8"])
        self.assertEqual(ioc.match("10.1.2.3"), "10.0.0.0/8")
        self.assertEqual(ioc.match("10.9.9.9"), "10.0.0.0/8")
        self.assertEqual(ioc.ranges[4], [(int(ipaddress.ip_address("10.0.0.0")),
                                          int(ipaddress.ip_address("10.255.255.255")), "10.0.0.0/8")])

    def test_a_single_address_answers_before_a_range_that_holds_it(self):
        ioc = detection.IocList(["198.51.100.0/24", "198.51.100.23"])
        self.assertEqual(ioc.match("198.51.100.23"), "198.51.100.23")
        self.assertEqual(ioc.match("198.51.100.24"), "198.51.100.0/24")

    def test_match_agrees_with_a_plain_check_of_every_range(self):
        # The same question asked the slow, obvious way: look at every range
        # in turn. The numbers are random but the seed is fixed, so every run
        # tests the same lists.
        rng = random.Random(20260710)
        for round_number in range(40):
            entries = []
            for _ in range(rng.randint(1, 30)):
                prefix = rng.choice((8, 12, 16, 20, 24, 28, 30, 32))
                entries.append(f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.0/{prefix}")
            networks = [ipaddress.ip_network(entry, strict=False) for entry in entries]
            ioc = detection.IocList(entries)

            for _ in range(50):
                # Half of the questions are aimed at a listed range, so that both answers come up often.
                if rng.random() < 0.5:
                    network = rng.choice(networks)
                    address = network.network_address + rng.randrange(network.num_addresses)
                else:
                    address = ipaddress.ip_address(rng.randrange(2 ** 32))
                expected = any(address in network for network in networks)
                with self.subTest(round_number=round_number, address=str(address)):
                    self.assertEqual(ioc.match(str(address)) is not None, expected)


class ListFormatTests(unittest.TestCase):
    LINES = [
        "# addresses seen in last week's incident",
        "",
        "203.0.113.5",
        "   ",
        "  198.51.100.0/24   # a whole hosting range",
        "192.0.2.77# no space before the comment",
        "bad-host.example",
        "\t#indented comment",
        "203.0.113.999",
        "203.0.113.5 extra words",
        "bad-host.example  # with a comment",
    ]
    REJECTED = [
        "bad-host.example",
        "203.0.113.999",
        "203.0.113.5 extra words",
        "bad-host.example  # with a comment",
    ]

    def test_comments_and_blank_lines_are_skipped_without_a_word(self):
        messages = []
        ioc = detection.IocList(self.LINES, on_skip=messages.append)
        self.assertEqual(ioc.match("203.0.113.5"), "203.0.113.5")
        self.assertEqual(ioc.match("198.51.100.23"), "198.51.100.0/24")
        self.assertEqual(ioc.match("192.0.2.77"), "192.0.2.77")
        self.assertEqual(sorted(ioc.addresses), ["192.0.2.77", "203.0.113.5"])
        # No message mentions a line that was only a comment.
        self.assertEqual(messages, ["Skipping invalid IOC entry: " + line for line in self.REJECTED])

    def test_lines_that_are_no_entry_are_collected_in_file_order(self):
        # Once per line, not once per different entry: bad-host.example is there twice.
        self.assertEqual(detection.IocList(self.LINES).rejected, self.REJECTED)

    def test_control_characters_in_a_rejected_line_are_replaced(self):
        # main() prints the message. An escape character in it could clear the screen.
        messages = []
        ioc = detection.IocList(["bad\x1b[2Jhost  # copied\x07 from a feed", "203.0.113.5"], on_skip=messages.append)
        self.assertEqual(ioc.rejected, ["bad?[2Jhost  # copied? from a feed"])
        self.assertEqual(messages, ["Skipping invalid IOC entry: bad?[2Jhost  # copied? from a feed"])
        self.assertEqual(ioc.match("203.0.113.5"), "203.0.113.5")

    def test_an_entry_that_is_reported_carries_no_control_character(self):
        # "%" and a zone name may follow an IPv6 address, and Python's
        # ipaddress accepts any character in that name. The entry is
        # repeated in the details of an IOC Match.
        ioc = detection.IocList(["fe80::%\x1b[2J/10"])
        self.assertEqual(ioc.rejected, [])
        self.assertEqual(ioc.match("fe80::1"), "fe80::%?[2J/10")
        # A tab between an entry and its comment is a space like any other.
        self.assertEqual(detection.IocList(["203.0.113.5\t# note"]).match("203.0.113.5"), "203.0.113.5")

    def test_the_second_block_of_control_characters_and_the_separators_are_replaced_too(self):
        # U+0080 to U+009F and the two line separators U+2028 and U+2029
        # (see parsing.replace_control_characters): in a line that is
        # rejected, and in an entry that a finding repeats.
        messages = []
        ioc = detection.IocList(["bad\u009b2Jhost  # copied\u2028 from a feed", "fe80::%\u0085\u2029/10"],
                                on_skip=messages.append)
        self.assertEqual(ioc.rejected, ["bad?2Jhost  # copied? from a feed"])
        self.assertEqual(messages, ["Skipping invalid IOC entry: bad?2Jhost  # copied? from a feed"])
        self.assertEqual(ioc.match("fe80::1"), "fe80::%??/10")

    def test_without_on_skip_nothing_is_printed(self):
        printed = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(errors):
            detection.IocList(self.LINES)
            detection.IocList(self.LINES, on_skip=None)
        self.assertEqual((printed.getvalue(), errors.getvalue()), ("", ""))

    def test_on_skip_can_be_passed_as_the_second_argument(self):
        by_position = []
        detection.IocList(self.LINES, by_position.append)
        self.assertEqual(len(by_position), 4)

    def test_an_on_skip_that_counts_as_false_is_still_called(self):
        counter = helpers.SkipCounter()
        self.assertFalse(counter)
        detection.IocList(self.LINES, on_skip=counter)
        self.assertEqual(counter.count, 4)

    def test_what_is_not_an_address_or_a_range_is_rejected(self):
        for line in ("bad-host.example", "203.0.113.999", "198.51.100.0/33", "198.51.100.0/", "/24",
                     "203.0.113.5, 203.0.113.6", "203.0.113.5-203.0.113.9"):
            with self.subTest(line=line):
                ioc = detection.IocList([line])
                self.assertEqual(ioc.rejected, [line])
                self.assertEqual((ioc.addresses, ioc.ranges), ({}, {4: [], 6: []}))

    def test_any_container_of_entries_will_do(self):
        for entries in (["203.0.113.5"], ("203.0.113.5",), {"203.0.113.5"}, iter(["203.0.113.5"])):
            self.assertEqual(detection.IocList(entries).match("203.0.113.5"), "203.0.113.5")


class AsIocListTests(unittest.TestCase):
    def test_a_list_is_handed_back_as_it_is(self):
        ioc = detection.IocList(["203.0.113.5"])
        self.assertIs(detection.as_ioc_list(ioc), ioc)

    def test_none_is_an_empty_list(self):
        self.assertIsNone(detection.as_ioc_list(None).match("203.0.113.5"))

    def test_entries_are_built_into_a_list(self):
        entries = {"203.0.113.5", "198.51.100.0/24", "not an entry"}
        ioc = detection.as_ioc_list(entries)
        self.assertEqual(ioc.match("198.51.100.23"), "198.51.100.0/24")
        self.assertEqual(ioc.rejected, ["not an entry"])
        # The caller's own container is left as it was.
        self.assertEqual(entries, {"203.0.113.5", "198.51.100.0/24", "not an entry"})


class LoadIocsTests(unittest.TestCase):
    def test_the_shipped_ioc_list(self):
        messages = []
        ioc = detection.load_iocs(THE_IOC_LIST, on_skip=messages.append)
        self.assertEqual(ioc.addresses, {"185.10.10.10": "185.10.10.10", "45.33.32.156": "45.33.32.156"})
        self.assertEqual(ioc.ranges, {4: [], 6: []})
        self.assertEqual((ioc.rejected, messages), ([], []))

    def test_the_fixture_with_rejected_lines(self):
        messages = []
        ioc = detection.load_iocs(helpers.FIXTURES_DIR / "iocs_with_rejects.txt", on_skip=messages.append)
        self.assertEqual(sorted(ioc.addresses), ["192.0.2.77", "203.0.113.50"])
        self.assertEqual(ioc.match("198.51.100.23"), "198.51.100.0/24")
        self.assertEqual(ioc.rejected, ["bad-host.example", "203.0.113.999"])
        self.assertEqual(messages, [
            "Skipping invalid IOC entry: bad-host.example",
            "Skipping invalid IOC entry: 203.0.113.999",
        ])

    def test_the_path_may_be_given_as_text(self):
        path = helpers.write_temp_file(self, b"203.0.113.5\n")
        self.assertEqual(detection.load_iocs(str(path)).match("203.0.113.5"), "203.0.113.5")

    # The IOC list is read by the same code as a log, so the same rules hold:
    # UTF-8 or UTF-16, a byte order mark is not part of the text, and a file
    # that cannot be read is an AnalyzerError.
    def test_utf16_and_utf8_lists_with_a_byte_order_mark_are_read(self):
        entries = "203.0.113.5\r\n198.51.100.0/24\r\n"
        lists = {
            "UTF-16, low byte first": b"\xff\xfe" + entries.encode("utf-16-le"),
            "UTF-16, high byte first": b"\xfe\xff" + entries.encode("utf-16-be"),
            "UTF-8 with a mark": b"\xef\xbb\xbf" + entries.encode("utf-8"),
        }
        for description, content in lists.items():
            with self.subTest(encoding=description):
                # A mark left in front of the first entry would get that entry rejected.
                ioc = detection.load_iocs(helpers.write_temp_file(self, content))
                self.assertEqual(ioc.match("203.0.113.5"), "203.0.113.5")
                self.assertEqual(ioc.match("198.51.100.9"), "198.51.100.0/24")
                self.assertEqual(ioc.rejected, [])

    def test_missing_file_raises_an_analyzer_error_and_on_skip_hears_nothing(self):
        path = Path("no_such_folder") / "missing.txt"
        messages = []
        with self.assertRaises(parsing.AnalyzerError) as caught:
            detection.load_iocs(path, on_skip=messages.append)
        self.assertEqual(str(caught.exception), f"[!] File Not Found: {path}")
        self.assertEqual(messages, [])

    def test_a_list_that_is_not_text_raises_an_analyzer_error(self):
        path = helpers.write_temp_file(self, b"203.0.113.5\n\xe9\n")
        with self.assertRaises(parsing.AnalyzerError) as caught:
            detection.load_iocs(path)
        self.assertEqual(
            str(caught.exception),
            f"[!] Could not read {path} as text (expected UTF-8 or UTF-16)",
        )

    def test_a_folder_in_place_of_the_list_raises_an_analyzer_error(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name)
        reason = helpers.why_opening_fails(path, "rb")
        with self.assertRaises(parsing.AnalyzerError) as caught:
            detection.load_iocs(path)
        self.assertEqual(str(caught.exception), f"[!] Could not read {path}: {reason}")


if __name__ == "__main__":
    unittest.main()
