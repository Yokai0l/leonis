# Changelog

## 1.0

The first release. What the tool can do:

**Reading logs**
- Reads Linux SSH logs with traditional syslog times or RFC 3339 times, from `sshd`, `sshd-session` and `sshd-auth`: successful and failed logins with any method, `Invalid user` lines, and `message repeated N times` lines. Other sshd lines about the same logins are recognised and left out.
- Reads Windows logon events 4624 and 4625 as JSON lines or raw `.evtx` files (the latter with the optional `python-evtx` package), with the failure reason from `Status` and `SubStatus`.
- Reads web server access logs of nginx and Apache in the combined and common formats.
- Reads one file that mixes the three kinds. Reads UTF-8 and UTF-16 files.
- Takes the SSH source address from the part of the line only sshd writes, so a forged address in a user name is never blamed.
- Replaces control characters in everything taken from a log, so a log cannot change what the terminal shows.

**Rules**
- Eight rules for logins: IOC Match, Suspicious Login Success, Brute Force, Slow Brute Force, Password Spraying, Multi-Host Targeting, Log Injection Attempt, and Distributed Brute Force (per account).
- Five rules for web servers: Possible Web Login Success, Web Login Brute Force, Sensitive File Request, Web Scanning, Scanner Tool Seen.
- One severity policy for every rule: CRITICAL only when a login succeeded.
- An IOC list of single addresses and address ranges, with comments.
- Failed SSH key offers are not counted as password guesses.
- Every threshold and the time window can be set on the command line; extra web login pages can be named with `--web-login-path`.

**Reports**
- A text report with a header that counts what was read and what was found, one block per flagged address or account, and the closest MITRE ATT&CK technique for each finding.
- Evidence for every finding: the line numbers of the log and the time span.
- An "almost flagged" section for what stayed just under a threshold.
- A threshold sweep (`--sweep`): how many sources each rule would flag at other thresholds.
- A JSON report (`--json`, `--output`) with the same content; with `--json`, stdout holds only the JSON.
- Lines that were not recognised are counted, and listed with `--show-skipped`.
- In a terminal, the banner of the tool stands in front of the report: its artwork and the name Leonis in large letters. A file, a pipe and `--json` never get it, and `--no-banner` switches it off. Where the terminal takes colours, the artwork is blue and its lion emblem yellow (setting `NO_COLOR` switches the colours off).
- `./leonis` starts the tool under its name. Started without any argument, the tool shows its banner and says what it does, how it is run, that it has a web interface, and where the help is.

**Self-test**
- `--self-test` runs 23 small made-up attacks through the real rules, each built to slip past one rule, and shows which are caught, almost caught or missed.

**Web interface** (optional, for use on your own machine only)
- An API (`api/`, built with FastAPI) that takes an uploaded log and returns the report of `--json` unchanged. It also answers the demo logs and the self-test, keeps nothing of an upload, and refuses requests that pages of other sites make a browser send.
- A dashboard (`dashboard/`, an Angular app) that the API serves: upload a log or try a demo log, read the findings as cards with filters, see the threshold sweep as bar charts, open a report the command line saved, and download the JSON. Its start page shows the tool's banner.
- An uploaded log may be 20 MiB at most and an IOC list 1 MiB. Raw `.evtx` files stay with the command line.

**Other**
- The command line needs the standard library only, Python 3.10 or newer. The web interface has installs of its own.
- Three test suites: 875 tests of the engine and the command line (`unittest`, with saved output of real runs), 217 of the API and 241 of the dashboard.
- Demo logs for SSH and for a web server, with an IOC list for them.
