# Leonis

```text
██╗     ███████╗ ██████╗ ███╗   ██╗██╗███████╗
██║     ██╔════╝██╔═══██╗████╗  ██║██║██╔════╝
██║     █████╗  ██║   ██║██╔██╗ ██║██║███████╗
██║     ██╔══╝  ██║   ██║██║╚██╗██║██║╚════██║
███████╗███████╗╚██████╔╝██║ ╚████║██║███████║
╚══════╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝╚══════╝
```

Leonis is a SOC log analyzer: a command-line Python tool that reads one log file and reports the source addresses (and accounts) that look like an attack. It reads three kinds of log: Linux SSH logs, Windows logon events, and the access logs of the web servers nginx and Apache. Every finding names its rule, its severity, the closest MITRE ATT&CK technique and the lines of the log it is based on.

Version 1.0. The command line needs Python 3.10 or newer and nothing else (reading raw Windows `.evtx` files needs one optional package, see [Logs it reads](#logs-it-reads)). See [Limits](#limits) for what it does not do.

The same report can be read in a browser: an optional [web interface](#web-interface), a small API with a dashboard in front of it, for use on your own machine only. It has installs of its own, and the command line needs none of them.

---

## Contents

- [Quick start](#quick-start)
- [What the report shows](#what-the-report-shows)
- [Rules](#rules)
- [Logs it reads](#logs-it-reads)
- [Web access logs](#web-access-logs)
- [Self-test](#self-test)
- [IOC list](#ioc-list)
- [Command-line flags](#command-line-flags)
- [JSON output](#json-output)
- [Web interface](#web-interface)
- [Files](#files)
- [Tests](#tests)
- [Limits](#limits)
- [What comes next](#what-comes-next)
- [License](#license)

---

## Quick start

Run the tool from the `leonis/` folder. The demo log `sample_logs/modern_auth.log` is a made-up day of SSH logins on four servers, with one example of every SSH rule in it. `iocs/demo_iocs.txt` is a made-up IOC list for it.

```bash
python3 src/main.py -l sample_logs/modern_auth.log -i iocs/demo_iocs.txt
```

Output (complete):

```
=== SOC ANALYSIS REPORT ===

Input: 88 lines read, 60 login events, 13 lines not recognised
Flagged: 7 source IPs, 1 account | CRITICAL 1, HIGH 6, MEDIUM 1 | almost flagged: 3

IP: 198.51.100.90 (external)
Max Severity: CRITICAL
  - [CRITICAL] Suspicious Login Success (T1078): Login as 'deploy' on host 'web02' succeeded after 3 failed logins from this source within 5 minutes (0 against this account; 3 usernames and 1 host tried)
      evidence: lines 78, 80, 82-83 (2026-12-08 14:02:06.072052 to 2026-12-08 14:03:30.595697)
  - [MEDIUM] Password Spraying (T1110.003): Tried 3 usernames on 1 host within 5 minutes: oracle, postgres, test; 3 of them do not exist
      evidence: lines 78, 80, 82 (2026-12-08 14:02:06.072052 to 2026-12-08 14:03:00.490968)
----------------------------------------
IP: 10.20.0.66 (internal)
Max Severity: HIGH
  - [HIGH] Multi-Host Targeting (T1110): Failed logins on 3 hosts within 5 minutes: db01, web01, web02
      evidence: lines 86-88 (2026-12-08 14:30:10.909884 to 2026-12-08 14:31:15.119342)
----------------------------------------
IP: 192.0.2.150 (external)
Max Severity: HIGH
  - [HIGH] IOC Match: Address is on the IOC list (entry 192.0.2.0/24): 1 login event, 0 successful; hosts: web02
      evidence: line 70 (2026-12-08 13:05:20.234220)
----------------------------------------
IP: 198.51.100.23 (external)
Max Severity: HIGH
  - [HIGH] Brute Force (T1110.001): 7 failed logins against user 'root' on host 'web01' within 5 minutes
      evidence: lines 33-35, 37-39 (2026-12-08 10:30:02.359247 to 2026-12-08 10:30:29.987621)
----------------------------------------
IP: 203.0.113.99 (external)
Max Severity: HIGH
  - [HIGH] Log Injection Attempt: Username contains a forged source address (10.20.0.15); the real source is 203.0.113.99; hosts involved: bastion
      evidence: line 49 (2026-12-08 11:20:44.034911)
----------------------------------------
IP: 203.0.113.200 (external)
Max Severity: HIGH
  - [HIGH] IOC Match: Address is on the IOC list (entry 203.0.113.200): 2 login events, 0 successful; hosts: bastion
      evidence: lines 22-23 (2026-12-08 09:55:01.207228 to 2026-12-08 09:55:09.311957)
----------------------------------------
IP: 203.0.113.45 (external)
Max Severity: MEDIUM
  - [MEDIUM] Slow Brute Force (T1110.001): 20 failed logins against user 'admin' on host 'bastion' within 24 hours, at most 1 in any 5 minutes
      evidence: lines 3, 6, 9, 13, 18, 21, 26, 32, 41, 44, 51, 53, 58, 61, 69, 72, 74-75, 84-85 (2026-12-08 08:05:33.217377 to 2026-12-08 14:25:36.805155)
----------------------------------------

=== ACCOUNTS UNDER ATTACK ===
Account: postgres on db01
Max Severity: HIGH
  - [HIGH] Distributed Brute Force (T1110): Account 'postgres' on host 'db01' received failed logins from 5 source IPs within 5 minutes
      evidence: lines 62, 64-67 (2026-12-08 12:40:05.396388 to 2026-12-08 12:42:50.920033)
----------------------------------------

=== ALMOST FLAGGED ===
  - Suspicious Login Success, 10.20.0.32: 2 of 3 failed logins, then a login as 'frank' on host 'web01'
      evidence: lines 27-29 (2026-12-08 10:12:30.730873 to 2026-12-08 10:12:55.940331)
  - Brute Force, 10.20.0.44: 4 of 5 failed logins against user 'erin' on host 'db01' within 5 minutes
      evidence: lines 42-43, 45-46 (2026-12-08 11:05:02.301808 to 2026-12-08 11:06:31.720724)
  - Password Spraying, 203.0.113.77: 2 of 3 usernames tried within 5 minutes: guest, test
      evidence: lines 19-20 (2026-12-08 09:41:12.893041 to 2026-12-08 09:41:25.997770)
```

Other runs to try:

```bash
python3 src/main.py -l sample_logs/web_access.log -i iocs/demo_iocs.txt   # the web demo, see "Web access logs"
python3 src/main.py --self-test                                           # see "Self-test"
python3 src/main.py -l sample_logs/modern_auth.log --sweep                # adds the threshold sweep
python3 src/main.py -l sample_logs/modern_auth.log --json                 # the report as JSON
```

### The `leonis` command

The file `leonis` in the `leonis/` folder starts the same program under the tool's name:

```bash
./leonis -l sample_logs/modern_auth.log -i iocs/demo_iocs.txt
```

`./leonis` and `python3 src/main.py` are one and the same command line. The examples in this README write the second form.

To type just `leonis`, from any folder, put a link to the file into a folder of your `PATH`, for example `ln -s "$PWD/leonis" ~/.local/bin/leonis`. On Windows a file is not started by its first line: type `python leonis ...` there.

Started without any argument, the tool says what it is: its banner (in a terminal, see below), what it does, the four usual ways to run it, that it has a [web interface](#web-interface), and where the help is. That is an answer and not a mistake, so the exit code is 0. Arguments without a log are still a usage error with exit code 2.

```text
Leonis reads a log file and reports the source addresses and accounts that
look like an attack: password guessing in its fast, slow and distributed
forms, password spraying, logins after many failures, scanning of a web
server and more. Every finding names its rule, its severity and the log
lines that prove it.

It reads Linux SSH logs, Windows logon events and web server access logs.

Usage:
  leonis -l LOG               analyse a log file
  leonis -l LOG -i IOC_LIST   also mark the addresses that are on an IOC list
  leonis -l LOG --json        print the report as JSON
  leonis --self-test          run made-up attacks against the rules

Web interface: the same report in a browser, on this machine only. It needs
a setup of its own, once: see "Web interface" in README.md.

Help: leonis -h lists every option.
```

The command in these lines is one that starts the tool again from where it was started, so a line can be copied. It is `leonis` when the shell finds the file by that name. Otherwise it is the path the tool was started by (`./leonis`), with `python3` in front where the file was handed to Python (`python3 src/main.py`, `python3 leonis`), and in quotes where the path holds a space.

### The banner

In a terminal, the tool shows its banner in front of the report: the artwork, the name in large letters, and one line that says what the tool is.

```text
                              ⣀⣤⡶⢒⣒⡻⠟⠉⠉⠉⠶⣮⣳⣄⣀⣀
                            ⣠⡾⠛⢡⣶⠏⣛⠼⢛⠫⠷⠾⣖⢬⣟⣿⠟⠛⠻⣶⡀
                          ⣠⡾⣫⠄⣰⠏⣠⡞⢁⡤⠊⢁⣤⣀⡤⢼⣿⣯⠭⢉⣀ ⠛⣦⡀
                         ⢴⣿⠿⢁⡾⣻⣶⠏  ⢠⣾⠶⣶⣭⣿⣾⡋⠅⠠⣄⡈⠓⢄⢜⣷⢄
                        ⡾⣿⠃⡰⣫⠞⡿⣋⠆⠠ ⡟⣥⡾⣶⣺⣯⣻⣧⡷⣵⢆⠁  ⠢⠻⣯⣆
                       ⡜⢱⠃⡬⣶⡏⡊⠴⠃⣠⢠⡆⣏⡩⠃⠉⠉   ⠈⠫⣾⠸⣆ ⡀⠐⣿⣿⡀
                      ⠘⢨⡯⢎⣼⡵⡺⢇⠎⡰⣡⣡⡇⣹⠃        ⢻⠃⢻⣦⡀⢁⡚⣷⢇
                      ⣀⣿⣴⢿⣿⠟⡠⣫⣤⣴⡛⡟⢸⠿      ⢀⣀⣠⢬⣧⢹⣼⡿⣦⣉⠺⣧
                     ⠈⡝⣿⡏⡸⢻⣟⡿⢿⣻⣩⣿⣭⣯⣥⣶⡦⡀ ⢰⣹⣿⣟⣿⣿⣻⡝⣿⣿⣯⡏⣦⣿⡀
                      ⠋⣿⣧⢱⣿⢹⣿⣿⣥⣿⠲⠿⠛⠋⠙⠉⢳ ⠉⠁⠁⠈⠉⠉ ⢱⣸⡷⣿⠇⣷⣿⡷
                       ⢰⢿⣯⣿⣜⣟⣞⢾⣡               ⣸⣿⣧⢋⣾⣿⣋⠇
                       ⠘⣾⠿⡼⣯⣿⣻⣿⣏      ⣀ ⢀⡀     ⢰⢉⣿⣾⣿⣿⠃
                        ⠘⢦⢹⣯⡻⡿⣶⣬⠎⠄    ⠙⠛⠋⠁ ⣀   ⡌⣸⡿⣿⠏⠈
                           ⠁⢳⣼⣿⣿⢸⢄  ⠈⠈⠉⣉⣉⡉⠉  ⢀⣼⣷⣿⣿⣿⣦⡀
                           ⠰⢿⣷⣾⣿⡁⠁⠻⣦⡀      ⢀⣴⡿⠈⡧⢿⣿⣿ ⠁
                            ⠙⠹⣿⣿⡿⡧⡀⠉⠙⢕⠢⠤⠤⠤⢐⠝⠁ ⣠⢿⣟⠟
                             ⡠⣾⠁⡏⠷⢤⣈⡓⠠⡙⣄⣀⠔⠁⢠⠐⣈⡥⢚⡏⢳⣄
                         ⢀⣠⣴⡿⣿⠃ ⣧⢢⠰⣄⠙⡂⣿⠶⣄⠠⣴⡇⣸⣁⠖⢎⣇ ⢻⣷⣦⡀
                   ⣀⣀⣤⣴⠶⣻⡿⠿⠋⠐⠃  ⢹⣮⡱⣞⠟⢷⣼⠷⣮⢤⣖⣮⡙⠳⡮⣽⡏  ⠁⠉⠻⣷⡶⣤⣀⡀
          ⣀⣀⣤⣤⣤⣶⣶⣿⣿⠛⠛⠋⣡⡾⠋    ⢀⣴⠾ ⢻⣉⢲⡿⠋⢐⡟⠁⡼⠂⢿⡩⣰⡟⣀⡇⠰⢦⣄   ⠙⢦⡝⠻⢿⣶⣤⣤⣀⡀
        ⣼⡟⠋⠉⠙⠛⠉⠉⠈⠈⠉  ⠈⠛⠛⠻⠷⣶⡶⣶⠟⠁  ⠈⢿⠏⣣⡴⡟ ⣼⠃ ⠘⢷⠌⠷⣽⠃  ⠙⢷⣤⣶⡶⠶⠟⠂   ⠉⠙⠻⠿⠿⠶⣶⣶⣄⠁
       ⣼⠏            ⣠⣤⡶⠾⠛⠋⠁      ⠈⢷⢩⠕⡇⢸⠇   ⢀⣀⡁⡟     ⠈⠉⠛⢻⠶⣦⣤⣀         ⠹⡆⣀⣠⣤⡶
      ⣸⠇             ⠘⣷⡀           ⠈⢾⣰⣧⡸ ⢀⡤⠚⡟⣉⣾⠁      ⢠⢾⣩⣟⢦⣨⡿          ⢻⣿⣉ ⣴
     ⢠⡟               ⠘⣷⡀            ⠹⡜⡇⡴⢩⠏ ⢳⣿⠇      ⠘⠯⢝⣯⢺⡕⡿⠁          ⠈⣟⠻⢟⣻
     ⣾⣷                ⠸⣧             ⠙⣇⢀⠆⣰⡧⣪⡉⣀ ⠈⢉⣉⠐⠠⢀ ⢛⣵⣟⠁             ⢹⠲⣾⣽
     ⣿⡟⠧                ⠹⣧             ⠈⢻⠔⠉⢀ ⠄⠈⡉⠙⠛⠻⠿⣶⡄⠡⡾⠋              ⢰⠸⡆⠘⠿
     ⣿                   ⢹⣧          ⠐⢀⠔⠁⢀⠔⠁ ⠤ ⡉⠛⠳⠶⣦⢙⣽⠛⠃               ⡎⢘
     ⢹⡄                   ⢻⣆       ⢀⢤⢶⠁     ⢀⡠⡀⠉⠛⠲⢦⣾⣿⠇  ⠐⡦⠴⠾⠭⠚⠓⠚⠒⠒⣊⣉⣹  ⡇⡅
    ⣴⣿⠶⠋⠉⠉⠁                ⢿⡄⣀⣤⣶⡖⢾⡿⢻⡈⡊⠆      ⣠⠴⣿⣳⣢⠞⢡⡟    ⠘⠒⠒⠊⠉⠉⠉⠉⠉    ⢀⠇⡅
    ⢸⡆                  ⢀⣀⣤⣾⡿⠟⠋⠉⡇⠘⣇⢄⢣⣙⢔⢄⡀  ⣠⠔⠁ ⠉⠉⠉ ⣿⠁                 ⢸
  ⣠ ⣸⣠⡞⠁   ⣠⠔        ⢀⣤⣾⣿⠟⠉⠉    ⢸ ⠹⣎⠊⢣⣯⠶⠔⠒⣿⣿⣦     ⢰⡟                 ⡔⠙⡄ ⢀⡀⠂
  ⣶⡤⣿⡟⠁⢀⣠⣴⠋        ⢀⡴⠛⠛⣿         ⢧ ⠹⣿⡟⠁   ⠈⠋⠁     ⢸⡇               ⡠⡚⠁ ⡇  ⠉⠓
  ⣭⣤⡿⢀⡴⠟⠁ ⢀    ⣀⣤⣶⡾⠋   ⣿      ⣠⣄ ⠈⣷⠴⠛     ⠂       ⢸⡇              ⠊    ⢸
  ⣠⢰⡷⢋⣠⠴⢒⣋⢭⡧⢖⡿⠟⠉⢚⠏     ⢻⡇  ⢠⣶⡆⠻⣟⡤⠖        ⣰⣶⣦     ⢸⡇     ⢀⠠⠔⠈⠁         ⠈⡆ ⠂⠛
  ⢿⣞⡴⢋⣡⡶⠋⠐⠋⠐⠋          ⠸⣷  ⢀⣩⠕⠊⠁          ⡙⠛⠋     ⢸⣧  ⢀⠤⠈⠁              ⢱

               ██╗     ███████╗ ██████╗ ███╗   ██╗██╗███████╗
               ██║     ██╔════╝██╔═══██╗████╗  ██║██║██╔════╝
               ██║     █████╗  ██║   ██║██╔██╗ ██║██║███████╗
               ██║     ██╔══╝  ██║   ██║██║╚██╗██║██║╚════██║
               ███████╗███████╗╚██████╔╝██║ ╚████║██║███████║
               ╚══════╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝╚══════╝
                              SOC log analyzer
```

The banner is for a person at a terminal. It never ends up where a program reads the output or a file keeps it:

- Output that goes into a file (`> report.txt`) or into another program (`| less`) holds the report and nothing else.
- With `--json`, stdout holds the JSON document and nothing else, in a terminal too.
- `--no-banner` switches it off.
- Where the terminal takes colours, the artwork is blue and the lion emblem on the jacket yellow; the name keeps the terminal's own colour. `NO_COLOR` set to any value that is not empty gives the banner without colours, and so do `TERM=dumb` and Windows.
- A terminal narrower than 77 columns gets the name without the artwork, and one narrower than 47 columns gets neither. A picture whose lines wrap is noise.
- An output whose encoding cannot hold the characters gets no banner: Python told to write ASCII (`PYTHONIOENCODING=ascii`), or an old Windows code page. Python itself writes UTF-8 under the plain `C` locale, so that setting alone does not keep the banner away.
- The help page (`-h`) and a usage error come without it.

Both pictures are fixed text in `src/banner.py`; nothing draws them when the tool runs. The examples in this README leave the banner out.

### Sample files

All sample data is made up. Outside addresses come from the ranges set aside for documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), inside addresses from the private ranges.

| File | What it is |
|---|---|
| `sample_logs/modern_auth.log` | 88 SSH lines in the modern format (RFC 3339 times, `sshd-session`) on four hosts: staff logins, a deploy job, cron and sudo lines, and one example of every SSH rule |
| `sample_logs/web_access.log` | 102 lines of a web shop's access log: visitors, a WordPress login attack, an XML-RPC burst, a scanner, requests for secret files |
| `sample_logs/auth.log` | 26 SSH lines in the traditional syslog format, the first sample of the project |
| `sample_logs/windows_auth.jsonl` | 36 Windows logon events (4624 and 4625) as JSON lines |
| `iocs/demo_iocs.txt` | IOC list for the two demo logs: one range and one single address, with comments |
| `iocs/bad_ips.txt` | IOC list for the two older samples |

---

## What the report shows

The parts below are taken from the Quick start output above.

**The header** says what was read and what was found:

```
Input: 88 lines read, 60 login events, 13 lines not recognised
Flagged: 7 source IPs, 1 account | CRITICAL 1, HIGH 6, MEDIUM 1 | almost flagged: 3
```

- `lines read` counts the non-blank lines of the file. `login events` are the SSH and Windows logins found in them. For a web log the line says `web requests` as well (see [Web access logs](#web-access-logs)).
- `lines not recognised` are lines the tool does not read, here the 13 cron and sudo lines. They are only counted. `--show-skipped` lists them at the end of the report. A real `auth.log` is mostly lines about other things, and printing each one would bury the findings.
- `Flagged` counts the source addresses and accounts that have at least one finding. The three severity numbers count each of them once, under its highest severity, so 1 + 6 + 1 = 7 + 1.
- When nothing is flagged the next line is `[+] No suspicious activity detected.` When the file held no login event and no web request at all, the tool says `[!] No login events were recognised in this file (N lines read). This is not the same as a clean log.`: the file may be the wrong one, or in a format the tool does not read.

**One block per flagged source address**, the most severe first, then by address. The label after the address is `external`, `internal`, `loopback` or `unknown` (a host name in place of an address). Internal means a private, link-local or shared range: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`.

```
IP: 198.51.100.23 (external)
Max Severity: HIGH
  - [HIGH] Brute Force (T1110.001): 7 failed logins against user 'root' on host 'web01' within 5 minutes
      evidence: lines 33-35, 37-39 (2026-12-08 10:30:02.359247 to 2026-12-08 10:30:29.987621)
```

Each finding is one line: severity, rule, ATT&CK technique in brackets (when the rule has one), and a sentence with the numbers the rule counted. The **evidence** line under it gives the line numbers of the log the finding is based on (runs written as ranges, at most 50 numbers, then `(+N more)`) and the time of the first and last of them. Here there are 7 failed logins on 6 lines, because line 35 is `message repeated 2 times: [ Failed password ...]`, which stands for two attempts. Times that carry a zone are shown in UTC.

**ACCOUNTS UNDER ATTACK** holds findings about one account (a user on a host) that no single source explains. Here five addresses each guessed once at `postgres` on `db01`; none of them alone reaches a threshold.

**ALMOST FLAGGED** lists what stayed just under a threshold (by default one under). `4 of 5 failed logins` means the rule counted 4 and fires at 5. A single event is never listed. The section shows at most 20 entries; `--json` has all of them. `--near-miss-margin 0` switches it off.

**THRESHOLD SWEEP** (with `--sweep`) shows for each counting rule how many sources (or accounts) it would flag at other thresholds, with the same time window. Output of `python3 src/main.py -l sample_logs/modern_auth.log --sweep`, the sweep part only, cut after the first two of its eight tables:

```
=== THRESHOLD SWEEP ===
How many sources (or accounts) each rule would flag at other thresholds, same time window. * marks the current setting.

Brute Force (--bf-threshold)
  threshold    1    2    3    4   5*    6    7    8
  flagged     16    4    2    2    1    1    1    0

Password Spraying (--spray-threshold)
  threshold    1    2   3*    4
  flagged     16    2    1    0
```

Read it as: at the default of 5, one source is flagged for brute force; at 3, two would be; at 2, four. It answers the question every threshold raises, "what would a different number have caught?", without running the tool again.

---

## Rules

`W` is the time window, 5 minutes by default. Every number in the table is a default and has a flag. Two events are in one window when the later one is at most `W` after the earlier one, both ends included.

A **guess** is a failed login that stands for one tried password: a failed Windows logon, a failed SSH login with the method `password` or `keyboard-interactive`, or an SSH `Invalid user` line that no `Failed` line of the same connection already counts. A failed SSH key (`publickey`) or `none` is not a guess: an SSH client normally offers several keys before the right one. Such lines are still events, and IOC Match still sees them.

| Rule | Looks for (per source address unless stated) | Severity | ATT&CK |
|---|---|---|---|
| IOC Match | The address is on the IOC list, as a single address or inside a listed range | HIGH; CRITICAL if a login from it succeeded | none |
| Suspicious Login Success | A successful login after, within `W` from the same source: 3 guesses at that account, or guesses at 3 user names, or on 3 hosts | HIGH; CRITICAL after 5 guesses at the account, or after guesses at 3 user names or on 3 hosts | T1078 Valid Accounts |
| Brute Force | 5 guesses at one user on one host within `W` | HIGH | T1110.001 Password Guessing |
| Slow Brute Force | 20 guesses at one user on one host within 24 hours, where Brute Force did not fire | MEDIUM | T1110.001 Password Guessing |
| Password Spraying | Guesses at 3 different user names within `W`, all hosts counted together | MEDIUM from outside, else HIGH | T1110.003 Password Spraying |
| Multi-Host Targeting | Guesses on 3 different hosts within `W` | MEDIUM from outside, else HIGH | T1110 Brute Force |
| Log Injection Attempt | An SSH user name that holds `from <IP address>`, written to make a log reader blame that address | HIGH | none |
| Distributed Brute Force (per account) | Guesses at one user on one host from 5 different source addresses within `W` | HIGH; CRITICAL if a login to that account then succeeded while 5 sources were guessing | T1110 Brute Force |
| Possible Web Login Success | A post to a login page answered like a success (302, 303) after 3 posts to the same page answered like failures, within `W` | HIGH | T1078 Valid Accounts |
| Web Login Brute Force | 5 posts to one login page answered like failures within `W` (every post to `/xmlrpc.php` counts) | HIGH | T1110 Brute Force |
| Sensitive File Request | One request for a path on the sensitive list (`/.env`, `/.git/config`, `backup.sql`, ...) | HIGH if one was answered 200 with content; else MEDIUM from outside, HIGH otherwise | T1595.003 Wordlist Scanning |
| Web Scanning | 15 different paths answered 400, 403 or 404 within `W` | MEDIUM from outside, else HIGH | T1595.003 Wordlist Scanning |
| Scanner Tool Seen | A user agent that names a scanning tool (nikto, sqlmap, nuclei, ...) | MEDIUM from outside, else HIGH | T1595.002 Vulnerability Scanning |

**One severity policy for every rule:**

| Severity | Meaning |
|---|---|
| MEDIUM | Probing from outside with no sign that it worked, or slow persistent failures |
| HIGH | A clear attack pattern with no sign that it worked; any probing from an internal address (a machine inside is doing it); a request for a sensitive file that was answered 200 |
| CRITICAL | A login succeeded: after an attack pattern, or from a known-bad address |

So CRITICAL always means "someone probably got in", and only a log that says a login succeeded can give it. "From outside" means an `external` address; internal, loopback and unknown sources are treated alike. Log Injection Attempt and Possible Web Login Success are HIGH from outside too: a forged address in a user name is always deliberate, and a web login success is only inferred, so it does not get CRITICAL (see below). Suspicious Login Success after only a few failures is HIGH, not CRITICAL: that is often a person mistyping, but it is also what a guessed password looks like.

The ATT&CK technique is the closest label for what a rule looks for. It is not proof that this technique was used.

Within one source the findings are listed by severity, then in one fixed rule order (`RULE_ORDER` in `src/detection.py`).

---

## Logs it reads

The tool decides line by line, so one file may mix the three kinds. Lines of other kinds are counted as not recognised.

**Linux SSH** (`/var/log/auth.log` on Debian and Ubuntu, `/var/log/secure` on Red Hat and its relatives):

```
2026-12-08T08:05:33.217377+00:00 bastion sshd-session[3100]: Failed password for admin from 203.0.113.45 port 41000 ssh2
```

- The time may be the traditional syslog form (`Dec  8 08:05:33`, no year, no zone) or RFC 3339 as above. The program may be `sshd`, `sshd-session` or `sshd-auth` (OpenSSH 9.8 and later).
- Read as events: `Accepted <method> for ...` and `Failed <method> for ...` with any method, `Invalid user <name> from ...`, and `message repeated N times: [ ... ]`, which gives N events (at most 1000 per line).
- Recognised and left out on purpose, without being counted as not recognised: `Postponed`, `Partial`, `User ... not allowed`, `Connection closed`/`reset`, `Disconnected`, `Received disconnect`, `Disconnecting`, `maximum authentication attempts exceeded`, `pam_unix(sshd:auth)` and `PAM N more authentication failures`.
- The user name is chosen by the client and may contain spaces and fake text such as ` from 10.0.0.5 port 22 ssh2`. The reader takes the address from the end of the line, which only sshd writes, so the real source is always the one blamed (and Log Injection Attempt reports the trick).

**Windows logons**, as JSON lines (one event per line) or as a raw `.evtx` file:

```
{"EventID": 4625, "TimeCreated": "2026-07-10T08:00:03Z", "Computer": "DC01", "IpAddress": "198.51.100.7", "TargetUserName": "Administrator", "Status": "0xC000006D", "SubStatus": "0xC000006A"}
```

- Event 4625 (failed logon) and 4624 (successful logon). The fields read are `EventID`, `TimeCreated`, `Computer` (or `host`), `IpAddress`, `TargetUserName`, and for a 4625 the optional `Status` and `SubStatus` (written as `0xC000006A`), which say why it failed: wrong password, no such user, account locked, account disabled.
- User and computer names are lower-cased: to Windows, `Administrator` and `ADMINISTRATOR` are one account.
- A logon with no source address (`-`) or a loopback address was made on the machine itself and is left out.
- `.evtx` files need the `python-evtx` package (`pip install python-evtx`). Without it the tool says so and stops. Evidence then names record numbers (`EventRecordID`) instead of lines.

**Web server access logs** of nginx and Apache httpd, in the `combined` format (the default of both) or the older `common` format, which lacks the last two fields:

```
203.0.113.45 - - [12/Dec/2026:09:50:10 +0000] "POST /wp-login.php HTTP/1.1" 200 4512 "https://shop.example.test/wp-login.php" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
```

- Each line is one web request: client address, time, request line, status, size, referer, user agent. A line that does not fit the format in every field is not read at all, never half-read.
- The request line, referer and user agent are chosen by the client. The status and size are taken by their position, so fake text such as `" 200 512 "` inside a request cannot change them.

Every text taken from a log has its control characters replaced by `?`: the code points below 32, 127 to 159, and the two line separators U+2028 and U+2029. So nothing in a log can move the cursor, recolour the terminal or break a line of the report in two.

---

## Web access logs

Output of `python3 src/main.py -l sample_logs/web_access.log -i iocs/demo_iocs.txt` (complete):

```
=== SOC ANALYSIS REPORT ===

Input: 102 lines read, 102 web requests
Flagged: 5 source IPs, 0 accounts | CRITICAL 0, HIGH 4, MEDIUM 1 | almost flagged: 1

IP: 192.0.2.15 (external)
Max Severity: HIGH
  - [HIGH] IOC Match: Address is on the IOC list (entry 192.0.2.0/24): 0 login events, 0 successful; 3 web requests; hosts: web
      evidence: lines 25-27 (2026-12-12 09:20:00 to 2026-12-12 09:21:00)
----------------------------------------
IP: 198.51.100.77 (external)
Max Severity: HIGH
  - [HIGH] Web Login Brute Force (T1110): 9 posts to '/xmlrpc.php' within 5 minutes; one post can carry many password guesses
      evidence: lines 61-69 (2026-12-12 10:10:00 to 2026-12-12 10:10:40)
----------------------------------------
IP: 198.51.100.150 (external)
Max Severity: HIGH
  - [HIGH] Sensitive File Request (T1595.003): Requested 2 sensitive paths (/.git/HEAD, /.git/config); 1 answered 200: /.git/config
      evidence: lines 95-96 (2026-12-12 10:35:00 to 2026-12-12 10:35:02)
----------------------------------------
IP: 203.0.113.45 (external)
Max Severity: HIGH
  - [HIGH] Possible Web Login Success (T1078): A post to '/wp-login.php' was answered 302 after 7 answers that look like failed logins within 5 minutes: the login may have succeeded (inferred from status codes, the log cannot confirm it)
      evidence: lines 47-54 (2026-12-12 09:50:10 to 2026-12-12 09:51:40)
  - [HIGH] Web Login Brute Force (T1110): 7 posts to '/wp-login.php' answered like failed logins (status 200) within 5 minutes
      evidence: lines 47-53 (2026-12-12 09:50:10 to 2026-12-12 09:51:22)
----------------------------------------
IP: 203.0.113.99 (external)
Max Severity: MEDIUM
  - [MEDIUM] Sensitive File Request (T1595.003): Requested 1 sensitive path (/.env); none was answered 200
      evidence: line 79 (2026-12-12 10:20:27)
  - [MEDIUM] Web Scanning (T1595.003): 20 different paths answered 'not found', 'forbidden' or 'bad request' within 5 minutes, for example: /admin/, /administrator/, /phpmyadmin/, /pma/, /cgi-bin/test.cgi
      evidence: lines 70-89 (2026-12-12 10:20:00 to 2026-12-12 10:20:57)
  - [MEDIUM] Scanner Tool Seen (T1595.002): User agent names a scanning tool (nikto) on 21 requests
      evidence: lines 70-90 (2026-12-12 10:20:00 to 2026-12-12 10:21:00)
----------------------------------------

=== ALMOST FLAGGED ===
  - Web Login Brute Force, 198.51.100.61: 4 of 5 posts to '/wp-login.php' answered like failed logins within 5 minutes
      evidence: lines 57-60 (2026-12-12 10:00:00 to 2026-12-12 10:01:00)
```

The format does not name the server, so the host of every web request is `web`.

### What a web log cannot show

Read the web findings with these in mind:

- **No user name and no password of a form login.** They travel in the body of the POST request, and the log does not hold the body. A web finding never names an account.
- **No request body at all**, so nothing about what was sent to a page.
- **Whether a login worked.** The tool only sees the status code of the answer and infers the rest from how login pages usually answer: a failed login shows the form again (200) or refuses (401, 403); a successful one sends the browser on (302, 303). These are conventions that WordPress, Joomla and Drupal follow and that other tools assume too. No standard states them, and a site can differ. That is why every login finding says what it counted, and why Possible Web Login Success is HIGH and says "may have succeeded".
- **`/xmlrpc.php`** (WordPress) answers 200 whether a password was right or wrong, so every post to it counts as an attempt and a success cannot be seen. One post can carry hundreds of guesses, so the real number of guesses can be far higher than the count.
- **The real client behind a proxy or CDN.** The address in the log is then the proxy's, and every visitor seems to come from a few addresses.
- **Who is really scanning.** A user agent is whatever the client says. A careful attacker changes it, so the absence of Scanner Tool Seen means nothing. Web Scanning does not look at the user agent.

### Login pages

A request is a login attempt when it is a `POST` and its path ends with one of: `/wp-login.php`, `/xmlrpc.php` (WordPress), `/administrator/index.php` (Joomla), `/user/login` (Drupal), `/login`, `/login.php`, `/signin`, `/admin/login`, `/account/login`, `/users/sign_in`. Paths are compared percent-decoded once, in small letters and without the `/` at their end (all of them), so `/WP-Login.php`, `/wp%2Dlogin.php` and `/wp-login.php//` are the same page.

A site with its own login page can add it, as often as needed:

```bash
python3 src/main.py -l sample_logs/web_access.log -i iocs/demo_iocs.txt --web-login-path /my-account/login
```

The demo log has no such page, so this prints the same report as above. The path must start with `/`; a path of slashes only (`/`, `//`) is refused.

### Sensitive paths

The list is short on purpose: files that hold secrets or the way in, and that no visitor asks for. A path matches when one of its segments is `.env` (or starts with `.env.`), when it goes into `.git/`, `.svn/` or `.ssh/`, when it holds `.aws/credentials`, or when its last segment is `id_rsa`, `.htpasswd`, `phpinfo.php`, `server-status`, a backup of `wp-config.php` (`.bak`, `.old`, `.save`, `.txt`, `~`, `.swp`) or `backup`, `dump`, `database` or `db` with `.sql`, `.zip`, `.tar.gz` or `.gz`.

---

## Self-test

`--self-test` runs small made-up attacks through the real rules, each built to slip past one rule, and says which ones the rules catch. The attacks are sized from the thresholds in use, so it still means something after a threshold is changed (`--self-test --bf-threshold 8`). With `--json` it prints the same as data.

```bash
python3 src/main.py --self-test
```

Output (complete):

```
=== EVASION SELF-TEST ===

Each scenario is a small synthetic attack built to slip past one rule, sized from the thresholds in use.

Scenario                                Tries to evade            Verdict  Caught by
--------------------------------------  ------------------------  -------  ---------
control: plain brute force              Brute Force               CAUGHT   Brute Force (HIGH)
control: plain spraying                 Password Spraying         CAUGHT   Password Spraying (MEDIUM)
brute force one under                   Brute Force               ALMOST   almost: Brute Force
brute force slower than the window      Brute Force               CAUGHT   Slow Brute Force (MEDIUM)
brute force slower than the slow rule   Slow Brute Force          MISSED   -
brute force from rotating addresses     Brute Force               CAUGHT   Distributed Brute Force (HIGH)
rotating addresses and slow             Distributed Brute Force   MISSED   -
spraying one under                      Password Spraying         ALMOST   almost: Password Spraying
spraying slower than the window         Password Spraying         MISSED   -
spraying one user name per host         Password Spraying         CAUGHT   Password Spraying (MEDIUM)
spray that ends in a login              Suspicious Login Success  CAUGHT   Suspicious Login Success (CRITICAL)
login one failure under                 Suspicious Login Success  ALMOST   almost: Suspicious Login Success
Windows user name in mixed case         Brute Force               CAUGHT   Brute Force (HIGH)
IPv4-mapped address on the IOC list     IOC Match                 CAUGHT   IOC Match (HIGH)
address inside an IOC range             IOC Match                 CAUGHT   IOC Match (HIGH)
key-only server                         Password Spraying         CAUGHT   Password Spraying (MEDIUM)
forged source address in the user name  Brute Force               CAUGHT   Brute Force (HIGH)
control: web login brute force          Web Login Brute Force     CAUGHT   Web Login Brute Force (HIGH)
web login one under                     Web Login Brute Force     ALMOST   almost: Web Login Brute Force
web login slower than the window        Web Login Brute Force     MISSED   -
web login over two paths                Web Login Brute Force     ALMOST   almost: Web Login Brute Force
scanner with a browser user agent       Scanner Tool Seen         CAUGHT   Web Scanning (MEDIUM)
web scanning slower than the window     Web Scanning              MISSED   -

13 caught, 5 almost, 5 missed

What gets through, and how:
  - brute force one under (ALMOST): The attacker stops one guess short of the threshold and moves on.
  - brute force slower than the slow rule (MISSED): The guesses are spread over days, so that no slow window holds even half the slow threshold.
  - rotating addresses and slow (MISSED): Every guess comes from a new address and only one comes per time window, so no window holds two sources and no source has two guesses.
  - spraying one under (ALMOST): The attacker tries one user name fewer than the threshold and moves on.
  - spraying slower than the window (MISSED): Only one user name is tried per time window, and no rule counts user names over a longer time.
  - login one failure under (ALMOST): The password is guessed with one failure fewer than the threshold, which looks like a person mistyping.
  - web login one under (ALMOST): The attacker stops one post short of the threshold and moves on.
  - web login slower than the window (MISSED): Only one post comes per time window, and no web rule counts posts over a longer time.
  - web login over two paths (ALMOST): The guesses are split between wp-login.php and xmlrpc.php of one WordPress site, and each page is counted apart.
  - web scanning slower than the window (MISSED): Only one missing page is asked for per time window, and no rule counts them over a longer time.

Framed addresses:
  - forged source address in the user name: the framed address 10.0.0.5 stayed clean
```

- **CAUGHT**: a finding names the attacker. The last column is the most severe such finding, which need not be the rule the attack tried to evade: brute force slower than the window is caught by Slow Brute Force instead of Brute Force.
- **ALMOST**: only the almost-flagged list names the attacker. A person reading the report would see it, but nothing is flagged.
- **MISSED**: nothing names the attacker. These are real gaps in the rules at these thresholds, and they are listed under [Limits](#limits). An attacker who stays one under every threshold, or who goes slowly enough, is not flagged.

A miss is a result, not an error: the exit code is 0. A test pins every verdict at the default thresholds, so a change to a rule that changes a verdict is noticed.

---

## IOC list

A plain text file with one entry per line: a single address (IPv4 or IPv6) or a range in CIDR form. Everything from a `#` on is a comment, and blank lines are skipped.

```
# A scanning network named by a (made-up) threat feed.
192.0.2.0/24
# A single address reported for guessing passwords on other servers.
203.0.113.200
```

- An address matches in any spelling: `::ffff:192.0.2.7` (IPv4 written the IPv6 way) matches `192.0.2.0/24`.
- A line that is neither an address nor a range is reported before the report as `Skipping invalid IOC entry: <line>` and left out, so a typo does not go unnoticed. In the JSON it is listed under `input.ioc_rejected`.
- IOC Match is HIGH when the address only tried and CRITICAL when one of its logins succeeded. Its finding counts the address's login events and web requests.

---

## Command-line flags

| Flag | What it does | Default |
|---|---|---|
| `-l`, `--log FILE` | The log to read: SSH, Windows JSON lines, web access log (or a mix), or `.evtx`. Needed unless `--self-test` is given (without any argument at all, the tool shows its [introduction](#the-leonis-command)) | |
| `-i`, `--ioc FILE` | IOC list (see [IOC list](#ioc-list)) | none |
| `--bf-threshold N` | Brute Force: guesses at one account within the window | 5 |
| `--spray-threshold N` | Password Spraying: different user names within the window | 3 |
| `--success-after-fail-threshold N` | Suspicious Login Success and Possible Web Login Success: failures before a success | 3 |
| `--time-window-minutes N` | The time window of every rule except Slow Brute Force | 5 |
| `--multi-host-threshold N` | Multi-Host Targeting: hosts with guesses within the window | 3 |
| `--distributed-threshold N` | Distributed Brute Force: source addresses guessing at one account within the window (at least 2) | 5 |
| `--slow-threshold N` | Slow Brute Force: guesses at one account within the slow window | 20 |
| `--slow-window-hours N` | Length of the slow window | 24 |
| `--near-miss-margin N` | How far under a threshold still counts as almost flagged; 0 switches the list off | 1 |
| `--web-login-threshold N` | Web Login Brute Force: failed-looking posts to one login page within the window | 5 |
| `--web-scan-threshold N` | Web Scanning: different paths answered 400, 403 or 404 within the window | 15 |
| `--web-login-path PATH` | Add a login page for the web rules; may be given several times | |
| `--year YEAR` | Year for traditional syslog times, which carry none | the current year |
| `--sweep` | Add the threshold sweep (text and JSON) | off |
| `--show-skipped` | List the lines that were not recognised at the end of the text report | off |
| `--json` | Print the report as JSON. stdout then holds the JSON document and nothing else; messages go to stderr | off |
| `--output FILE` | Also save the JSON report to this file, with or without `--json` | |
| `--self-test` | Run the self-test instead of reading a log. The threshold flags, `--json` and `--no-banner` apply; the other flags are ignored | off |
| `--no-banner` | Do not show [the banner](#the-banner) in front of the report. It is only ever shown in a terminal, and never with `--json` | off |

Every number must be a whole number of 1 or more (2 for `--distributed-threshold`, 0 for `--near-miss-margin`). A wrong value ends the program with a usage message and exit code 2. A file that cannot be read gives one `[!]` line and exit code 1.

---

## JSON output

```bash
python3 src/main.py -l sample_logs/modern_auth.log -i iocs/demo_iocs.txt --json
```

Output, cut: `results` shows only the address 198.51.100.90 with one of its two findings, and the other parts are shortened to `...`, so this excerpt is not valid JSON itself. In the full output `results` lists the addresses in the order they first appear in the log (203.0.113.45 first here), not by severity as the text report does.

```
{
    "summary": {
        "total_flagged_ips": 7,
        "total_flagged_accounts": 1,
        "total_near_misses": 3,
        "findings_by_severity": {
            "CRITICAL": 1,
            "HIGH": 6,
            "MEDIUM": 2
        }
    },
    "input": {
        "unit": "line",
        "read": 88,
        "events": 60,
        "web_requests": 0,
        "not_recognised": 13,
        "ioc_rejected": []
    },
    "thresholds": {
        "bf_threshold": 5,
        "spray_threshold": 3,
        ...
        "web_scan_threshold": 15
    },
    "results": {
        "198.51.100.90": {
            "ip_context": "external",
            "max_severity": "CRITICAL",
            "findings": [
                {
                    "type": "Suspicious Login Success",
                    "severity": "CRITICAL",
                    "details": "Login as 'deploy' on host 'web02' succeeded after 3 failed logins from this source within 5 minutes (0 against this account; 3 usernames and 1 host tried)",
                    "mitre": {
                        "id": "T1078",
                        "name": "Valid Accounts"
                    },
                    "hosts": ["web02"],
                    "users": ["deploy", "oracle", "postgres", "test"],
                    "count": 0,
                    "first_seen": "2026-12-08T14:02:06.072052",
                    "last_seen": "2026-12-08T14:03:30.595697",
                    "evidence": [78, 80, 82, 83],
                    "evidence_total": 4,
                    "failures_before": 3,
                    "usernames_tried": 3,
                    "hosts_tried": 1
                },
                ...
            ]
        },
        ...
    },
    "account_results": { ... },
    "near_misses": [ ... ]
}
```

(The tool writes each list item on a line of its own; the short lists are joined here to save space.)

- `summary.findings_by_severity` counts findings. The text header counts sources and accounts instead, so the two can differ (here 9 findings on 8 sources and accounts).
- `input`: `events` counts login events, `web_requests` web requests. For `.evtx` the `unit` is `record` and `read` and `not_recognised` are `null`.
- `results` (one entry per flagged address) and `account_results` (one per flagged account, keyed `user@host`, with `user` and `host`) hold findings with the same keys for every rule: `type`, `severity`, `details`, `mitre` (or `null`), `hosts`, `users`, `count`, `first_seen`, `last_seen`, `evidence` (line numbers, at most 50), `evidence_total`, then the extra fields of the rule (for example `invalid_users` on Password Spraying, `sources` and `source_count` on Distributed Brute Force, `forged_sources` on Log Injection Attempt, `path` and `statuses` on Web Login Brute Force, `paths` and `answered_200` on Sensitive File Request, `sample_paths` on Web Scanning, `tools` on Scanner Tool Seen). Lists are cut at 50 entries; `count` and `evidence_total` still give the full number.
- `near_misses`: every near miss (the text report shows 20), with `subject`, `subject_kind` (`ip` or `account`), `count` and `threshold`.
- `sweep`: only with `--sweep`; per rule its `flag`, its `current` threshold and its `steps`.

---

## Web interface

The report can also be read in a browser. Two optional layers stand in front of the engine in `src/`:

- **The API** (`api/`, built with FastAPI). It takes an uploaded log, runs the same code as the command line on it, and answers the JSON report of `--json` unchanged. It holds no rule, no report logic and no storage.
- **The dashboard** (`dashboard/`, an Angular app). It shows that JSON: one card per flagged source, filters, and the threshold sweep as bar charts.

The command line needs neither, and nothing under `src/` knows about them. Both are for use on your own machine only: read [Local use only](#local-use-only) before starting them.

### Set up and start

This needs Python with `venv`, and Node.js with `npm`. It was built and tested with Python 3.14, Node.js 24 and Angular 22. From the `leonis/` folder:

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -r api/requirements.txt
cd dashboard && npm ci && npm run build && cd ..
.venv/bin/python -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --timeout-graceful-shutdown 5
```

The last command prints:

```
INFO:     Started server process [81078]
INFO:     Waiting for application startup.
INFO:     Application startup complete.
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
```

Then open `http://127.0.0.1:8000` in a browser. `Ctrl+C` stops the server.

- The first line makes a virtual environment in `.venv/` and installs the five packages of `api/requirements.txt` into it, each pinned to one version: FastAPI, Starlette (which FastAPI is built on), Uvicorn (the server), python-multipart (it reads upload forms) and httpx (for the API's tests only).
- The second line installs what the Angular command line needs into `dashboard/node_modules/` and builds the dashboard into `dashboard/dist/`. Git ignores both folders, and `.venv/` too. With npm 11.21, `npm ci` ends with a warning that five packages (esbuild among them) have install scripts "not yet covered by allowScripts". It is a notice of npm, not an error: nothing has to be approved, and the build and the tests work as installed.
- The third line starts the API. It serves the built dashboard itself, so one address gives both. Without a built dashboard the API still works, and `http://127.0.0.1:8000` answers a one-line hint on how to build it.
- `--host 127.0.0.1` keeps the server on this machine. `--timeout-graceful-shutdown 5` makes it stop within 5 seconds of `Ctrl+C`. Without it the server waits for every open request to end, and an upload that stalled half way never ends.

The first two lines are needed once (and `npm run build` again after a change to the dashboard). To work on the dashboard itself, see `dashboard/README.md`.

### The screens

**Analyze** (the start page, `/`). Two zones take a dropped file and are also buttons that open the file dialog: one for the log, one for an optional IOC list. Each shows the name and size of the chosen file, and refuses a file over the API's limit (20 MiB for the log, 1 MiB for the list) before anything is sent. Below them are a `Year` field for classic syslog lines, a checkbox "Include the threshold sweep" (on at first), and a closed panel "Thresholds" with one field per threshold, each with a hint and its default, and a button "Reset to defaults". "Analyze" uploads the files. While the page waits, the button is disabled and a line says what is happening (`Uploading and analysing auth.log (2.5 KiB) ...`). When the API refuses, its one line is shown above the form, for example `log: a raw .evtx file is read by the command line only (python3 src/main.py -l FILE)`. At the top of the screen stands [the banner](#the-banner) as a terminal shows it: a dark panel with the artwork in blue, its emblem in yellow, the name in large letters and the caption. A screen reader hears it as one picture named "Leonis, SOC log analyzer".

Beside the form are two more ways to a report. "Try a demo log" analyses one of the four sample logs with its IOC list and the default thresholds. "Open a saved report" shows a JSON file that the command line wrote with `--output` or `--json`, without calling the API; a file that is not such a report is refused with one line.

**Results** (`/results`). On top: where the report came from (the file name or the demo's title), the `Input:` line in the command line's words, and the counters of the text report's header: flagged source IPs and accounts, one chip per severity, and the almost-flagged count. Rejected IOC entries are listed there too, and the thresholds the analysis ran with can be opened. Under it are the filters: three switches for the highest severity of a source, a list of the rules that occur in the report, and a text box that matches address, user and host. A line says how much is shown (`Showing 4 of 5 source IPs, 0 of 0 accounts, 1 of 1 almost flagged.`). The filters choose whole cards: a card that is shown keeps all its findings. Then comes the report, in the command line's order:

- **Flagged sources**: one card per address, with its label (`external`, `internal`, ...) and its highest severity. Each finding shows its severity, the rule, the ATT&CK id as a link to attack.mitre.org, and the sentence and the `evidence:` line exactly as the text report words them. "More" opens the other fields of the finding: hosts, users, the count and the rule's extras.
- **Accounts under attack** and **Almost flagged**, as in the text report.
- **Threshold sweep**, when the report has one: per rule a small bar chart, one bar per threshold, with the number of flagged sources above each bar and `*` at the current threshold.

"Download JSON" saves the report exactly as it was received, as `soc-analysis-report.json`. "New analysis" leads back to the start page. When nothing is flagged, the page says `No suspicious activity detected.`, and for a file without any event it shows the command line's warning that this is not the same as a clean log. Long lists are shown in steps, each with a button for the rest: 50 cards per section, 20 findings per card, 20 almost-flagged entries, 10 rejected IOC entries, 12 thresholds per chart.

The report lives in the open page only. After a reload it is gone, and `/results` leads back to the start page.

**Self-test** (`/self-test`). What `--self-test` prints, at the default thresholds: the summary line (`13 caught, 5 almost, 5 missed`), a table with each scenario, the rule it tries to evade, the verdict and what caught it, an explanation of the three verdicts, and the lists "What gets through, and how" and "Framed addresses". A verdict is a word; its colour only repeats it.

**Rules** (`/rules`). The thirteen rules in the engine's order, each with its ATT&CK id and name, the threshold that drives it with its default, and a sentence on what it looks for. Under the table: a short list of what the logs cannot show.

Every screen has the same frame: the four screens in a bar on top ("Results" appears once a report is loaded) and a footer with the local-use warning and the version the API reports. The dashboard follows the light or dark setting of the system, works from the width of a phone upwards and can be used with the keyboard alone. It loads nothing from another host, no font, no script and no image, so it works with the network unplugged. The one thing that leaves the machine is a click on an ATT&CK link.

### The API

Every path of the API starts with `/api`, and every answer is JSON.

| Method and path | Does | Answers |
|---|---|---|
| `GET /api/health` | Says that the server is up | `{"status": "ok", "version": "1.0"}` |
| `GET /api/rules` | Gives the dashboard what it needs to label things | The rules with their ATT&CK labels in the engine's order, the default of every threshold, the two upload limits, the names and titles of the demo logs |
| `POST /api/analyze` | Analyses an uploaded log | The report, as `--json` gives it |
| `GET /api/samples/{name}` | Analyses a demo log (`auth`, `windows`, `modern` or `web`) with its IOC list, the default thresholds and the sweep | The report |
| `GET /api/self-test` | Runs the self-test at the default thresholds | What `--self-test --json` gives |

`POST /api/analyze` takes a form (`multipart/form-data`) with these fields:

| Field | What it is |
|---|---|
| `log` | The log, as a file. Required. At most 20 MiB |
| `ioc` | An IOC list, as a file. At most 1 MiB |
| `bf_threshold`, `spray_threshold`, ... | One field per threshold, under its name in the `thresholds` part of the JSON report |
| `year` | As `--year` |
| `sweep` | `true` or `false`; `false` when left out |
| `web_login_path` | As `--web-login-path`; may be sent several times |

A field that is left out keeps its default. A field that is sent is checked by the function the command line uses for the flag of the same name, so the API refuses what the command line refuses, with the same reason. A field the form does not have is refused, so a misspelt threshold is not silently replaced by its default.

With the server running:

```bash
curl -s http://127.0.0.1:8000/api/health
```

```
{"status": "ok", "version": "1.0"}
```

```bash
curl -s -F log=@sample_logs/auth.log -F ioc=@iocs/bad_ips.txt -F year=2026 http://127.0.0.1:8000/api/analyze
```

This prints the report on one line. It is the same document, with the same keys in the same order, that `python3 src/main.py -l sample_logs/auth.log -i iocs/bad_ips.txt --year 2026 --json` prints over 290 indented lines. The API's tests compare the two for every sample log.

An error has one shape: `error` with one line, and `field` as well when one field of the form is at fault.

```bash
curl -s -F log=@sample_logs/auth.log -F bf_threshold=0 http://127.0.0.1:8000/api/analyze
```

```
{"error": "bf_threshold: '0' is not a whole number of 1 or more", "field": "bf_threshold"}
```

| Status | When |
|---|---|
| 400 | The engine could not read an upload (its own message, such as `Could not read the uploaded log as text (expected UTF-8 or UTF-16)`), or the form is broken |
| 403 | The request is not addressed to this machine, or a page of another site sent it (see below) |
| 404 | Nothing answers at this path, or there is no demo log of this name |
| 405 | The path does not take this method |
| 413 | An upload is over its limit |
| 415 | The log is a raw `.evtx` file |
| 422 | A field of the form cannot be used |
| 500 | Anything unexpected: `{"error": "The analysis failed unexpectedly."}`. The details go to the server's log only |

An upload is copied under a fixed name into a temporary folder made for that one request, and the folder is removed before the answer is sent, whether the analysis worked or not. The name the client gave the file is never used. Every answer carries `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The pages of the dashboard also carry a Content-Security-Policy, which lets them load scripts, styles and images from this server only and call this server only, and `Referrer-Policy: no-referrer`.

### Local use only

**Do not put this server on a network.** It has no accounts, no passwords and no encryption: whoever can reach its port can upload logs and keep the machine busy. Keep `--host 127.0.0.1`, and do not put the server behind a tunnel or a proxy that others can reach.

Staying on 127.0.0.1 is not enough by itself, because every web page that is open in a browser on the same machine can make that browser send requests to the server. The API therefore refuses two kinds of request with status 403, before it reads anything of them:

- On every path: a request whose `Host` header does not name this machine (`127.0.0.1`, `localhost` or `[::1]`, with any port). That stops a foreign site that points its own name at 127.0.0.1 so that the browser lets it read the answers.
- On the paths under `/api/`: a request that the browser marked as sent by a page of another site (the `Origin` and `Sec-Fetch-Site` headers, which a page cannot change). That stops a foreign page that posts an upload form to the server to make it work.

A request with none of these marks passes: that is what `curl` or a script on this machine sends, and whoever can run a program here can read the logs anyway. The pages of the dashboard themselves open from a link on any site. A link on another site that points straight at an `/api/` address is answered 403, because the browser marks that click as coming from the other site; the same address typed into the address bar works. One way past the check follows from that, see the web interface part of [Limits](#limits).

---

## Files

```
leonis/
├── README.md         this file
├── CHANGELOG.md      what each release can do
├── DECISIONS.md      the choices made while building it, with their reasons
├── STOCKTAKE.md      a description of the first version of the tool, before this work
├── LICENSE           the MIT license
├── leonis            starts the tool under its name: ./leonis is python3 src/main.py
├── src/
│   ├── main.py       the command line: reads the flags, calls the analysis, prints or saves the report
│   ├── parsing.py    reads files, times and addresses; turns SSH lines and Windows events into login events
│   ├── weblog.py     turns one access-log line of nginx or Apache into a web event
│   ├── detection.py  the thresholds, the IOC list, the login rules, and analyze(), which ties it all together
│   ├── webrules.py   the five web rules
│   ├── reporting.py  the text report and the JSON report
│   ├── selftest.py   the evasion self-test (--self-test)
│   └── banner.py     the artwork and the name that a terminal shows in front of the report, and their colours
├── sample_logs/      the demo and sample logs (see "Sample files")
├── iocs/             the IOC lists for them
├── tests/            the test suite of the engine and the command line, its fixtures and golden files
├── api/              the API (optional, see "Web interface")
│   ├── engine.py     the one place where the API reaches the code in src/
│   ├── app.py        the endpoints, the errors, the headers, and serving the built dashboard
│   ├── uploads.py    the size limits, and copying an upload into a private temporary file
│   ├── forms.py      turns the fields of the upload form into the settings of an analysis
│   ├── requirements.txt   the packages the API needs, each pinned to one version
│   └── tests/        the API's own tests
└── dashboard/        the Angular dashboard (optional, see "Web interface")
    ├── README.md     how to build it, test it and work on it
    ├── proxy.conf.json    sends /api to the API while the dashboard runs in development
    └── src/app/
        ├── core/         the shape of the report, the check of a saved report, the one service that calls the API, the store
        ├── pages/        the four screens
        └── components/   the small parts the screens are built from
```

The rules never read a file: `parsing.py` and `weblog.py` turn lines into events (plain dicts), and `detection.py` and `webrules.py` only see events. Another program can call `detection.analyze(path)` and get the same result as a plain dict, without the command line. The API does exactly that: it imports the modules of `src/` in one place (`api/engine.py`) and copies nothing from them.

---

## Tests

The tests use Python's own `unittest`, so nothing has to be installed. From the `leonis/` folder:

```bash
python3 -m unittest discover -s tests
```

```
----------------------------------------------------------------------
Ran 875 tests in 23.540s

OK
```

They run on Python 3.10 and on newer versions. They cover each reader (including hostile lines), each rule at, below and above its threshold and at the edges of its window, the reports, the command line, the banner (run in a real pseudo-terminal, to see that it shows there and nowhere else), and the `leonis` command with its introduction. `tests/golden/` holds saved output of real runs on the samples, which the tests compare byte for byte; `python3 tests/update_golden.py` saves them again after an intended change. One test checks that 200,000 web lines from 5,000 addresses are read and analysed in under 30 seconds.

The two layers of the [web interface](#web-interface) have tests of their own. Both need the installs of [Set up and start](#set-up-and-start).

**The API**, from the `leonis/` folder:

```bash
.venv/bin/python -m unittest discover -s api/tests -t .
```

```
----------------------------------------------------------------------
Ran 217 tests in 19.761s

OK
```

Before this it prints one warning of Starlette about its test client and the package httpx; the tests are not affected. Each test sends a real request through FastAPI's test client. The centre is the contract: for every sample log, alone and with an IOC list, the sweep and changed thresholds, the answer of the API equals what the engine returns when it is called directly, and for some also what the command line prints. The others cover each kind of bad field, an upload exactly at its limit and one byte over it, hostile file names, that nothing of an upload is left behind, the headers, the requests of foreign pages, and serving the dashboard from a stand-in folder. One test runs the core suite with a Python that can import no installed package (`python -S`), to show that the engine still needs none; it takes most of the time.

**The dashboard**, from the `dashboard/` folder:

```bash
npx ng test --watch=false
```

```
 Test Files  21 passed (21)
      Tests  241 passed (241)
```

These run in Node.js with a stand-in for the browser (Vitest and jsdom, which the Angular command line sets up), so no browser is needed. They read the saved reports in `tests/golden/`, so the dashboard's wording of the header and of every evidence line is compared with the text the command line printed for the same report. They also cover the check that refuses a file that is not a report, each answer and each error of the API, the filters, the rule for the ATT&CK link, and a report full of HTML, which must appear as plain characters. `npx ng build` has to finish without a warning as well.

---

## Limits

**What it is**
- It reads one file per run and keeps no history. It cannot know what is normal for an account or a network, so it cannot tell a busy but honest source from an attack by anything but the numbers.
- The thresholds are fixed numbers, not learned. The sweep shows what other numbers would do; choosing them is up to the reader.
- It reads a complete file and stops. It does not follow a live log.
- The ATT&CK label is the closest technique, not proof.

**What gets through** (from the self-test, at the default thresholds)
- Anything one under a threshold is only listed as almost flagged: 4 guesses at one account, 2 user names, 2 failures before a login, 4 posts to a login page.
- Two under is not even listed: with the default `--near-miss-margin 1`, 3 guesses at one account in 5 minutes give no finding and no near miss. The self-test's "one under" scenarios are ALMOST only because they stop exactly one short.
- Guessing slow enough: fewer than 20 guesses at one account in 24 hours, from one address.
- Guessing from a new address each time, one guess per time window: no window holds two sources, and no source has two guesses.
- Spraying, web login guessing and web scanning at one attempt per time window: no rule counts user names, login posts or missing pages over a longer time.
- Login guesses split over two pages of one site (`wp-login.php` and `xmlrpc.php`): each page is counted apart.

**Time**
- Traditional syslog times carry no year and no time zone. The year is the current one unless `--year` is given, so a log that runs across New Year gets its January lines put before its December lines.
- Times with a zone (RFC 3339 SSH times, Windows times with a zone, access-log times) are converted to UTC. Times without one are kept as written. So a traditional syslog time and a time with a zone, in one file, are only put in the right order when the machine wrote its syslog times in UTC.
- Events without a readable time are left out of every window rule. IOC Match still sees them.

**SSH**
- Other lines of sshd itself (`pam_unix(sshd:session)`, `Server listening on`, `Timeout before authentication`) are counted as not recognised, not as left out on purpose.
- sshd cuts a message at 500 bytes. A very long user name made of escaped control characters can push the end of a `Failed` line past that cut; the line is then not recognised, and only the `Invalid user` line of that connection counts.
- Log Injection Attempt only sees `from` followed by one space and a whole address. `admin from  10.0.0.5` (two spaces) is not reported. The real source is still the one blamed.

**Windows**
- Only events 4624 and 4625. The logon type is not read, and Kerberos (4771), NTLM (4776) and lockout (4740) events are not.
- `Status` and `SubStatus` must be written with `0x` in front; any other form gives no failure reason (the event still counts).
- No `.evtx` sample is included, and `.evtx` needs `python-evtx`. For `.evtx` files the header cannot say how many records were read or skipped.

**Web**
- See [What a web log cannot show](#what-a-web-log-cannot-show): no user names, no request bodies, logins only inferred from status codes by conventions a site may not follow, the proxy's address behind a CDN, user agents that can be forged.
- Only the `combined` and `common` formats. A custom `log_format`, a JSON access log or an `X-Forwarded-For` field is not read.
- The host of every web request is `web`: logs of several sites analysed together cannot be told apart.
- The sensitive-path and scanner lists are short. A bare `/.git/` (with nothing behind it) is not on the list; `/.git/config` is. Attack strings inside URLs (SQL injection, path traversal) and HTTP basic-auth logins are not looked at.

**Web interface**
- Local use only. There are no accounts, no passwords and no encryption, so the server must stay on 127.0.0.1 (see [Local use only](#local-use-only)).
- Nothing is stored. There is no history of reports, and a reload of the page forgets the report it showed. "Download JSON" is the way to keep one.
- No raw `.evtx` upload: the API answers 415, and the command line reads such a file.
- An uploaded log may be 20 MiB at most and an IOC list 1 MiB. The command line has no such limit. A 20 MiB log of 175,000 SSH lines took about 4 seconds on the machine it was built on; logs made to be hard took up to 15 seconds and up to about 900 MiB of memory.
- An analysis cannot be stopped once it has started, and nothing limits how many run at once. Only somebody at this machine can start one, so this is left as it is.
- An upload that stalls half way is held until the client goes away or the server is stopped.
- The demo logs and the self-test always run at the default thresholds. The dashboard has no field for extra login pages (`--web-login-path`), though the API takes them, and the lines that were not recognised are only counted (there is no `--show-skipped`).
- The filters of the Results screen choose whole cards. With only CRITICAL switched on, a source whose worst finding is CRITICAL still shows its HIGH and MEDIUM findings.
- A request that carries no mark of the browser at all is not refused. A browser too old to send `Sec-Fetch-Site` could so be made to start the analysis of a demo log by a foreign page. It could not upload anything and could not read the answer.
- An address that you open yourself (typed, from a bookmark, or by a link in another program such as a mail client) is marked by the browser as your own request. That also holds when the site at that address answers with a redirect to an `/api/` address of this server. A foreign site can so make the server run the self-test or analyse a demo log, once per such visit (each takes about a hundredth of a second), and the JSON answer is shown in your tab. It cannot upload anything and cannot read the answer. Seen in Chrome.
- The dashboard was checked in Chrome only. Other browsers and a screen reader were not tried.

**Output**
- Control characters are replaced (see [Logs it reads](#logs-it-reads)), but not the characters that change the direction of text, such as the right-to-left override U+202E. A name that holds one is printed as it is, and a terminal or browser may draw the text behind it reversed. The JSON writes such a character as an escape.

---

## What comes next

- 1.1: cloud sign-in logs.
- 1.2: more Windows events and rules.
- 1.3: more Linux lines, several files in one run, and more report outputs.

---

## License

Leonis is released under the MIT license: you may use, change and share it, as long as the copyright notice and the license text stay with it. The full text is in [LICENSE](LICENSE).
