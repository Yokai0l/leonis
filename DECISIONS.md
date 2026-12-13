# Decisions

A running record of the real choices made on the SOC log analyzer. New entries go at the bottom. Each entry says what was chosen, why, and what was turned down or given up.

Status values: **Decided** (in force), **Proposed** (waiting for the owner's go-ahead), **Pending** (belongs to a later stage), **Parked** (put aside, see D14), **Superseded** (replaced by the later entry that is named).

**Read this first.** D1 to D13 are the record of the first plan: an API and an Angular dashboard around the unchanged analyzer. They are kept as they were written; only a status line was changed where a later entry replaces one. That plan was put aside on 2026-12-09 (D14), and the detection engine of version 1.0 was built first (D14 to D40). On 2026-12-12 the web interface came back as the last part of 1.0, around the new engine (D41 to D55). What still holds of D1 to D13:

| Entry | Now |
|---|---|
| D1 | Still in force for "the tool stays Python" and for "the API and the dashboard are wrapped around the engine" (D41, D43). Its "do not rewrite the detection logic" is superseded by D14 and D15. |
| D2 | In force again, as D44: nothing is stored. D44 also answers the question D2 left open. |
| D3 | Still in force: nothing is pushed until the owner says so. The work is on a local branch. |
| D4 | Superseded by D14 and D15: the rules were reworked on purpose. |
| D5 | Done in another form: `analyze()`, `AnalyzerError` and the `on_skip` callback exist, but in `detection.py` and `parsing.py`, not in `main.py` (D29). The API calls them through `api/engine.py` (D43). |
| D6 | Superseded by D30: the tests use `unittest`, and nothing is installed. The API's tests use `unittest` too. |
| D7 | Kept, as D42: the API is built with FastAPI. The two things D7 chose it for, typed form parameters and the documentation page, are not used after all. |
| D8 | Superseded by D46 (the size limits) and D54 (no limit on analyses at once). Its temporary folder with a fixed file name is kept (D44). The slow loops that D8 sized its limit on are gone (D14). |
| D9 | Superseded by D15 and D28 for the shape of the JSON, and by D43 for the API: it returns the new JSON unchanged, and the counts of lines travel inside it, not in headers. |
| D10 | Kept, as D47. |
| D11 | The command-line part is superseded by D31: every number flag now refuses values below its minimum. The API part is superseded by D43: the API has no ranges of its own and uses the command line's checks. |
| D12 | Done as `GET /api/health` (D43): every path of the API starts with `/api`. |
| D13 | Superseded by D52, which records the versions. |

---

## D1. The analyzer stays Python and stays the engine

**Status:** Decided (owner's brief)

The existing `src/main.py` keeps doing the parsing and the five detections. The API and the dashboard are wrapped around it. The CLI keeps working at every step.

**Why:** the tool works and its rules are documented. The brief says to wrap and reuse the engine and not to rewrite the detection logic. It also says a separate Go CLI project is the Go side of the portfolio, so this one stays Python.

**Turned down:** rewriting the analyzer in another language.

## D2. No database, no server-side storage

**Status:** Decided (owner's brief)

The service is stateless. One request carries one log, the response carries the findings, and nothing is kept. The only disk write the API code makes is a temporary copy of each uploaded file, deleted before the response is sent.

**Why:** uploaded logs hold usernames, host names and IP addresses. Keeping none of it means there is nothing to secure, back up or leak, and no login system is needed to decide who may read what. The tool analyses a file once, so there is no history to query.

**Turned down:** saving past reports for comparison. It would need storage, retention rules and authentication, all of which are non-goals for this round.

**To check at stage 2:** whether FastAPI itself writes a large upload to a temporary file of its own while it reads the request.

## D3. Work stays local until the owner says otherwise

**Status:** Decided (owner, 2026-12-09)

All commits go to a local branch. Nothing is pushed to GitHub until the owner asks for it.

**Why:** the owner's instruction: the work stays fully local until it is complete.

## D4. Detection behaviour is frozen for this round

**Status:** Decided (owner's brief)

The five rules, their thresholds and their severities stay as they are. The quirks found during the stocktake (STOCKTAKE.md, section 5.3, and the slow loops in gap 6) are not fixed here.

**Why:** the work in this round is the API and the dashboard. Mixing rule changes into it would make it impossible to show that the API returns what the CLI returns.

**Proposed alongside:** stage 1 tests record today's behaviour, quirks included, so any later change to it is noticed.

## D5. Smallest refactor: one `analyze()` function inside `src/main.py`

**Status:** Proposed (stage 1; STOCKTAKE.md section 6 and section 8, row 1)

Add `analyze(log_path, ioc_ips, thresholds, on_skip)` to `src/main.py` and have `main()` call it. Replace the engine's print + `SystemExit` with an `AnalyzerError` that only `main()` turns into an exit. Route the "skipped line" messages through an optional `on_skip` callback: `main()` passes `print`, the API passes a counter, and with no callback the engine is silent.

**Why:** today the steps are only wired together inside `main()`, and the reusable functions print uploaded lines and exit the process. Both make them unsafe to call from a server. The change is about 70 lines added and 25 removed, and keeps every function in the file where it is. In a prototype the CLI's exit code and stdout were identical in all 167 test cases. Stage 1 checks the real change against saved copies of today's output (golden files).

**Turned down:**
- Moving the engine into a new `src/engine.py` and keeping `main.py` as a thin CLI. The boundary is cleaner and the API would not import a module called `main`, but about 550 lines move, which is more restructuring than the API needs.
- Leaving `main.py` untouched and having the API catch `SystemExit` and silence `print` from outside. It works, but the behaviour would then live outside the file the owner reads.
- Passing the upload to `analyze` as bytes. Stage 2 saves it to a temporary file anyway, and one way of reading lines means the API and the CLI cannot drift apart.

## D6. Test tool: pytest

**Status:** Decided (owner's brief, stage 1)

The only package stage 1 installs, into `leonis/.venv`. Used for tests only; the engine itself still needs nothing outside the standard library.

## D7. API framework: FastAPI

**Status:** Proposed (stage 2)

**Why:** the brief prefers it. Form fields and their ranges are declared as typed parameters, so the range checks need no hand-written code, and it serves a documentation page that is useful to show.

**Dependencies this adds:** `fastapi` (the framework), `uvicorn` (the server that runs it), `python-multipart` (FastAPI needs it to read file uploads and form fields). For tests only: `httpx` (FastAPI's test client is built on it). Versions are recorded here when they are installed.

**Turned down:** Flask. One package to install instead of three, with its own upload parsing and test client, but the range checks, the error bodies and the documentation page would all be written by hand.

## D8. File upload handling and size limit

**Status:** Superseded by D46 (the size limits) and D54 (no limit on analyses at once). It was: Proposed (stage 2; STOCKTAKE.md section 7 and section 8, row 2)

Each uploaded file is copied in chunks into a `tempfile.TemporaryDirectory()` under a fixed name and deleted before the response is sent, whether the request succeeded or failed. The client's file name is never used for a path or to choose a parser. The limit is 1 MiB (1,048,576 bytes) for the whole request, held as one constant at the top of the API file. A request with no `Content-Length`, or with one over the limit, is refused before the upload is read, and the bytes are counted again while the files are copied. One analysis runs at a time; a request that arrives during another is answered 503.

**Why 1 MiB:** for some inputs, detection time grows with the square of the number of lines (STOCKTAKE.md, gap 6). Measured on this machine with lines of typical length, an ordinary 1 MB log takes 0.3 s and the slowest 1 MB inputs take 5 to 6 s. With the shortest lines the parser accepts, 1 MiB holds about 18,700 lines and the slowest input took 18 s. At 10 MB, a log with every line from a different source IP took 20 minutes. A request cannot be cancelled once the engine is running, so the size limit and the one-at-a-time rule are the only bounds on how long the server can be kept busy.

**Turned down:** separate limits for the log and the IOC file, because one number is easier to explain and to enforce before the upload is read. A larger limit, until the loops in `detect_anomalies` are made faster, which D4 rules out for this round. Also turned down: reading the upload into memory and never touching disk, because the brief asks for a temporary file and D5 keeps one way of reading lines.

## D9. The JSON contract is not changed

**Status:** Proposed (stage 2; STOCKTAKE.md section 8, row 4)

The API returns the same JSON object that `python3 src/main.py --json` produces, without the skip messages the CLI can print in front of it (STOCKTAKE.md, gap 3). The dashboard turns `results` (an object keyed by source, unsorted) into a sorted list on its own side. Counts of lines read and lines skipped travel in response headers.

**Why:** stage 2 has to show that the API and the CLI give the same result for the same log. The body is the same JSON text the CLI prints, so for the sample logs the check is a byte-for-byte comparison.

**What this costs:** internal/external, host and user reach the dashboard only inside the English `details` sentence, not as separate fields.

**Turned down:** returning `results` as an array, or adding fields such as internal/external per IP. Both are better for a UI, but they either make the API differ from the CLI or change the CLI's output.

## D10. The API does not accept raw `.evtx` in this round

**Status:** Proposed (stage 2; STOCKTAKE.md section 8, row 3)

An upload that is a raw `.evtx` file is refused with 415. The CLI keeps its `.evtx` support.

**Why:** the repo has no `.evtx` sample and real logs must not be committed, so that path cannot be checked end to end. Accepting it would also make `python-evtx` a dependency of the API.

## D11. The API checks the thresholds; the CLI does not

**Status:** Proposed (stage 2; STOCKTAKE.md section 8, row 5)

The API accepts the three thresholds from 1 to 10000 and the window from 1 to 1440 minutes, and answers 422 otherwise. The CLI keeps accepting any integer.

**Why:** values below 1 produce nonsense findings (STOCKTAKE.md, gap 7), and a very large number can slow the analysis down. The CLI is left alone because the brief asks for it to work exactly as before.

## D12. A `GET /health` endpoint

**Status:** Proposed (stage 2; STOCKTAKE.md section 8, row 6)

`GET /health` returns `{"status": "ok"}` and touches neither the engine nor any data. `POST /analyze` stays the one real endpoint.

**Why:** docker-compose and CI (stage 5) need something cheap to check that the server is up, and the dashboard can use it to tell "API not running" from "analysis failed".

## D13. Angular version

**Status:** Superseded by D52, which records the versions. It was: Pending (stage 3)

The brief names the latest stable release (22.x) with standalone components, typed reactive forms and the built-in HTTP client. Which release is current has not been checked yet: Node.js is not installed on this machine. The exact Angular and Node.js versions are recorded here when the app is scaffolded.

---

# Version 1.0

## D14. Detection first; the API and the dashboard are parked

**Status:** Decided (owner, 2026-12-09). Superseded for the web interface by D41 (owner, 2026-12-12): the API and the dashboard are no longer parked. "Detection first" and the end of D4 stay in force.

The work goes into the detection engine first. The API and the Angular dashboard of D1 to D13 are put aside until the engine is worth showing. D4 ("detection behaviour is frozen") no longer holds. The work moved to a branch of its own.

**Why:** the stocktake showed that the rules were the weak part: quirks in what they flagged (STOCKTAKE.md, section 5.3) and loops that grew with the square of the input (gap 6). A web interface around them would have shown those weaknesses more widely, not fixed them. A portfolio project about security detection is judged on its detection.

**Given up:** for now, a web interface and the practice with FastAPI and Angular that came with it.

**Since then:** every rule visits only its own groups of events, once. A test analyses one failure from each of 20,000 addresses in under 5 seconds (the original needed about 77 s for 40,000).

## D15. The output no longer has to match the original program

**Status:** Decided (owner, 2026-12-10)

Until this day every change had to keep the tool's output identical to the original program, checked by a reference copy of it. The owner dropped that requirement and asked for the weak rules to be reworked and new rules added where that makes the tool better. The reference copy and its comparison tests were removed. Tests now describe the behaviour that is wanted; a change on purpose updates them in the same commit.

**Why:** keeping the old output meant keeping the old mistakes (D17 to D20 list them).

**Given up:** the simple proof that "nothing changed". Golden files (saved output of real runs) and focused tests per rule take its place.

## D16. Version 1.0 reads three kinds of log

**Status:** Decided (owner, 2026-12-12)

Version 1.0 is: Linux SSH logs, Windows logon events (JSON lines and `.evtx`), and web server access logs of nginx and Apache. It was to be built within one week's work.

**Why:** these are the three kinds of log a small organisation is most likely to have, and they cover three different views of an attack: a server's own logins, a domain's logins, and a public web site.

**Given up:** see D39.

## D17. IOC Match accepts ranges, and is HIGH unless the address got in

**Status:** Decided (2026-12-10)

An IOC entry may be an address range (CIDR) as well as a single address. A listed address that only tried is HIGH; one that logged in successfully is CRITICAL.

**Why:** real block lists are mostly ranges. And "a listed address tried" is a different thing from "a listed address got in": the original made both CRITICAL, so the one that mattered did not stand out.

**Given up:** nothing; a list of single addresses works as before.

## D18. Password Spraying counts across hosts

**Status:** Decided (2026-12-10)

The user names a source tries are counted over all hosts together, within the time window.

**Why:** the original counted per host, so one user name per host across many hosts was invisible.

**Given up:** the host in the sentence of the finding; it now says how many hosts were touched.

## D19. Multi-Host Targeting needs failed logins on several hosts close together

**Status:** Decided (2026-12-10)

The rule fires for guesses on 3 different hosts within the time window. Successful logins do not count.

**Why:** the original fired for any address seen on two hosts, even when every login succeeded, so an administrator doing their job was flagged.

**Given up:** a report of every address that touches several hosts. That is not suspicious by itself.

## D20. Suspicious Login Success looks at every failure from the source

**Status:** Decided (2026-12-10)

A successful login is suspicious when, in the window before it, the same source made 3 guesses at that account, or guessed at 3 user names, or on 3 hosts. It is CRITICAL after 5 guesses at the account (the brute-force threshold) or after the spraying or multi-host pattern; otherwise HIGH. Per account, the most severe qualifying success is reported.

**Why:** the original only saw failures against the same account, so a source that fails on five accounts and gets into a sixth was not flagged, and that is the case that matters most. A few failures and then a success is often a person mistyping, so that case stays HIGH.

**Given up:** one finding per success: an account gets one finding.

## D21. Two new rules: Slow Brute Force and Distributed Brute Force

**Status:** Decided (2026-12-10)

Slow Brute Force: 20 guesses at one account within 24 hours, where Brute Force did not fire; MEDIUM. Distributed Brute Force: guesses at one account from 5 different addresses within the time window; HIGH, CRITICAL when a login to the account then succeeded. Its subject is the account, so it has its own report section.

**Why:** nothing looked beyond one short window (one guess a minute was invisible) or across sources (an attacker rotating addresses was invisible).

**Given up:** a simple report keyed only by address.

## D22. A Log Injection Attempt is a finding of its own

**Status:** Decided (2026-12-12)

The SSH reader takes the source address from the end of a line, where only sshd writes. When a user name holds `from <IP address>`, the forged address goes into the event as `injected_from`, and the real source gets a HIGH Log Injection Attempt finding. The forged address gets nothing.

**Why:** the user name is chosen by the client. A name such as `admin from 10.0.0.5 port 22 ssh2` makes a careless reader blame 10.0.0.5, and blocking tools have been made to block their own administrators that way. Nobody has such a name by accident.

**Given up:** nothing. The finding has no ATT&CK label: no technique fits it closely.

## D23. One severity policy for every rule

**Status:** Decided (2026-12-10; one line added 2026-12-12)

| Level | Meaning |
|---|---|
| MEDIUM | Probing from outside with no sign that it worked, or slow persistent failures |
| HIGH | A clear attack pattern with no sign that it worked; any probing from an internal address; a request for a sensitive file that was answered 200 |
| CRITICAL | A login succeeded: after an attack pattern, or from a known-bad address |

"From outside" is an `external` address; internal, loopback and unknown are treated alike.

**Why:** the original set severity rule by rule, with no common meaning, and rated an internal source higher than an external one in some rules but not others. With one policy, CRITICAL always means "someone probably got in", and a reader can trust the order of the report.

**Given up:** fine distinctions inside a level. Many findings are HIGH.

## D24. What counts as a guess

**Status:** Decided (2026-12-10, extended 2026-12-12)

A guess is a failed login with no method named (Windows), or with the SSH method `password` or `keyboard-interactive`. A failed `publickey`, `none`, `hostbased` or `gssapi-with-mic` is still an event, but no counting rule counts it. One function decides this everywhere.

- An SSH `Invalid user` line counts as one guess, except when the same connection (same host, process ID, user and address) has a `Failed` line that counts: then it is dropped, so one attempt is never counted twice.
- `message repeated N times: [ ... ]` gives N events, at most 1000 per line. They share the line's time and line number, so a finding can count more attempts than it has evidence lines.
- Every Windows 4625 counts, whatever its failure reason. A burst against a locked account is still an attack going on.

**Why:** an SSH client offers several keys before the right one, so counting key failures flagged ordinary users. On a server that accepts keys only, a password-guessing scanner leaves nothing but `Invalid user` lines.

**Given up:** an attacker who only offers stolen keys is not counted by the counting rules. IOC Match still sees those events.

## D25. Windows user and computer names are lower-cased

**Status:** Decided (2026-12-10)

**Why:** to Windows, `Administrator` and `ADMINISTRATOR` are one account. Left as written, an attacker could spread guesses over several spellings and stay under every threshold. SSH names are not lower-cased: on Linux `Admin` and `admin` are two accounts.

**Given up:** the spelling the log used, in the report.

## D26. The IOC list accepts ranges and comments

**Status:** Decided (2026-12-10)

One entry per line: an address or a CIDR range. Everything from the first `#` on a line is a comment; blank lines are skipped. A line that is neither is reported (`Skipping invalid IOC entry: ...`) before the report and kept in `input.ioc_rejected`. An address matches in any spelling (`::ffff:192.0.2.7` is `192.0.2.7`).

**Why:** real lists come with ranges and comments. A typo must be visible, not silently ignored.

**Given up:** host names and wildcards in the list.

## D27. Lines not recognised are counted, not printed

**Status:** Decided (2026-12-11)

The header counts them; `--show-skipped` lists them at the end of the text report.

**Why:** a real `auth.log` is mostly about other things (cron, sudo, the system). The original printed every such line before the report, which buried the findings.

**Given up:** seeing at once which lines were skipped, without the flag.

## D28. With `--json`, stdout is the JSON document and nothing else

**Status:** Decided (2026-12-11)

Every other message (rejected IOC entries, errors, "JSON report saved") goes to stderr. The JSON has a `summary`, `input`, `thresholds`, `results`, `account_results`, `near_misses` and, with `--sweep`, `sweep`.

**Why:** another program must be able to read the output as it is. The original could print skipped lines in front of the JSON.

**Given up:** the old JSON shape (D9).

## D29. The code is split by job into separate files

**Status:** Decided (2026-12-10; grown since)

The one file (`main.py`, about 1,100 lines by then) became four: `main.py` (the command line), `parsing.py` (reading), `detection.py` (the rules), `reporting.py` (the reports). Version 1.0 added `selftest.py`, `weblog.py` and `webrules.py`. The rules see only events, never a file.

**Why:** the owner must be able to read and change every part. A file per job is easier to find one's way in, and each can be tested on its own.

**Given up:** the simplicity of one script to copy around.

## D30. The tests use `unittest`, and nothing is installed

**Status:** Decided (2026-12-10)

Tool and tests use the standard library only, on Python 3.10 and newer. The one optional package is `python-evtx`, for raw `.evtx` files.

**Why:** anyone can clone the repository and run the tests with no setup, on any machine with Python. D6 had chosen pytest.

**Given up:** pytest's shorter test syntax and its plugins.

## D31. The defaults of the new flags

**Status:** Decided

| Flag | Default | Note |
|---|---|---|
| `--multi-host-threshold` | 3 | as many as Password Spraying needs user names |
| `--distributed-threshold` | 5 | as many as Brute Force needs guesses; at least 2, since one source is not "distributed" |
| `--slow-threshold`, `--slow-window-hours` | 20 in 24 | well above what a person who forgot a password produces in a day |
| `--near-miss-margin` | 1 | lists what stayed one under; 0 switches it off |
| `--web-login-threshold` | 5 | as for SSH brute force |
| `--web-scan-threshold` | 15 | a visitor meets a missing page now and then, a word-list scanner dozens a minute |

Every number flag takes plain digits only and a whole number of 1 or more (with the two exceptions in the table); anything else ends with a usage message and exit code 2.

**Why:** these are starting points chosen by reasoning, not measured on real traffic. The sweep (`--sweep`) shows what other values would flag, so a reader can choose for their own network.

**Given up:** tuned values. There was no real traffic to tune them on.

## D32. Lists in a finding are cut at 50

**Status:** Decided (2026-12-10)

Evidence line numbers, hosts, users, sources and the like are cut at 50 entries. `count` and `evidence_total` still give the full numbers; the text report writes `(+N more)`. The text report shows at most 20 near misses and 12 sweep columns per rule; the JSON has all of them.

**Why:** one noisy source with 20,000 lines must not blow up the report or the JSON.

**Given up:** the complete list in the report. The log itself still has every line.

## D33. The ATT&CK label is the closest technique, not proof

**Status:** Decided (2026-12-10)

Each rule names one MITRE ATT&CK technique (or none). The web identifiers were checked on attack.mitre.org on 2026-12-12.

**Why:** a label helps a reader place a finding. But a rule sees a pattern in a log, not the attacker's intent: five failed logins are what password guessing looks like, not proof of it.

**Given up:** labels for IOC Match and Log Injection Attempt, which no technique fits closely.

## D34. Which addresses count as internal

**Status:** Decided (2026-12-11)

Internal: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, IPv4 link-local `169.254.0.0/16`, the shared range `100.64.0.0/10` (carrier-grade NAT, also used by mesh VPNs), IPv6 unique-local `fc00::/7` and link-local `fe80::/10`. Loopback has its own label; a host name is `unknown`; everything else is external.

**Why:** these ranges cannot be reached from the internet, so a source in them is a machine inside or one hop away. Python's `ipaddress.is_private` is not used: it is also true for the documentation ranges, which the test data uses as outside addresses.

**Given up:** a list of an organisation's own public ranges. A company's own office address counts as external.

## D35. Events have a kind

**Status:** Decided (2026-12-12)

Every event carries `kind`: `login` (SSH and Windows) or `web`. The engine keeps them apart in one place, when it groups the events: login rules only ever see login events, web rules only web events. IOC Match sees both.

**Why:** a web request is not a login: it has no user and no result. Treating it as one would have made every rule guess. One filter at the entrance is easier to check than a test in every rule, and later kinds (cloud sign-ins) fit in the same way.

**Given up:** nothing yet; rules that combine kinds (a scan followed by an SSH login) are for a later release.

## D36. A web login is inferred, so Possible Web Login Success is HIGH

**Status:** Decided (2026-12-12)

Possible Web Login Success is HIGH from every address and its sentence says "may have succeeded (inferred from status codes, the log cannot confirm it)".

**Why:** CRITICAL means a login succeeded as the log itself states it (D23). An access log only holds the status code of the answer, so a success there is a guess.

**Given up:** a web login that really succeeded is rated one level lower than an SSH one.

## D37. Which status codes count, and why that is a convention

**Status:** Decided (2026-12-12)

A POST to a login page answered 200, 401 or 403 looks like a failed login; 302 or 303 looks like a success. Every POST to `/xmlrpc.php` counts as an attempt, and none as a success. Web Scanning counts paths answered 400, 403 or 404. Paths are compared percent-decoded once, in small letters, without the `/` at their end (all of them).

**Why:** that is how WordPress, Joomla and Drupal answer, and other tools assume the same. No standard says so and a site can differ, so every login finding says what it counted, and `--web-login-path` lets a site name its own login page.

**Given up:** certainty. A site that answers a failed login with a redirect will show false successes.

## D38. The sensitive-path and scanner lists are short on purpose

**Status:** Decided (2026-12-12)

About a dozen kinds of sensitive path (`.env`, `.git/`, `.svn/`, `.ssh/`, `.aws/credentials`, `id_rsa`, `.htpasswd`, `phpinfo.php`, `server-status`, backups of `wp-config.php`, database dumps) and 15 scanner names. Paths are matched by whole segments, so `/backup-policy.html` does not count.

**Why:** a short list a reader can check by eye, each entry with a comment saying why, gives findings that are worth reading. A long list copied from elsewhere would flag ordinary pages and could not be explained line by line.

**Given up:** coverage. Many sensitive files and every renamed scanner are missed. The README says that the absence of Scanner Tool Seen means nothing.

## D39. What version 1.0 leaves out

**Status:** Decided (owner, 2026-12-12)

Not in 1.0: more Windows events (4771, 4776, 4740, account changes, log cleared) and other Windows export shapes; sudo, su and account-change lines on Linux; SSH probing rules; chains of events across rules; HTTP basic-auth logins as login events; WordPress user enumeration; attack strings in URLs; new report sections (attacker profile, timeline, explain mode) and export formats; several files in one run; cloud sign-in logs.

**Why:** 1.0 had to fit one week's work, and each of these needs its own research into real log formats and its own tests. Planned: 1.1 cloud sign-in logs; 1.2 more Windows events and rules; 1.3 more Linux lines, several files in one run and more report outputs.

**Given up:** for now, everything in the list.

## D40. Smaller choices made while building 1.0

**Status:** Decided

Each of these was a point the plan left open. The simplest correct choice was taken.

**Reading**
- Syslog times have no year: `--year` gives one, else the current year. Times with a zone become UTC; times without one are kept as written. ISO times are read by the tool's own code, not `datetime.fromisoformat`, which reads different texts on different Python versions.
- Access-log month names come from the tool's own table, not `strptime("%b")`, which depends on the machine's language setting.
- A UTF-16 file is read with or without a byte order mark; UTF-32 is refused with a message.
- Control characters in every text from a log become `?`: the code points below 32, 127 to 159, and the two line separators U+2028 and U+2029. The plan named only those below 32 and 127. The second block (128 to 159) and the separators were added on 2026-12-12, when the review of the API showed that many terminals obey U+009B like the escape character. Characters that change the direction of text (U+202E and its relatives) are not replaced; whether to add them is open.
- Windows `Status` / `SubStatus`: `0x` and 1 to 8 hex digits. `SubStatus` if it is not zero, else `Status`. Other spellings give no reason; the event still counts. Codes without a name are written in one spelling, `0xC000006D`.
- Web: quoted fields are stored as logged, escapes included (`\"` and `\x22` are not undone), so no escape can bring a quote or control character back. A request line that is not `METHOD target HTTP/x` keeps its whole text as the path, with no query. Methods are stored in capitals.

**Rules**
- Suspicious Login Success: per account the most severe qualifying success, the first of equal ones. Its evidence in a busy window keeps the oldest guess and the newest 48, so `first_seen` is when the window really started.
- Distributed Brute Force, when CRITICAL: the sentence and evidence describe the burst before the login, which need not be the busiest one. `count` stays the busiest window.
- Password Spraying lists the tried names that do not exist (`invalid_users`) and says "N of them do not exist" when the log tells.
- Log Injection Attempt counts events (a repeated line counts N times) and fires for any status.
- At the same instant a failure comes before a success, in both the SSH and the web rules: it is the usual order and the cautious reading.
- Possible Web Login Success: one finding per address and page, the first qualifying success.
- Sensitive File Request: one path in several spellings (`/.env`, `/.ENV`, `/%2eenv`) is one path, shown as first logged. A bare `/.git/` is not sensitive; `/.git/config` is.
- `--web-login-path` is lower-cased and loses every `/` at its end; a path of slashes only (`/`, `//`) is refused, because every path would then be a login page.

**Reports**
- The text header counts each flagged source and account once, under its highest severity; the JSON `findings_by_severity` counts findings.
- Near misses that are equally close are ordered by address as a number, like the IP blocks.
- `input.read` counts non-blank lines; for `.evtx` it and `not_recognised` are `null`.
- `--show-skipped` affects only the text report. With `--json --output F` the JSON is printed and saved.
- stdout writes a character it cannot encode as an escape, so an odd name cannot crash a report redirected to a file. A closed pipe (`| head`) ends the program quietly.

**Self-test**
- CAUGHT names the most severe finding about the attacker, which may be another rule than the one the scenario tries to evade. A framed address counts as clean when it has neither a finding nor a near miss.
- With `--self-test` only the threshold flags and `--json` apply; the other flags are accepted and ignored. A miss gives exit code 0.
- Scenario lines use fixed times in 2026 with a zone, so the result never depends on today's date.

---

# Version 1.0, last part: the web interface

## D41. The web interface joins version 1.0

**Status:** Decided (owner, 2026-12-12). Supersedes D14 for the web interface.

Version 1.0 also gets a web interface: an API and an Angular dashboard in front of it. Three layers in three folders. `src/` is the engine and the command line; it knows nothing of the other two and still runs with nothing installed. `api/` is the API. `dashboard/` is the Angular app. The API and the dashboard are optional, each with an install of its own. The core suite must pass with nothing installed and must import nothing from `api/`; a test of the API runs it with a Python that can import no installed package.

**Why:** D14 put the web interface aside until the engine was worth showing. It is now: three kinds of log, thirteen rules, evidence for every finding, the sweep and the self-test. The order mattered. The dashboard shows evidence lines, near misses and the sweep, and none of them existed when the first plan was written. The JSON report was made for another program to read (D28), and a dashboard that is built on nothing else shows that it can be.

**Given up:** "nothing to install" for the whole project. It still holds for the command line and its tests. The web interface needs a virtual environment with five pinned packages and a `node_modules` folder of about 300 MB. And there are now two more bodies of code to keep in step with the engine. A new rule or threshold reaches both by itself (D43, D48); a change to the shape of the report has to be followed by hand in the dashboard's models and in its check of a report.

## D42. FastAPI is kept, and the standard library's server is not used

**Status:** Decided (2026-12-12). Takes the place of D7, which was only proposed.

The API is built with FastAPI and run by Uvicorn. `api/requirements.txt` pins five packages: fastapi 0.168.0, uvicorn 0.56.0, python-multipart 0.0.34 (it reads upload forms), starlette 1.10.0, and httpx 0.29.0 for the tests only. Starlette is what FastAPI is built on and comes with it; it is pinned as well because the tests pin limits and messages of its form reader. The other packages that come along (pydantic, anyio, h11 and so on) are not pinned.

**Why not the standard library's `http.server`:** it would have kept "nothing to install", but three things spoke against it. It has no reader for upload forms: the module that had one (`cgi`) was removed in Python 3.13, so the part of the API that reads what an attacker may send would have been written by hand. Its own documentation says it is not meant for production and makes only basic security checks. And routing, the error answers and running an analysis beside the health check would all have been hand-written too. A framework many people use and test is the safer place for reading hostile uploads.

**What is used differently from D7:** D7 chose FastAPI for typed form parameters and for its documentation page. Neither is used. The form is read once and its fields are checked by the command line's own functions (D43), so FastAPI's own validation never fires. Its pages `/docs`, `/redoc` and `/openapi.json` are switched off: every path of the API is to start with `/api`, and the documentation pages load their scripts from another host, which this tool never does. Endpoints and error handlers are registered with `add_api_route` and `add_exception_handler`, without decorators, to keep the code style of the project.

**Given up:** "standard library only" for this layer, and the two conveniences above. What the framework still gives: the form reader, the routing, the worker threads and the test client. One thing to watch: every run of the API's tests prints Starlette's warning that its test client will want `httpx2` in place of httpx. With Starlette pinned nothing breaks, but the next upgrade of Starlette needs a decision.

## D43. The API returns the command line's JSON unchanged

**Status:** Decided (2026-12-12). Takes the place of the API parts of D9 and D11, and of D12.

`POST /api/analyze` answers `reporting.json_report(detection.analyze(...))`: the document that `--json` prints, with the same keys in the same order. It is written on one line, where the command line indents it. The API holds no rule and no report logic. It imports the engine's modules in one place, `api/engine.py`, and copies nothing from `src/`.

The same holds for what goes in. A threshold, the year and a login path are checked by the functions the command line uses for its flags, imported from `src/main.py`, so a value the command line refuses is refused here with the same reason. The threshold fields are read from the fields of `detection.Thresholds`, and `GET /api/rules` reads the rules and their ATT&CK labels from the engine's tables. A threshold or a rule that is added to the engine reaches the API without a change to it.

There are five endpoints, all under `/api`: `health` (D12's idea), `rules`, `analyze`, `samples/{name}` (D50) and `self-test`. An error has one shape, `{"error": "<one line>"}`, with `"field"` as well when one form field is at fault.

**Why:** one engine and one truth. The API cannot drift from the command line, because it has nothing of its own to drift with. A test compares the two for every sample log, alone, with an IOC list, with the sweep and with all eleven thresholds changed. The review compared 166 requests with the output of the command line and found no difference. And a report that the command line saved with `--output` opens in the dashboard as it is.

**Given up:** a JSON made for a user interface. `results` is an object keyed by address in the order the addresses first appear, so the dashboard sorts the cards itself, by severity and address as the text report does. The ranges of D11 (thresholds up to 10000) are gone: the API takes any whole number the command line takes, however large.

**Smaller choices:**
- A field that is left out keeps its default. A field that is sent is always checked, also when it is empty. `sweep` must be exactly `true` or `false`.
- A field name the form does not have is refused with 422, so a misspelt threshold is not silently replaced by its default. The command line refuses an unknown flag in the same way.
- A field sent twice: every value is checked and the last one counts, as with a repeated flag.
- The line of a field error starts with the name of the field; the reason behind it is the command line's text.
- One departure from "unchanged": in a message of the engine about a file it could not read, the path of the temporary copy is replaced by "the uploaded log" or "the uploaded IOC list". The path would name a folder of the server that no longer exists.
- The answers are written with `json.dumps` as the command line calls it, with every character outside ASCII as an escape. A Windows JSON line can carry half of a surrogate pair in a name; the framework's own JSON answer cannot send that and would turn it into a 500.

## D44. Nothing is stored

**Status:** Decided (2026-12-12). D2 is in force again.

An upload is copied in pieces into a file with a fixed name (`uploaded.log`, `uploaded_iocs.txt`) inside a `tempfile.TemporaryDirectory()` made for that one request. The folder is removed before the answer is sent, after a success and after a failure. The name the client gave the file is never used, not for a path and not to choose how the file is read. There is no database, no session and no saved report. The dashboard keeps the report in the memory of the open page only: a reload forgets it, and "Download JSON" saves the bytes exactly as they were received.

**The question D2 left open**, whether the framework writes an upload to a temporary file of its own: it does. While it reads the form, Starlette holds each uploaded file in a temporary file (in memory up to 1 MiB, on disk above that), before any endpoint runs. It is removed when the form is closed at the end of the request. So a large upload is on the disk twice for a moment, and the limit on the whole request (D46) bounds that.

**Why:** logs hold user names, host names and addresses. What is not kept does not have to be secured, backed up or deleted on request, and no login is needed to decide who may read what.

**Checked:** the tests record the temporary folder and find it gone after a success, after a 400 and after a 413. In the review the system's temporary folder had no new entry after every group of requests, uploads that were cut off half way included.

**Given up:** a history, comparing two reports, and sending somebody a link to a report. A report is kept by downloading it, or with `--output` on the command line.

## D45. Local use only, no authentication

**Status:** Decided (owner, 2026-12-12)

The server is started on `127.0.0.1`. There are no accounts, no passwords and no encryption. The README says so, and so does the footer of every screen. Requests from other origins are not enabled: there is no CORS setting anywhere, because the dashboard and the API come from one address (D51).

**Why:** this is a tool that one person runs on their own machine, on a file they already have, as they run the command line. Authentication done properly is a project of its own (storing passwords, sessions, lock-out). Done badly it would be worse than none, because it would invite putting the server on a network.

**Given up:** use by a team, or from another machine. The bind address alone does not make "local" true; D53 is the other half.

## D46. The upload limits: 20 MiB for the log, 1 MiB for the IOC list

**Status:** Decided (2026-12-12). Supersedes the 1 MiB of D8.

One constant each, in `api/uploads.py`. Both are enforced while the bytes are read, in two layers. `RequestSizeLimit` stands in front of the application, counts the whole request as it arrives and stops it at the two limits together plus 64 KiB for the rest of the form. `save_upload` then counts each file once more while it copies it, so each limit holds to the byte: a file exactly at its limit is accepted, one byte more is 413. What a request says about its own size (`Content-Length`) is never read.

**Why two layers:** the framework stores every uploaded file before an endpoint runs (D44). With the per-file check alone, a request of any size would be stored first and refused afterwards. FastAPI's own limit for a request body is not used, because in some cases it answers in plain text, outside the one shape of the API's errors.

**Why 20 MiB:** D8 chose 1 MiB when the engine had loops that grew with the square of the input, and a 10 MB log could take 20 minutes. Those loops are gone (D14). Measured on 2026-12-12 on the machine the tool was built on:

| Input | Time | Peak memory |
|---|---|---|
| 20 MiB, 174,981 SSH lines, through the API (three runs) | 4.0 to 4.1 s | not measured |
| the same log on the command line | 4.1 s | 258 MiB |
| 20 MiB, 187,099 lines, through the API (the review's log) | 4.95 s and 5.07 s | 541 MiB for the server (59 MiB at rest); the answer is 1.77 MB |
| 18.3 MB, one failed login from each address within one second (the review's worst case for memory) | 6.7 s | 869 MiB; the answer is 61.8 MB |
| 20 MiB web log with 990 `web_login_path` fields (the review's worst case for time) | 14.3 s in the engine, against 5.6 s without the fields | not measured |

So one request costs seconds and stays under 1 GiB. The health check answered in about 0.1 s while a 20 MiB log was analysed: the endpoints are plain `def` functions, which the framework runs in worker threads. 1 MiB for an IOC list is tens of thousands of entries.

**Given up:** larger logs through the browser. The `auth.log` of a busy server can pass 20 MiB in a day. The command line has no limit.

## D47. No raw `.evtx` through the API

**Status:** Decided (2026-12-12). D10 is kept.

An upload whose first bytes are the signature of an `.evtx` file (`ElfFile` and a zero byte) is answered 415 with the field `log` and a line that points to the command line. The copy of an upload is always named `uploaded.log`, so the engine's `.evtx` reader, which is chosen by the ending of the file name, can never be chosen by a client.

**Why:** as in D10. The repo has no `.evtx` sample, so that path could not be tested from end to end. And it would make `python-evtx`, a reader for a binary format, a dependency of the layer that takes files from outside.

**Given up:** dropping an exported Windows event log on the dashboard. The way round is the command line with `--output`, and "Open a saved report" for the file it writes. The dashboard's check accepts such a report and its evidence then speaks of records; it was not tried with a real `.evtx` file, because there is none.

## D48. The dashboard uses no component, chart or state library

**Status:** Decided (owner, 2026-12-12)

The dashboard uses what the Angular command line installs and nothing else. The components are written by hand. The sweep charts are bars in plain CSS. The state is one small store of signals (`core/report.store.ts`). The styles are plain CSS, with every colour and spacing as a custom property in one file (the banner panel, added later, keeps fixed colours of its own in its style sheet, see D56). There is no CSS framework and no icon font.

**Why:** the owner must be able to read and change every line, and a bar chart is a few lines of CSS. Each library is more code of other people inside a page that shows text an attacker chose, and one more thing to keep up to date. And the rule "nothing from a third party at run time" (no font, script, style or image from another host, so the dashboard works with the network unplugged) keeps itself when there is nothing to load. The built dashboard is one script of about 377 kB, one style sheet, one page and one icon.

**Given up:** what such libraries bring ready-made: sortable tables, charts that zoom, widgets with tested accessibility. Accessibility was done by hand and checked by hand: every control by keyboard, the contrast of every colour pair in both themes, and the accessibility tree in Chrome. A real screen reader was not tried.

**What follows the engine by itself, and what does not:** the Thresholds panel is built from the names `GET /api/rules` sends, so a threshold added to the engine gets a field (with its name as the label). The Rules screen lists whatever rules the API names. The labels and hints of the thresholds (`core/threshold-info.ts`) and the sentence per rule (`core/rule-info.ts`) are the dashboard's own, because the API does not send them, and have to be added by hand.

## D49. Text from a log is shown as text, never as HTML

**Status:** Decided (2026-12-12)

Everything in a log was written by somebody else, possibly an attacker: an SSH user name, the path of a web request and a user agent are all chosen by the client. So:

- Text from a report reaches the page only through Angular's interpolation and property binding. There is no `innerHTML`, no `bypassSecurityTrust...` and no HTML built from strings anywhere in the dashboard.
- The ATT&CK id becomes a link only when it matches `^T[0-9]{4}(\.[0-9]{3})?$`. The link is built from the id, and opens in a new tab with `rel="noopener noreferrer"`. Any other id is plain text.
- A report read from a file is checked by a hand-written function (`isReport`) before anything of it is used. So are the reports the API sends.
- Long texts wrap, so no name can push the page wider than the screen.
- On the API's side: every answer is JSON and carries `nosniff`, and the pages of the dashboard carry a Content-Security-Policy that allows script from the server's own files only. Even a text that did become markup could not run a script.
- Nothing from an upload is used in a path, a header or a command. An error line of the API repeats a client's text in two cases only, a value that was refused and the name of an unknown form field. Both are cut to 40 characters. The value is written as Python writes a text in quotes, with control characters as escapes; in the name they are replaced by `?`.

**Why:** a dashboard for security logs that a line of a log could script would be the worst kind of bug this project could have.

**Checked:** a test renders a finding whose sentence holds `<img src=x onerror=alert(1)>` and finds those characters on the page and no image. The review opened a hostile log and a hostile saved report in Chrome: nothing ran and no element was built.

**Given up:** any formatting inside a finding. The dashboard cleans nothing itself: control characters are replaced by the engine when it reads the log (D40), so a saved report that somebody edited by hand is shown as it is.

## D50. Demo logs are asked for by a fixed name

**Status:** Decided (2026-12-12)

`GET /api/samples/{name}` looks the name up in a fixed table of four (`auth`, `windows`, `modern`, `web`), which gives the log, its IOC list and the year it needs. Any other name is 404, with a line that does not repeat the name. No part of the name reaches the file system. Each demo runs at the default thresholds, with the sweep and with its IOC list: `auth` and `windows` with `iocs/bad_ips.txt`, `modern` and `web` with `iocs/demo_iocs.txt`. Only `auth` gets a year (2026); the others carry their own. The four titles the dashboard shows are in the same table.

**Why:** a path built from a request is the classic way to make a server read a file it should not (`../../etc/passwd`). With a table there is no path to get wrong. The review tried 69 names.

**Given up:** a new demo log needs a line in the table; dropping a file into `sample_logs/` is not enough. A demo cannot be run with other thresholds through this endpoint: upload the same file for that. If a sample file is missing on the server the answer is 500 with the fixed line, not the engine's message, which would name a path of the machine.

## D51. The API serves the built dashboard

**Status:** Decided (2026-12-12)

When `dashboard/dist/dashboard/browser/index.html` exists, the API serves the files of that folder, and answers every other GET path outside `/api` with `index.html`, so a reload on `/results` or `/rules` works. Whether the dashboard is built is looked up for each request, so the server need not be started again after a build. While it is not built, `/` answers a one-line hint in JSON and other paths are 404.

- A file is served only when its resolved path, with every `..` applied and every link followed, lies inside that folder.
- The kind of content comes from a short fixed table, not from Python's `mimetypes`, which reads settings of the machine. With `nosniff`, a script under the wrong kind would not run.
- A file is read whole and sent like every other answer. The framework's own file answer is not used: it also serves parts of a file on request and answers a part it cannot serve in plain text, outside the one shape of the API's errors.
- Every such answer carries the Content-Security-Policy (D49) and `Referrer-Policy: no-referrer`, so a click on an ATT&CK link does not tell that site where it came from.

**Why:** one command to start, one address to open, one origin. Because the page and the API come from the same address, the browser needs no permission to let one call the other, and none is given to anybody else (D45). In development the Angular server on port 4200 forwards `/api` to port 8000 (`dashboard/proxy.conf.json`), which keeps that true.

**One consequence for the build:** `inlineCritical` is switched off in `angular.json`. Switched on, the build puts a small script on the link to the style sheet, which the policy forbids, and the styles would never be applied. The policy was not widened for it.

**Given up:** what a real web server does for files: every answer is `no-store`, so the browser fetches the 380 kB again on each load (on the same machine that costs nothing), and there is no compression. Two oddities follow from the catch-all route: `GET /api/analyze` is answered 404, not 405, and the dashboard's paths take GET only (HEAD is 405).

## D52. The Angular and Node.js versions

**Status:** Decided (2026-12-12). Supersedes D13.

The dashboard was scaffolded with `npx @angular/cli@22.3.1 new dashboard --routing --style=css --ssr=false --strict --standalone --skip-git --ai-config=none --package-manager=npm`, the stable release of that day.

| What | Version |
|---|---|
| Angular | 22.3 (`@angular/core` 22.3.3, command line and build 22.3.1) |
| Node.js, npm | 24.24.0, 11.21.3 |
| TypeScript, RxJS | 6.0.3, 7.8.2 |
| Test runner | Vitest 5.1.2 with jsdom 31.2.0, which the Angular command line sets up by default |
| Python for the API | 3.14 (the packages are in D42) |

The app has standalone components, signals, the built-in control flow (`@if`, `@for`), typed reactive forms for the thresholds, and no zone.js (the default of this Angular). `package-lock.json` is committed, so `npm ci` installs the same versions again. Four settings of the generated `angular.json` were changed: the usage statistics of the Angular command line are off; `ng serve` listens on 127.0.0.1 and uses `proxy.conf.json`; `inlineCritical` is off (D51); and the build does not fetch fonts.

**Why record it:** so that "it no longer builds" has a starting point later.

**Not covered:** the API was run on Python 3.14 only. Its code uses nothing newer than Python 3.10, but the 3.10 interpreter of this machine has no FastAPI, and nothing is installed into it. The dashboard was looked at in Chrome only.

## D53. The API answers only its own dashboard on this machine

**Status:** Decided (2026-12-12, after the review of the API)

**The threat.** Starting the server on 127.0.0.1 keeps other machines out. It does not keep other web pages out. While the server runs, every page that is open in a browser on the same machine can make that browser send requests to `http://127.0.0.1:8000`. An upload form is a "simple" request: the browser sends it without asking the server first. The page cannot read the answer, since no permission for that is given (D45), but the server would do the work, and a hostile page could keep it busy and fill its memory. A second way goes further: a foreign site can point its own name at 127.0.0.1 ("DNS rebinding"). The browser then takes the server for a part of that site and lets the page read every answer.

**The three rules.** A small layer in front of the application (`NoForeignPages` in `api/app.py`) decides by the path and the headers alone, before anything of the body is read:

1. On every path, the `Host` header must be `127.0.0.1`, `localhost` or `[::1]`, alone or with a port, in any letter case. Any other name, no `Host` header, or more than one: 403.
2. On the paths under `/api` only: 403 when `Sec-Fetch-Site` is there and is neither `same-origin` nor `none`, or when `Origin` is there and is not exactly `http://` followed by the request's own `Host`. An `Origin` of `null` is refused too.
3. A request with neither of the two headers passes.

**Why each.** Rule 1: the `Host` header holds the name the browser was told to open, so a rebinding page gives itself away. Any port is accepted, which lets the development server on port 4200 through: it hands the `Host` on as the browser sent it. Rule 2 goes by headers that the browser writes itself and that no page can set or change. Rule 3: a request without them is what `curl` or a script on this machine sends, and whoever can start a program here can read the logs directly. The check is not meant to stop those, and it is not authentication.

**Why the second rule is for `/api` only.** A link to the dashboard on another page, such as a README shown on a code hosting site, must still open it. Opening a page of the dashboard starts no analysis and gives away nothing: the paths of the API are the ones that make the server work or hand out a report.

**Checked** with the server started as documented and with Chrome. The built dashboard works under both names (`127.0.0.1:8000` and `localhost:8000`) and through the development server on 4200. A page served from another port of the same machine was refused everything it tried: a form with a file, `fetch` with and without `no-cors`, and an image address pointing at a demo log, all 403. An upload of 19.9 MB with a foreign `Origin` was answered 403 in under a millisecond; its body was never asked for, nothing was stored and the engine was not called.

**Given up, and what stays open:**
- A request with neither header passes. A browser too old to send `Sec-Fetch-Site` sends neither with a plain GET from another site, so a hostile page could still make the server analyse a demo log or run the self-test. It could not upload (a POST carries an `Origin`) and could not read the answer. Only Chrome was tried; Firefox and Safari were not.
- A link on another site that points straight at an `/api/` address is answered 403, because the browser marks that click as coming from the other site. The same address typed into the address bar works.
- `Sec-Fetch-Site: none` passes, and the browser writes `none` for every address the user opens themselves: typed, from a bookmark, or by a link in another program. It keeps writing it when the site at that address answers with a redirect. So a foreign site whose address the user opens can send the browser on to an `/api/` address. Found in the final check of 1.0, in Chrome: the redirect reached `/api/self-test` and was answered 200. (The check started the navigation through Chrome's debugging port, which Chrome treats like a typed address; typing and bookmarks are what the specification of the header names.) Such a site can start the self-test or the analysis of a demo log, once per visit, about 10 ms of work each. It cannot upload: a form that a page posts to its own site and that is redirected from there is marked `cross-site` or `same-site` and carries the `Origin` `null`, which is 403 (tried as well). And it cannot read the answer, which is shown in the user's tab. The server cannot tell this request from an API address that the user typed. Closing the gap means refusing `none` on the paths of the API too, and then no API address opens from the address bar any more. Left open for the owner.
- `dashboard/proxy.conf.json` must not set `changeOrigin`: it rewrites `Host`, the `Origin` of the page would no longer fit it, and every upload in development would be 403. A test says why.
- `Origin` is compared exactly. A page opened as `localhost:8000` sends that name in both headers, so the dashboard always fits; a request that mixes the two names is refused.

## D54. No limit on analyses at once

**Status:** Decided (owner, 2026-12-12)

Nothing limits how many analyses run at the same time. The "one analysis at a time, a second one is answered 503" of D8 was not built.

**Why:** only the person at the keyboard can start an analysis. The server is on 127.0.0.1 (D45), and what a page of another site makes the browser send is refused before its body is read (D53). That person gains nothing from being refused by their own tool. Each single analysis is bounded by the size limit (D46). The two ways past the check that D53 leaves open can only start the self-test or a demo log, never the analysis of an upload.

**What it costs,** measured in the review of the API on the real server:

| At once | Result | Peak memory | Health check meanwhile |
|---|---|---|---|
| 8 analyses of a 5 MiB log | all correct, done after 10.7 s | 889 MiB | median 0.53 s, slowest 1.29 s |
| 60 analyses of a 1 MiB log | all answered 200 | 683 MiB | median 2.6 s, slowest 5.5 s |

The time and memory of one analysis are in D46. The health check is a plain `def` like the analysis and waits for one of the framework's 40 worker threads, which is why it slows down under load.

**Related:** an analysis cannot be cancelled once the engine has started. A client that stops sending in the middle of an upload without closing its connection is held, with one temporary file, until it goes away: the server has no time limit for a request body. The documented start command therefore carries `--timeout-graceful-shutdown 5`. Measured with a stalled upload: without the option the server was still running 10 s after it was told to stop; with it, it stopped after 5.3 s.

**Given up:** protection against overload. **If this changes**, that is, if the server is ever reachable by more than one person or the check of D53 is taken out, add the idea of D8: a `threading.Semaphore` of 1 or 2 around the call of the engine in `analyze_upload`, with the answer 503 `{"error": "Another analysis is running; try again in a moment."}` when it is taken. Make the health check an `async def` at the same time, so that it never waits for a worker thread.

## D55. Smaller choices made while building the web interface

**Status:** Decided

Each of these was a point the design left open. The simplest correct choice was taken.

**API**
- The answer 500 is one fixed line, `The analysis failed unexpectedly.`; the traceback goes to the server's log only. The text of an error can hold a path of the machine or a line of an upload.
- The framework's own error lines are kept (`Method Not Allowed`, `Invalid multipart data.`); only their shape is changed to the API's.
- A client that goes away in the middle of its upload is not logged as an error of the application.
- `nosniff` and `no-store` are put on every answer by one layer in front of the application, so no endpoint can forget them.
- The version `1.0` is a constant in `api/app.py`; `src/` has no version constant to read.
- A request that is broken at the level of HTTP is answered by Uvicorn itself, in plain text and without the two headers, before the application sees it.
- The API's tests address every request to `http://127.0.0.1:8000`, because the test client's own default name is refused by D53.

**Dashboard**
- The reports are requested as text, so "Download JSON" saves exactly the bytes that were received. The download is always named `soc-analysis-report.json`.
- A saved report over 50 MiB is refused unread.
- The filters choose whole cards. Severity means the highest severity of a source or account, the number the header counts. Rule means at least one finding of that rule. The text matches the address or account and the hosts and users of its findings. A card that is shown keeps all its findings. Almost-flagged entries have no severity, so only the rule and the text choose them. The sweep is never filtered.
- Long lists are drawn in steps, each with a button for the rest: 50 cards per section, 20 findings per card, 20 almost-flagged entries (the cut of the text report), the first 10 rejected IOC entries, and 12 thresholds per chart around the current one (as the text report cuts them).
- The threshold fields and the year are text fields with a numeric keyboard, not number fields. So the check is exactly the command line's (plain digits only), and the API receives the text as typed. Every threshold is always sent.
- "Analyze" without a log is not greyed out; it answers "Choose a log file first." It is disabled only while the page waits.
- The Analyze screen has no control for `web_login_path`, though the API takes it.
- The terminal marks `[+]` and `[!]` are left out; the warning about a file without events starts with the word "Warning:".
- The summary also lists the rejected IOC entries in the command line's words, and the thresholds the analysis ran with.
- Under 720 pixels the two tables (Self-test, Rules) show each row as a block, with the name of the column in front of each cell.
- The footer shows the version from `/api/health`, asked once when the page loads. A gateway status (502 to 504) without a line of the API reads "The API cannot be reached. Is its server running?".
- A file dropped beside a drop zone is ignored, so it cannot replace the page and lose a loaded report.
- After a change of screen the keyboard focus goes to the content, and the first Tab stop is a link that skips to it.
- Coming back from Results, the Analyze screen starts empty: the chosen files, the year and changed thresholds are forgotten. Whether they should be kept is open.
- One accent colour. Each severity has a pair of text and background with a contrast of 7:1 or more in the light and the dark theme, and always stands next to its word.
- The tests read `tests/golden/` from the disk, so the dashboard's wording is compared with the saved output of the command line.

## D56. The tool is called Leonis and shows a banner in a terminal

**Status:** Decided (owner, 2026-12-13: the name, the artwork, its colours, the introduction when the tool is started by its name alone, and the banner on the web page; the rules for showing it were chosen while building it)

The tool is called **Leonis**. The owner named it and drew its artwork, a picture made of braille characters. In a terminal the command line shows a banner in front of the report: the artwork, the name in large letters and the line "SOC log analyzer". The README, the help page, the dashboard and the API carry the name.

**Where the banner is shown:** only where a person is looking. Not with `--json`, not with `--no-banner`, and not when stdout is anything but a terminal (a file, a pipe, the buffer of a test). **Why:** stdout is read by programs and compared byte for byte by the golden tests, and `--json` promises that stdout holds the JSON document and nothing else (D28). With this rule no existing output changed: every golden file is as it was.

**What else decides:**
- The width of the terminal. The artwork is 76 columns wide and the name 46. A picture is left out unless it fits with one column to spare, because a line that wraps turns it into noise.
- The encoding of the output. Neither picture is ASCII. `main.py` makes stdout write a character it cannot encode as an escape, which would turn the banner into forty lines of escapes. So the banner is only printed when the output can hold every character of both pictures. The question is asked about both whatever the width, so an output that knows the box characters of the name but no braille (the old Windows code page 437) gets nothing at any width, not the name in a narrow terminal and nothing in a wide one.
- A terminal that does not know its width reports 0 columns. It is taken as 80 columns wide, on every Python version (3.10 hands the 0 on, newer versions answer 80 themselves).
- An output that cannot be asked is no terminal: stdout closed by the shell (`>&-`, Python then has `None` in its place) or an object of a calling program that can only write. `main()` asks before it flushes in the same way, so both get through the whole run without a traceback.
- The help page and usage errors come without it: argparse prints those before the banner's turn.

**How it is stored:** as two fixed texts in `src/banner.py`. The name is in the style the banner program figlet calls "ANSI Shadow", but figlet is not used and nothing is drawn when the tool runs, so the engine still needs the standard library only. To change the artwork, paste another picture between the quotes.

**Colours:** the owner wanted the artwork blue and the lion emblem on the jacket yellow. `EMBLEM` in `src/banner.py` says where the emblem is, and `coloured_artwork` puts the colour codes around it. Finding it took several tries, each corrected by the owner, who knows the picture. The first choice of cells also took in the seams of the jacket above and to the right of the lion. The next ones went back and forth over the characters right under it (`⢛⣵⣟⠁` on line 24): their upper dots touch the lion, and their lower dots start a line of the jacket that runs on towards the hand. The owner settled it by pointing at those characters one by one: the first, `⢛`, is the lion's, and the three behind it, `⣵⣟⠁`, are the jacket's. So the emblem is two lines of the picture and that one character under them, in the terminal and on the web page. For a short while the picture itself was changed there (six dots taken away, so that no character held dots of the lion and of the jacket at once). The owner had that undone: the artwork is the owner's and stays as drawn, dot for dot. So that one character, `⢛`, is yellow as a whole, and a terminal cannot do better at this spot. The owner then named one more dot of the lion: the top left dot of the next character, `⣵`, directly to the right of the four dots at the top of `⢛`. `EMBLEM` has an entry for it (the first row of dots of that character, which holds this dot alone). The web page draws single dots and shows it yellow. In a terminal `⣵` stays blue: it can have one colour only, and five of its six dots are the jacket's. `EMBLEM` can still say more exactly where an emblem ends: per line of the picture a range of columns, and how many of the line's four rows of dots belong, counted from the top. The web page draws single dots and would follow that exactly; a terminal gives a whole character one colour, so there a shared character goes to whichever has more of its dots (`emblem_characters`). This artwork does not need it: each of its entries is whole characters. The codes are the plain bright blue and bright yellow that every terminal with colours knows, not one of the finer palettes, which older terminals lack. The name is left in the terminal's own colour (the owner had no wish for it yet; `NAME_COLOUR` is the one place to set one). Colours are only added when the banner is shown at all, so they never reach a file, a pipe or `--json`. They are left out when `NO_COLOR` is set to anything but an empty text, when `TERM` is `dumb`, and on Windows, where an older console prints the codes as text.

**Started by its name:** the file `leonis` starts the tool, so that it can be called by its name (`./leonis`, or `leonis` through a link in a folder of `PATH`). It only finds `src/` and calls `main.py`; nothing is installed and nothing is packaged. Started without any argument, the tool no longer answers with a usage error: it shows the banner, a few sentences on what it does, four usage lines, two lines saying that a web interface exists and where the README describes its setup, and where the help is, with exit code 0. That is what the owner asked for: typing the tool's name should show the artwork and the name together, say what the tool does, and point at the help. Arguments without a log are still a usage error with exit code 2. The usage lines show a command that starts the tool again from where it was started, so a line can be copied: the bare name when the shell finds the file by it, otherwise the path the tool was started by, with `python3` in front where the file was handed to Python (a `.py` script, a bare file name the shell does not find, anything on Windows), and in quotes where the path holds a space. A copy of `leonis` without `src/` next to it says so in one line and ends with exit code 1.

**On the web page:** the Analyze screen shows the banner at its top, in the style of the terminal: a dark panel in both looks of the page, the artwork blue, the emblem yellow, the name in large letters, the caption. A first version showed only the artwork beside the heading, in the colour of the text; the owner did not like it and asked for the banner's style. Neither picture is written on the page as text. A browser takes braille characters from whatever font has them, and a space is rarely as wide as a braille character there, so the lines of the artwork would not line up; and between the lines of block characters thin gaps show, because a font's block is rarely as high as a line. So the dashboard reads the dots and the blocks out of the same texts and draws them as SVG paths (`dashboard/src/app/components/banner/`), which looks the same in every browser. The dashboard has a copy of the texts, because it is built without the Python files; tests of the dashboard compare the copy with `src/banner.py`. To a screen reader the banner is one picture named "Leonis, SOC log analyzer".

**Not renamed:** the title line of the text report (`=== SOC ANALYSIS REPORT ===`), which the golden files and the dashboard's wording are compared with, the file name of a downloaded report (`soc-analysis-report.json`), and `STOCKTAKE.md`, which describes the tool as it was before this work.

**Turned down:** printing the banner on every run (it would break `--json`, the golden files and every script that reads the output); printing it on stderr (a report saved with `> file` would still leave forty lines on the screen each time); reading the artwork from a file next to the script (one more thing that can be missing); a version number in the banner (`src/` has no version constant, see D55).

**Known and left as it is:**
- The width comes from Python's `shutil.get_terminal_size`, which believes the `COLUMNS` variable before it asks the terminal. A `COLUMNS` larger than the terminal really is gives a banner that wraps.
- The seven characters of the large name have the width class "ambiguous" in Unicode. A terminal set up for East Asian text may draw them two columns wide, and the name then wraps. The artwork is not affected.
- An encoding that writes every character as an escape (`PYTHONIOENCODING=unicode_escape`) counts as able to hold the banner, and shows it as escapes. No locale picks such an encoding by itself.
- `--no-banner` makes the shortened flag `--n` ambiguous (it used to mean `--near-miss-margin`). Shortened flags are a habit of argparse that the documentation never promised.
- Python writes UTF-8 under the plain `C` or `POSIX` locale, whatever the terminal can show. A terminal that really shows ASCII only then gets the banner as unreadable bytes; the tool cannot know. `PYTHONIOENCODING=ascii` or `--no-banner` keeps it away.
- From Python 3.14 on, argparse colours its own help page. With `FORCE_COLOR` set those codes also go into a pipe. That is Python's doing and the user's wish; the banner and the reports never follow `FORCE_COLOR`.
- Nothing of this was tried on Windows.

**Tested by:** `tests/test_banner.py`. It runs the real script in a pseudo-terminal, so the rule "a terminal and nothing else" is checked on the script itself and not on a stand-in. The tests that need the pseudo-terminal are skipped on Windows, which has none that the standard library can open; the tests of the decision itself (`show_banner` with a stand-in for the terminal) run everywhere. Two more tests compare the pictures in the README with `src/banner.py`, which holds them in place: a character changed in one of the two files alone is noticed. `tests/test_launcher.py` covers the introduction, the command it shows, and the file `leonis`; it compares the README's copy of the introduction with the tool's. The drawing on the web page is tested by the spec files in `dashboard/src/app/components/banner/`.
