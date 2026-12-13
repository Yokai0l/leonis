> **Note (version 1.0).** This stocktake describes the tool as it was before the work on version 1.0: one file, five rules, and a plan to wrap it in an API and a dashboard. That plan was put aside and the detection was rebuilt instead. Its line numbers, rules and proposals no longer match the code. For what changed and why, see [DECISIONS.md](DECISIONS.md) (D14 onwards); for the tool as it is, see [README.md](README.md). It is kept as the record of where the work started.

# SOC Log Analyzer: stage 0 stocktake

**In short.** The tool works and the README describes it correctly. To call it from an API, six places in `src/main.py` that print or exit have to change and one new function has to be added (section 6, about 70 lines). Some inputs make detection very slow, 20 minutes for 10 MB in the worst case, so I propose a 1 MiB upload limit (section 7). Sections 1 to 5 describe the tool as it is today, sections 6 and 7 are proposals, and section 8 lists what I need you to decide.

**How this was checked.** I read every file in `leonis/`, ran the CLI on both samples, and tested edge cases with throwaway scripts kept outside the repo. The raw `.evtx` path was not run: `python-evtx` is not installed here and the repo has no `.evtx` sample. Line numbers refer to `src/main.py`.

## 1. What the tool does

`src/main.py` (608 lines, standard library only unless the input is `.evtx`) reads one authentication log, turns each supported line into a common event, labels each source IP, runs five rules per source IP, and prints a text report or JSON. The README's rules table, flags and example output are accurate. It names two source labels, internal and external; the code has two more, `loopback` and `unknown`.

## 2. Functions and how they connect

```
main()                                   573-604   the only place the steps are wired together
 ├─ parse_args()                          44-90
 ├─ load_iocs(path) ── load_lines(path)  102-112   only when -i is given
 ├─ suffix is .evtx ?
 │    yes: parse_evtx(path)              252-334
 │    no:  load_lines(path)               93-99
 │         parse_logs(lines)             160-248
 │    both parsers call parse_event_timestamp() 115-131 and classify_ip_context() 134-152
 ├─ detect_anomalies(events, iocs, 4 thresholds)   351-530
 │    calls within_minutes() 155-157, add_finding() 337-348, classify_ip_context()
 └─ print_report(findings)               534-555   text, sorted worst first
    or generate_json_report(findings)    558-570   then stdout or --output
```

| Function | What it does | Prints or exits |
|---|---|---|
| `load_lines` | Reads the file as strict UTF-8, strips lines, drops blank ones | Prints and `SystemExit(1)` if the file is missing |
| `load_iocs` | One IP per line into a set of normalised strings | Prints every rejected entry |
| `parse_event_timestamp` | SSH: adds the current year. Windows: `datetime.fromisoformat`. `None` on failure | No |
| `classify_ip_context` | `internal` (10/8, 172.16/12, 192.168/16), `loopback`, `external`, or `unknown` for a non-IP | No |
| `within_minutes` | `0 <= end - start <= minutes * 60`, inclusive at both ends | No |
| `parse_logs` | Per line: SSH failed pattern, SSH accepted pattern, then JSON with `EventID` 4624/4625 | Prints every skipped line in full |
| `parse_evtx` | The same two event IDs from a raw `.evtx` | Prints and `SystemExit(1)` on missing library, missing file, or any error while reading |
| `detect_anomalies` | The five rules. Returns a `defaultdict` keyed by source IP | No |

Two things follow. No function takes a file and returns findings: that wiring exists only inside `main()` (576-592). And the functions an API would reuse print to stdout and exit the process.

## 3. Input shapes

**CLI flags:** `-l/--log` (required), `-i/--ioc`, `--bf-threshold` 5, `--spray-threshold` 3, `--success-after-fail-threshold` 3, `--time-window-minutes` 5, `--json`, `--output`. The four numbers have no range check.

**Format choice:** only the file suffix `.evtx` (any case) selects the evtx parser. Everything else is tried line by line, so one file can mix SSH and Windows JSON lines.

**Line shapes**, one event per line:

- SSH: `Jul 10 22:11:03 server sshd[1234]: Failed password for admin from 185.10.10.10 ...`, or `... Accepted password for admin from ...`. No other sshd line is read.
- Windows JSON: one object with `EventID` (the number 4625 or 4624, not text), `IpAddress` and `TargetUserName` (both non-empty), `TimeCreated`, and `Computer` (or `host`; default `windows-host`).
- IOC file: one IPv4 or IPv6 address per line. No comments, no CIDR ranges.

**Normalised event**, the same nine keys from all three input formats:

```python
{"timestamp": "Jul 10 22:11:03",        # raw text
 "parsed_time": datetime | None,        # None when the timestamp cannot be parsed
 "status": "FAIL" | "SUCCESS",
 "ip": "185.10.10.10",                  # raw token from the log, not validated
 "username": "admin", "service": "sshd" | "winlogon", "host": "server",
 "log_type": "ssh" | "windows" | "windows_evtx",
 "ip_context": "internal" | "external" | "loopback" | "unknown"}
```

Both samples parse with no skipped lines: 26 events from `auth.log`, 36 from `windows_auth.jsonl`.

## 4. Output shape: the data contract

`generate_json_report` returns exactly this structure, with no other keys at any level:

```
{
    "summary": { "total_flagged_ips": <int> },
    "results": {
        "<source>": {
            "max_severity": "MEDIUM" | "HIGH" | "CRITICAL",
            "findings": [
                { "type": <one of five>, "severity": "MEDIUM" | "HIGH" | "CRITICAL", "details": "<sentence>" }
            ]
        }
    }
}
```

One real entry, from `sample_logs/auth.log` with the IOC list (the full report has five):

```json
"185.10.10.10": {
    "max_severity": "CRITICAL",
    "findings": [
        { "type": "IOC Match", "severity": "CRITICAL",
          "details": "IP 185.10.10.10 is present in the IOC list (external source); hosts involved: server" },
        { "type": "Brute Force", "severity": "HIGH",
          "details": "5 failed logins against user 'admin' on host 'server' within 5 minutes (external source)" },
        { "type": "Suspicious Login Success", "severity": "HIGH",
          "details": "Successful login for user 'admin' on host 'server' after 5 failures within 5 minutes (external source)" }
    ]
}
```

What the dashboard can rely on (also checked against 9,000 randomised inputs):

- `results` is an object keyed by the source string, not an array. Keys come in the order each flagged source first appears as a parsed event. It is **not** sorted by severity; only the text report sorts.
- Severities are only ever `MEDIUM`, `HIGH` or `CRITICAL`. `LOW` exists in the code but cannot reach the output.
- `type` is one of the five strings in the table below. Within one IP they always appear in that order.
- One IP can hold several findings of one type: Brute Force per host and user, Password Spraying per host, Suspicious Login Success per host and user.
- `findings` is never empty, and `total_flagged_ips` equals the number of keys in `results`.
- Internal/external, host, user and count have no field of their own. They exist only inside the English `details` sentence. The time of the events is not in the output at all.

| Type | `details` | Severity (external / internal / loopback or unknown) |
|---|---|---|
| IOC Match | `IP {ip} is present in the IOC list ({ctx} source); hosts involved: {hosts}` | CRITICAL for all |
| Brute Force | `{n} failed logins against user '{user}' on host '{host}' within {w} minutes ({ctx} source)` | HIGH for all |
| Password Spraying | `Targeted {n} usernames on host '{host}' within {w} minutes ({ctx} source): {users}` | MEDIUM / HIGH / HIGH |
| Suspicious Login Success | `Successful login for user '{user}' on host '{host}' after {n} failures within {w} minutes ({ctx} source)` | HIGH / CRITICAL / CRITICAL |
| Multi-Host Targeting | `{Ctx} IP {ip} generated authentication activity across multiple hosts: {hosts}` | With any failed login: HIGH / CRITICAL / HIGH. Without: MEDIUM |

A clean log gives `{"summary": {"total_flagged_ips": 0}, "results": {}}`. So does an empty file, and so does a file in which no line could be parsed.

## 5. Gaps

### 5.1 Named in the README, all confirmed

No test suite. Run only against the two synthetic samples. SSH password logins only. Syslog timestamps get the current year, so a window across New Year is wrong. Windows: event IDs 4624 and 4625 only, logon type ignored. No `.evtx` sample. Fixed thresholds with no baseline. Reads a whole file once.

### 5.2 Found here, and they affect the API

| # | Gap | What happens |
|---|---|---|
| 1 | Engine functions exit the process | `load_lines` and `parse_evtx` raise `SystemExit(1)` (98-99, 263-265, 328-332). `SystemExit` is not an `Exception`, so a web framework's error handling does not catch it |
| 2 | Engine functions print uploaded content | `parse_logs` (246) and `load_iocs` (111) print every skipped line in full. In an API that copies uploaded log lines into the server's output |
| 3 | `--json` output is not always JSON | Those messages go to stdout ahead of the JSON, so `--json` cannot be piped to a JSON parser when any line is skipped. `--output FILE` is clean |
| 4 | "Nothing parsed" looks like "nothing found" | A CSV, a pretty-printed JSON array, or JSON with `"EventID": "4625"` as text all return the empty report with exit code 0 |
| 5 | Ordinary files crash with a traceback | Non-UTF-8 or UTF-16 input (PowerShell 5 writes UTF-16 by default); one source mixing timestamps with and without `Z`; `EventID` given as a list. A UTF-8 BOM (an invisible mark some Windows editors add at the start of a file) does not crash, but the first log line and the first IOC entry are skipped |
| 6 | Detection time grows with the square of the input | For each IP, the three rule loops scan the groups of every IP (402, 429, 472). Two inner loops are slow in the same way (456, 489-494). Timings below |
| 7 | Thresholds are not validated | `--bf-threshold 0` reports a single failed login as Brute Force. A negative window with a threshold of 0 gives `0 failed logins ... within -1 minutes` |
| 8 | The source "IP" is whatever the log said | Result keys can be `-`, `None` or a hostname. Usernames are copied into `details` as written, and sshd logs a name chosen by the remote client, so the dashboard must show these values as plain text only |

Timings for gap 6 (this Mac, Python 3.14.7, default thresholds, lines of typical length, about 10,700 per MB):

| Upload size | Ordinary log, few source IPs | Every line a different source IP |
|---|---|---|
| 1 MB | 0.3 s | 5 s |
| 10 MB | 2.2 s | 20 minutes |

Time follows the number of lines, not bytes. 1 MiB of the shortest lines the SSH pattern accepts is about 18,700 lines, and the slowest such input took 18 s. A real log from an internet-facing SSH server under a distributed scan looks like the right-hand column, so the slow case is not only a specially made upload.

### 5.3 Found, and left alone in this round

Your brief says the five detections stay as they are, so I leave these. Stage 1 tests will record today's behaviour, so any later change to it is noticed.

- **Results depend on the runtime.** Windows timestamps with 7-digit fractions (`...03.1234567Z`) parse on Python 3.11+ but not on 3.10, where those events drop out of the three time-window rules without a message. `Feb 29` SSH lines only parse in leap years.
- **The formats disagree on local logons.** The JSONL path keeps `IpAddress` `-`, `::1` and `127.0.0.1`; the `.evtx` path drops them (309). In JSONL, `-` seen on two computers becomes a Multi-Host Targeting finding.
- **IOC matching is exact text.** The IOC side is normalised and the log side is not, so an IPv6 address written differently, or `::ffff:1.2.3.4`, does not match.
- **Gap 3 stays**, because you asked for the CLI to behave exactly as before. It is a one-line fix if you want it.
- **One README sentence is misleading:** "Findings are printed per IP, highest severity first, or written as JSON" reads as if the JSON were sorted. I will correct it in the stage 5 README update.

## 6. Proposed refactor (stage 1)

Everything stays in `src/main.py`. Nothing moves to another file, and the detection code (`detect_anomalies`, `add_finding`, `classify_ip_context`, `within_minutes`, `parse_event_timestamp`) and the two report functions are not touched.

| Change | Where | Why |
|---|---|---|
| New `class AnalyzerError(Exception)` | top of file | The engine reports a problem by raising. Only `main()` exits |
| `raise AnalyzerError(<same text>)` instead of print + `SystemExit(1)` | 98-99, 263-265, 328-329, 331-332 | Closes gap 1. `main()` catches it, prints the same text, exits 1 |
| New optional parameter `on_skip` on `parse_logs` and `load_iocs`; the two `print(...)` calls become `on_skip(...)` | 111, 246 | Closes gap 2. `main()` passes `print`, so the CLI prints exactly as today. The API passes a counter that throws the text away |
| New `Thresholds` dataclass: the four numbers with their CLI defaults | new | One object for CLI, API and tests |
| New `analyze(log_path, ioc_ips=None, thresholds=None, on_skip=None) -> dict` | new; its body is today's 579-592 | The one call both the CLI and the API make. Returns a plain `dict` of findings, which `generate_json_report` and `print_report` already accept |
| `main()` calls `analyze(...)` | 576-592 | The reporting block (594-604) stays as it is |

`analyze` takes a file path, not bytes. Stage 2 saves the upload to a temporary file anyway, and going through `load_lines` means the API and the CLI read lines identically.

**New files** in stage 1: only `tests/`. The tests, and later the API, each add `leonis/src` to Python's import path in one line and then `import main as engine`. That works whatever folder they are started from. The API file will be `api/app.py`, never `api/main.py`, so the name `main` always means the engine.

**Checking that the CLI is unchanged.** Before the refactor I save today's stdout and exit code as "golden files" and commit them. A test then runs the real `python3 src/main.py` and compares. The cases must reach every edited line: both samples (text and JSON), a log with skipped lines plus an IOC file with rejected entries (text, `--json` and `--output`), a missing log, a missing IOC file, and an `.evtx` path without the library. A prototype of exactly this change (68 lines added, 23 removed) was compared with today's CLI on 167 cases, on Python 3.10 and 3.14: exit code, stdout and any `--output` file were identical in every case. The only difference was in the 41 cases that already crash with a traceback today, where the traceback gains the new `analyze` frame.

**Stage 1 commits:** (1) pytest setup plus golden files for today's behaviour, (2) the refactor in three small commits (`analyze` and `Thresholds`, then `AnalyzerError`, then `on_skip`), (3) tests for the five detections, the internal/external labelling, the window edge (exactly 300 s fires, 301 s does not), and the two parser functions. `parse_evtx` is tested with a small stand-in class that imitates `python-evtx`.

## 7. Proposed `POST /analyze` (stage 2)

Framework: FastAPI (DECISIONS.md, D7). It is not installed on this machine, so this section is a design. Its steps were tried in a small standard-library model, not against the real framework.

The request is `multipart/form-data`. Field names match the CLI flags.

| Field | Type | Default | Accepted |
|---|---|---|---|
| `log` | file, required | | UTF-8 text |
| `ioc` | file, optional | none | UTF-8 text, one IP per line |
| `bf_threshold` | int | 5 | 1 to 10000 |
| `spray_threshold` | int | 3 | 1 to 10000 |
| `success_after_fail_threshold` | int | 3 | 1 to 10000 |
| `time_window_minutes` | int | 5 | 1 to 1440 (one day) |

**Size limit.** The whole request, both files and the form fields together, may be at most 1 MiB (1,048,576 bytes, about 11,000 typical log lines). FastAPI reads the whole upload before the endpoint function runs, so a small step in front of the endpoint refuses a request with no `Content-Length`, or with one over the limit. The bytes are counted again while the files are copied.

**Handling.** Each file is copied into a `tempfile.TemporaryDirectory()` under a fixed name, never the client's file name. The directory is deleted before the response is sent, on success and on every error. The endpoint is a normal `def`, not `async def`, so FastAPI runs it in a worker thread and a slow analysis does not stop the server from answering. One analysis runs at a time: a request that arrives during another is answered 503.

**200 response.** The same JSON text that `python3 src/main.py ... --json` prints, so for the sample logs the stage 2 check is a byte-for-byte comparison. Three counts go in response headers: `X-Log-Lines` (non-blank lines read), `X-Skipped-Log-Lines` and `X-Skipped-Ioc-Entries`. "Nothing recognised" (gap 4) is when every line read was skipped. The skipped count alone cannot show this, because a normal `auth.log` also has many skipped lines.

**Errors.** Every error body is `{"detail": "<text>"}` and never contains uploaded content. FastAPI's own validation error has a different shape and repeats the rejected value, so one small handler rewrites it to match.

| Status | When |
|---|---|
| 411 | No `Content-Length` |
| 413 | Request over the size limit |
| 415 | Not UTF-8 text, or a raw `.evtx` file (section 8, row 3) |
| 422 | Missing `log`, or a number outside its range |
| 422 | The engine could not analyse the content (the crash cases in gap 5) |
| 503 | Another analysis is still running |
| 500 | Anything else, with the traceback in the server log only |

The server binds to `127.0.0.1`. The "authorized use on your own data" note goes on FastAPI's documentation page (`/docs`) and in the README. No cross-origin (CORS) setup is planned: in stage 3 the Angular dev server forwards the browser's requests to this server, so the browser only talks to one address. A `GET /health` check is section 8, row 6.

## 8. Decisions I need from you

If you say go, I take the recommendation in each row, do stage 1 and stage 2, and stop again at the end of stage 2, as your brief says. Rows 2 to 6 only matter for stage 2, so you can still change them before it starts. Each row has an entry in DECISIONS.md.

| # | Question | Recommendation |
|---|---|---|
| 1 | How should the engine be made callable (D5)? **(a)** Edit `main.py` in place: about 70 lines added and 25 removed, including the six print/exit sites. **(b)** Move the engine into a new `src/engine.py` and keep `main.py` as a thin CLI: a cleaner boundary, but about 550 lines move. **(c)** Leave `main.py` untouched and have the API catch `SystemExit` and silence `print` from outside | (a). It is the smallest change, and the behaviour stays in the file you already know |
| 2 | An upload limit of 1 MiB for the whole request (D8)? Bigger uploads are refused. The slowest 1 MiB input measured took 18 s. A higher limit is only safe after a speed fix inside `detect_anomalies` that does not change results | Yes. Treat the speed fix as a separate later change |
| 3 | Should the API accept raw `.evtx` uploads (D10)? | Not in this round. Without a real `.evtx` file nobody can check that path end to end, and it would make `python-evtx` a dependency of the API. The CLI keeps it |
| 4 | The API returns the engine's JSON unchanged, with the line counts in headers (D9). So the dashboard gets internal/external, host and user only as the English `details` sentence. OK? | Yes. Your brief asks for the JSON as it is. The dashboard shows type, severity and the sentence |
| 5 | The API accepts thresholds only from 1 to 10000 and a window only from 1 to 1440 minutes. The CLI accepts any integer (gap 7). May the two differ (D11)? | Yes. Values below 1 give nonsense findings, and the upper limits stop a huge number from slowing the analysis |
| 6 | Add `GET /health`, returning `{"status": "ok"}`, in stage 2 (D12)? Your brief says one real endpoint. This one carries no data; docker-compose and CI (stage 5) need something cheap to check that the server is up | Yes. It is three lines |

## 9. Notes on this machine

- The default `python3` is 3.14.7. The cross-version checks also ran on Python 3.12 and 3.13 (Homebrew) and on the 3.10 and 3.11 inside conda environments that already exist here. Nothing was installed into them.
- `pytest`, `fastapi` and `python-evtx` are not installed. I will create `leonis/.venv` (already ignored by `.gitignore`) rather than install anything globally.
- Node.js and npm are not installed. Stage 3 needs them. Docker is installed.
- All work is on a local branch. Nothing is pushed.
