/*
  The shapes of the data the API sends, written from its real answers.

  Nothing here is code that runs: an interface only tells TypeScript which
  fields a piece of JSON has, so that a typing mistake in a template is found
  when the app is built. Each one names the Python function that builds the
  JSON it describes (all of them are in leonis/src/).

  The field names are the engine's own (snake_case), so a report can be read
  next to the output of "python3 src/main.py --json" without translating.
*/

// === Severity ===
/** The three ratings of a finding, the most severe first (reporting.REPORTED_SEVERITIES). */
export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM'] as const;

/** One of 'CRITICAL', 'HIGH' and 'MEDIUM'. */
export type Severity = (typeof SEVERITIES)[number];

// === A report ===
/** The closest MITRE ATT&CK technique of a rule (detection.MITRE_ATTACK). */
export interface MitreTechnique {
  /** For example "T1110" or "T1110.001". */
  id: string;
  name: string;
}

/**
 * Where and when the evidence of a finding or near miss is (detection.evidence_fields).
 *
 * "evidence" holds line numbers of the log (record numbers for an .evtx
 * file), rising, at most 50. "evidence_total" says how many there were.
 * The times are ISO texts such as "2026-07-10T22:11:03", or null when the
 * events had no readable time.
 */
export interface Evidence {
  first_seen: string | null;
  last_seen: string | null;
  evidence: number[];
  evidence_total: number;
}

/**
 * One finding (detection.make_finding).
 *
 * The first block of fields is the same for every rule. The fields after it
 * exist only on the findings of the rule named next to them, so they are
 * optional here ("?").
 */
export interface Finding extends Evidence {
  /** The name of the rule, for example "Brute Force". */
  type: string;
  severity: Severity;
  /** One sentence with the numbers the rule counted. It can hold text from the log. */
  details: string;
  mitre: MitreTechnique | null;
  /** The hosts and user names the evidence touches, sorted, at most 50 each. */
  hosts: string[];
  users: string[];
  /** The number the rule counted (failed logins, user names, hosts, requests ...). */
  count: number;

  // Suspicious Login Success
  failures_before?: number;
  usernames_tried?: number;
  hosts_tried?: number;
  // Password Spraying: the tried names that the log says do not exist
  invalid_users?: string[];
  // Log Injection Attempt: the addresses forged into a user name
  forged_sources?: string[];
  // Distributed Brute Force: the guessing addresses (at most 50) and how many there were
  sources?: string[];
  source_count?: number;
  // Web Login Brute Force: the login page
  path?: string;
  // Web Login Brute Force and Web Scanning: status code -> how many answers had it
  statuses?: Record<string, number>;
  // Web Scanning: the first of the scanned paths
  sample_paths?: string[];
  // Sensitive File Request: the paths asked for, and those answered 200 with content
  paths?: string[];
  answered_200?: string[];
  // Scanner Tool Seen: the tools the user agent named
  tools?: string[];
}

/** The findings of one source address: one entry of "results" (detection.findings_by_subject). */
export interface SourceResult {
  /** "external", "internal", "loopback" or "unknown" (parsing.classify_ip_context). */
  ip_context: string;
  max_severity: Severity;
  findings: Finding[];
}

/** The findings of one account: one entry of "account_results", under the key "user@host". */
export interface AccountResult {
  user: string;
  host: string;
  max_severity: Severity;
  findings: Finding[];
}

/** Something that stayed just under a threshold (detection.make_near_miss). */
export interface NearMiss extends Evidence {
  /** The name of the rule. */
  type: string;
  /** The source address, or "user@host" when subject_kind is "account". */
  subject: string;
  subject_kind: string;
  /** How far it got: "count" of "threshold". */
  count: number;
  threshold: number;
  hosts: string[];
  users: string[];
  details: string;
}

/** What was read: the "input" part of a report (detection.analyze). */
export interface ReportInput {
  /** "line" for a text log, "record" for an .evtx file. */
  unit: string;
  /** The lines of the file that are not blank. null for an .evtx file, which does not say. */
  read: number | null;
  /** The login events found. */
  events: number;
  web_requests: number;
  /** The lines no reader recognised. null for an .evtx file. */
  not_recognised: number | null;
  /** The lines of the IOC list that are neither an address nor a range. */
  ioc_rejected: string[];
}

/**
 * The numbers that decide when a rule fires: every field of detection.Thresholds by its own name.
 *
 * Version 1.0 has eleven: bf_threshold, spray_threshold,
 * success_after_fail_threshold, time_window_minutes, multi_host_threshold,
 * distributed_threshold, slow_threshold, slow_window_hours,
 * near_miss_margin, web_login_threshold and web_scan_threshold. The
 * dashboard takes whatever names the API sends, so a threshold added to the
 * engine shows up without a change here.
 */
export type Thresholds = Record<string, number>;

/** One column of a sweep: how many sources (or accounts) a rule would flag at this threshold. */
export interface SweepStep {
  threshold: number;
  flagged: number;
}

/** The sweep of one rule (detection.make_sweep). */
export interface SweepOfRule {
  /** The command-line flag that sets the threshold, for example "--bf-threshold". */
  flag: string;
  /** The threshold the analysis ran with. */
  current: number;
  steps: SweepStep[];
}

/** The counts at the top of a report (reporting.json_summary). */
export interface ReportSummary {
  total_flagged_ips: number;
  total_flagged_accounts: number;
  total_near_misses: number;
  /** Counts findings. The header of the text report counts sources and accounts instead. */
  findings_by_severity: Record<Severity, number>;
}

/** The whole report: what "python3 src/main.py --json" prints (reporting.json_report). */
export interface Report {
  summary: ReportSummary;
  input: ReportInput;
  thresholds: Thresholds;
  /** Source address -> its findings, in the order the addresses first appear in the log. */
  results: Record<string, SourceResult>;
  /** "user@host" -> the findings about that account. */
  account_results: Record<string, AccountResult>;
  /** The closest to its threshold first. */
  near_misses: NearMiss[];
  /** Rule -> its sweep. Only there when the sweep was asked for. */
  sweep?: Record<string, SweepOfRule>;
}

// === GET /api/rules ===
/** One rule and its ATT&CK label (api/app.py, rule_list). */
export interface RuleEntry {
  name: string;
  mitre: MitreTechnique | null;
}

/** One built-in demo log (api/app.py, sample_list). */
export interface SampleEntry {
  /** The name to ask for: GET /api/samples/<name>. */
  name: string;
  /** A title for people. */
  title: string;
}

/** The largest uploads the API accepts, in bytes. */
export interface UploadLimits {
  max_log_bytes: number;
  max_ioc_bytes: number;
}

/** The answer of GET /api/rules (api/app.py, rules). */
export interface RulesAnswer {
  /** In the engine's own rule order. */
  rules: RuleEntry[];
  /** The default of every threshold. */
  thresholds: Thresholds;
  limits: UploadLimits;
  samples: SampleEntry[];
}

// === GET /api/self-test ===
/** The verdicts of the self-test (selftest.VERDICTS). */
export type Verdict = 'CAUGHT' | 'ALMOST' | 'MISSED';

/** One scenario of the self-test and what became of it (selftest.run_scenario). */
export interface SelfTestScenario {
  name: string;
  /** The rule the made-up attack tries to slip past. */
  evades: string;
  /** How it tries, in one sentence. */
  trick: string;
  /** True for a plain attack that the rule must catch. */
  control: boolean;
  verdict: Verdict;
  /** The most severe finding that names the attacker, or null. */
  caught_by: { rule: string; severity: Severity } | null;
  /** The rule of the closest near miss, when the verdict is ALMOST. */
  almost_by: string | null;
  /** The address the attack tries to get blamed, and whether it stayed without a finding. */
  framed_address: string | null;
  framed_address_clean: boolean | null;
}

/** The answer of GET /api/self-test: what "--self-test --json" prints (selftest.run_self_test). */
export interface SelfTestResult {
  thresholds: Thresholds;
  summary: { caught: number; almost: number; missed: number };
  scenarios: SelfTestScenario[];
}

// === GET /api/health ===
/** The answer of GET /api/health (api/app.py, health). */
export interface Health {
  status: string;
  version: string;
}
