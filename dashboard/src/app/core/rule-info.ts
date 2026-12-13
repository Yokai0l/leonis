/*
  What the dashboard itself knows about each rule.

  The API names the rules and their ATT&CK labels (GET /api/rules). It does
  not explain them. The sentences below do: they are copied in meaning from
  the rule table of the project's README. When a rule is added to the
  engine, it still appears on the Rules screen, only without a sentence,
  until it is added here.

  The order is the engine's own (detection.RULE_ORDER). The rule filter of
  the Results screen lists the rules in this order.
*/

/** What is known about one rule. */
export interface RuleInfo {
  /** The name of the rule, exactly as the engine writes it. */
  name: string;
  /** What the rule looks for, in a sentence or two. */
  looksFor: string;
  /**
   * The thresholds that drive the rule: field names of detection.Thresholds.
   * Empty for a rule that fires on a single event.
   */
  thresholds: string[];
}

export const RULE_INFO: RuleInfo[] = [
  {
    name: 'IOC Match',
    looksFor:
      'The address is on the IOC list, as a single address or inside a listed range. ' +
      'CRITICAL when a login from it succeeded.',
    thresholds: [],
  },
  {
    name: 'Suspicious Login Success',
    looksFor:
      'A successful login that follows failed ones from the same source within the time window: ' +
      'guesses at that account, at several user names, or on several hosts.',
    thresholds: ['success_after_fail_threshold'],
  },
  {
    name: 'Possible Web Login Success',
    looksFor:
      'A post to a login page answered like a success (302 or 303) after posts to the same page ' +
      'answered like failures. It is inferred from status codes: the log cannot confirm it.',
    thresholds: ['success_after_fail_threshold'],
  },
  {
    name: 'Brute Force',
    looksFor: 'Guesses at one user on one host within the time window.',
    thresholds: ['bf_threshold'],
  },
  {
    name: 'Slow Brute Force',
    looksFor:
      'Guesses at one user on one host spread over the slow window, where Brute Force did not fire.',
    thresholds: ['slow_threshold', 'slow_window_hours'],
  },
  {
    name: 'Web Login Brute Force',
    looksFor:
      'Posts to one login page answered like failed logins within the time window. ' +
      'Every post to /xmlrpc.php counts.',
    thresholds: ['web_login_threshold'],
  },
  {
    name: 'Password Spraying',
    looksFor: 'Guesses at several different user names within the time window, all hosts counted together.',
    thresholds: ['spray_threshold'],
  },
  {
    name: 'Multi-Host Targeting',
    looksFor: 'Guesses on several different hosts within the time window.',
    thresholds: ['multi_host_threshold'],
  },
  {
    name: 'Log Injection Attempt',
    looksFor:
      'An SSH user name that holds "from <IP address>", written to make a log reader blame that address.',
    thresholds: [],
  },
  {
    name: 'Sensitive File Request',
    looksFor:
      'A request for a path that holds secrets or the way in, such as /.env, /.git/config or backup.sql. ' +
      'HIGH when one was answered 200 with content.',
    thresholds: [],
  },
  {
    name: 'Web Scanning',
    looksFor: 'Many different paths answered 400, 403 or 404 within the time window.',
    thresholds: ['web_scan_threshold'],
  },
  {
    name: 'Scanner Tool Seen',
    looksFor: 'A user agent that names a scanning tool, such as nikto, sqlmap or nuclei.',
    thresholds: [],
  },
  {
    name: 'Distributed Brute Force',
    looksFor:
      'Guesses at one user on one host from several different source addresses within the time window. ' +
      'It is reported for the account, not for a source.',
    thresholds: ['distributed_threshold'],
  },
];

/** Return what is known about the rule of this name, or null for a rule this file does not know. */
export function ruleInfo(name: string): RuleInfo | null {
  return RULE_INFO.find((rule) => rule.name === name) ?? null;
}

/**
 * What the logs cannot show, however good the rules are.
 *
 * A short list for the Rules screen, copied in meaning from the "Limits"
 * and "What a web log cannot show" parts of the project's README.
 */
export const LOG_LIMITS: string[] = [
  'What is normal. One file holds no history, so a busy but honest source can only be told from an attack by the numbers.',
  'The user name and the password of a web login. They travel in the body of the request, which an access log does not hold, so a web finding never names an account.',
  'Whether a web login worked. The tool sees the status code of the answer and infers the rest from how login pages usually answer; a site can differ. That is why the finding is called "possible".',
  'The real client behind a proxy or CDN. The address in a web log is then the proxy\'s.',
  'Who is really scanning. A user agent is whatever the client says, so the absence of Scanner Tool Seen means nothing.',
  'The year and the time zone of a classic syslog line. Neither is written in it.',
  'An attacker who stays under every threshold, or goes slowly enough. The Self-test screen shows which made-up attacks get through.',
];
