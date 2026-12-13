/*
  What the dashboard itself knows about each threshold.

  The API sends the name and the default of every threshold (GET /api/rules).
  It does not send a label for people, a hint, or the smallest value allowed.
  Those are here, copied in meaning from the flag table of the project's
  README. The smallest values mirror detection.SMALLEST_ALLOWED: a number
  that is not named there must be 1 or more.

  A threshold that a later engine adds still gets a field on the Analyze
  screen: with its own name as the label and a smallest value of 1. The API
  checks every number itself in any case.
*/

/** What is known about one threshold. */
export interface ThresholdInfo {
  /** The field name of detection.Thresholds, which is also the name of the form field of the API. */
  name: string;
  /** A short label for people. */
  label: string;
  /** One sentence on what the number means. */
  hint: string;
  /** The smallest value the engine accepts. */
  smallest: number;
}

export const THRESHOLD_INFO: ThresholdInfo[] = [
  {
    name: 'bf_threshold',
    label: 'Brute Force: guesses',
    hint: 'Failed logins against one user on one host within the time window.',
    smallest: 1,
  },
  {
    name: 'spray_threshold',
    label: 'Password Spraying: user names',
    hint: 'Different user names tried from one source within the time window.',
    smallest: 1,
  },
  {
    name: 'success_after_fail_threshold',
    label: 'Login success: failures before it',
    hint: 'Suspicious Login Success and Possible Web Login Success: failures before a success.',
    smallest: 1,
  },
  {
    name: 'time_window_minutes',
    label: 'Time window (minutes)',
    hint: 'The time window of every rule except Slow Brute Force.',
    smallest: 1,
  },
  {
    name: 'multi_host_threshold',
    label: 'Multi-Host Targeting: hosts',
    hint: 'Hosts with guesses from one source within the time window.',
    smallest: 1,
  },
  {
    name: 'distributed_threshold',
    label: 'Distributed Brute Force: sources',
    hint: 'Source addresses guessing at one account within the time window. One source is not "distributed", so at least 2.',
    smallest: 2,
  },
  {
    name: 'slow_threshold',
    label: 'Slow Brute Force: guesses',
    hint: 'Guesses at one user on one host within the slow window.',
    smallest: 1,
  },
  {
    name: 'slow_window_hours',
    label: 'Slow window (hours)',
    hint: 'The length of the window of Slow Brute Force.',
    smallest: 1,
  },
  {
    name: 'near_miss_margin',
    label: 'Almost flagged: margin',
    hint: 'How far under a threshold still counts as almost flagged. 0 switches the list off.',
    smallest: 0,
  },
  {
    name: 'web_login_threshold',
    label: 'Web Login Brute Force: posts',
    hint: 'Posts to one login page answered like failed logins within the time window.',
    smallest: 1,
  },
  {
    name: 'web_scan_threshold',
    label: 'Web Scanning: paths',
    hint: 'Different paths answered 400, 403 or 404 within the time window.',
    smallest: 1,
  },
];

/** Return what is known about a threshold. For a name this file does not know: the name as its label, and 1 as the smallest value. */
export function thresholdInfo(name: string): ThresholdInfo {
  const known = THRESHOLD_INFO.find((threshold) => threshold.name === name);
  if (known !== undefined) {
    return known;
  }
  return { name, label: name, hint: '', smallest: 1 };
}
