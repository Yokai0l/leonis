/*
  Small made-up reports for the tests.

  Each builder returns a complete, valid piece of a report and takes the
  fields a test cares about, so a test only spells out what it is about.
  All addresses and names are invented (documentation and private ranges).
*/

import { Finding, NearMiss, Report } from '../app/core/models';

/** Build one finding. Fields that are not given get plain values. */
export function finding(fields: Partial<Finding> = {}): Finding {
  return {
    type: 'Brute Force',
    severity: 'HIGH',
    details: "5 failed logins against user 'root' on host 'web01' within 5 minutes",
    mitre: { id: 'T1110.001', name: 'Brute Force: Password Guessing' },
    hosts: ['web01'],
    users: ['root'],
    count: 5,
    first_seen: '2026-07-10T22:11:03',
    last_seen: '2026-07-10T22:11:20',
    evidence: [6, 7, 8, 9, 10],
    evidence_total: 5,
    ...fields,
  };
}

/** Build one near miss. Fields that are not given get plain values. */
export function nearMiss(fields: Partial<NearMiss> = {}): NearMiss {
  return {
    type: 'Brute Force',
    subject: '10.20.0.44',
    subject_kind: 'ip',
    count: 4,
    threshold: 5,
    hosts: ['db01'],
    users: ['erin'],
    details: "4 of 5 failed logins against user 'erin' on host 'db01' within 5 minutes",
    first_seen: '2026-07-10T11:05:02',
    last_seen: '2026-07-10T11:06:31',
    evidence: [42, 43, 45, 46],
    evidence_total: 4,
    ...fields,
  };
}

/** Build a report. Without fields it is the report of a clean log of 10 lines. */
export function report(fields: Partial<Report> = {}): Report {
  return {
    summary: {
      total_flagged_ips: 0,
      total_flagged_accounts: 0,
      total_near_misses: 0,
      findings_by_severity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0 },
    },
    input: { unit: 'line', read: 10, events: 10, web_requests: 0, not_recognised: 0, ioc_rejected: [] },
    thresholds: { bf_threshold: 5, spray_threshold: 3, time_window_minutes: 5 },
    results: {},
    account_results: {},
    near_misses: [],
    ...fields,
  };
}

/**
 * Build a report with a bit of everything: six sources, one account, two near misses and a sweep.
 *
 * The sources are listed as a log might first show them, which is NOT the
 * order of the text report. That order is: 198.51.100.90 (CRITICAL), then
 * the HIGH ones by address (9.9.9.9, 10.20.0.66, 2001:db8::7, then the host
 * name), then 203.0.113.45 (MEDIUM).
 */
export function sampleReport(): Report {
  return report({
    summary: {
      total_flagged_ips: 6,
      total_flagged_accounts: 1,
      total_near_misses: 2,
      findings_by_severity: { CRITICAL: 1, HIGH: 5, MEDIUM: 2 },
    },
    input: { unit: 'line', read: 88, events: 60, web_requests: 0, not_recognised: 13, ioc_rejected: [] },
    results: {
      '203.0.113.45': {
        ip_context: 'external',
        max_severity: 'MEDIUM',
        findings: [finding({ type: 'Slow Brute Force', severity: 'MEDIUM', hosts: ['bastion'], users: ['admin'] })],
      },
      '10.20.0.66': {
        ip_context: 'internal',
        max_severity: 'HIGH',
        findings: [
          finding({ type: 'Multi-Host Targeting', hosts: ['db01', 'web01', 'web02'], users: ['backup'] }),
        ],
      },
      '198.51.100.90': {
        ip_context: 'external',
        max_severity: 'CRITICAL',
        findings: [
          finding({ type: 'Suspicious Login Success', severity: 'CRITICAL', hosts: ['web02'], users: ['deploy'] }),
          finding({ type: 'Password Spraying', severity: 'MEDIUM', hosts: ['web02'], users: ['oracle', 'test'] }),
        ],
      },
      '9.9.9.9': {
        ip_context: 'external',
        max_severity: 'HIGH',
        findings: [finding({ hosts: ['web01'], users: ['root'] })],
      },
      '2001:db8::7': {
        ip_context: 'external',
        max_severity: 'HIGH',
        findings: [finding({ hosts: ['mail01'], users: ['Postmaster'] })],
      },
      'scanner.example.test': {
        ip_context: 'unknown',
        max_severity: 'HIGH',
        findings: [finding({ type: 'Scanner Tool Seen', hosts: ['web'], users: [], tools: ['nikto'] })],
      },
    },
    account_results: {
      'postgres@db01': {
        user: 'postgres',
        host: 'db01',
        max_severity: 'HIGH',
        findings: [
          finding({
            type: 'Distributed Brute Force',
            hosts: ['db01'],
            users: ['postgres'],
            sources: ['198.51.100.11', '198.51.100.12'],
            source_count: 2,
          }),
        ],
      },
    },
    near_misses: [
      nearMiss(),
      nearMiss({
        type: 'Password Spraying',
        subject: '203.0.113.77',
        count: 2,
        threshold: 3,
        hosts: ['bastion'],
        users: ['guest', 'test'],
        details: '2 of 3 usernames tried within 5 minutes: guest, test',
      }),
    ],
    sweep: {
      'Brute Force': {
        flag: '--bf-threshold',
        current: 5,
        steps: [
          { threshold: 1, flagged: 16 },
          { threshold: 5, flagged: 2 },
          { threshold: 6, flagged: 0 },
        ],
      },
    },
  });
}
