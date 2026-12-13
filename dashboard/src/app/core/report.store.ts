/*
  The report on screen, and what the user has filtered.

  One store for the whole app: the Analyze screen puts a report in, the
  Results screen reads it, and the navigation asks whether there is one.
  Everything is a signal, so a screen that reads a value is drawn again
  when the value changes.

  How the filters work (they select whole cards, never single findings):
  - severity: a source or account is shown when its HIGHEST severity is
    switched on. This is the number the chips at the top count.
  - rule: it is shown when at least one of its findings is of that rule.
  - text: it is shown when the text is part of its address (or of the
    account's user or host), or of a host or user name of its findings.
  A card that is shown is shown whole, with all its findings: someone who
  finds a source through one rule wants to see everything it did. (A card
  with more than twenty findings shows the first twenty and a button for
  the rest, whatever the filters say: see components/subject-card.)
  The "almost flagged" entries have no severity, so only the rule and the
  text select them. The sweep is never filtered.
*/

import { computed, Injectable, signal } from '@angular/core';
import { compareAddresses, compareText } from './address-order';
import { Finding, NearMiss, Report, Severity } from './models';
import { RULE_INFO } from './rule-info';
import { plural } from './wording';

/** One card of the Results screen: a flagged source address, or a flagged account. */
export interface FlaggedSubject {
  kind: 'ip' | 'account';
  /** The address, or "user@host": what the report lists it under. */
  key: string;
  /** What the card is headed with: the address, or "user on host". */
  title: string;
  /** For an address: "external", "internal", "loopback" or "unknown". null for an account. */
  context: string | null;
  maxSeverity: Severity;
  findings: Finding[];
  /** The texts the text filter looks into, in small letters. */
  searchTexts: string[];
}

/** The rank of each severity: the higher, the more severe (detection.SEVERITY_ORDER). */
const SEVERITY_RANK: Record<Severity, number> = { MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

/** The severity filter with every severity switched on. */
function allSeverities(): Record<Severity, boolean> {
  return { CRITICAL: true, HIGH: true, MEDIUM: true };
}

/**
 * Collect the texts the text filter looks into, in small letters: the given names, and the hosts and users of the findings.
 *
 * The texts are added one by one. The short way, texts.push(...finding.hosts),
 * hands every name to push as an argument of its own, and a browser gives up
 * ("Maximum call stack size exceeded") when a call has too many. The engine
 * cuts these lists at 50 names, but a saved report is a file that anybody can
 * have written: with a million names in one list the Results screen stayed empty.
 */
function searchTextsOf(names: string[], findings: Finding[]): string[] {
  const texts: string[] = [];
  /** Add each text of a list, in small letters. */
  const addAll = (list: string[]): void => {
    for (const text of list) {
      texts.push(text.toLowerCase());
    }
  };
  addAll(names);
  for (const finding of findings) {
    addAll(finding.hosts);
    addAll(finding.users);
  }
  return texts;
}

/**
 * Return the flagged sources of a report in the order of the text report.
 *
 * The most severe first, then by address as a number (reporting.ip_block_order).
 */
export function sourcesInOrder(report: Report): FlaggedSubject[] {
  const subjects: FlaggedSubject[] = [];
  for (const [address, result] of Object.entries(report.results)) {
    subjects.push({
      kind: 'ip',
      key: address,
      title: address,
      context: result.ip_context,
      maxSeverity: result.max_severity,
      findings: result.findings,
      searchTexts: searchTextsOf([address], result.findings),
    });
  }
  return subjects.sort(
    (a, b) => SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity] || compareAddresses(a.key, b.key),
  );
}

/**
 * Return the flagged accounts of a report in the order of the text report.
 *
 * The most severe first, then by name (reporting.account_block_order).
 */
export function accountsInOrder(report: Report): FlaggedSubject[] {
  const subjects: FlaggedSubject[] = [];
  for (const [account, result] of Object.entries(report.account_results)) {
    subjects.push({
      kind: 'account',
      key: account,
      title: `${result.user} on ${result.host}`,
      context: null,
      maxSeverity: result.max_severity,
      findings: result.findings,
      searchTexts: searchTextsOf([account, result.user, result.host], result.findings),
    });
  }
  return subjects.sort(
    (a, b) => SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity] || compareText(a.key, b.key),
  );
}

/**
 * Return the names of the rules that appear in a report, as findings or as near misses.
 *
 * In the order of the Rules screen (RULE_INFO); a rule that list does not
 * know comes after them, by name.
 */
export function rulesIn(report: Report): string[] {
  const names = new Set<string>();
  for (const result of [...Object.values(report.results), ...Object.values(report.account_results)]) {
    for (const finding of result.findings) {
      names.add(finding.type);
    }
  }
  for (const nearMiss of report.near_misses) {
    names.add(nearMiss.type);
  }
  const known = RULE_INFO.map((rule) => rule.name).filter((name) => names.has(name));
  const unknown = [...names].filter((name) => !known.includes(name)).sort(compareText);
  return [...known, ...unknown];
}

/** Say whether one of the texts holds the needle. Both are in small letters already; an empty needle fits everything. */
function holdsText(texts: string[], needle: string): boolean {
  return needle === '' || texts.some((text) => text.includes(needle));
}

@Injectable({ providedIn: 'root' })
export class ReportStore {
  // === The report ===
  private readonly currentReport = signal<Report | null>(null);
  private readonly currentLabel = signal('');
  private readonly currentText = signal('');

  /** The report on screen, or null when none is loaded. */
  readonly report = this.currentReport.asReadonly();
  /** Where the report came from: the name of the file, or the title of the demo log. */
  readonly sourceLabel = this.currentLabel.asReadonly();
  /** The report as the text it arrived as. "Download JSON" saves exactly this. */
  readonly reportText = this.currentText.asReadonly();

  // === The filters ===
  /** Severity -> whether sources and accounts of that highest severity are shown. */
  readonly severities = signal<Record<Severity, boolean>>(allSeverities());
  /** The rule to show, or "" for every rule. */
  readonly rule = signal('');
  /** The text to look for in addresses, users and hosts, or "" for none. */
  readonly text = signal('');

  // === What follows from them ===
  /** Every flagged source and account of the report, in the order of the text report. */
  readonly sources = computed(() => this.fromReport(sourcesInOrder));
  readonly accounts = computed(() => this.fromReport(accountsInOrder));
  /** The rules the rule filter offers. */
  readonly rulesPresent = computed(() => this.fromReport(rulesIn));

  /** What the filters leave of each list. */
  readonly shownSources = computed(() => this.sources().filter((subject) => this.showsSubject(subject)));
  readonly shownAccounts = computed(() => this.accounts().filter((subject) => this.showsSubject(subject)));
  readonly shownNearMisses = computed(() => {
    const nearMisses = this.currentReport()?.near_misses ?? [];
    return nearMisses.filter((nearMiss) => this.showsNearMiss(nearMiss));
  });

  /** Whether any filter is set, so that the screen can offer to clear them. */
  readonly filtersActive = computed(() => {
    const severities = this.severities();
    const everySeverityOn = severities.CRITICAL && severities.HIGH && severities.MEDIUM;
    return !everySeverityOn || this.rule() !== '' || this.text().trim() !== '';
  });

  /** Whether the filters hide everything the report has. */
  readonly nothingShown = computed(
    () => this.shownSources().length + this.shownAccounts().length + this.shownNearMisses().length === 0,
  );

  /**
   * One sentence on how much the filters show, for example
   * "Showing 2 of 7 source IPs, 1 of 1 account, 3 of 3 almost flagged."
   * The Results screen announces it to screen readers when it changes.
   */
  readonly countText = computed(() => {
    const sources = `${this.shownSources().length} of ${plural(this.sources().length, 'source IP')}`;
    const accounts = `${this.shownAccounts().length} of ${plural(this.accounts().length, 'account')}`;
    const total = this.currentReport()?.near_misses.length ?? 0;
    return `Showing ${sources}, ${accounts}, ${this.shownNearMisses().length} of ${total} almost flagged.`;
  });

  // === Changing the store ===
  /** Put a report on screen. text is what it arrived as, label says where it came from. The filters start afresh. */
  setReport(report: Report, text: string, label: string): void {
    this.currentReport.set(report);
    this.currentText.set(text);
    this.currentLabel.set(label);
    this.clearFilters();
  }

  /** Take the report off the screen ("New analysis"). */
  clear(): void {
    this.currentReport.set(null);
    this.currentText.set('');
    this.currentLabel.set('');
    this.clearFilters();
  }

  /** Switch one severity of the filter on or off. */
  toggleSeverity(severity: Severity): void {
    // A new object, not a changed one: a signal only tells its readers when it gets another value.
    this.severities.update((current) => ({ ...current, [severity]: !current[severity] }));
  }

  /** Set every filter back: all severities, every rule, no text. */
  clearFilters(): void {
    this.severities.set(allSeverities());
    this.rule.set('');
    this.text.set('');
  }

  // === Helpers ===
  /** Work something out from the report, or return an empty list when there is none. */
  private fromReport<T>(work: (report: Report) => T[]): T[] {
    const report = this.currentReport();
    if (report === null) {
      return [];
    }
    return work(report);
  }

  /** The text of the text filter as it is compared: without spaces around it, in small letters. */
  private needle(): string {
    return this.text().trim().toLowerCase();
  }

  /** Say whether the three filters let a source or account through. */
  private showsSubject(subject: FlaggedSubject): boolean {
    const rule = this.rule();
    return (
      this.severities()[subject.maxSeverity] &&
      (rule === '' || subject.findings.some((finding) => finding.type === rule)) &&
      holdsText(subject.searchTexts, this.needle())
    );
  }

  /** Say whether the rule and text filters let a near miss through. */
  private showsNearMiss(nearMiss: NearMiss): boolean {
    const rule = this.rule();
    const texts = [nearMiss.subject, ...nearMiss.hosts, ...nearMiss.users].map((text) => text.toLowerCase());
    return (rule === '' || nearMiss.type === rule) && holdsText(texts, this.needle());
  }
}
