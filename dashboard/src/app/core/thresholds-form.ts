/*
  The form of the Analyze screen: the thresholds, the year and the sweep.

  It is a typed reactive form: TypeScript knows that every threshold field
  holds a text, the year a text and the sweep a yes or no. The numbers are
  kept as the text that was typed, and that text is what the API receives,
  so the API checks exactly what the user wrote.

  The checks here are the command line's (src/main.py): a number is plain
  digits, nothing else, and at least the smallest value its threshold allows.
*/

import { AbstractControl, FormControl, FormGroup, FormRecord, ValidationErrors, ValidatorFn } from '@angular/forms';
import { Thresholds } from './models';
import { thresholdInfo } from './threshold-info';

/** What a number may look like: plain digits. No sign, no point, no spaces (main.NUMBER_TEXT_RE). */
const DIGITS = /^[0-9]+$/;

/** The fields of the form. A FormRecord is a group whose field names are only known when the app runs. */
export interface AnalyzeControls {
  /** Threshold name -> the number as text. Filled from the API's defaults (see fillThresholds). */
  thresholds: FormRecord<FormControl<string>>;
  /** The year for syslog times. Empty means: leave it to the engine. */
  year: FormControl<string>;
  /** Whether the report shall include the threshold sweep. */
  sweep: FormControl<boolean>;
}

export type AnalyzeForm = FormGroup<AnalyzeControls>;

// === Checks ===
/** Say whether a text is a whole number of `smallest` or more, written in plain digits. */
export function isWholeNumberFrom(text: string, smallest: number): boolean {
  return DIGITS.test(text) && Number(text) >= smallest;
}

/** Return the check for one threshold field: a whole number of `smallest` or more. */
export function wholeNumberFrom(smallest: number): ValidatorFn {
  return (control: AbstractControl): ValidationErrors | null => {
    if (isWholeNumberFrom(String(control.value), smallest)) {
      return null;
    }
    return { wholeNumber: { smallest } };
  };
}

/** The check of the year field: empty, or a year from 1 to 9999 (main.year_argument). */
export function yearOrEmpty(control: AbstractControl): ValidationErrors | null {
  const text = String(control.value);
  if (text === '' || (isWholeNumberFrom(text, 1) && Number(text) <= 9999)) {
    return null;
  }
  return { year: true };
}

/** Return the sentence shown under a threshold field that holds something else than a number it accepts. */
export function thresholdErrorText(smallest: number): string {
  return `Not a whole number of ${smallest} or more.`;
}

/** The sentence shown under the year field when it is not a year. */
export const YEAR_ERROR_TEXT = 'Not a year from 1 to 9999.';

// === Building and filling the form ===
/** Build the form, without threshold fields yet: their names and defaults come from the API. */
export function buildAnalyzeForm(): AnalyzeForm {
  return new FormGroup<AnalyzeControls>({
    thresholds: new FormRecord<FormControl<string>>({}),
    year: new FormControl('', { nonNullable: true, validators: [yearOrEmpty] }),
    // On by default: the sweep costs little and answers "what would another number have caught?".
    sweep: new FormControl(true, { nonNullable: true }),
  });
}

/**
 * Give the form one field per threshold, each holding its default.
 *
 * defaults is the "thresholds" part of GET /api/rules. A field that is
 * already there is replaced, so calling this again starts afresh.
 */
export function fillThresholds(form: AnalyzeForm, defaults: Thresholds): void {
  for (const [name, value] of Object.entries(defaults)) {
    const smallest = thresholdInfo(name).smallest;
    const control = new FormControl(String(value), { nonNullable: true, validators: [wholeNumberFrom(smallest)] });
    form.controls.thresholds.setControl(name, control);
  }
}

/** Put every threshold back to its default ("Reset to defaults"). The year and the sweep are left alone. */
export function resetThresholds(form: AnalyzeForm, defaults: Thresholds): void {
  for (const [name, control] of Object.entries(form.controls.thresholds.controls)) {
    control.reset(String(defaults[name]));
  }
}

/** Return how many thresholds differ from their default. */
export function changedThresholds(form: AnalyzeForm, defaults: Thresholds): number {
  let changed = 0;
  for (const [name, control] of Object.entries(form.controls.thresholds.controls)) {
    if (control.value !== String(defaults[name])) {
      changed += 1;
    }
  }
  return changed;
}
