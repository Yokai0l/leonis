import { THRESHOLD_INFO, thresholdInfo } from './threshold-info';
import {
  AnalyzeForm,
  buildAnalyzeForm,
  changedThresholds,
  fillThresholds,
  isWholeNumberFrom,
  resetThresholds,
} from './thresholds-form';

/** The defaults as GET /api/rules sends them (detection.Thresholds). */
const DEFAULTS = {
  bf_threshold: 5,
  spray_threshold: 3,
  success_after_fail_threshold: 3,
  time_window_minutes: 5,
  multi_host_threshold: 3,
  distributed_threshold: 5,
  slow_threshold: 20,
  slow_window_hours: 24,
  near_miss_margin: 1,
  web_login_threshold: 5,
  web_scan_threshold: 15,
};

describe('the thresholds form', () => {
  let form: AnalyzeForm;

  beforeEach(() => {
    form = buildAnalyzeForm();
    fillThresholds(form, DEFAULTS);
  });

  /** Type a text into one threshold field and say whether the field accepts it. */
  function accepts(name: string, text: string): boolean {
    const control = form.controls.thresholds.controls[name];
    control.setValue(text);
    return control.valid;
  }

  it('has one field per threshold of the API, filled with its default, and is valid', () => {
    expect(Object.keys(form.controls.thresholds.controls)).toEqual(Object.keys(DEFAULTS));
    expect(form.controls.thresholds.getRawValue()['bf_threshold']).toBe('5');
    expect(form.controls.thresholds.getRawValue()['web_scan_threshold']).toBe('15');
    expect(form.valid).toBe(true);
    expect(changedThresholds(form, DEFAULTS)).toBe(0);
  });

  it('starts with no year and with the sweep switched on', () => {
    expect(form.controls.year.value).toBe('');
    expect(form.controls.sweep.value).toBe(true);
  });

  it('knows a label for every threshold of version 1.0', () => {
    expect(THRESHOLD_INFO.map((threshold) => threshold.name)).toEqual(Object.keys(DEFAULTS));
  });

  it('refuses a zero where the smallest value is 1', () => {
    expect(accepts('bf_threshold', '0')).toBe(false);
    expect(form.valid).toBe(false);
    expect(form.controls.thresholds.controls['bf_threshold'].errors).toEqual({ wholeNumber: { smallest: 1 } });
    expect(accepts('bf_threshold', '1')).toBe(true);
  });

  it('follows the engine for the two thresholds with another smallest value', () => {
    // Distributed Brute Force needs at least two sources.
    expect(accepts('distributed_threshold', '1')).toBe(false);
    expect(accepts('distributed_threshold', '2')).toBe(true);
    // A margin of 0 switches the near misses off.
    expect(accepts('near_miss_margin', '0')).toBe(true);
  });

  it('refuses a decimal', () => {
    expect(accepts('bf_threshold', '2.5')).toBe(false);
    expect(accepts('bf_threshold', '5.0')).toBe(false);
  });

  it('refuses a letter and everything else that is not plain digits', () => {
    for (const text of ['a', '5a', '', ' ', ' 5', '5 ', '+5', '-5', '1e3', '1_0', '0x10', 'five']) {
      expect(accepts('bf_threshold', text), JSON.stringify(text)).toBe(false);
    }
  });

  it('accepts plain digits, as the command line does', () => {
    expect(accepts('bf_threshold', '8')).toBe(true);
    expect(accepts('bf_threshold', '007')).toBe(true);
    expect(accepts('slow_window_hours', '720')).toBe(true);
  });

  it('puts every threshold back to its default on reset, and leaves the year and the sweep alone', () => {
    accepts('bf_threshold', '0');
    accepts('spray_threshold', '10');
    form.controls.year.setValue('2025');
    form.controls.sweep.setValue(false);
    expect(changedThresholds(form, DEFAULTS)).toBe(2);

    resetThresholds(form, DEFAULTS);

    expect(form.controls.thresholds.getRawValue()).toEqual({
      bf_threshold: '5',
      spray_threshold: '3',
      success_after_fail_threshold: '3',
      time_window_minutes: '5',
      multi_host_threshold: '3',
      distributed_threshold: '5',
      slow_threshold: '20',
      slow_window_hours: '24',
      near_miss_margin: '1',
      web_login_threshold: '5',
      web_scan_threshold: '15',
    });
    expect(form.valid).toBe(true);
    expect(changedThresholds(form, DEFAULTS)).toBe(0);
    expect(form.controls.year.value).toBe('2025');
    expect(form.controls.sweep.value).toBe(false);
  });

  it('accepts an empty year and a year from 1 to 9999, and nothing else', () => {
    const year = form.controls.year;
    for (const text of ['', '1', '2026', '9999']) {
      year.setValue(text);
      expect(year.valid, text).toBe(true);
    }
    for (const text of ['0', '10000', '20x6', '2026.0', '-2026', ' 2026']) {
      year.setValue(text);
      expect(year.valid, text).toBe(false);
    }
  });

  it('gives a threshold of a later engine a field too, with the smallest value 1', () => {
    fillThresholds(form, { ...DEFAULTS, cloud_login_threshold: 4 });

    expect(thresholdInfo('cloud_login_threshold')).toEqual({
      name: 'cloud_login_threshold',
      label: 'cloud_login_threshold',
      hint: '',
      smallest: 1,
    });
    expect(accepts('cloud_login_threshold', '0')).toBe(false);
    expect(accepts('cloud_login_threshold', '1')).toBe(true);
  });

  it('checks a number the same way on its own', () => {
    expect(isWholeNumberFrom('5', 5)).toBe(true);
    expect(isWholeNumberFrom('4', 5)).toBe(false);
    expect(isWholeNumberFrom('', 0)).toBe(false);
  });
});
