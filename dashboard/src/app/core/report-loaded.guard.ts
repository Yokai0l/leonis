import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { ReportStore } from './report.store';

/**
 * Let the Results screen open only while a report is loaded; otherwise send the user to the start page.
 *
 * The report lives in the memory of the page. After a reload, or when
 * somebody opens /results directly, there is none, and an empty Results
 * screen would only confuse.
 */
export const reportLoaded: CanActivateFn = () => {
  if (inject(ReportStore).report() !== null) {
    return true;
  }
  return inject(Router).parseUrl('/');
};
