import { Component, inject } from '@angular/core';
import { SEVERITIES } from '../../core/models';
import { ReportStore } from '../../core/report.store';

/**
 * The filters of the Results screen: three severity switches, a rule, and a text.
 *
 * The filter state lives in the store (see core/report.store.ts, which also
 * says how each filter works). This component only shows it and changes it.
 * The line under the filters says how much is shown; it is a "status"
 * region, so a screen reader says it whenever a filter changes it.
 */
@Component({
  selector: 'app-result-filters',
  styleUrl: './result-filters.css',
  templateUrl: './result-filters.html',
})
export class ResultFilters {
  protected readonly store = inject(ReportStore);
  protected readonly severities = SEVERITIES;
}
