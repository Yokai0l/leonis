import { Routes } from '@angular/router';
import { reportLoaded } from './core/report-loaded.guard';
import { AnalyzePage } from './pages/analyze/analyze';
import { ResultsPage } from './pages/results/results';
import { RulesPage } from './pages/rules/rules';
import { SelfTestPage } from './pages/self-test/self-test';

/** What the browser tab shows behind the name of each screen. */
const PRODUCT_NAME = 'Leonis';

/**
 * The screens of the dashboard and the address of each.
 *
 * The API serves the same page for every address that is not a file, so a
 * reload on "/rules" comes back here and shows the Rules screen again.
 */
export const routes: Routes = [
  { path: '', component: AnalyzePage, title: `Analyze - ${PRODUCT_NAME}` },
  // Only while a report is loaded; otherwise the start screen is shown (see the guard).
  { path: 'results', component: ResultsPage, canActivate: [reportLoaded], title: `Results - ${PRODUCT_NAME}` },
  { path: 'self-test', component: SelfTestPage, title: `Self-test - ${PRODUCT_NAME}` },
  { path: 'rules', component: RulesPage, title: `Rules - ${PRODUCT_NAME}` },
  // Any other address shows the start screen.
  { path: '**', redirectTo: '' },
];
