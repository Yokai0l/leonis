import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { sampleReport } from '../testing/reports';
import { API_SILENT_TEXT, App } from './app';
import { routes } from './app.routes';
import { ReportStore } from './core/report.store';

describe('App (the frame around every screen)', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
      // The stand-in for the server: the screens call the API when they start,
      // and a test must not reach out to a real one.
      providers: [provideRouter(routes), provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
  });

  it('shows the name of the tool and a link to every screen', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    const page = fixture.nativeElement as HTMLElement;

    expect(page.querySelector('.product')?.textContent).toContain('Leonis');
    const links = Array.from(page.querySelectorAll('nav a')).map((link) => link.textContent?.trim());
    expect(links).toEqual(['Analyze', 'Self-test', 'Rules']);
  });

  it('marks the link of the open screen for screen readers', async () => {
    const fixture = TestBed.createComponent(App);
    await TestBed.inject(Router).navigateByUrl('/rules');
    await fixture.whenStable();
    const page = fixture.nativeElement as HTMLElement;

    const current = page.querySelectorAll('nav a[aria-current="page"]');
    expect(current.length).toBe(1);
    expect(current[0].textContent?.trim()).toBe('Rules');
    expect(page.querySelector('h1')?.textContent).toContain('Rules');
  });

  it('puts the focus on the content after a change of screen, and when the skip link is used', async () => {
    const fixture = TestBed.createComponent(App);
    // The element must be in the document, or it cannot take the focus.
    document.body.appendChild(fixture.nativeElement);
    const router = TestBed.inject(Router);
    await router.navigateByUrl('/');
    await fixture.whenStable();
    const page = fixture.nativeElement as HTMLElement;
    const main = page.querySelector('main');

    // The first screen: the focus is left where the browser put it.
    expect(document.activeElement).not.toBe(main);

    await router.navigateByUrl('/self-test');
    await fixture.whenStable();
    expect(document.activeElement).toBe(main);

    (page.querySelector('nav a') as HTMLElement).focus();
    (page.querySelector('.skip-link') as HTMLElement).click();
    expect(document.activeElement).toBe(main);

    fixture.nativeElement.remove();
  });

  it('links to Results only while a report is loaded, and opens that screen only then', async () => {
    const fixture = TestBed.createComponent(App);
    const router = TestBed.inject(Router);
    const store = TestBed.inject(ReportStore);
    const page = fixture.nativeElement as HTMLElement;
    const links = () => Array.from(page.querySelectorAll('nav a')).map((link) => link.textContent?.trim());

    // No report: no link, and the address itself leads to the start page.
    await router.navigateByUrl('/results');
    await fixture.whenStable();
    expect(router.url).toBe('/');
    expect(links()).toEqual(['Analyze', 'Self-test', 'Rules']);

    store.setReport(sampleReport(), '{}', 'modern_auth.log');
    await router.navigateByUrl('/results');
    await fixture.whenStable();
    expect(router.url).toBe('/results');
    expect(links()).toEqual(['Analyze', 'Results', 'Self-test', 'Rules']);
    expect(page.querySelector('h1')?.textContent).toContain('Results');

    store.clear();
  });

  it('says in the footer which version of the API answers, or that none does', async () => {
    const server = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(App);
    const footer = () => (fixture.nativeElement as HTMLElement).querySelector('footer')?.textContent ?? '';

    server.expectOne('/api/health').flush({ status: 'ok', version: '1.0' });
    await fixture.whenStable();
    expect(footer()).toContain('Local use only.');
    expect(footer()).toContain('API version 1.0.');

    const second = TestBed.createComponent(App);
    server.expectOne('/api/health').error(new ProgressEvent('error'));
    await second.whenStable();
    expect((second.nativeElement as HTMLElement).querySelector('footer')?.textContent).toContain(API_SILENT_TEXT);
  });

  it('keeps a file that is dropped beside a drop zone from replacing the page', async () => {
    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();

    for (const kind of ['dragover', 'drop']) {
      const stray = new Event(kind, { cancelable: true });
      window.dispatchEvent(stray);
      expect(stray.defaultPrevented, kind).toBe(true);
    }

    // An event that a drop zone has already taken is left as it is.
    const taken = new Event('dragover', { cancelable: true });
    const effect = { dropEffect: 'copy' };
    Object.defineProperty(taken, 'dataTransfer', { value: effect });
    taken.preventDefault();
    window.dispatchEvent(taken);
    expect(effect.dropEffect).toBe('copy');

    // One that nobody took is marked "not allowed".
    const refused = new Event('dragover', { cancelable: true });
    const refusedEffect = { dropEffect: 'copy' };
    Object.defineProperty(refused, 'dataTransfer', { value: refusedEffect });
    window.dispatchEvent(refused);
    expect(refusedEffect.dropEffect).toBe('none');

    fixture.destroy();
  });

  it('sends an unknown address to the start screen', async () => {
    const fixture = TestBed.createComponent(App);
    const router = TestBed.inject(Router);
    await router.navigateByUrl('/no-such-screen');
    await fixture.whenStable();

    expect(router.url).toBe('/');
  });
});
