# Dashboard

The dashboard of Leonis: an Angular app that shows the tool's JSON report in a browser. It is an optional layer. The command line in `../src/` works without it, and the dashboard finds nothing itself: every report it shows comes from the API in `../api/`, or from a JSON file that the command line saved.

What each screen shows, how to set everything up, and the warning to keep it on your own machine are in the project's README (`../README.md`, section "Web interface"). This file is for working on the dashboard.

## What it needs

Node.js with `npm`. It was built with Node.js 24 and Angular 22.3. From this folder:

```bash
npm ci
```

This installs the versions that `package-lock.json` names into `node_modules/`. The dashboard uses what the Angular command line sets up and nothing else: no component library, no chart library, no state library and no CSS framework.

## Build

```bash
npm run build
```

This writes the files a browser loads to `dist/dashboard/browser/`. The API serves that folder itself: start it as the project's README says and open `http://127.0.0.1:8000`. A build has to finish without a warning.

One setting in `angular.json` is there for the API: `inlineCritical` is off. Switched on, the build makes the page load its style sheet through a piece of script inside the page. The API's Content-Security-Policy allows script from files only, so the styles would never be applied.

## Test

```bash
npx ng test --watch=false
```

```
 Test Files  21 passed (21)
      Tests  241 passed (241)
```

The tests run in Node.js with a stand-in for the browser (Vitest and jsdom), so no browser is needed. `--watch=false` makes the runner stop when it is done. Without it, in a terminal, it stays open and runs the tests again after each change.

Some tests read the saved reports in `../tests/golden/`. So the dashboard's wording is compared with what the command line printed for the same report, and a change to the report's shape in the engine is noticed here. Other tests read `../src/banner.py` in the same way: the banner on the Analyze screen (`src/app/components/banner/`) must hold the artwork, the emblem, the large letters and the caption of the command line.

## Run it in development

Two terminals. In the first, from the `leonis/` folder, the API:

```bash
.venv/bin/python -m uvicorn api.app:app --host 127.0.0.1 --port 8000 --timeout-graceful-shutdown 5
```

In the second, from this folder:

```bash
npm start
```

Then open `http://127.0.0.1:4200`. The page loads again after each change to the source. `proxy.conf.json` sends every request under `/api` on to the API on port 8000, so the page and the API seem to come from one address, as they do when the API serves the built dashboard.

Do not add `"changeOrigin": true` to `proxy.conf.json`. The API refuses a request whose `Origin` header (the address of the page that sent it) does not fit its `Host` header; that is how it keeps the pages of other sites out. The option rewrites `Host`, and every upload would be answered 403.

While the API is not running, the screens say "The API cannot be reached. Is its server running?". A saved report can still be opened.

## Where things are

```
src/app/
├── core/          no screen, only data and rules
│   ├── models.ts           the shape of the report, the self-test result and the rules answer
│   ├── report-guards.ts    the check a JSON document must pass before it is shown as a report
│   ├── api.service.ts      the one place that calls the API
│   ├── report.store.ts     the report on screen, where it came from, and the filters
│   ├── wording.ts          the command line's wording of the header and the evidence lines
│   ├── rule-info.ts        one sentence per rule, for the Rules screen
│   └── threshold-info.ts   a label and a hint per threshold, for the Analyze screen
├── pages/         the four screens: analyze, results, self-test, rules
└── components/    the small parts the screens are built from
src/styles.css     every colour and spacing, for light and dark (the banner alone has fixed colours, in components/banner/banner.css)
src/testing/       helpers of the tests; not part of the built app
proxy.conf.json    where /api goes in development
```

Two rules hold in every file:

- Text from a report reaches the page as text only, through Angular's `{{ }}` and property binding. Nothing builds HTML from it, so a name in a log cannot become markup or script.
- Only `core/api.service.ts` makes HTTP calls, and only to addresses that start with `/api`.
