import { provideHttpClient } from '@angular/common/http';
import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideRouter } from '@angular/router';
import { routes } from './app.routes';

/** What the whole app is started with (see main.ts). */
export const appConfig: ApplicationConfig = {
  providers: [
    // Errors that nothing caught are written to the browser's console.
    provideBrowserGlobalErrorListeners(),
    // The screens and their addresses.
    provideRouter(routes),
    // The client for calls to the API. Only core/api.service.ts uses it.
    provideHttpClient(),
  ],
};
