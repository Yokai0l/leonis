import { TestBed } from '@angular/core/testing';
import { readFileSync } from 'node:fs';
import { Banner, BANNER_LABEL } from './banner';
import { CAPTION } from './banner-text';

describe('the banner', () => {
  async function shownBanner(): Promise<HTMLElement> {
    const fixture = TestBed.createComponent(Banner);
    await fixture.whenStable();
    return fixture.nativeElement as HTMLElement;
  }

  it('shows the artwork, the name in large letters and the caption, in this order', async () => {
    const banner = await shownBanner();
    expect(banner.querySelector('app-artwork svg')).toBeTruthy();
    expect(banner.querySelector('app-large-name svg')).toBeTruthy();
    expect(banner.querySelector('.banner-caption')?.textContent).toBe(CAPTION);

    const parts = Array.from(banner.querySelectorAll('app-artwork, app-large-name, .banner-caption'));
    expect(parts.map((part) => part.tagName.toLowerCase())).toEqual(['app-artwork', 'app-large-name', 'p']);
  });

  it('is one picture to a screen reader, named by the tool and its caption', async () => {
    const banner = await shownBanner();
    const picture = banner.querySelector('[role=img]');
    expect(picture?.getAttribute('aria-label')).toBe(BANNER_LABEL);
    expect(BANNER_LABEL).toBe(`Leonis, ${CAPTION}`);
    // Everything of the banner is inside that one picture, the caption too: outside it, it would be read out twice.
    expect(picture?.querySelector('app-artwork')).toBeTruthy();
    expect(picture?.querySelector('app-large-name')).toBeTruthy();
    expect(picture?.querySelector('.banner-caption')).toBeTruthy();
    // Nothing in it takes the keyboard focus.
    expect(picture?.querySelector('a, button, input, [tabindex]')).toBeNull();
  });

  it('gives the artwork the blue and the emblem the yellow that the owner chose', () => {
    // The tests have no real browser, so the style sheets are read as text
    // (seen from dashboard/, which is where "ng test" runs).
    const folder = 'src/app/components/banner';
    const bannerStyles = readFileSync(`${folder}/banner.css`, 'utf8');
    expect(bannerStyles).toContain('--artwork-colour: #58a6ff;');
    expect(bannerStyles).toContain('--emblem-colour: #f2cc60;');
    // The drawing takes the two colours by these names, each for its own path.
    const artworkStyles = readFileSync(`${folder}/artwork.css`, 'utf8');
    expect(artworkStyles).toMatch(/\.picture \{\s*stroke: var\(--artwork-colour, currentColor\);/);
    expect(artworkStyles).toMatch(/\.emblem \{\s*stroke: var\(--emblem-colour, currentColor\);/);
  });
});
