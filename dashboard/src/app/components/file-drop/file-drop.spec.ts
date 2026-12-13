import { ComponentFixture, TestBed } from '@angular/core/testing';
import { FileDrop, sizeRefusal } from './file-drop';

/** Make a file of exactly this many bytes. */
function fileOf(bytes: number, name = 'auth.log'): File {
  return new File(['x'.repeat(bytes)], name);
}

describe('the file size check', () => {
  it('takes a file up to the limit, and one of exactly the limit', () => {
    expect(sizeRefusal(0, 100)).toBe('');
    expect(sizeRefusal(99, 100)).toBe('');
    expect(sizeRefusal(100, 100)).toBe('');
  });

  it('refuses a file one byte over the limit, naming the limit', () => {
    expect(sizeRefusal(101, 100)).toBe('This file is larger than the limit of 100 bytes.');
    expect(sizeRefusal(20 * 1024 * 1024 + 1, 20 * 1024 * 1024)).toBe('This file is larger than the limit of 20 MiB.');
  });

  it('takes any file while no limit is known', () => {
    expect(sizeRefusal(10 ** 12, null)).toBe('');
  });
});

describe('FileDrop', () => {
  let fixture: ComponentFixture<FileDrop>;
  let page: HTMLElement;

  beforeEach(async () => {
    fixture = TestBed.createComponent(FileDrop);
    fixture.componentRef.setInput('label', 'Log file');
    fixture.componentRef.setInput('hint', 'SSH, Windows or web server log');
    fixture.componentRef.setInput('maxBytes', 10);
    await fixture.whenStable();
    page = fixture.nativeElement;
  });

  it('is a button whose name is the label and what it does', () => {
    const zone = page.querySelector('button.zone') as HTMLButtonElement;
    const ids = zone.getAttribute('aria-labelledby')!.split(' ');
    const name = ids.map((id) => page.querySelector(`#${id}`)?.textContent?.trim()).join(' ');

    expect(zone.type).toBe('button');
    expect(name).toBe('Log file Drop a file here, or choose one');
    expect(page.querySelector('.hint')?.textContent).toContain('SSH, Windows or web server log');
  });

  it('opens the file dialog when the zone is pressed', () => {
    const picker = page.querySelector('input[type=file]') as HTMLInputElement;
    let opened = false;
    picker.click = () => (opened = true);

    (page.querySelector('button.zone') as HTMLButtonElement).click();

    expect(opened).toBe(true);
  });

  it('shows the name and the size of the chosen file', async () => {
    fixture.componentInstance.take(fileOf(7, 'auth.log'));
    await fixture.whenStable();

    expect(fixture.componentInstance.file()?.name).toBe('auth.log');
    expect(page.querySelector('.chosen')?.textContent).toContain('auth.log');
    expect(page.querySelector('.chosen')?.textContent).toContain('(7 bytes)');
    expect(page.querySelector('[role=alert]')).toBeNull();
  });

  it('refuses a file over the limit and keeps none', async () => {
    fixture.componentInstance.take(fileOf(7));
    fixture.componentInstance.take(fileOf(11, 'huge.log'));
    await fixture.whenStable();

    expect(fixture.componentInstance.file()).toBeNull();
    expect(page.querySelector('.chosen')).toBeNull();
    expect(page.querySelector('[role=alert]')?.textContent).toContain('larger than the limit of 10 bytes');
  });

  it('takes the first file that is dropped on it', async () => {
    const zone = page.querySelector('button.zone') as HTMLButtonElement;
    // The test environment has no DragEvent, so a plain event carries the files.
    const over = new Event('dragover', { cancelable: true });
    zone.dispatchEvent(over);
    await fixture.whenStable();
    // Cancelled, or the browser would not allow the drop.
    expect(over.defaultPrevented).toBe(true);
    expect(zone.classList.contains('dragging')).toBe(true);

    const dropped = [fileOf(3, 'first.log'), fileOf(4, 'second.log')];
    const drop = new Event('drop', { cancelable: true });
    Object.defineProperty(drop, 'dataTransfer', { value: { files: { item: (index: number) => dropped[index] ?? null } } });
    zone.dispatchEvent(drop);
    await fixture.whenStable();

    expect(drop.defaultPrevented).toBe(true);
    expect(fixture.componentInstance.file()?.name).toBe('first.log');
    expect(zone.classList.contains('dragging')).toBe(false);
  });

  it('forgets the file on "Remove"', async () => {
    fixture.componentInstance.take(fileOf(7));
    await fixture.whenStable();

    (page.querySelector('.chosen button') as HTMLButtonElement).click();
    await fixture.whenStable();

    expect(fixture.componentInstance.file()).toBeNull();
    expect(page.querySelector('.chosen')).toBeNull();
  });

  it('shows a file name as text, whatever it holds', async () => {
    fixture.componentInstance.take(fileOf(1, '<img src=x onerror=alert(1)>.log'));
    await fixture.whenStable();

    expect(page.querySelector('.chosen .mono')?.textContent).toBe('<img src=x onerror=alert(1)>.log');
    expect(page.querySelector('img')).toBeNull();
  });
});
