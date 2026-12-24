import { el, replace } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { FileDrop } from '../ui/file-drop.js';
import { icon } from '../ui/icon.js';
import { ScanReport } from '../ui/scan-report.js';
import { Page } from './page.js';

const COVERED = [
  ['The name', 'A second, fake ending such as "invoice.pdf.exe", hidden characters, and a name that does not match the content.'],
  ['The real type', 'Read from the first bytes of the file, not from what it is called.'],
  ['What is stored inside', 'Author, software, dates, camera and location, web links, and the files packed in an archive.'],
  ['What it can do when opened', 'Macros, scripts, commands inside shortcuts, attachments, and the Windows functions a program asks for.'],
  ['Antivirus', 'The verdict of Microsoft Defender, when it is available on this computer.'],
];

// Check a file somebody sent before opening it. The file is read, never run.
export class ScanPage extends Page {
  get route() { return 'scan'; }

  get title() { return 'Scan a file'; }

  get lead() { return 'Check a file you received before you open it. CipherShare reads it without opening or running it, and asks the antivirus on this computer about it.'; }

  build() {
    this.run = 0;
    const { limits } = this.app.state;
    this.drop = new FileDrop({
      title: 'Drop the file here, or click to choose',
      hint: `Any kind of file, up to ${Format.bytes(limits.scan_bytes)}. It is checked on this computer and sent nowhere.`,
      maxBytes: limits.scan_bytes,
      onFile: (loaded) => this.scan(loaded),
      onClear: () => this.reset(),
    });
    this.report = new ScanReport(this.app);
    this.next = el('div', { class: 'row' });
    this.add(
      this.step(1, 'Choose the file', this.drop.element()),
      this.step(2, 'What was found', this.report.element(), this.next),
      this.step(null, 'What this check covers',
        el('dl', { class: 'kv' }, COVERED.map(([label, text]) => [el('dt', { text: label }), el('dd', { text })])),
        el('p', { class: 'hint', text: 'The file is never run, so what a program actually does once started is not observed. A clean result lowers the risk. It cannot prove that a file is safe.' })));
    this.reset();
  }

  reset() {
    this.run += 1;
    replace(this.next);
    this.report.clear(el('div', { class: 'empty' },
      icon('search', 'icon--large'),
      el('strong', { text: 'Nothing scanned yet' }),
      'Choose a file to see what it really is, what is stored inside it and what it can do when opened.'));
  }

  async scan(loaded) {
    this.run += 1;
    const run = this.run;
    const { antivirus } = this.app.state;
    replace(this.next);
    this.report.busy(`Reading ${loaded.name}…`);
    const file = { name: loaded.name, data: Files.toBase64(loaded.bytes) };
    // Both checks start together; the antivirus answer is shown when it arrives.
    const defender = antivirus.available
      ? this.app.api.call('scan/antivirus', file).then((answer) => answer.antivirus,
        (error) => ({ status: 'failed', engine: antivirus.engine, threats: [], seconds: 0, detail: error.message }))
      : null;
    let report;
    try {
      ({ report } = await this.app.api.call('scan/inspect', file));
    } catch (error) {
      if (run === this.run) this.report.fail(error.message);
      return;
    }
    if (run !== this.run) return;       // another file was chosen meanwhile
    this.report.show(report, { checking: Boolean(defender) });
    replace(this.next,
      report.kind.key === 'cshare'
        ? el('button', { class: 'btn btn--primary', type: 'button', onclick: () => this.decrypt(loaded) },
          icon('unlock'), 'Decrypt this package')
        : null,
      el('span', { class: 'grow' }),
      el('button', { class: 'btn btn--ghost', type: 'button', onclick: () => this.drop.clear() }, 'Scan another file'));
    if (defender) {
      const answer = await defender;
      if (run === this.run) this.report.setAntivirus(answer);
    }
  }

  // Hand the package to the Decrypt page, where its content is checked once unlocked.
  decrypt(loaded) {
    this.app.router.pages.get('decrypt').open(loaded);
    this.app.router.go('decrypt');
  }
}
