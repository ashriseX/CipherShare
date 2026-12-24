import { el, replace } from '../dom.js';
import { Format } from '../format.js';
import { icon } from './icon.js';
import { notice } from './notice.js';

const VERDICTS = {
  danger: {
    glyph: 'alert', title: 'Do not open this file',
    text: 'The checks found serious warning signs. Leave it closed and ask the sender about it another way.',
  },
  caution: {
    glyph: 'alert', title: 'Be careful with this file',
    text: 'It can do things on this computer when it is opened. Open it only if you were expecting it from someone you trust.',
  },
  clear: {
    glyph: 'check', title: 'No warning signs found',
    text: 'None of the checks found a reason to worry. That lowers the risk; it is not proof that the file is safe.',
  },
};

// severity -> [icon, label, badge class]
const SEVERITIES = {
  danger: ['alert', 'Serious', 'badge--danger'],
  warning: ['alert', 'Caution', 'badge--warn'],
  note: ['info', 'Note', ''],
};

// Shows what a scan found: the verdict, what the file does when opened, the
// warning signs, the antivirus answer and the details stored in the file.
export class ScanReport {
  constructor(app, { compact = false, onChange = null } = {}) {
    this.app = app;
    this.compact = compact;
    this.onChange = onChange;
    this.report = null;
    this.antivirus = null;
    this.checking = false;
    this.root = el('div', { class: 'stack' });
  }

  element() { return this.root; }

  // "danger", "caution" or "clear" once a file has been read, else null.
  get verdict() {
    if (!this.report) return null;
    if (this.antivirus && this.antivirus.status === 'threat') return 'danger';
    return this.report.verdict;
  }

  // True while the antivirus answer, which can still change the verdict, is awaited.
  get pending() {
    return Boolean(this.report) && this.checking;
  }

  clear(...content) {
    this.report = null;
    this.antivirus = null;
    this.checking = false;
    replace(this.root, content);
  }

  busy(text) {
    this.clear(el('div', { class: 'scan-line', role: 'status' }, el('span', { class: 'spinner' }), text));
  }

  fail(message) {
    this.clear(notice('danger', 'This file could not be checked', message));
  }

  // checking: the antivirus has been asked and its answer is still to come.
  show(report, { checking = false } = {}) {
    this.report = report;
    this.antivirus = null;
    this.checking = checking;
    this.banner = el('div', {});
    this.line = el('div', {});
    const behaviour = report.findings.filter((finding) => finding.topic === 'behaviour');
    const others = report.findings.filter((finding) => finding.topic !== 'behaviour');
    replace(this.root,
      this.banner,
      this.heading('When it is opened'),
      el('p', { class: 'scan-text', text: report.opens_as }),
      this.findings(behaviour),
      this.heading('Name and content'),
      others.length ? this.findings(others)
        : el('p', { class: 'hint', text: 'Nothing unusual in the name or the content.' }),
      this.heading('Antivirus'),
      this.line,
      this.compact
        ? el('details', { class: 'more' }, el('summary', { text: 'About this file' }), this.details(report))
        : [this.heading('About this file'), this.details(report)]);
    this.paint();
  }

  setAntivirus(result) {
    if (!this.report) return;
    this.antivirus = result;
    this.checking = false;
    this.paint();
  }

  // ------------------------------------------------------------ parts
  heading(text) {
    return el('h3', { class: 'section-title', text });
  }

  findings(list) {
    if (!list.length) return null;
    return el('ul', { class: 'findings' }, list.map((finding) => {
      const [glyph, label, badge] = SEVERITIES[finding.severity] || SEVERITIES.note;
      return el('li', { class: `finding finding--${finding.severity}` },
        icon(glyph),
        el('div', { class: 'grow' },
          el('div', { class: 'finding-title', text: finding.title }),
          finding.detail ? el('div', { class: 'finding-detail', text: finding.detail }) : null),
        el('span', { class: `badge ${badge}`.trim(), text: label }));
    }));
  }

  details(report) {
    const rows = [
      ['Name', report.name],
      ['Real type', report.kind.label],
      ['Size', Format.bytes(report.size)],
      ...report.properties.map((entry) => [entry.label, entry.value]),
      ['Randomness', `${report.entropy.toFixed(2)} of 8 bits per byte${report.entropy > 7.5 ? ' (looks compressed or encrypted)' : ''}`],
    ];
    const copy = el('button', {
      class: 'btn btn--small', type: 'button', onclick: () => this.copy(report.sha256),
    }, icon('copy'), 'Copy');
    return el('div', { class: 'stack stack--tight' },
      el('dl', { class: 'kv' },
        rows.map(([label, value]) => [el('dt', { text: label }), el('dd', { text: value })]),
        el('dt', { text: 'SHA-256 fingerprint' }),
        el('dd', { class: 'row' }, el('span', { class: 'hash grow', text: report.sha256 }), copy)),
      el('p', { class: 'hint hint--small', text: 'The fingerprint identifies exactly this file. You can look it up on a malware database without uploading the file itself.' }));
  }

  async copy(text) {
    try {
      await navigator.clipboard.writeText(text);
      this.app.toasts.ok('Fingerprint copied');
    } catch (error) {
      this.app.toasts.error('Could not copy. Select the fingerprint and copy it yourself.');
    }
  }

  paint() {
    const verdict = this.verdict;
    // A file with no warning signs is not called clear until the antivirus has answered.
    const waiting = this.pending && verdict === 'clear';
    const { glyph, title } = VERDICTS[verdict];
    replace(this.banner, el('div', {
      class: `verdict verdict--${waiting ? 'waiting' : verdict}${this.compact ? ' verdict--compact' : ''}`,
      role: verdict === 'danger' ? 'alert' : 'status',
    }, waiting ? el('span', { class: 'spinner spinner--large' }) : icon(glyph), el('div', { class: 'grow' },
      el('div', { class: 'verdict-title', text: waiting ? 'No warning signs so far' : title }),
      el('div', { class: 'verdict-text', text: waiting ? 'Waiting for the antivirus to answer…' : this.reason(verdict) }))));
    replace(this.line, this.antivirusLine());
    if (this.onChange) this.onChange(verdict, this.pending);
  }

  reason(verdict) {
    if (verdict !== 'danger') return VERDICTS[verdict].text;
    const reasons = [];
    if (this.antivirus && this.antivirus.status === 'threat') {
      reasons.push(`${this.antivirus.engine} reports it as: ${this.antivirus.threats.join(', ')}.`);
    }
    const serious = this.report.findings.filter((finding) => finding.severity === 'danger');
    if (serious.length) {
      reasons.push(`${serious[0].title}.${serious.length > 1 ? ` ${serious.length - 1} more serious sign${serious.length > 2 ? 's' : ''} below.` : ''}`);
    }
    return `${reasons.join(' ')}\n${VERDICTS.danger.text}`;
  }

  antivirusLine() {
    const known = this.app.state.antivirus;
    const result = this.antivirus;
    let glyph = el('span', { class: 'spinner' });
    let kind = '';
    let text = `Asking ${known.engine}…`;
    let small = 'The file is scanned on this computer and deleted from the scan folder straight away.';
    if (result && result.status === 'clean') {
      glyph = icon('check');
      kind = ' scan-line--ok';
      text = `${result.engine}: no known threat found`;
      small = `Checked in ${Format.ms(result.seconds * 1000)}. An antivirus knows the malware it has seen before; brand-new malware can pass.`;
    } else if (result && result.status === 'threat') {
      glyph = icon('alert');
      kind = ' scan-line--danger';
      text = `${result.engine}: threat found`;
      small = result.threats.join(', ');
    } else if (result) {
      glyph = icon('info');
      text = `${result.engine} did not check this file`;
      small = result.detail || 'No answer was given.';
    } else if (!this.checking) {
      glyph = icon('info');
      text = `${known.engine} was not asked`;
      small = known.available ? 'The antivirus check did not run.' : 'It is not available on this computer, or it is switched off for this run.';
    }
    return el('div', { class: `scan-line${kind}`, role: 'status' }, glyph,
      el('div', { class: 'grow' }, el('strong', { text }), el('div', { class: 'hint hint--small', text: small })));
  }
}
