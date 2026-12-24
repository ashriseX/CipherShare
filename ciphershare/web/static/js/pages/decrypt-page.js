import { el, replace } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { withBusy } from '../ui/busy.js';
import { ConfirmDialog } from '../ui/confirm-dialog.js';
import { FileDrop } from '../ui/file-drop.js';
import { icon } from '../ui/icon.js';
import { notice } from '../ui/notice.js';
import { ScanReport } from '../ui/scan-report.js';
import { SignatureNote } from '../ui/signature-note.js';
import { UnlockFields } from '../ui/unlock-fields.js';
import { Page } from './page.js';

// Open a package somebody sent: drop it, give the one secret it needs, look at
// what the checks say about the decrypted file, save it.
export class DecryptPage extends Page {
  get route() { return 'decrypt'; }

  get title() { return 'Decrypt a file'; }

  get lead() { return 'Open a CipherShare package you received. The file is released only if the package is genuine and unchanged, and it is checked for warning signs before you save it.'; }

  build() {
    this.packageText = null;
    this.drop = new FileDrop({
      title: 'Drop the package here, or click to choose',
      hint: 'A file ending in .cshare or .cshare.txt',
      accept: '.cshare,.txt,.json',
      maxBytes: this.app.state.limits.package_bytes,
      onFile: (loaded) => this.inspect(loaded),
      onClear: () => this.reset(),
    });
    this.about = el('div', { class: 'stack' });
    this.unlock = new UnlockFields(this.app, () => this.changed());
    this.button = el('button', { class: 'btn btn--primary btn--large', type: 'button', onclick: () => this.decrypt() },
      icon('unlock'), 'Decrypt');
    this.missing = el('span', { class: 'hint' });
    this.outcome = el('div', { class: 'stack' });
    const form = el('form', { class: 'stack', onsubmit: (event) => { event.preventDefault(); if (!this.button.disabled) this.decrypt(); } },
      this.unlock.element(), el('div', { class: 'row' }, this.button, this.missing));
    this.button.type = 'submit';
    this.add(
      this.step(1, 'Choose the package', this.drop.element(), this.about),
      this.step(2, 'Unlock it', form, this.outcome));
    this.changed();
  }

  shown() {
    const info = this.unlock.info;
    if (!this.packageText || !info || info.key_kind !== 'key_pair') return;
    // Keys may have been added since the package was dropped: the key pair it is locked to ...
    if (!this.unlock.ready()) this.describe();
    // ... or the public key that checks its signature, which may also have been marked as verified.
    else if (info.signature && !info.signature.signer.own) this.checkSignatureAgain();
  }

  // Take a package that another page already holds (the Scan page hands them over).
  open(loaded) {
    this.element();
    this.drop.set(loaded);
    return this.inspect(loaded);
  }

  reset() {
    this.run = (this.run || 0) + 1;
    this.packageText = null;
    this.signedNote = null;
    this.unlock.clear();
    replace(this.about);
    replace(this.outcome);
    this.changed();
  }

  async inspect(loaded) {
    this.reset();
    try {
      this.packageText = Files.text(loaded.bytes);
    } catch (error) {
      replace(this.about, notice('danger', 'This is not a CipherShare package', 'Choose the .cshare file you were sent.'));
      return;
    }
    await this.describe();
  }

  async describe() {
    try {
      const info = await this.app.api.call('inspect', { package: this.packageText });
      this.showAbout(info);
      this.unlock.show(info);
      this.unlock.focus();
    } catch (error) {
      this.packageText = null;
      this.unlock.clear();
      replace(this.about, notice('danger', 'This package cannot be read', error.message));
    }
    this.changed();
  }

  showAbout(info) {
    const forged = Boolean(info.signature && info.signature.state === 'invalid');
    replace(this.about, el('dl', { class: 'kv' },
      el('dt', { text: 'Contains' }), el('dd', { text: `${info.original_name} · ${Format.bytes(info.original_bytes)}` }),
      el('dt', { text: 'Protection' }), el('dd', {}, info.label, ' ',
        info.secure ? null : el('span', { class: 'badge badge--warn', text: 'Teaching cipher' })),
      el('dt', { text: 'Created' }), el('dd', { text: Format.date(info.created_utc) }),
      info.key_kind === 'key_pair' ? [el('dt', { text: info.signature ? 'Signed by' : 'Signature' }),
        el('dd', {}, SignatureNote.summary(info.signature))] : null),
    el('p', { class: 'hint hint--small', text: 'These details are read from the package and are confirmed only when it decrypts.' }),
    forged ? SignatureNote.notice(info.signature) : null);
    // A file that is already decrypted and on the page says the same about its signature;
    // it is taken back if the signature turns out not to match.
    if (this.signedNote && forged) {
      this.signedNote = null;
      replace(this.outcome);
    } else if (this.signedNote) {
      replace(this.signedNote, SignatureNote.notice(info.signature));
    }
  }

  // The signer's public key may have arrived since the signature was last looked at.
  async checkSignatureAgain() {
    const run = this.run;
    let info;
    try {
      info = await this.app.api.call('inspect', { package: this.packageText });
    } catch (error) {
      return;                 // what is on the page stays as it was
    }
    if (run !== this.run) return;
    this.unlock.info = info;
    this.showAbout(info);
  }

  changed() {
    const missing = !this.packageText ? 'Choose a package first.' : this.unlock.ready() ? '' : this.unlock.secret ? 'Enter what the package asks for.' : '';
    this.missing.textContent = missing;
    this.button.disabled = !this.packageText || !this.unlock.ready();
  }

  decrypt() {
    this.signedNote = null;
    replace(this.outcome);
    return withBusy(this.button, async () => {
      const result = await this.app.api.call('decrypt', { package: this.packageText, ...this.unlock.payload() });
      const bytes = Files.fromBase64(result.data);
      const save = el('button', { class: 'btn btn--primary btn--large', type: 'button' });
      // The content could not be looked at while it was encrypted, so it is checked now.
      const scan = new ScanReport(this.app, {
        compact: true,
        onChange: (verdict, pending) => {
          save.disabled = pending;          // not before the antivirus has answered
          save.className = `btn btn--large ${verdict === 'danger' ? 'btn--danger' : 'btn--primary'}`;
          replace(save, icon('save'), verdict === 'danger' ? `Save ${result.name} anyway` : `Save ${result.name}`);
        },
      });
      save.addEventListener('click', () => this.save(result.name, bytes, scan));
      const { antivirus } = this.app.state;
      scan.show(result.inspection, { checking: antivirus.available });
      if (antivirus.available) this.askAntivirus(result, scan);
      this.signedNote = result.key_kind === 'key_pair'
        ? el('div', { class: 'stack' }, SignatureNote.notice(result.signature)) : null;
      replace(this.outcome,
        notice('ok', 'Genuine and unchanged', `The package passed its authenticity check, so ${result.name} is exactly what the sender encrypted. Whether that file is harmless is a separate question, checked below.`),
        this.signedNote,
        el('h3', { class: 'section-title section-title--first', text: 'Checked before saving' }),
        scan.element(),
        el('div', { class: 'row' },
          save,
          el('span', { class: 'hint', text: `${Format.bytes(result.bytes)} · decrypted in ${Format.ms(result.metrics.total_ms)}` }),
          el('span', { class: 'grow' }),
          el('button', { class: 'btn btn--ghost', type: 'button', onclick: () => this.drop.clear() }, 'Decrypt another')),
        result.preview === null ? null : el('div', { class: 'stack stack--tight' },
          el('div', { class: 'field-label', text: result.preview_cut ? 'Start of the text' : 'Text' }),
          el('pre', { class: 'preview', tabIndex: 0, text: result.preview })));
      this.outcome.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }, (error) => replace(this.outcome, notice('danger', 'Not decrypted — nothing was saved', error.message)));
  }

  async askAntivirus(result, scan) {
    const run = this.run;
    let answer;
    try {
      ({ antivirus: answer } = await this.app.api.call('scan/antivirus', { name: result.name, data: result.data }));
    } catch (error) {
      answer = { status: 'failed', engine: this.app.state.antivirus.engine, threats: [], seconds: 0, detail: error.message };
    }
    if (run === this.run) scan.setAntivirus(answer);
  }

  async save(name, bytes, scan) {
    if (scan.verdict === 'danger') {
      const sure = await ConfirmDialog.ask({
        title: 'Save this file anyway?',
        text: `The checks found serious warning signs in ${name}.\n\nSaving it does not open it, but anyone who later opens the saved file is at risk.`,
        confirm: 'Save anyway', danger: true,
      });
      if (!sure) return;
    }
    await this.app.saver.save(name, bytes);
  }
}
