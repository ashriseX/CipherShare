import { el, replace, uid } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { withBusy } from '../ui/busy.js';
import { FileDrop } from '../ui/file-drop.js';
import { icon } from '../ui/icon.js';
import { notice } from '../ui/notice.js';
import { UnlockFields } from '../ui/unlock-fields.js';
import { Page } from './page.js';

const PARTS = [
  ['ciphertext', 'Encrypted data', 'Flip one bit of the ciphertext.'],
  ['tag', 'Authentication tag', 'Flip one bit of the tag that proves the package is genuine.'],
  ['header', 'File name in the header', 'Rename the file inside the package.'],
  ['kem', 'Key block', 'Flip one bit of the ML-KEM ciphertext that carries the file key.'],
  ['signature', 'Sender\u2019s signature', 'Flip one bit of the signature that shows who sent the package.'],
];

// Shows that a package changed on the way is refused.
export class IntegrityPage extends Page {
  get route() { return 'integrity'; }

  get title() { return 'Integrity test'; }

  get lead() { return 'Check that tampering is caught: the genuine package is verified first, then a copy with one small change. Your package itself is never modified.'; }

  build() {
    this.packageText = null;
    this.part = 'ciphertext';
    this.drop = new FileDrop({
      title: 'Drop a package, or click to choose', hint: 'A file ending in .cshare or .cshare.txt',
      accept: '.cshare,.txt,.json', maxBytes: this.app.state.limits.package_bytes,
      onFile: (loaded) => this.inspect(loaded), onClear: () => this.reset(),
    });
    this.about = el('div', { class: 'stack' });
    this.unlock = new UnlockFields(this.app, () => this.changed());
    const group = uid('part');
    this.partInputs = {};
    this.parts = el('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'What to change in the copy' },
      PARTS.map(([value, title, text]) => {
        this.partInputs[value] = el('input', {
          type: 'radio', name: group, value, checked: value === this.part, onchange: () => { this.part = value; },
        });
        return el('label', { class: 'choice' }, this.partInputs[value],
          el('span', { class: 'choice-title', text: title }), el('span', { class: 'choice-text', text }));
      }));
    this.button = el('button', { class: 'btn btn--primary btn--large', type: 'submit' }, icon('shield'), 'Run test');
    this.outcome = el('div', { class: 'stack' });
    this.add(
      this.step(1, 'Choose a package', this.drop.element(), this.about),
      this.step(2, 'Unlock it and choose what to change',
        el('form', { class: 'stack', onsubmit: (event) => { event.preventDefault(); if (!this.button.disabled) this.run(); } },
          this.unlock.element(),
          el('div', { class: 'stack stack--tight' }, el('div', { class: 'field-label', text: 'Change in the copy' }), this.parts),
          el('div', { class: 'row' }, this.button)),
        this.outcome));
    this.changed();
  }

  reset() {
    this.packageText = null;
    this.unlock.clear();
    replace(this.about);
    replace(this.outcome);
    this.changed();
  }

  async inspect(loaded) {
    this.reset();
    try {
      const text = Files.text(loaded.bytes);
      const info = await this.app.api.call('inspect', { package: text });
      this.packageText = text;
      replace(this.about, el('dl', { class: 'kv' },
        el('dt', { text: 'Contains' }), el('dd', { text: `${info.original_name} · ${Format.bytes(info.original_bytes)}` }),
        el('dt', { text: 'Protection' }), el('dd', { text: info.label })));
      this.unlock.show(info);
      // A key block exists only in a package locked to a key pair, and a changed
      // signature is only noticed when the signer's public key is here to check it.
      this.partInputs.kem.disabled = info.key_kind !== 'key_pair';
      this.partInputs.signature.disabled = !(info.signature && info.signature.state === 'valid');
      if (this.partInputs[this.part].disabled) { this.part = 'ciphertext'; this.partInputs.ciphertext.checked = true; }
    } catch (error) {
      replace(this.about, notice('danger', 'This package cannot be read', error.message || 'Choose a CipherShare package.'));
    }
    this.changed();
  }

  changed() {
    this.button.disabled = !this.packageText || !this.unlock.ready();
  }

  run() {
    replace(this.outcome);
    return withBusy(this.button, async () => {
      const result = await this.app.api.call('integrity', { package: this.packageText, field: this.part, ...this.unlock.payload() });
      const changed = PARTS.find(([value]) => value === result.field)[1].toLowerCase();
      replace(this.outcome,
        result.rejected
          ? notice('ok', 'Tampering detected', `The genuine package verified in ${Format.ms(result.authentic_ms)}. A copy with one change to the ${changed} was refused, as it should be.`)
          : notice('danger', 'Tampering was NOT detected', `A copy with one change to the ${changed} was accepted. That should never happen.`),
        el('div', { class: 'row' },
          el('button', {
            class: 'btn', type: 'button', onclick: () => this.app.saver.text(result.tampered_name, result.tampered),
          }, icon('save'), 'Save the changed copy'),
          el('span', { class: 'hint', text: 'Try it on the Decrypt page: it will be refused there too.' })));
    }, (error) => replace(this.outcome, notice('danger', 'The test could not run', error.message)));
  }
}
