import { el, replace, uid } from '../dom.js';
import { notice } from './notice.js';
import { SecretInput } from './secret-input.js';

// Asks for exactly what a package needs to be opened: a passphrase, a shared
// key, or an authentication secret (plus cipher settings for old packages).
export class UnlockFields {
  constructor(app, onChange = null) {
    this.app = app;
    this.onChange = onChange || (() => {});
    this.info = null;
    this.secret = null;
    this.settings = null;
    this.root = el('div', { class: 'stack' });
  }

  element() { return this.root; }

  clear() {
    this.info = null;
    this.secret = null;
    replace(this.root);
  }

  show(info) {
    this.info = info;
    this.settings = null;
    const parts = [];
    const changed = () => this.onChange();
    if (!info.available) {
      this.secret = null;
      parts.push(notice('warn', 'This computer cannot open post-quantum packages',
        'The installed "cryptography" package has no ML-KEM. Upgrade it with:\npython -m pip install --upgrade cryptography'));
    } else if (info.key_kind === 'key_pair') {
      if (info.recipient.own) {
        this.secret = new SecretInput({
          label: `Passphrase of your key pair “${info.recipient.owner}”`, hidden: true, mono: false,
          hint: 'The passphrase you chose when you created this key pair. It is used here and then forgotten.',
          autocomplete: 'off', onInput: changed,
        });
        parts.push(this.secret.element());
      } else {
        this.secret = null;
        parts.push(notice('warn', 'This file is locked to a key pair that is not on this computer',
          `Fingerprint: ${info.recipient.fingerprint_text}\n\nIf it was sent to you, add your key pair on the Keys page. If it was meant for someone else, only they can open it.`));
      }
    } else if (info.key_kind === 'aes') {
      this.secret = new SecretInput({
        label: 'Shared key', placeholder: 'The key the sender gave you', hidden: true, onInput: changed,
      });
      parts.push(this.secret.element());
    } else {
      this.secret = new SecretInput({
        label: 'Authentication secret', placeholder: '64 characters, from the sender', hidden: true, onInput: changed,
      });
      parts.push(this.secret.element());
      if (info.needs_settings) parts.push(this.buildSettings(info.algorithm));
    }
    replace(this.root, parts);
  }

  buildSettings(algorithm) {
    const fields = [];
    this.settings = {};
    const add = (name, label, attributes) => {
      const id = uid('setting');
      this.settings[name] = el('input', { id, class: 'input input--mono', ...attributes });
      fields.push(el('div', { class: 'field' }, el('label', { for: id, text: label }), this.settings[name]));
    };
    if (algorithm !== 'VIGENERE_V1') add('shift', 'Caesar shift', { type: 'number', min: 0, max: 25, value: 3 });
    if (algorithm !== 'CAESAR_V1') add('vigenere', 'Vigenère keyword', { type: 'text', value: 'SECURE' });
    if (algorithm === 'HYBRID_V1') add('transposition', 'Transposition keyword', { type: 'text', value: 'CIPHER' });
    return el('div', { class: 'stack' },
      notice('info', 'An older package', 'It does not carry its cipher settings, so enter the ones the sender used.'),
      el('div', { class: 'fields' }, fields));
  }

  ready() {
    return Boolean(this.secret && this.secret.value);
  }

  focus() {
    if (this.secret) this.secret.focus();
  }

  // The values to send with a decrypt or integrity request.
  payload() {
    if (!this.info || !this.secret) return {};
    const value = this.secret.value;
    if (this.info.key_kind === 'key_pair') return { passphrase: this.secret.input.value };
    if (this.info.key_kind === 'aes') return { aes_key: value };
    const payload = { hmac_key: value };
    if (this.settings) {
      payload.settings = {};
      for (const [name, input] of Object.entries(this.settings)) {
        payload.settings[name] = name === 'shift' ? (Number.parseInt(input.value, 10) || 0) : input.value.trim();
      }
    }
    return payload;
  }
}
