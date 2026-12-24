import { el, replace, uid } from '../dom.js';
import { SecretInput } from './secret-input.js';

// "Sign it": which of the user's own key pairs signs the package, and the
// passphrase that unlocks that key pair for the one request.
export class SignerPicker {
  constructor(app, onChange) {
    this.app = app;
    this.onChange = onChange;
    this.wanted = true;        // signing is on whenever one of the key pairs can sign
    this.value = '';
    this.secret = null;
    this.root = el('div', { class: 'stack' });
    this.render();
  }

  element() { return this.root; }

  signers() {
    return this.app.keys.own.filter((key) => key.signing);
  }

  get selected() {
    return this.signers().find((key) => key.fingerprint === this.value) || null;
  }

  // Whether the package will be signed.
  get enabled() {
    return this.wanted && Boolean(this.selected);
  }

  // What still has to be filled in, or an empty text.
  missing() {
    if (this.enabled && !(this.secret && this.secret.input.value)) {
      return 'To sign, enter the passphrase of your key pair, or untick “Sign it”.';
    }
    return '';
  }

  // The values to send with an encrypt request.
  payload() {
    return this.enabled ? { signer: this.value, passphrase: this.secret.input.value } : {};
  }

  // The passphrase is not kept on the page once it has been used.
  forget() {
    if (this.secret) this.secret.input.value = '';
  }

  whyNot() {
    if (!this.app.state.signing.available) {
      return 'Signing is switched off on this computer: the installed "cryptography" package has no ML-DSA.';
    }
    if (this.app.keys.own.length === 0) {
      return 'To sign what you send, create your own key pair on the Keys page. The receiver can then check that a file came from you.';
    }
    return 'Your key pair was made before signing was added. Create a new key pair on the Keys page to sign what you send.';
  }

  render() {
    const signers = this.signers();
    if (!signers.some((key) => key.fingerprint === this.value)) {
      this.value = signers.length ? signers[0].fingerprint : '';
      this.secret = null;
    }
    const title = el('div', { class: 'field-label', text: 'Show who sent it' });
    if (signers.length === 0) {
      replace(this.root, title, el('p', { class: 'hint', text: this.whyNot() }));
      return;
    }
    const tick = el('input', {
      type: 'checkbox', checked: this.wanted,
      onchange: () => { this.wanted = tick.checked; this.render(); this.onChange(); },
    });
    const parts = [title, el('label', { class: 'check' }, tick,
      el('span', {}, 'Sign it, so the receiver can check that it came from you and was not swapped on the way'))];
    if (this.wanted) {
      if (signers.length > 1) {
        const id = uid('signer');
        const select = el('select', {
          id, class: 'select',
          onchange: () => { this.value = select.value; this.secret = null; this.render(); this.onChange(); },
        }, signers.map((key) => el('option', {
          value: key.fingerprint, selected: key.fingerprint === this.value, text: `${key.owner} · ${key.short} …`,
        })));
        parts.push(el('div', { class: 'field' }, el('label', { for: id, text: 'Sign as' }), select));
      }
      if (!this.secret) {
        this.secret = new SecretInput({
          label: `Passphrase of your key pair “${this.selected.owner}”`, hidden: true, mono: false,
          hint: 'It unlocks your key pair to sign this one file and is cleared afterwards. The receiver needs your public key to check the signature.',
          autocomplete: 'off', onInput: () => this.onChange(),
        });
      }
      parts.push(this.secret.element());
    }
    replace(this.root, parts);
  }
}
