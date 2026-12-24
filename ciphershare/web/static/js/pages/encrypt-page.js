import { el, replace, uid } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { withBusy } from '../ui/busy.js';
import { FileDrop } from '../ui/file-drop.js';
import { icon } from '../ui/icon.js';
import { notice } from '../ui/notice.js';
import { RecipientPicker } from '../ui/recipient-picker.js';
import { SecretInput } from '../ui/secret-input.js';
import { SignerPicker } from '../ui/signer-picker.js';
import { Page } from './page.js';

const PQ_BOTH = 'X25519_MLKEM768_AES_256_GCM';
const PQ_ONLY = 'MLKEM768_AES_256_GCM';
const AES = 'AES_256_GCM';
const CLASSICAL = ['HYBRID_V1', 'CAESAR_V1', 'VIGENERE_V1'];

// Pick a file, pick how to protect it, get a package to share.
export class EncryptPage extends Page {
  get route() { return 'encrypt'; }

  get title() { return 'Encrypt a file'; }

  get lead() { return 'Lock a file so that only the person you choose can open it, then send the locked copy over WhatsApp or any other way.'; }

  build() {
    const { state } = this.app;
    this.file = null;
    this.pq = state.post_quantum.available;
    this.choice = this.pq ? PQ_BOTH : AES;
    this.classical = CLASSICAL[0];

    // 1 · file
    this.drop = new FileDrop({
      title: 'Drop a file here, or click to choose',
      hint: `Any kind of file, up to ${Format.bytes(state.limits.file_bytes)}`,
      maxBytes: state.limits.file_bytes,
      onFile: (loaded) => {
        this.file = loaded;
        this.drop.set(loaded, loaded.isText ? 'text file' : 'not plain text');
        this.changed();
      },
      onClear: () => { this.file = null; this.signer.forget(); this.changed(); },
    });

    // 2 · protection
    this.group = uid('protection');
    this.cards = {};
    const card = (value, title, badge, sub, text) => {
      const input = el('input', {
        type: 'radio', name: this.group, value, checked: value === this.choice,
        onchange: () => { this.choice = value; this.changed(); },
      });
      const note = el('span', { class: 'choice-text', text });
      this.cards[value] = { input, note, text };
      return el('label', { class: 'choice' }, input,
        el('span', { class: 'choice-title' }, title, badge ? el('span', { class: 'badge badge--accent', text: badge }) : null),
        el('span', { class: 'choice-sub', text: sub }), note);
    };
    const choices = el('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'Protection' },
      card(PQ_BOTH, 'Post-quantum + classical', 'Recommended', 'X25519 + ML-KEM-768 · any file',
        'Locked to one person’s key. Stays safe unless both methods are broken.'),
      card(PQ_ONLY, 'Post-quantum only', '', 'ML-KEM-768 · any file',
        'Locked to one person’s key with the new NIST standard alone.'),
      card(AES, 'Shared key', '', 'AES-256-GCM · text files',
        'Strong and fast. You and the receiver both need the same key.'),
      card('classical', 'Teaching ciphers', '', 'Caesar · Vigenère · hybrid · text files',
        'For the lab only. These are the ciphers the Attack page breaks.'));
    this.detail = el('div', { class: 'stack' });
    this.recipients = new RecipientPicker(this.app, () => this.changed());
    this.signer = new SignerPicker(this.app, () => this.changed(false));
    this.buildSharedKeyPanels();
    this.protectionStep = this.step(2, 'Choose how to protect it',
      this.pq ? null : notice('warn', 'Post-quantum protection is switched off on this computer',
        `The installed "cryptography" package (${state.post_quantum.library_version}) has no ML-KEM. Upgrade it with:\npython -m pip install --upgrade cryptography`),
      choices, this.detail);

    // 3 · encrypt
    this.button = el('button', { class: 'btn btn--primary btn--large', type: 'button', onclick: () => this.encrypt() },
      icon('lock'), 'Encrypt file');
    this.missing = el('span', { class: 'hint' });
    this.outcome = el('div', { class: 'stack' });
    this.add(
      this.step(1, 'Choose a file', this.drop.element()),
      this.protectionStep,
      this.step(3, 'Encrypt', el('div', { class: 'row' }, this.button, this.missing), this.outcome));
    this.changed();
  }

  buildSharedKeyPanels() {
    const { api, toasts } = this.app;
    const generate = (field) => async (input) => {
      try {
        input.value = (await api.call('secrets/new'))[field];
      } catch (error) { toasts.error(error); }
    };
    this.aesKey = new SecretInput({
      label: 'Shared key', placeholder: 'Generate one, or paste the key you agreed on',
      onGenerate: generate('aes_key'), copy: true, toasts, onInput: () => this.changed(false),
      hint: 'The receiver needs this exact key. Send it separately from the file, not in the same chat.',
    });
    this.hmacKey = new SecretInput({
      label: 'Authentication secret', placeholder: 'Generate one, or paste the secret you agreed on',
      onGenerate: generate('hmac_key'), copy: true, toasts, onInput: () => this.changed(false),
      hint: 'The receiver needs only this secret. The cipher settings below travel inside the package, sealed.',
    });
    const group = uid('classical');
    this.classicalPicker = el('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Teaching cipher' },
      [['HYBRID_V1', 'Hybrid (all three)'], ['CAESAR_V1', 'Caesar'], ['VIGENERE_V1', 'Vigenère']].map(([value, label]) => (
        el('label', {}, el('input', {
          type: 'radio', name: group, value, checked: value === this.classical,
          onchange: () => { this.classical = value; this.changed(); },
        }), label))));
    const field = (label, input) => {
      const id = uid('setting');
      input.id = id;
      return el('div', { class: 'field' }, el('label', { for: id, text: label }), input);
    };
    this.shift = el('input', { class: 'input input--mono', type: 'number', min: 0, max: 25, value: 3, oninput: () => this.changed(false) });
    this.vigenere = el('input', { class: 'input input--mono', type: 'text', value: 'SECURE', maxLength: 64, spellcheck: 'false', oninput: () => this.changed(false) });
    this.transposition = el('input', { class: 'input input--mono', type: 'text', value: 'CIPHER', maxLength: 64, spellcheck: 'false', oninput: () => this.changed(false) });
    this.shiftField = field('Caesar shift (0–25)', this.shift);
    this.vigenereField = field('Vigenère keyword', this.vigenere);
    this.transpositionField = field('Transposition keyword', this.transposition);
    this.classicalPanel = el('div', { class: 'stack' },
      this.classicalPicker, this.hmacKey.element(),
      el('div', { class: 'fields' }, this.shiftField, this.vigenereField, this.transpositionField),
      el('div', {}, el('button', {
        class: 'btn btn--small', type: 'button',
        onclick: async () => {
          try {
            const { settings } = await api.call('secrets/new');
            this.shift.value = settings.shift;
            this.vigenere.value = settings.vigenere;
            this.transposition.value = settings.transposition;
            this.changed(false);
          } catch (error) { toasts.error(error); }
        },
      }, icon('refresh'), 'Randomise settings')));
  }

  shown() {
    this.recipients.render();
    this.signer.render();
    this.changed(false);
  }

  get algorithm() {
    return this.choice === 'classical' ? this.classical : this.choice;
  }

  // Something the user chose has changed: refresh what is enabled and shown.
  changed(redraw = true) {
    const textOnly = this.file && !this.file.isText;
    for (const [value, card] of Object.entries(this.cards)) {
      const postQuantum = value === PQ_BOTH || value === PQ_ONLY;
      const blocked = postQuantum ? !this.pq : Boolean(textOnly);
      card.input.disabled = blocked;
      card.note.textContent = blocked && !postQuantum ? 'Works with plain text files only; this file is not one.' : card.text;
    }
    if (this.cards[this.choice].input.disabled) {
      const usable = Object.entries(this.cards).find(([, card]) => !card.input.disabled);
      if (usable) { this.choice = usable[0]; usable[1].input.checked = true; }
    }
    if (redraw) {
      const postQuantum = this.choice === PQ_BOTH || this.choice === PQ_ONLY;
      if (postQuantum) replace(this.detail, this.recipients.element(), this.signer.element());
      else if (this.choice === AES) replace(this.detail, this.aesKey.element());
      else {
        replace(this.detail, this.classicalPanel);
        this.shiftField.hidden = this.classical === 'VIGENERE_V1';
        this.vigenereField.hidden = this.classical === 'CAESAR_V1';
        this.transpositionField.hidden = this.classical !== 'HYBRID_V1';
      }
      replace(this.outcome);
    }
    const missing = this.whatIsMissing();
    this.missing.textContent = missing;
    this.button.disabled = Boolean(missing);
  }

  whatIsMissing() {
    if (!this.file) return 'Choose a file first.';
    if (this.cards[this.choice].input.disabled) return 'This file cannot be protected with the methods available here.';
    if (this.choice === PQ_BOTH || this.choice === PQ_ONLY) {
      return this.recipients.value ? this.signer.missing() : 'Choose who the file is for.';
    }
    if (this.choice === AES) return this.aesKey.value ? '' : 'Enter or generate a shared key.';
    return this.hmacKey.value ? '' : 'Enter or generate an authentication secret.';
  }

  request() {
    const payload = { algorithm: this.algorithm, name: this.file.name, data: Files.toBase64(this.file.bytes) };
    if (this.choice === PQ_BOTH || this.choice === PQ_ONLY) {
      payload.recipient = this.recipients.value;
      Object.assign(payload, this.signer.payload());
    } else if (this.choice === AES) payload.aes_key = this.aesKey.value;
    else {
      payload.hmac_key = this.hmacKey.value;
      payload.settings = {
        shift: Number.parseInt(this.shift.value, 10) || 0,
        vigenere: this.vigenere.value.trim(),
        transposition: this.transposition.value.trim(),
      };
    }
    return payload;
  }

  encrypt() {
    replace(this.outcome);
    return withBusy(this.button, async () => {
      const result = await this.app.api.call('encrypt', this.request());
      this.showResult(result);
      this.signer.forget();          // the passphrase has done its work
      this.changed(false);
    }, (error) => replace(this.outcome, notice('danger', 'Not encrypted', error.message)));
  }

  showResult(result) {
    const { summary } = result;
    const { sharer, saver, state } = this.app;
    const metrics = summary.metrics;
    const who = summary.recipient
      ? `Only ${summary.recipient.owner} can open it, with their private key.${summary.signer
        ? ` It is signed by ${summary.signer.owner}: once the receiver has that public key, they can check who sent it.` : ''}`
      : summary.secure ? 'Anyone who has the shared key can open it. Send the key separately from the file.'
        : 'Remember this is a teaching cipher: fine for the lab, not for real secrets.';
    const shareButton = el('button', { class: 'btn btn--primary btn--large', type: 'button' }, icon('chat'), 'Share to WhatsApp');
    shareButton.addEventListener('click', () => withBusy(shareButton,
      () => sharer.sharePackage(result.package, result.file_name), (error) => this.app.toasts.error(error)));
    const number = el('input', { class: 'input', type: 'tel', placeholder: '+92 300 1234567', 'aria-label': 'WhatsApp number with country code' });
    const openChat = el('button', { class: 'btn', type: 'button' }, 'Open chat');
    openChat.addEventListener('click', () => withBusy(openChat, async () => {
      await this.app.api.call('open-chat', { number: number.value });
      this.app.toasts.show('Chat opened. Attach the saved package there yourself.', 'ok', 7);
    }, (error) => this.app.toasts.error(error)));
    replace(this.outcome,
      notice(summary.secure ? 'ok' : 'warn', 'Encrypted and ready to send', who),
      summary.recipient && !summary.signer ? el('p', { class: 'hint', text: 'It is not signed, so the receiver cannot tell from the package who sent it.' }) : null,
      el('dl', { class: 'kv' },
        el('dt', { text: 'Package' }), el('dd', { text: `${result.file_name} · ${Format.bytes(summary.package_bytes)}` }),
        el('dt', { text: 'Protection' }), el('dd', { text: summary.label }),
        summary.recipient ? [el('dt', { text: 'For' }), el('dd', {}, summary.recipient.owner, ' ',
          el('span', { class: 'mono', text: `· ${summary.recipient.short} …` }))] : null,
        summary.signer ? [el('dt', { text: 'Signed by' }), el('dd', {}, summary.signer.owner, ' ',
          el('span', { class: 'mono', text: `· ${summary.signer.short} …` }))] : null,
        el('dt', { text: 'Original file' }), el('dd', { text: `${summary.original_name} · ${Format.bytes(summary.original_bytes)}` }),
        el('dt', { text: 'Ciphertext SHA-256' }), el('dd', { class: 'mono', text: summary.ciphertext_sha256 }),
        el('dt', { text: 'Time taken' }), el('dd', { text: Format.ms(metrics.total_ms) })),
      el('div', { class: 'row' },
        state.share_window ? shareButton : null,
        el('button', {
          class: `btn btn--large${state.share_window ? '' : ' btn--primary'}`, type: 'button',
          onclick: () => saver.text(result.file_name, result.package),
        }, icon('save'), 'Save package'),
        el('button', { class: 'btn btn--ghost btn--large', type: 'button', onclick: () => this.drop.clear() }, 'Encrypt another')),
      state.share_window ? el('p', { class: 'hint', text: 'Share opens the Windows share window with the package already attached: pick WhatsApp, pick the chat, press Send.' })
        : el('p', { class: 'hint', text: 'Save the package, then attach it in WhatsApp or any other app.' }),
      el('details', { class: 'more' },
        el('summary', { text: 'Open a WhatsApp chat by number instead' }),
        el('div', { class: 'stack stack--tight' },
          el('div', { class: 'input-group' }, number, openChat),
          el('div', { class: 'hint hint--small', text: 'This opens the chat only. WhatsApp links cannot carry a file, so save the package and attach it there.' }))));
    this.outcome.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
}
