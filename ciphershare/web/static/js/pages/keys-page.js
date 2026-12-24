import { el, replace, uid } from '../dom.js';
import { Format } from '../format.js';
import { withBusy } from '../ui/busy.js';
import { ConfirmDialog } from '../ui/confirm-dialog.js';
import { FileDrop } from '../ui/file-drop.js';
import { icon } from '../ui/icon.js';
import { KeyImporter } from '../ui/key-importer.js';
import { notice } from '../ui/notice.js';
import { SecretInput } from '../ui/secret-input.js';
import { Page } from './page.js';

// The user's own key pairs and the public keys of people they send to.
export class KeysPage extends Page {
  get route() { return 'keys'; }

  get title() { return 'Keys'; }

  get lead() { return 'A key pair has two halves. Give the public half to anyone who should send you files or check that a file came from you; keep the private half and its passphrase to yourself.'; }

  build() {
    const { state } = this.app;
    this.ownList = el('div', { class: 'stack' });
    this.contactList = el('div', { class: 'people' });
    this.buildCreateForm();
    this.adder = new FileDrop({
      title: 'Add a key file', hint: 'A public key (.cspub) someone sent you, or your own key pair (.cskey)',
      compact: true, maxBytes: state.limits.key_file_bytes,
      onFile: async (loaded) => {
        try {
          await new KeyImporter(this.app).importFile(loaded);
        } catch (error) { this.app.toasts.error(error); }
        this.adder.showEmpty();
        this.render();
      },
    });
    this.add(
      state.post_quantum.available ? null : notice('warn', 'Post-quantum keys are switched off on this computer',
        `The installed "cryptography" package (${state.post_quantum.library_version}) has no ML-KEM. Upgrade it with:\npython -m pip install --upgrade cryptography`),
      this.step('', 'My key pairs', this.ownList, this.createBox),
      this.step('', 'People I can send to', this.contactList, this.adder.element()),
      el('p', { class: 'hint hint--small', text: `Key files are kept in ${state.data_folder}. Private keys are stored only in their passphrase-protected form.` }));
    this.render();
  }

  shown() { this.render(); }

  buildCreateForm() {
    const { state, toasts } = this.app;
    const nameId = uid('owner');
    this.owner = el('input', { id: nameId, class: 'input', type: 'text', maxLength: 60, placeholder: 'Your name', autocomplete: 'off' });
    this.passphrase = new SecretInput({
      label: 'Passphrase', hidden: true, mono: false, autocomplete: 'new-password',
      hint: `At least ${state.limits.passphrase_min} characters. It cannot be recovered if you forget it.`,
    });
    this.repeat = new SecretInput({ label: 'Repeat passphrase', hidden: true, mono: false, autocomplete: 'new-password' });
    const button = el('button', { class: 'btn btn--primary', type: 'submit' }, icon('key'), 'Create key pair');
    const problem = el('div');
    const form = el('form', {
      class: 'stack',
      onsubmit: (event) => {
        event.preventDefault();
        replace(problem);
        if (this.passphrase.input.value !== this.repeat.input.value) {
          replace(problem, notice('danger', '', 'The two passphrases are not the same.'));
          return;
        }
        withBusy(button, async () => {
          const result = await this.app.api.call('keys/create', { owner: this.owner.value, passphrase: this.passphrase.input.value });
          this.app.setKeys(result);
          this.owner.value = '';
          this.passphrase.input.value = '';
          this.repeat.input.value = '';
          this.createBox.open = false;
          toasts.ok(`Key pair created for ${result.key.owner}. Share its public key with people who will send you files.`);
          this.render();
        }, (error) => replace(problem, notice('danger', 'Key pair not created', error.message)));
      },
    },
    el('div', { class: 'fields' },
      el('div', { class: 'field' }, el('label', { for: nameId, text: 'Name shown to others' }), this.owner),
      this.passphrase.element(), this.repeat.element()),
    problem, el('div', {}, button));
    this.createBox = el('details', { class: 'more' }, el('summary', { text: 'Create a new key pair' }), form);
    if (!state.post_quantum.available) this.createBox.hidden = true;
  }

  render() {
    if (!this.root) return;
    const { own, contacts } = this.app.keys;
    if (own.length === 0) {
      this.createBox.open = true;
      replace(this.ownList, el('div', { class: 'empty' }, icon('key', 'icon--large'),
        el('strong', { text: 'You have no key pair yet' }),
        el('div', { text: 'Create one below so that people can lock files for you.' })));
    } else replace(this.ownList, own.map((key) => this.ownCard(key)));
    if (contacts.length === 0) {
      replace(this.contactList, el('div', { class: 'empty' }, icon('user', 'icon--large'),
        el('strong', { text: 'Nobody here yet' }),
        el('div', { text: 'Ask the person you want to send to for their public key file, then add it below.' })));
    } else replace(this.contactList, contacts.map((key) => this.contactRow(key)));
  }

  ownCard(key) {
    const { api, saver, sharer, toasts, state } = this.app;
    const share = el('button', { class: 'btn btn--primary', type: 'button' }, icon('chat'), 'Share public key');
    share.addEventListener('click', () => withBusy(share, () => sharer.sharePublicKey(key.fingerprint), (error) => toasts.error(error)));
    const exportPart = (part) => async () => {
      try {
        const file = await api.call('keys/export', { fingerprint: key.fingerprint, part });
        await saver.text(file.name, file.text);
      } catch (error) { toasts.error(error); }
    };
    return el('div', { class: 'key-card' },
      el('div', { class: 'row' },
        el('div', { class: 'avatar', 'aria-hidden': 'true', text: Format.initial(key.owner) }),
        el('div', { class: 'grow' },
          el('div', { class: 'person-name' }, key.owner,
            key.signing ? el('span', { class: 'badge badge--ok' }, icon('check'), 'Can sign')
              : el('span', { class: 'badge badge--warn', text: 'Cannot sign' })),
          el('div', { class: 'person-sub', text: `Created ${Format.date(key.created_utc)}` }))),
      key.signing ? null : el('p', { class: 'hint hint--small', text: 'This key pair was made before signing was added. It still opens files sent to it. To sign what you send, create a new key pair and give people its public key.' }),
      el('div', { class: 'stack stack--tight' },
        el('div', { class: 'hint hint--small', text: 'Fingerprint: read it out to people so they can confirm they have your real key' }),
        el('div', { class: 'fingerprint', text: key.fingerprint_text })),
      el('div', { class: 'row' },
        state.share_window ? share : null,
        el('button', { class: 'btn', type: 'button', onclick: exportPart('public') }, icon('save'), 'Save public key'),
        el('button', { class: 'btn', type: 'button', title: 'A passphrase-protected copy for another computer or a backup', onclick: exportPart('private') }, 'Back up key pair'),
        el('span', { class: 'grow' }),
        el('button', {
          class: 'btn btn--ghost btn--danger', type: 'button',
          onclick: async () => {
            const typed = await ConfirmDialog.ask({
              title: 'Delete this key pair?',
              text: `Files locked to “${key.owner}” can never be opened again unless you kept a backup of this key pair.\n\nType the name to confirm.`,
              confirm: 'Delete for good', danger: true,
              input: { label: 'Name on the key pair', placeholder: key.owner },
            });
            if (typed === null) return;
            try {
              this.app.setKeys(await api.call('keys/remove', { fingerprint: key.fingerprint, kind: 'key_pair', confirm_owner: typed }));
              toasts.ok('Key pair deleted.');
              this.render();
            } catch (error) { toasts.error(error); }
          },
        }, icon('trash'), 'Delete')));
  }

  contactRow(key) {
    const { api, toasts } = this.app;
    const verified = el('input', {
      type: 'checkbox', checked: key.verified,
      onchange: async () => {
        try {
          this.app.setKeys(await api.call('keys/verify', { fingerprint: key.fingerprint, verified: verified.checked }));
        } catch (error) { toasts.error(error); }
        this.render();
      },
    });
    return el('div', { class: 'key-card' },
      el('div', { class: 'row' },
        el('div', { class: 'avatar', 'aria-hidden': 'true', text: Format.initial(key.owner) }),
        el('div', { class: 'grow' },
          el('div', { class: 'person-name' }, key.owner,
            key.verified ? el('span', { class: 'badge badge--ok' }, icon('check'), 'Verified')
              : el('span', { class: 'badge badge--warn', text: 'Not verified' })),
          el('div', { class: 'person-sub', text: `Key created ${Format.date(key.created_utc)}${key.signing ? '' : ' · an older key that cannot sign'}` })),
        el('button', {
          class: 'btn btn--ghost btn--danger', type: 'button', 'aria-label': `Remove ${key.owner}`,
          onclick: async () => {
            const sure = await ConfirmDialog.ask({
              title: `Remove ${key.owner}?`, text: 'You can add their public key file again at any time.', confirm: 'Remove', danger: true,
            });
            if (!sure) return;
            try {
              this.app.setKeys(await api.call('keys/remove', { fingerprint: key.fingerprint, kind: 'contact' }));
              this.render();
            } catch (error) { toasts.error(error); }
          },
        }, icon('trash'), 'Remove')),
      el('div', { class: 'fingerprint', text: key.fingerprint_text }),
      el('label', { class: 'check' }, verified,
        el('span', {}, `I compared this fingerprint with ${key.owner} over a call or in person, and it matches.`)));
  }
}
