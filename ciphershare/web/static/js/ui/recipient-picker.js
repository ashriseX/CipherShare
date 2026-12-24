import { el, replace, uid } from '../dom.js';
import { Format } from '../format.js';
import { FileDrop } from './file-drop.js';
import { icon } from './icon.js';
import { KeyImporter } from './key-importer.js';
import { notice } from './notice.js';

// "Who is it for?": the user's own key pairs and their contacts, one to pick.
export class RecipientPicker {
  constructor(app, onChange) {
    this.app = app;
    this.onChange = onChange;
    this.value = '';
    this.group = uid('recipient');
    this.list = el('div', { class: 'people', role: 'radiogroup', 'aria-label': 'Who is the file for?' });
    this.warning = el('div');
    this.adder = new FileDrop({
      title: 'Add someone’s public key file', hint: '.cspub', compact: true,
      maxBytes: app.state.limits.key_file_bytes,
      onFile: (loaded) => this.add(loaded),
    });
    this.root = el('div', { class: 'stack' },
      el('div', { class: 'field-label', text: 'Who is it for?' }), this.list, this.warning, this.adder.element());
    this.render();
  }

  element() { return this.root; }

  get selected() {
    return this.all().find((key) => key.fingerprint === this.value) || null;
  }

  all() {
    return [...this.app.keys.contacts, ...this.app.keys.own];
  }

  async add(loaded) {
    try {
      const result = await new KeyImporter(this.app).importFile(loaded);
      if (result) this.value = result.key.fingerprint;
    } catch (error) {
      this.app.toasts.error(error);
    }
    this.adder.showEmpty();
    this.render();
    this.onChange();
  }

  render() {
    const keys = this.all();
    if (!keys.some((key) => key.fingerprint === this.value)) {
      this.value = keys.length === 1 ? keys[0].fingerprint : '';
    }
    if (keys.length === 0) {
      replace(this.list, el('div', { class: 'empty' },
        icon('user', 'icon--large'),
        el('strong', { text: 'No keys yet' }),
        el('div', { text: 'Ask the receiver for their public key file and add it below, or create your own key pair to lock files for yourself.' }),
        el('a', { class: 'btn btn--small', href: '#/keys' }, 'Go to Keys')));
    } else {
      replace(this.list, keys.map((key) => el('label', { class: 'person' },
        el('input', {
          type: 'radio', name: this.group, value: key.fingerprint, checked: key.fingerprint === this.value,
          onchange: () => { this.value = key.fingerprint; this.renderWarning(); this.onChange(); },
        }),
        el('div', { class: 'avatar', 'aria-hidden': 'true', text: Format.initial(key.owner) }),
        el('div', { class: 'grow' },
          el('div', { class: 'person-name' }, key.owner,
            key.own ? el('span', { class: 'badge', text: 'Your key' })
              : key.verified ? el('span', { class: 'badge badge--ok' }, icon('check'), 'Verified')
                : el('span', { class: 'badge badge--warn', text: 'Not verified' })),
          el('div', { class: 'person-sub mono', text: `${key.short} …` })))));
    }
    this.renderWarning();
  }

  renderWarning() {
    const key = this.selected;
    if (key && !key.own && !key.verified) {
      replace(this.warning, notice('warn', `You have not confirmed this key with ${key.owner}`,
        'Before sending anything sensitive, compare the fingerprint on the Keys page with the one they read to you over a call. A key swapped on the way would let somebody else open the file.'));
    } else replace(this.warning);
  }
}
