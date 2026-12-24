import { el, replace } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { icon } from './icon.js';

// A place to drop a file or click to choose one. Once a file is chosen it
// shows the file's name and size with a way to pick another.
export class FileDrop {
  constructor({ title, hint = '', accept = '', maxBytes = Infinity, compact = false, onFile, onClear }) {
    this.options = { title, hint, accept, maxBytes, compact, onFile, onClear };
    this.file = null;
    this.input = el('input', { type: 'file', accept, hidden: true, onchange: () => this.take(this.input.files[0]) });
    this.root = el('div', { class: 'stack stack--tight' });
    this.showEmpty();
  }

  element() { return this.root; }

  showEmpty(problem = '') {
    const { title, hint, compact } = this.options;
    const zone = el('div', {
      class: `drop${compact ? ' drop--compact' : ''}`, role: 'button', tabIndex: 0, 'aria-label': title,
      onclick: () => this.input.click(),
      onkeydown: (event) => {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); this.input.click(); }
      },
      ondragover: (event) => { event.preventDefault(); zone.classList.add('is-over'); },
      ondragleave: () => zone.classList.remove('is-over'),
      ondrop: (event) => {
        event.preventDefault();
        zone.classList.remove('is-over');
        this.take(event.dataTransfer.files[0]);
      },
    },
    icon('upload', compact ? '' : 'icon--large'),
    el('div', {}, el('div', { class: 'drop-title', text: title }), hint ? el('div', { class: 'hint', text: hint }) : null));
    replace(this.root, zone, this.input,
      problem ? el('div', { class: 'hint', role: 'alert', text: problem }) : null);
  }

  async take(file) {
    this.input.value = '';
    if (!file) return;
    if (file.size > this.options.maxBytes) {
      this.showEmpty(`"${file.name}" is ${Format.bytes(file.size)}. The limit is ${Format.bytes(this.options.maxBytes)}.`);
      return;
    }
    let loaded;
    try {
      loaded = await Files.read(file);
    } catch (error) {
      this.showEmpty(`Could not read "${file.name}".`);
      return;
    }
    this.set(loaded);
    if (this.options.onFile) this.options.onFile(loaded);
  }

  // Show a file as chosen (also used when the program itself supplies one).
  set(loaded, note = '') {
    this.file = loaded;
    replace(this.root, el('div', { class: 'file-chip' },
      icon('file', 'icon--large'),
      el('div', { class: 'grow' },
        el('div', { class: 'file-name', text: loaded.name }),
        el('div', { class: 'file-meta', text: [Format.bytes(loaded.size), note].filter(Boolean).join(' · ') })),
      el('button', { class: 'btn btn--small', type: 'button', onclick: () => this.clear() }, 'Choose another')),
    this.input);
  }

  clear() {
    this.file = null;
    this.showEmpty();
    if (this.options.onClear) this.options.onClear();
  }
}
