import { el } from '../dom.js';

// A thin progress bar with a line of text and a Cancel button.
export class Progress {
  constructor(onCancel) {
    this.bar = el('div', { class: 'progress-bar' });
    this.track = el('div', { class: 'progress', role: 'progressbar', 'aria-label': 'Progress' }, this.bar);
    this.label = el('span', { class: 'hint grow' });
    this.root = el('div', { class: 'stack stack--tight', hidden: true },
      el('div', { class: 'row' }, this.label,
        el('button', { class: 'btn btn--small', type: 'button', onclick: onCancel }, 'Cancel')),
      this.track);
  }

  element() { return this.root; }

  // done/total known: a filling bar. Otherwise a moving one.
  show(text, done = null, total = null) {
    this.root.hidden = false;
    this.label.textContent = text;
    const known = total > 0;
    this.track.classList.toggle('progress--busy', !known);
    this.bar.style.width = known ? `${Math.round((done / total) * 100)}%` : '';
  }

  hide() { this.root.hidden = true; }
}
