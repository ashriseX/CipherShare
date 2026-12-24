import { add, el } from '../dom.js';

// Base class of the screens. A page is built once, the first time it is shown.
export class Page {
  constructor(app) {
    this.app = app;
    this.root = null;
  }

  get route() { return ''; }

  get title() { return ''; }

  get lead() { return ''; }

  get wide() { return false; }

  element() {
    if (!this.root) {
      this.root = el('div', { class: `page${this.wide ? ' page--wide' : ''}` },
        el('header', { class: 'page-head' }, el('h1', { text: this.title }), el('p', { class: 'lead', text: this.lead })));
      this.build();
    }
    return this.root;
  }

  build() {}

  // Put content on the page.
  add(...children) {
    add(this.root, ...children);
  }

  // Called each time the page comes on screen, and when it leaves.
  shown() {}

  hidden() {}

  // A numbered step: a card with a title and content.
  step(number, title, ...content) {
    return el('section', { class: 'card' },
      el('div', { class: 'card-head' },
        number ? el('span', { class: 'step-num', 'aria-hidden': 'true', text: number }) : null,
        el('h2', { text: title })),
      content);
  }
}
