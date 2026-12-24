import { el } from '../dom.js';
import { icon } from './icon.js';

// Short messages that appear in the corner and go away by themselves.
export class Toasts {
  constructor() {
    this.host = el('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
    document.body.append(this.host);
  }

  show(message, kind = 'info', seconds = 4.5) {
    const toast = el('div', { class: `toast toast--${kind}` },
      icon(kind === 'error' ? 'alert' : 'check'), el('div', { class: 'grow', text: message }));
    this.host.append(toast);
    window.setTimeout(() => toast.remove(), seconds * 1000);
  }

  ok(message) { this.show(message, 'ok'); }

  error(error) { this.show(error && error.message ? error.message : String(error), 'error', 8); }
}
