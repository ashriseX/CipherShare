import { el } from '../dom.js';
import { icon } from './icon.js';

const ICONS = { ok: 'check', warn: 'alert', danger: 'alert', info: 'info' };

// A boxed message: kind is "ok", "warn", "danger" or "info".
export function notice(kind, title, text = '') {
  return el('div', { class: `notice notice--${kind}`, role: kind === 'danger' ? 'alert' : 'status' },
    icon(ICONS[kind] || 'info'),
    el('div', { class: 'grow' }, title ? el('strong', { text: title }) : null, text));
}
