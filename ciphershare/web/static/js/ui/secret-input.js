import { el, uid } from '../dom.js';
import { icon } from './icon.js';

// A labelled field for a key or passphrase, with show/hide and optional
// Generate and Copy buttons.
export class SecretInput {
  constructor({ label, hint = '', placeholder = '', mono = true, hidden = false, autocomplete = 'off',
    onGenerate = null, copy = false, onInput = null, toasts = null }) {
    this.toasts = toasts;
    const id = uid('secret');
    this.input = el('input', {
      id, class: `input${mono ? ' input--mono' : ''}`, type: hidden ? 'password' : 'text', placeholder,
      autocomplete, spellcheck: 'false', autocapitalize: 'off',
      oninput: () => { if (onInput) onInput(this.value); },
    });
    const buttons = [];
    if (hidden) {
      const toggle = el('button', {
        class: 'btn btn--icon', type: 'button', title: 'Show', 'aria-label': 'Show or hide',
        onclick: () => {
          const show = this.input.type === 'password';
          this.input.type = show ? 'text' : 'password';
          toggle.replaceChildren(icon(show ? 'eyeOff' : 'eye'));
        },
      }, icon('eye'));
      buttons.push(toggle);
    }
    if (onGenerate) {
      buttons.push(el('button', { class: 'btn', type: 'button', onclick: () => onGenerate(this) }, icon('refresh'), 'Generate'));
    }
    if (copy) {
      buttons.push(el('button', {
        class: 'btn btn--icon', type: 'button', title: 'Copy', 'aria-label': `Copy ${label}`, onclick: () => this.copy(),
      }, icon('copy')));
    }
    this.root = el('div', { class: 'field' },
      el('label', { for: id, text: label }),
      el('div', { class: 'input-group' }, this.input, buttons),
      hint ? el('div', { class: 'hint hint--small', text: hint }) : null);
  }

  element() { return this.root; }

  get value() { return this.input.value.trim(); }

  set value(text) {
    this.input.value = text;
    this.input.dispatchEvent(new Event('input'));
  }

  focus() { this.input.focus(); }

  async copy() {
    if (!this.value) return;
    try {
      await navigator.clipboard.writeText(this.value);
      if (this.toasts) this.toasts.ok('Copied. Send it to the receiver separately from the file.');
    } catch (error) {
      this.input.type = 'text';
      this.input.select();
      if (this.toasts) this.toasts.show('Select the text and copy it with Ctrl+C.');
    }
  }
}
