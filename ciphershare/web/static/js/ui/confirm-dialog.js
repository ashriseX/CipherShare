import { el } from '../dom.js';

// A question in the middle of the screen. Resolves to what was typed (or true)
// when confirmed, and to null when cancelled.
export class ConfirmDialog {
  static ask({ title, text, confirm = 'OK', danger = false, input = null }) {
    return new Promise((resolve) => {
      let field = null;
      if (input) {
        field = el('input', {
          class: 'input', type: input.type || 'text', placeholder: input.placeholder || '',
          autocomplete: input.autocomplete || 'off', spellcheck: 'false',
        });
      }
      const form = el('form', { class: 'dialog-body', method: 'dialog' },
        el('h2', { text: title }),
        el('p', { class: 'dialog-text', text }),
        field ? el('div', { class: 'field' }, el('label', { text: input.label }, field)) : null,
        el('div', { class: 'row row--end' },
          el('button', { class: 'btn', type: 'submit', value: 'cancel', formNoValidate: true }, 'Cancel'),
          el('button', { class: `btn ${danger ? 'btn--danger' : 'btn--primary'}`, type: 'submit', value: 'ok' }, confirm)));
      const dialog = el('dialog', { class: 'dialog' }, form);
      dialog.addEventListener('close', () => {
        const confirmed = dialog.returnValue === 'ok';
        dialog.remove();
        resolve(confirmed ? (field ? field.value : true) : null);
      });
      document.body.append(dialog);
      dialog.showModal();
      if (field) field.focus();
    });
  }
}
