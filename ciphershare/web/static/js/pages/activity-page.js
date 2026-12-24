import { el, replace } from '../dom.js';
import { Format } from '../format.js';
import { icon } from '../ui/icon.js';
import { Page } from './page.js';

// What was done since the program started, with timings, for the lab report.
export class ActivityPage extends Page {
  get route() { return 'activity'; }

  get title() { return 'Activity'; }

  get lead() { return 'Everything done since CipherShare was started, with its timings. Keys, passphrases and file contents are never recorded, and the list is cleared when the program closes.'; }

  get wide() { return true; }

  build() {
    this.body = el('div', { class: 'stack' });
    this.exportButton = el('button', { class: 'btn', type: 'button', onclick: () => this.exportCsv() }, icon('download'), 'Export as CSV');
    this.add(el('section', { class: 'card' },
      el('div', { class: 'card-head' }, el('h2', { text: 'This session' }), el('span', { class: 'spacer' }), this.exportButton),
      this.body));
  }

  shown() { this.load(); }

  label(algorithm) {
    const engine = this.app.state.engines.find((item) => item.algorithm === algorithm);
    return engine ? engine.label : algorithm;
  }

  async load() {
    try {
      const { records } = await this.app.api.call('records');
      this.exportButton.disabled = records.length === 0;
      if (records.length === 0) {
        replace(this.body, el('div', { class: 'empty' }, icon('list', 'icon--large'),
          el('strong', { text: 'Nothing yet' }),
          el('div', { text: 'Encrypt, decrypt or run a lab and it will be listed here.' })));
        return;
      }
      const taken = (value) => (value === '' || value === 0 ? '–' : Format.ms(value));
      replace(this.body, el('div', { class: 'table-wrap' }, el('table', { class: 'table table--compact' },
        el('thead', {}, el('tr', {}, ['Time', 'Action', 'Engine', 'Size', 'Took', 'Outcome', 'Details']
          .map((heading, index) => el('th', { scope: 'col', class: index === 3 || index === 4 ? 'num' : '', text: heading })))),
        el('tbody', {}, records.slice().reverse().map((record) => el('tr', {},
          el('td', { class: 'num', text: Format.time(record.timestamp_utc) }),
          el('th', { scope: 'row', class: 'nowrap', text: record.action }),
          el('td', { class: 'nowrap', text: this.label(record.algorithm) }),
          el('td', { class: 'num', text: record.file_bytes ? Format.bytes(record.file_bytes) : '–' }),
          el('td', { class: 'num', text: taken(record.total_ms) }),
          el('td', { text: record.outcome }),
          el('td', { class: 'wrap', text: record.details })))))),
      el('p', { class: 'hint hint--small', text: 'The CSV export also has the separate cipher, authentication and key timings of every entry.' }));
    } catch (error) { this.app.toasts.error(error); }
  }

  async exportCsv() {
    try {
      const file = await this.app.api.call('records/csv');
      await this.app.saver.text(file.name, file.text, 'text/csv;charset=utf-8');
    } catch (error) { this.app.toasts.error(error); }
  }
}
