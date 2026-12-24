import { el, replace, uid } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { FileDrop } from '../ui/file-drop.js';
import { FrequencyChart } from '../ui/frequency-chart.js';
import { icon } from '../ui/icon.js';
import { JobWatcher } from '../ui/job-watcher.js';
import { notice } from '../ui/notice.js';
import { Progress } from '../ui/progress.js';
import { Page } from './page.js';

const METHODS = [['CAESAR_V1', 'Caesar'], ['VIGENERE_V1', 'Vigenère'], ['HYBRID_V1', 'Hybrid']];
const STATUS = {
  'exact plaintext recovered': ['ok', 'Broken: the exact original text was recovered', 'The best candidate matches the original file you supplied, character for character.'],
  'unverified candidate': ['warn', 'A likely answer, not a proven one', 'The candidates are ranked by how much they look like English. Without the original file to compare with, a readable result is not proof.'],
  'not recovered within budget': ['warn', 'Not recovered', 'None of the candidates matches the original file. Try a longer time budget, a larger key length, or other transposition keywords.'],
  'cancelled/timeout/no candidates': ['warn', 'No candidates', 'The attack was stopped or ran out of time before it produced anything.'],
};

// Breaks the teaching ciphers with frequency analysis.
export class AttackPage extends Page {
  get route() { return 'attack'; }

  get title() { return 'Attack laboratory'; }

  get lead() { return 'See why the teaching ciphers are not secure: this page recovers their keys from the ciphertext alone. Use it on ciphertext you made yourself or are allowed to analyse.'; }

  get wide() { return true; }

  build() {
    this.source = null;
    this.baseline = null;
    this.method = 'CAESAR_V1';
    this.locked = false;
    this.watcher = null;
    this.drop = new FileDrop({
      title: 'Drop the ciphertext, or click to choose',
      hint: 'A text file of ciphertext, or a package made with a teaching cipher',
      maxBytes: this.app.state.limits.package_bytes,
      onFile: (loaded) => this.describe(loaded),
      onClear: () => this.reset(),
    });
    this.about = el('div', { class: 'stack' });
    this.chart = new FrequencyChart({ title: 'Letter frequencies', subtitle: '' });
    this.chartBox = el('div', { hidden: true }, this.chart.element());

    const group = uid('method');
    this.methodInputs = {};
    const methods = el('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Cipher to attack' },
      METHODS.map(([value, label]) => {
        this.methodInputs[value] = el('input', {
          type: 'radio', name: group, value, checked: value === this.method, onchange: () => { this.method = value; this.changed(); },
        });
        return el('label', {}, this.methodInputs[value], label);
      }));
    const select = (label, options, chosen) => {
      const id = uid('option');
      const control = el('select', { id, class: 'select' },
        options.map(([value, text]) => el('option', { value, selected: value === chosen, text })));
      return { control, field: el('div', { class: 'field' }, el('label', { for: id, text: label }), control) };
    };
    this.budget = select('Time budget', [[3, '3 seconds'], [6, '6 seconds'], [10, '10 seconds'], [20, '20 seconds'], [40, '40 seconds']], 6);
    this.keyLength = select('Longest key to try', [[6, '6 letters'], [8, '8 letters'], [12, '12 letters'], [16, '16 letters']], 12);
    const guessId = uid('guesses');
    this.guesses = el('input', { id: guessId, class: 'input input--mono', type: 'text', value: 'CIPHER, SECRET', spellcheck: 'false' });
    this.guessField = el('div', { class: 'field' },
      el('label', { for: guessId, text: 'Transposition keywords to try' }), this.guesses,
      el('div', { class: 'hint hint--small', text: 'Separated by commas. A package never stores this keyword, so the attack can only try the guesses you give it.' }));
    this.original = new FileDrop({
      title: 'Original file (optional)', hint: 'Proves whether the attack really recovered it', compact: true,
      maxBytes: this.app.state.limits.file_bytes,
      onFile: (loaded) => {
        if (!loaded.isText) { this.original.showEmpty('The original must be a plain text file.'); this.baseline = null; return; }
        this.baseline = Files.text(loaded.bytes);
      },
      onClear: () => { this.baseline = null; },
    });
    this.button = el('button', { class: 'btn btn--primary btn--large', type: 'button', onclick: () => this.run() }, icon('target'), 'Start attack');
    this.progress = new Progress(() => this.watcher && this.watcher.cancel().catch(() => {}));
    this.outcome = el('div', { class: 'stack' });
    this.add(
      this.step(1, 'Choose the ciphertext', this.drop.element(), this.about, this.chartBox),
      this.step(2, 'Set up the attack',
        el('div', { class: 'stack stack--tight' }, el('div', { class: 'field-label', text: 'Cipher' }), methods),
        el('div', { class: 'fields' }, this.budget.field, this.keyLength.field),
        this.guessField, this.original.element(),
        el('div', { class: 'row' }, this.button), this.progress.element()),
      this.outcome);
    this.changed();
  }

  hidden() {
    if (this.watcher) this.watcher.abandon();
  }

  reset() {
    this.source = null;
    this.locked = false;
    this.chartBox.hidden = true;
    replace(this.about);
    replace(this.outcome);
    this.changed();
  }

  async describe(loaded) {
    this.reset();
    if (!loaded.isText) {
      replace(this.about, notice('danger', 'This is not text', 'The attack works on ciphertext saved as text, or on a teaching-cipher package.'));
      return;
    }
    const source = Files.text(loaded.bytes);
    try {
      const info = await this.app.api.call('analysis/describe', { source });
      this.source = source;
      if (info.is_package) {
        this.method = info.algorithm;
        this.methodInputs[info.algorithm].checked = true;
        this.locked = true;
      }
      replace(this.about,
        el('div', { class: 'stats' },
          this.stat('Letters', Format.number(info.letters)),
          this.stat('Index of coincidence', info.ioc.toFixed(4)),
          this.stat('English is about', '0.0660')),
        info.is_package ? el('p', { class: 'hint', text: 'This is a CipherShare package, so the cipher it was made with is already selected.' }) : null);
      this.chartBox.hidden = false;
      this.chart.setSubtitle('Share of each letter among all letters, next to ordinary English');
      this.chart.setSeries([{ label: 'Ciphertext', values: info.frequencies }, { label: 'Typical English', values: info.english }]);
    } catch (error) {
      replace(this.about, notice('danger', 'This file cannot be attacked', error.message));
    }
    this.changed();
  }

  changed() {
    for (const [value, input] of Object.entries(this.methodInputs)) input.disabled = this.locked && value !== this.method;
    this.keyLength.field.hidden = this.method === 'CAESAR_V1';
    this.guessField.hidden = this.method !== 'HYBRID_V1';
    this.button.disabled = !this.source || Boolean(this.watcher);
  }

  async run() {
    if (this.watcher || !this.source) return;
    replace(this.outcome);
    this.watcher = new JobWatcher(this.app.api);
    this.changed();
    this.progress.show('Attacking…');
    try {
      const payload = {
        source: this.source, method: this.method,
        budget: Number(this.budget.control.value), max_key_length: Number(this.keyLength.control.value),
        guesses: this.guesses.value.split(',').map((guess) => guess.trim()).filter(Boolean),
      };
      if (this.baseline !== null) payload.baseline = this.baseline;
      const result = await this.watcher.run('attack/start', payload);
      if (result) this.show(result);
    } catch (error) {
      replace(this.outcome, notice(error.message === 'Cancelled.' ? 'info' : 'danger', '', error.message));
    }
    this.watcher = null;
    this.progress.hide();
    this.changed();
  }

  show(result) {
    const [kind, title, text] = STATUS[result.status] || ['info', result.status, ''];
    const proven = result.candidates.some((candidate) => candidate.exact !== null);
    replace(this.outcome,
      el('section', { class: 'card' },
        notice(kind, title, text),
        el('div', { class: 'stats' },
          this.stat('Keys tried', Format.number(result.attempts)),
          this.stat('Time', `${result.seconds.toFixed(2)} s`),
          result.key_lengths.length ? this.stat('Most likely key length', String(result.key_lengths[0].length)) : null),
        result.candidates.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'table' },
          el('thead', {}, el('tr', {},
            el('th', { scope: 'col', class: 'num', text: '#' }), el('th', { scope: 'col', text: 'Key' }),
            el('th', { scope: 'col', class: 'num', text: 'Score' }),
            proven ? el('th', { scope: 'col', text: 'Matches original' }) : null,
            el('th', { scope: 'col', text: 'Start of the recovered text' }))),
          el('tbody', {}, result.candidates.map((candidate, index) => el('tr', {},
            el('td', { class: 'num', text: index + 1 }),
            el('th', { scope: 'row', class: 'mono', text: candidate.key }),
            el('td', { class: 'num', text: candidate.score === null ? '–' : candidate.score.toFixed(2) }),
            proven ? el('td', {}, candidate.exact ? el('span', { class: 'badge badge--ok' }, icon('check'), 'Exact') : 'No') : null,
            el('td', { class: 'wrap', text: candidate.preview.slice(0, 160) })))))) : null,
        el('p', { class: 'hint hint--small', text: 'A lower score means the text looks more like English. For the hybrid, Caesar and Vigenère together act as one Vigenère key, which is what is shown.' })));
    const second = result.frequencies.baseline
      ? { label: 'Original text', values: result.frequencies.baseline }
      : { label: 'Typical English', values: result.frequencies.english };
    this.chart.setSubtitle(`Share of each letter among all letters, next to ${result.frequencies.baseline ? 'the original text' : 'ordinary English'}`);
    this.chart.setSeries([{ label: 'Ciphertext', values: result.frequencies.ciphertext }, second]);
    this.outcome.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  stat(label, value) {
    return el('div', { class: 'stat' }, el('div', { class: 'stat-label', text: label }), el('div', { class: 'stat-value', text: value }));
  }
}
