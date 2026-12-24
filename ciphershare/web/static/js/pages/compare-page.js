import { el, replace, uid } from '../dom.js';
import { Files } from '../files.js';
import { Format } from '../format.js';
import { FileDrop } from '../ui/file-drop.js';
import { FrequencyChart } from '../ui/frequency-chart.js';
import { icon } from '../ui/icon.js';
import { JobWatcher } from '../ui/job-watcher.js';
import { notice } from '../ui/notice.js';
import { Progress } from '../ui/progress.js';
import { StackedBarChart } from '../ui/stacked-bar-chart.js';
import { Page } from './page.js';

const SAMPLE = ('The quick brown fox jumps over the lazy dog while the people of the town go about their '
  + 'business in the cold morning air. Nobody notices the small boat that leaves the harbour before the sun '
  + 'is up, and nobody asks where it is going or when it will return. ').repeat(24);

// Runs every engine on the same text and compares how long each one takes.
export class ComparePage extends Page {
  get route() { return 'compare'; }

  get title() { return 'Compare the engines'; }

  get lead() { return 'Encrypt and decrypt the same text with every engine several times, and see where the time goes. Everything runs in memory with throwaway keys.'; }

  get wide() { return true; }

  build() {
    this.file = null;
    this.watcher = null;
    this.repeat = 10;
    this.drop = new FileDrop({
      title: 'Drop a text file, or click to choose', hint: 'Plain text, so that every engine can run on it',
      compact: true, maxBytes: this.app.state.limits.file_bytes,
      onFile: (loaded) => { this.file = loaded; this.changed(); },
      onClear: () => { this.file = null; this.changed(); },
    });
    const group = uid('repeat');
    const repeats = el('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Runs per engine' },
      [3, 5, 10, 20].map((count) => el('label', {}, el('input', {
        type: 'radio', name: group, value: count, checked: count === this.repeat, onchange: () => { this.repeat = count; },
      }), `${count} runs`)));
    this.button = el('button', { class: 'btn btn--primary', type: 'button', onclick: () => this.run() }, icon('play'), 'Run comparison');
    this.progress = new Progress(() => this.watcher && this.watcher.cancel().catch(() => {}));
    this.problem = el('div');
    this.results = el('div', { class: 'stack' });
    this.add(
      this.step('', 'What to measure',
        this.drop.element(),
        el('div', { class: 'row' },
          el('button', {
            class: 'btn btn--small', type: 'button',
            onclick: () => {
              const bytes = new TextEncoder().encode(SAMPLE);
              this.file = { name: 'sample-text.txt', size: bytes.length, bytes, isText: true };
              this.drop.set(this.file, 'built-in sample');
              this.changed();
            },
          }, 'Use sample text'),
          el('span', { class: 'grow' }), repeats, this.button),
        this.progress.element(), this.problem),
      this.results);
    this.changed();
  }

  hidden() {
    if (this.watcher) this.watcher.abandon();
  }

  changed() {
    this.button.disabled = !this.file;
    replace(this.problem, this.file && !this.file.isText
      ? notice('warn', '', 'This file is not plain text. The classical and shared-key engines only work on text, so choose a text file.') : []);
    if (this.file && !this.file.isText) this.button.disabled = true;
  }

  async run() {
    if (this.watcher) return;
    replace(this.problem);
    this.button.disabled = true;
    this.watcher = new JobWatcher(this.app.api);
    this.progress.show('Starting…');
    try {
      const result = await this.watcher.run('benchmark/start',
        { data: Files.toBase64(this.file.bytes), repeat: this.repeat },
        (status) => this.progress.show(`Run ${status.done} of ${status.total}`, status.done, status.total));
      if (result) this.show(result);
    } catch (error) {
      replace(this.problem, notice(error.message === 'Cancelled.' ? 'info' : 'danger', '', error.message));
    }
    this.watcher = null;
    this.progress.hide();
    this.changed();
  }

  show(result) {
    const time = new StackedBarChart({
      title: 'Time to protect and open the file once',
      subtitle: `Median of ${result.repeat} runs on ${Format.bytes(result.file_bytes)} of text · milliseconds, lower is faster`,
      series: ['Cipher (encrypt + decrypt)', 'Authentication', 'Key protection'],
      format: (value) => Format.ms(value),
    });
    const letters = result.engines.find((engine) => engine.frequencies);
    const frequency = new FrequencyChart({
      title: 'Letter frequencies before and after the classical hybrid',
      subtitle: 'Share of each letter among all letters. A cipher that only moves and shifts letters leaves patterns an attacker can use.',
    });
    replace(this.results,
      el('section', { class: 'card' },
        el('div', { class: 'stats' },
          this.stat('Text size', Format.bytes(result.file_bytes)),
          this.stat('Runs per engine', String(result.repeat)),
          this.stat('Entropy of the text', `${result.source_entropy.toFixed(2)} bits/byte`)),
        time.element(),
        el('p', { class: 'hint hint--small', text: 'AES-256-GCM authenticates while it encrypts, so the modern engines show no separate authentication time. Key protection is sealing the cipher settings (classical) or the ML-KEM and X25519 key exchange (post-quantum).' })),
      el('section', { class: 'card' },
        el('div', { class: 'card-head' }, el('h2', { text: 'All measurements' })),
        el('div', { class: 'table-wrap' }, el('table', { class: 'table table--compact' },
          el('thead', {}, el('tr', {}, ['Engine', 'Encrypt', 'Decrypt', 'Authen\u00adticate', 'Protect key', 'Recover key', 'Package', 'Entropy']
            .map((heading, index) => el('th', { scope: 'col', class: index ? 'num' : '', text: heading })))),
          el('tbody', {}, result.engines.map((engine) => el('tr', {},
            el('th', { scope: 'row' }, el('span', { class: 'nowrap', text: engine.label }),
              engine.secure ? null : [' ', el('span', { class: 'badge badge--warn', text: 'Teaching' })]),
            [engine.encrypt_median_ms, engine.decrypt_median_ms, engine.authentication_median_ms,
              engine.key_wrap_median_ms, engine.key_unlock_median_ms].map((value) => el('td', { class: 'num', text: value ? value.toFixed(3) : '–' })),
            el('td', { class: 'num', text: Format.bytes(Math.round(engine.package_bytes)) }),
            el('td', { class: 'num', text: engine.ciphertext_entropy.toFixed(2) })))))),
        el('p', { class: 'hint hint--small', text: 'Times are medians in milliseconds; a dash means the engine has no such step. Entropy is in bits per byte of ciphertext (8 is the most) and describes how evenly the byte values are spread; a high figure alone does not make a cipher secure.' })),
      letters ? el('section', { class: 'card' }, frequency.element()) : null);
    time.setRows(result.engines.map((engine) => ({
      label: engine.label,
      parts: [engine.encrypt_median_ms + engine.decrypt_median_ms, engine.authentication_median_ms,
        engine.key_wrap_median_ms + engine.key_unlock_median_ms],
    })));
    if (letters) {
      frequency.setSeries([
        { label: 'Your text', values: result.input_frequencies },
        { label: `${letters.label} ciphertext`, values: letters.frequencies },
      ]);
    }
  }

  stat(label, value) {
    return el('div', { class: 'stat' }, el('div', { class: 'stat-label', text: label }), el('div', { class: 'stat-value', text: value }));
  }
}
