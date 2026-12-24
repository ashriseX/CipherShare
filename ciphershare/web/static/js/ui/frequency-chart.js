import { svg } from '../dom.js';
import { Chart } from './chart.js';

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');

// How often each letter A–Z occurs, for one or two texts side by side.
// series: [{ label, values: [26 percentages] }]
export class FrequencyChart extends Chart {
  constructor({ title, subtitle }) {
    super({ title, subtitle });
    this.series = [];
  }

  setSeries(series) {
    this.series = series;
    this.setLegend(series.map((item, index) => ({ series: index + 1, label: item.label })));
    this.setTable(['Letter', ...series.map((item) => item.label)],
      LETTERS.map((letter, index) => [letter, ...series.map((item) => `${item.values[index].toFixed(2)}%`)]));
    this.draw();
  }

  render(width) {
    const top = 10; const plotHeight = 190; const axisBand = 24; const left = 40; const right = 6;
    const height = top + plotHeight + axisBand;
    const plotWidth = width - left - right;
    const band = plotWidth / 26;
    const count = Math.max(1, this.series.length);
    const bar = Math.max(2, Math.min(24, (band - 4 - (count - 1) * 2) / count));
    const peak = Math.max(1, ...this.series.flatMap((item) => item.values));
    const scale = Chart.niceScale(peak, 3);
    const y = (value) => top + plotHeight - (value / scale.max) * plotHeight;
    const root = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, role: 'group', 'aria-label': this.titleNode.textContent },
      this.defs());
    for (let tick = 0; tick <= scale.max + scale.step / 2; tick += scale.step) {
      root.append(svg('line', { class: tick === 0 ? 'axis' : 'grid', x1: left, x2: width - right, y1: y(tick), y2: y(tick) }));
      root.append(svg('text', { class: 'tick', x: left - 8, y: y(tick) + 4, 'text-anchor': 'end', text: `${tick}%` }));
    }
    LETTERS.forEach((letter, index) => {
      const bandLeft = left + index * band;
      const groupWidth = count * bar + (count - 1) * 2;
      this.series.forEach((item, part) => {
        const value = item.values[index];
        if (!(value > 0)) return;
        const x = bandLeft + (band - groupWidth) / 2 + part * (bar + 2);
        const barTop = y(value);
        const barHeight = top + plotHeight - barTop;
        const radius = Math.min(4, bar / 2, barHeight);
        // Rounded at the top (the data end), square where it stands on the axis.
        const d = `M${x} ${top + plotHeight}V${barTop + radius}a${radius} ${radius} 0 0 1 ${radius} ${-radius}`
          + `H${x + bar - radius}a${radius} ${radius} 0 0 1 ${radius} ${radius}V${top + plotHeight}Z`;
        root.append(this.mark(svg('path', { d }), part + 1));
      });
      root.append(svg('text', { class: 'tick', x: bandLeft + band / 2, y: top + plotHeight + 16, 'text-anchor': 'middle', text: letter }));
      root.append(this.hitArea({ x: bandLeft, y: top, width: band, height: plotHeight + axisBand },
        `${letter}: ${this.series.map((item) => `${item.label} ${item.values[index].toFixed(2)}%`).join(', ')}`,
        () => ({
          title: `Letter ${letter}`,
          rows: this.series.map((item, part) => ({ series: part + 1, label: item.label, value: `${item.values[index].toFixed(2)}%` })),
        })));
    });
    return root;
  }
}
