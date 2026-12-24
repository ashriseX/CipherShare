import { svg } from '../dom.js';
import { Chart } from './chart.js';

// Horizontal bars, one per row, each split into the same few parts.
// rows: [{ label, parts: [number per series] }], series: ['name', ...] (at most three).
export class StackedBarChart extends Chart {
  constructor({ title, subtitle, series, format }) {
    super({ title, subtitle });
    this.series = series;
    this.format = format;
    this.rows = [];
    this.setLegend(series.map((label, index) => ({ series: index + 1, label })));
  }

  setRows(rows) {
    this.rows = rows;
    this.setTable(['', ...this.series, 'Total'],
      rows.map((row) => [row.label, ...row.parts.map(this.format), this.format(row.parts.reduce((a, b) => a + b, 0))]));
    this.draw();
  }

  render(width) {
    const band = 44; const thickness = 20; const top = 6; const axisBand = 26;
    const labelWidth = Math.min(190, Math.max(110, Math.round(width * 0.26)));
    const valueWidth = 78;
    const x0 = labelWidth; const plotWidth = Math.max(60, width - labelWidth - valueWidth);
    const totals = this.rows.map((row) => row.parts.reduce((a, b) => a + b, 0));
    const scale = Chart.niceScale(Math.max(...totals, 0));
    const x = (value) => x0 + (value / scale.max) * plotWidth;
    const height = top + this.rows.length * band + axisBand;
    const root = svg('svg', { width, height, viewBox: `0 0 ${width} ${height}`, role: 'group', 'aria-label': this.titleNode.textContent },
      this.defs());
    const plotBottom = top + this.rows.length * band;
    for (let tick = 0; tick <= scale.max + scale.step / 2; tick += scale.step) {
      root.append(svg('line', { class: tick === 0 ? 'axis' : 'grid', x1: x(tick), x2: x(tick), y1: top, y2: plotBottom }));
      root.append(svg('text', { class: 'tick', x: x(tick), y: plotBottom + 17, 'text-anchor': 'middle', text: this.format(tick) }));
    }
    this.rows.forEach((row, index) => {
      const y = top + index * band + (band - thickness) / 2;
      root.append(svg('text', { class: 'row-label', x: x0 - 12, y: y + thickness / 2 + 4.5, 'text-anchor': 'end', text: row.label }));
      let start = 0;
      const last = row.parts.reduce((found, value, part) => (value > 0 ? part : found), -1);
      row.parts.forEach((value, part) => {
        if (!(value > 0)) return;
        // 2px of surface between neighbouring parts; only the far end is rounded.
        const left = x(start) + (start > 0 ? 2 : 0);
        const right = x(start + value);
        start += value;
        if (right - left < 0.5) return;
        const radius = part === last ? Math.min(4, (right - left) / 2) : 0;
        const d = `M${left} ${y}H${right - radius}a${radius} ${radius} 0 0 1 ${radius} ${radius}`
          + `V${y + thickness - radius}a${radius} ${radius} 0 0 1 ${-radius} ${radius}H${left}Z`;
        root.append(this.mark(svg('path', { d }), part + 1));
      });
      root.append(svg('text', { class: 'value-label', x: x(totals[index]) + 8, y: y + thickness / 2 + 4.5, text: this.format(totals[index]) }));
      root.append(this.hitArea({ x: 0, y: top + index * band, width, height: band },
        `${row.label}: ${this.format(totals[index])} in total`,
        () => ({
          title: row.label,
          rows: [...row.parts.map((value, part) => ({ series: part + 1, label: this.series[part], value: this.format(value) })),
            { label: 'Total', value: this.format(totals[index]) }],
        })));
    });
    return root;
  }
}
