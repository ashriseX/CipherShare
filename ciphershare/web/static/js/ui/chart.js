import { el, replace, svg, uid } from '../dom.js';
import { icon } from './icon.js';

// What every chart has: title, legend, a plot that follows the width of its
// card, one tooltip, and the same numbers as a table for anyone who prefers that.
export class Chart {
  constructor({ title, subtitle = '' }) {
    this.titleNode = el('div', { class: 'chart-title', text: title });
    this.subtitleNode = el('div', { class: 'chart-sub', text: subtitle });
    this.legendNode = el('div', { class: 'legend' });
    this.tooltip = el('div', { class: 'tooltip', hidden: true });
    this.svgHost = el('div');
    this.plot = el('div', { class: 'chart-plot' }, this.svgHost, this.tooltip);
    this.tableHost = el('div', { class: 'table-wrap', hidden: true });
    this.tableButton = el('button', {
      class: 'btn btn--small btn--ghost', type: 'button', 'aria-expanded': 'false',
      onclick: () => {
        this.tableHost.hidden = !this.tableHost.hidden;
        this.tableButton.setAttribute('aria-expanded', String(!this.tableHost.hidden));
      },
    }, icon('table'), 'Show as table');
    this.root = el('figure', { class: 'chart' },
      el('div', { class: 'row row--top' },
        el('figcaption', { class: 'grow' }, this.titleNode, this.subtitleNode), this.tableButton),
      this.legendNode, this.plot, this.tableHost);
    this.root.style.margin = '0';
    this.width = 0;
    this.observer = new ResizeObserver(() => {
      const width = Math.floor(this.plot.clientWidth);
      if (width > 0 && Math.abs(width - this.width) > 2) this.draw();
    });
    this.observer.observe(this.plot);
    this.highContrast = window.matchMedia('(forced-colors: active)').matches;
  }

  element() { return this.root; }

  setSubtitle(text) { this.subtitleNode.textContent = text; }

  // items: [{ series: 1, label: 'Ciphertext' }]. One series needs no legend.
  setLegend(items) {
    replace(this.legendNode, items.length < 2 ? [] : items.map((item) => el('span', { class: 'legend-item' },
      el('span', { class: `swatch series-${item.series}` }), item.label)));
  }

  setTable(columns, rows) {
    const head = el('tr', {}, columns.map((column, index) => (
      el('th', { class: index ? 'num' : '', scope: 'col', text: column }))));
    const body = rows.map((row) => el('tr', {}, row.map((cell, index) => (
      index ? el('td', { class: 'num', text: cell }) : el('th', { scope: 'row', text: cell })))));
    replace(this.tableHost, el('table', { class: 'table' }, el('thead', {}, head), el('tbody', {}, body)));
  }

  // Subclasses build the picture for the current width.
  draw() {
    this.width = Math.max(320, Math.floor(this.plot.clientWidth) || 720);
    this.hideTooltip();
    replace(this.svgHost, this.render(this.width));
  }

  render() { return svg('svg'); }

  // In Windows high-contrast mode hue cannot be relied on, so the second and
  // third series are hatched (45° and 135°).
  defs() {
    this.patternId = uid('hatch');
    const hatch = (suffix, angle) => svg('pattern', {
      id: `${this.patternId}-${suffix}`, width: 6, height: 6, patternUnits: 'userSpaceOnUse',
      patternTransform: `rotate(${angle})`,
    }, svg('rect', { width: 6, height: 6, fill: 'Canvas' }),
    svg('line', { x1: 0, y1: 0, x2: 0, y2: 6, stroke: 'CanvasText', 'stroke-width': 2.5 }));
    return svg('defs', {}, hatch(2, 45), hatch(3, 135));
  }

  mark(node, series) {
    node.setAttribute('class', `series-${series}`);
    if (this.highContrast && series > 1) node.style.setProperty('fill', `url(#${this.patternId}-${series})`);
    return node;
  }

  // rows: [{ series, label, value }], values lead.
  showTooltip(title, rows, x, y) {
    replace(this.tooltip,
      el('div', { class: 'tooltip-title', text: title }),
      rows.map((row) => el('div', { class: 'tooltip-row' },
        row.series ? el('span', { class: `tooltip-key series-${row.series}` }) : null,
        el('span', { text: row.label }), el('strong', { text: row.value }))));
    this.tooltip.hidden = false;
    const width = this.tooltip.offsetWidth;
    const height = this.tooltip.offsetHeight;
    const left = Math.min(Math.max(0, x + 14), Math.max(0, this.plot.clientWidth - width));
    const top = y - height - 10 < 0 ? y + 16 : y - height - 10;
    this.tooltip.style.left = `${left}px`;
    this.tooltip.style.top = `${top}px`;
  }

  hideTooltip() { this.tooltip.hidden = true; }

  // A transparent area that answers the pointer and the keyboard alike.
  hitArea(attributes, label, describe) {
    const area = svg('rect', { class: 'hit', tabindex: 0, role: 'img', 'aria-label': label, ...attributes });
    const show = (x, y) => { const tip = describe(); this.showTooltip(tip.title, tip.rows, x, y); };
    area.addEventListener('pointermove', (event) => {
      const box = this.plot.getBoundingClientRect();
      show(event.clientX - box.left, event.clientY - box.top);
    });
    area.addEventListener('pointerleave', () => this.hideTooltip());
    area.addEventListener('focus', () => {
      const box = this.plot.getBoundingClientRect();
      const own = area.getBoundingClientRect();
      show(own.left - box.left + own.width / 2, own.top - box.top + 8);
    });
    area.addEventListener('blur', () => this.hideTooltip());
    return area;
  }

  // A round maximum and step for an axis that starts at zero.
  static niceScale(maximum, steps = 4) {
    if (!(maximum > 0)) return { max: 1, step: 1 };
    const rough = maximum / steps;
    const power = 10 ** Math.floor(Math.log10(rough));
    const step = [1, 2, 2.5, 5, 10].map((factor) => factor * power).find((candidate) => candidate >= rough);
    return { max: Math.ceil(maximum / step - 1e-9) * step, step };
  }
}
