// Hand-rolled SVG charts (no dependencies, CSP-friendly).
import { s, h } from './dom.js';
import { tipOn } from './ui.js';

let uid = 0;
const hatch = (id) => s('pattern', { id, width: 7, height: 7, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' },
  s('line', { x1: 0, y1: 0, x2: 0, y2: 7, stroke: 'var(--hatch)', 'stroke-width': 2.4 }));
const shortDay = (d) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
const weekday = (d) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { weekday: 'short', timeZone: 'UTC' })[0];

/** Capsule bars like the reference "Project Analytics" card. Empty days are hatched. */
export function pillBars(days, values, { height = 170, unit = '' } = {}) {
  const id = `hatch${++uid}`;
  const W = 420;
  const n = values.length;
  const gap = 12;
  const w = (W - gap * (n - 1)) / n;
  const max = Math.max(...values, 1);
  const top = Math.max(...values);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${height + 24}`, role: 'img', 'aria-label': 'Daily activity' }, s('defs', hatch(id)));
  values.forEach((v, i) => {
    const bh = v === 0 ? height * 0.42 : Math.max(height * 0.3, (v / max) * height);
    const x = i * (w + gap);
    const fill = v === 0 ? `url(#${id})` : v === top ? 'var(--g900)' : i % 2 ? 'var(--g500)' : 'var(--g700)';
    const bar = s('rect', { class: 'bar-hover', x, y: height - bh, width: w, height: bh, rx: w / 2, fill, stroke: v === 0 ? 'var(--hatch)' : 'none', 'stroke-width': 1 });
    tipOn(bar, `${shortDay(days[i])}\n${v.toLocaleString()} ${unit}`);
    svg.append(bar, s('text', { x: x + w / 2, y: height + 18, 'text-anchor': 'middle' }, weekday(days[i])));
  });
  return svg;
}

/** Stacked columns on a soft track, like the reference balance chart. */
export function stackedBars(days, series, { height = 220, format = (v) => v } = {}) {
  const W = 720;
  const padL = 46;
  const n = days.length;
  const slot = (W - padL) / n;
  const w = Math.max(3, Math.min(34, slot * 0.62));
  const totals = days.map((_, i) => series.reduce((a, se) => a + se.values[i], 0));
  const rawMax = Math.max(...totals, 1);
  const mag = 10 ** Math.floor(Math.log10(rawMax));
  const max = Math.ceil(rawMax / mag) * mag;
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${height + 26}`, role: 'img', 'aria-label': 'Totals per day' });
  for (let t = 0; t <= 4; t++) {
    const y = height - (t / 4) * height;
    svg.append(s('line', { x1: padL, x2: W, y1: y, y2: y, stroke: 'var(--line)', 'stroke-dasharray': t ? '3 5' : '' }),
      s('text', { x: padL - 8, y: y + 4, 'text-anchor': 'end' }, format((max * t) / 4, true)));
  }
  const every = Math.ceil(n / 8);
  days.forEach((d, i) => {
    const x = padL + i * slot + (slot - w) / 2;
    const g = s('g', { class: 'bar-hover' });
    g.append(s('rect', { x, y: 0, width: w, height, rx: Math.min(8, w / 2), fill: 'var(--card-2)' }));
    let y = height;
    series.forEach((se) => {
      const v = se.values[i];
      if (!v) return;
      const bh = Math.max(2, (v / max) * height);
      y -= bh;
      g.append(s('rect', { x, y, width: w, height: bh, rx: Math.min(5, w / 2), fill: se.color }));
    });
    tipOn(g, `${shortDay(d)}\n${series.map((se) => `${se.name}: ${format(se.values[i])}`).join('\n')}`);
    svg.append(g);
    if (i % every === 0) svg.append(s('text', { x: x + w / 2, y: height + 18, 'text-anchor': 'middle' }, n <= 7 ? weekday(d) : shortDay(d)));
  });
  return svg;
}

/** Half-donut gauge. segments: [{ value, color, hatch }] */
export function gauge(segments, { label, sub } = {}) {
  const id = `hatch${++uid}`;
  const r = 100;
  const cx = 130;
  const cy = 128;
  const len = Math.PI * r;
  const total = segments.reduce((a, b) => a + b.value, 0);
  const d = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`;
  const svg = s('svg', { class: 'chart', viewBox: '0 0 260 150', role: 'img', 'aria-label': label || 'Gauge' }, s('defs', hatch(id)),
    s('path', { d, fill: 'none', stroke: `url(#${id})`, 'stroke-width': 38, 'stroke-linecap': 'round' }));
  let offset = 0;
  if (total > 0) {
    segments.forEach((seg, i) => {
      const part = (seg.value / total) * len;
      if (part <= 0) return;
      const first = offset === 0;
      const last = Math.abs(offset + part - len) < 0.5;
      svg.append(s('path', {
        d, fill: 'none', stroke: seg.hatch ? `url(#${id})` : seg.color, 'stroke-width': 38,
        'stroke-dasharray': `${Math.max(part - (last ? 0 : 3), 0.1)} ${len * 2}`, 'stroke-dashoffset': -offset,
        'stroke-linecap': first && last ? 'round' : 'butt',
      }));
      void i;
      offset += part;
    });
  }
  svg.append(s('text', { x: cx, y: cy - 22, 'text-anchor': 'middle', style: { fontSize: '40px', fontWeight: 600, fill: 'var(--text)' } }, label || ''),
    s('text', { x: cx, y: cy - 2, 'text-anchor': 'middle', style: { fill: 'var(--g600)', fontSize: '11.5px' } }, sub || ''));
  return svg;
}

/** Smooth area/line chart. */
export function areaLine(days, values, { height = 150, color = 'var(--g600)', unit = '' } = {}) {
  const id = `grad${++uid}`;
  const W = 520;
  const n = values.length;
  const max = Math.max(...values, 1);
  const px = (i) => (n === 1 ? W / 2 : (i / (n - 1)) * W);
  const py = (v) => height - 6 - (v / max) * (height - 16);
  const pts = values.map((v, i) => [px(i), py(v)]);
  let line = `M ${pts[0][0]} ${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    const mx = (x0 + x1) / 2;
    line += ` C ${mx} ${y0}, ${mx} ${y1}, ${x1} ${y1}`;
  }
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${height + 22}`, role: 'img', 'aria-label': 'Trend' },
    s('defs', s('linearGradient', { id, x1: 0, y1: 0, x2: 0, y2: 1 }, s('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': 0.35 }), s('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': 0 }))),
    s('path', { d: `${line} L ${W} ${height} L 0 ${height} Z`, fill: `url(#${id})` }),
    s('path', { d: line, fill: 'none', stroke: color, 'stroke-width': 2.6, 'stroke-linecap': 'round' }));
  const every = Math.ceil(n / 6);
  const slot = W / n;
  values.forEach((v, i) => {
    const hit = s('rect', { x: px(i) - slot / 2, y: 0, width: slot, height, fill: 'transparent' });
    tipOn(hit, `${shortDay(days[i])}\n${v.toLocaleString()} ${unit}`);
    svg.append(hit);
    if (i % every === 0) svg.append(s('text', { x: Math.min(Math.max(px(i), 18), W - 18), y: height + 16, 'text-anchor': 'middle' }, shortDay(days[i])));
  });
  return svg;
}

/** Compact bars for small trend tiles. */
export function miniBars(days, values, { height = 70, color = 'var(--g500)', unit = '' } = {}) {
  const W = 300;
  const n = values.length;
  const slot = W / n;
  const max = Math.max(...values, 1);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${height}`, role: 'img', 'aria-label': 'Trend', preserveAspectRatio: 'none' });
  values.forEach((v, i) => {
    const bh = v === 0 ? 3 : Math.max(5, (v / max) * height);
    const bar = s('rect', { class: 'bar-hover', x: i * slot + slot * 0.18, y: height - bh, width: slot * 0.64, height: bh, rx: Math.min(4, slot * 0.3), fill: v === 0 ? 'var(--line)' : color });
    tipOn(bar, `${shortDay(days[i])}\n${v.toLocaleString()} ${unit}`);
    svg.append(bar);
  });
  return svg;
}

export const legend = (items) => h('div.legend', items.map((i) => h('span', h('i', { style: { background: i.color } }), i.label)));
