// Tiny DOM helpers. Text is always inserted as text nodes (never innerHTML),
// so user-controlled data cannot inject markup.
const SVG_NS = 'http://www.w3.org/2000/svg';

function apply(el, attrs, svg) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : v);
    else if (k === 'style') for (const [p, val] of Object.entries(v)) p.startsWith('--') ? el.style.setProperty(p, val) : (el.style[p] = val);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (!svg && k in el && !['list', 'type', 'href', 'for'].includes(k)) el[k] = v;
    else el.setAttribute(k === 'for' ? 'for' : k, v === true ? '' : v);
  }
}
function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false || c === '') continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}
const isAttrs = (a) => a && typeof a === 'object' && !(a instanceof Node) && !Array.isArray(a);

export function h(tag, attrs, ...children) {
  const [name, ...classes] = tag.split('.');
  const el = document.createElement(name || 'div');
  if (classes.length) el.className = classes.join(' ');
  if (isAttrs(attrs)) {
    if ('class' in attrs) {
      // Merge classes from the tag ("div.card") with the class attribute; never let an empty value wipe them.
      const extra = Array.isArray(attrs.class) ? attrs.class.filter(Boolean).join(' ') : attrs.class || '';
      attrs = { ...attrs, class: [...classes, extra].filter(Boolean).join(' ') || null };
    }
    apply(el, attrs, false);
  } else children.unshift(attrs);
  return append(el, children);
}
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  if (isAttrs(attrs)) apply(el, attrs, true);
  else children.unshift(attrs);
  return append(el, children);
}
export const clear = (el) => (el.replaceChildren(), el);
export const mount = (el, ...children) => append(clear(el), children);
/** Append children, skipping null/false and flattening arrays (unlike Element.append). */
export const add = (el, ...children) => append(el, children);

// ───────── Icons (stroke, 24×24) ─────────
const P = {
  grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2.5h8a2 2 0 0 1 2 2V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  key: 'M15 7.5a4.5 4.5 0 1 1-4.2 6.1L4 20.5V17h2.5v-2.5H9l1.9-1.9A4.5 4.5 0 0 1 15 7.5zM16.5 9.5h.01',
  users: 'M16 20v-1.5a3.5 3.5 0 0 0-3.5-3.5h-5A3.5 3.5 0 0 0 4 18.5V20M10 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM20 20v-1.5a3.5 3.5 0 0 0-2.5-3.3M15.5 4.2a3.5 3.5 0 0 1 0 6.6',
  store: 'M4 9.5 5.5 4h13L20 9.5M4 9.5a2.7 2.7 0 0 0 5.3 0 2.7 2.7 0 0 0 5.4 0 2.7 2.7 0 0 0 5.3 0M5.5 12.5V20h13v-7.5M10 20v-4.5h4V20',
  inbox: 'M3 13h5l1.5 3h5L16 13h5M5.5 5h13L21 13v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5z',
  bell: 'M6 9a6 6 0 1 1 12 0c0 6 2.5 7.5 2.5 7.5h-17S6 15 6 9zM10 20a2.2 2.2 0 0 0 4 0',
  shield: 'M12 3l8 3v6c0 4.8-3.3 8.2-8 9.5C7.3 20.2 4 16.800 4 12V6zM9 12l2.2 2.2L15.5 10',
  settings: 'M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4zM19.4 13.5a7.7 7.7 0 0 0 0-3l2-1.5-2-3.4-2.3 1a7.600 7.600 0 0 0-2.600-1.500L14 2.500h-4l-.5 2.600a7.600 7.600 0 0 0-2.600 1.500l-2.300-1-2 3.400 2 1.500a7.700 7.700 0 0 0 0 3l-2 1.500 2 3.400 2.300-1a7.600 7.600 0 0 0 2.600 1.500l.5 2.600h4l.5-2.600a7.600 7.600 0 0 0 2.600-1.500l2.300 1 2-3.400z',
  book: 'M5 4.500A1.500 1.500 0 0 1 6.500 3H19v15H6.500A1.500 1.500 0 0 0 5 19.500zM5 19.500A1.500 1.500 0 0 0 6.500 21H19v-3M9 7.500h6M9 11h4',
  logout: 'M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4M15 8l4 4-4 4M19 12H9',
  search: 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM20 20l-4-4',
  plus: 'M12 5v14M5 12h14',
  arrowUpRight: 'M7 17 17 7M9 7h8v8',
  check: 'M5 12.500 10 17.500 19.500 7.500',
  x: 'M6 6l12 12M18 6 6 18',
  more: 'M12 6.500h.01M12 12h.01M12 17.500h.01',
  copy: 'M9 9h10v10H9zM5 15V5h10',
  download: 'M12 4v11M7.500 11 12 15.500 16.500 11M5 20h14',
  refresh: 'M20 11a8 8 0 0 0-14.500-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14.500 4L20 15M20 20v-5h-5',
  sun: 'M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2.500v2M12 19.500v2M4.600 4.600 6 6M18 18l1.400 1.400M2.500 12h2M19.500 12h2M4.600 19.400 6 18M18 6l1.400-1.400',
  moon: 'M20 14.500A8 8 0 0 1 9.500 4a8 8 0 1 0 10.500 10.500z',
  menu: 'M4 7h16M4 12h16M4 17h16',
  sidebar: 'M4 5h16v14H4zM9.500 5v14',
  chevronDown: 'M6 9.500 12 15.500 18 9.500',
  chevronRight: 'M9.500 6 15.500 12 9.500 18',
  chevronLeft: 'M14.500 6 8.500 12 14.500 18',
  trash: 'M5 7h14M10 7V4.500h4V7M7 7l1 13h8l1-13M10 11v5.500M14 11v5.500',
  pause: 'M9 5v14M15 5v14',
  play: 'M7 4.500v15l12-7.500z',
  ban: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM5.700 5.700l12.600 12.600',
  clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5.500l3.500 2',
  cpu: 'M7 7h10v10H7zM10 10h4v4h-4zM9.500 3v4M14.500 3v4M9.500 17v4M14.500 17v4M3 9.500h4M3 14.500h4M17 9.500h4M17 14.500h4',
  wallet: 'M4 7.500A2.500 2.500 0 0 1 6.500 5H18v3.500M4 7.500V17a2.500 2.500 0 0 0 2.500 2.500H20v-11H6.500A2.500 2.500 0 0 1 4 7.500zM16.500 14h.01',
  link: 'M10 14a4.500 4.500 0 0 0 6.400 0l3-3a4.500 4.500 0 0 0-6.400-6.400L11.500 6M14 10a4.500 4.500 0 0 0-6.400 0l-3 3a4.500 4.500 0 0 0 6.400 6.400L12.500 18',
  alert: 'M12 4 2.500 20h19zM12 10v4.500M12 17.500h.01',
  lock: 'M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3',
  eye: 'M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12zM12 14.500a2.500 2.500 0 1 0 0-5 2.500 2.500 0 0 0 0 5z',
  zap: 'M13 3 5 13.500h6L10 21l8-10.500h-6z',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM5 20.500v-1A4.500 4.500 0 0 1 9.500 15h5a4.500 4.500 0 0 1 4.500 4.500v1',
  mail: 'M4 6h16v12H4zM4 7.500l8 6 8-6',
  activity: 'M3 12h4l3-7.500 4 15 3-7.500h4',
  coins: 'M9 13.500a5.500 5.500 0 1 0 0-11 5.500 5.500 0 0 0 0 11zM14.500 10.700a5.500 5.500 0 1 1-3.800 10.200M7.500 6.500 9 5.500v5',
  send: 'M20.500 3.500 10 14M20.500 3.500 14 20.500l-4-6.500-6.500-4z',
  code: 'M8.500 7 3.500 12l5 5M15.500 7l5 5-5 5',
  hash: 'M5 9h14M5 15h14M10 4 8 20M16 4l-2 16',
  info: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5.500M12 7.500h.01',
};
export function icon(name, size = 18, stroke = 1.9) {
  return s('svg', { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': stroke, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' },
    s('path', { d: P[name] || P.info }));
}

// ───────── Formatting ─────────
export const money = (cents) => `${cents < 0 ? '-' : ''}$${(Math.abs(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
export const num = (n) => Number(n || 0).toLocaleString('en-US');
export const fmtDate = (t) => (t ? new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '—');
export const fmtDateTime = (t) => (t ? new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—');
export function ago(t) {
  if (!t) return 'never';
  const d = Date.now() - t;
  const f = d < 0;
  const a = Math.abs(d);
  const u = a < 60e3 ? 'just now' : a < 3600e3 ? `${Math.floor(a / 60e3)}m` : a < 86400e3 ? `${Math.floor(a / 3600e3)}h` : a < 30 * 86400e3 ? `${Math.floor(a / 86400e3)}d` : fmtDate(t);
  if (u === 'just now' || a >= 30 * 86400e3) return u;
  return f ? `in ${u}` : `${u} ago`;
}
export const title = (str) => String(str || '').replace(/[_.]/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
export const initials = (name) => String(name || '?').replace(/[^a-zA-Z0-9]/g, ' ').trim().split(/\s+/).map((p) => p[0]).slice(0, 2).join('') || '?';
