// Shared UI building blocks.
import { h, icon, clear, mount, title, fmtDateTime } from './dom.js';

// ───────── Toasts ─────────
export function toast(message, type = 'success', ms = 4200) {
  const el = h('div.toast', { class: type, role: 'status' }, icon(type === 'error' ? 'alert' : 'check', 18), h('div', message));
  document.getElementById('toasts').append(el);
  setTimeout(() => el.remove(), ms);
}
export const toastError = (err) => { if (err?.code !== 'CANCELLED') toast(err?.message || 'Something went wrong', 'error', 6000); };

/** Run an async action with error toast; returns true on success. */
export async function attempt(fn, okMessage) {
  try {
    await fn();
    if (okMessage) toast(okMessage);
    return true;
  } catch (err) {
    toastError(err);
    return false;
  }
}

// ───────── Modal ─────────
export function modal({ title: heading, body, footer, wide = false, onClose }) {
  const close = () => {
    overlay.remove();
    document.removeEventListener('keydown', onKey);
    onClose?.();
  };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const box = h('div.modal', { class: wide ? 'wide' : '', role: 'dialog', 'aria-modal': 'true' },
    h('div.modal-head', h('h3', heading), h('button.icon-btn.right', { onclick: close, 'aria-label': 'Close', style: { width: '34px', height: '34px', background: 'var(--card-2)' } }, icon('x', 16))),
    h('div.modal-body', body),
    footer ? h('div.modal-foot', footer) : null);
  const overlay = h('div.overlay', { onmousedown: (e) => { if (e.target === overlay) close(); } }, box);
  document.body.append(overlay);
  document.addEventListener('keydown', onKey);
  setTimeout(() => box.querySelector('input:not([type=checkbox]), select, textarea')?.focus(), 30);
  return { close, el: box };
}

/** Confirmation dialog for sensitive/destructive actions. Optionally requires typing a phrase. */
export function confirmDialog({ title: heading, message, confirmLabel = 'Confirm', danger = false, typeToConfirm, reason = false }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; m.close(); resolve(v); } };
    const typed = typeToConfirm ? h('input.input', { placeholder: typeToConfirm, autocomplete: 'off' }) : null;
    const why = reason ? h('input.input', { placeholder: typeof reason === 'string' ? reason : 'Reason (optional)', maxLength: 200 }) : null;
    const ok = h('button.btn', { class: danger ? 'danger' : 'primary', disabled: Boolean(typeToConfirm), onclick: () => finish(reason ? { reason: why.value.trim() } : true) }, confirmLabel);
    if (typed) typed.addEventListener('input', () => (ok.disabled = typed.value !== typeToConfirm));
    const m = modal({
      title: heading,
      body: h('div.col', h('p.muted', message),
        typed ? h('div.field', h('label', 'Type ', h('b', typeToConfirm), ' to confirm'), typed) : null,
        why ? h('div.field', why) : null),
      footer: [h('button.btn.ghost', { onclick: () => finish(false) }, 'Cancel'), ok],
      onClose: () => { if (!done) { done = true; resolve(false); } },
    });
  });
}

// ───────── Forms ─────────
/**
 * fields: [{ name, label, type, value, options, hint, placeholder, required, show(values) }]
 * types: text | email | password | number | textarea | select | checkbox | checks | datetime | static
 */
export function buildForm(fields, { onChange } = {}) {
  const controls = {};
  const rows = {};
  const errs = {};
  const values = () => {
    const out = {};
    for (const f of fields) {
      if (f.type === 'static') continue;
      const c = controls[f.name];
      if (f.type === 'checkbox') out[f.name] = c.checked;
      else if (f.type === 'checks') out[f.name] = [...c.querySelectorAll('input:checked')].map((i) => i.value);
      else if (f.type === 'number') out[f.name] = c.value === '' ? null : Number(c.value);
      else if (f.type === 'datetime') out[f.name] = c.value ? new Date(c.value).getTime() : null;
      else out[f.name] = c.value;
    }
    return out;
  };
  const refresh = () => {
    const v = values();
    for (const f of fields) if (f.show) rows[f.name].classList.toggle('hidden', !f.show(v));
    onChange?.(v);
  };
  const el = h('form.form', { onsubmit: (e) => e.preventDefault(), oninput: refresh, onchange: refresh, novalidate: true });
  for (const f of fields) {
    let c;
    if (f.type === 'static') c = f.node;
    else if (f.type === 'select') c = h('select.input', f.options.map((o) => h('option', { value: o.value ?? o, selected: String(o.value ?? o) === String(f.value ?? '') }, o.label ?? o)));
    else if (f.type === 'textarea') c = h('textarea.input', { placeholder: f.placeholder || '', maxLength: f.max || 500 }, f.value || '');
    else if (f.type === 'checkbox') c = h('input', { type: 'checkbox', checked: Boolean(f.value) });
    else if (f.type === 'checks') c = h('div', f.options.map((o) => h('label.check', h('input', { type: 'checkbox', value: o.value, checked: (f.value || []).includes(o.value), disabled: o.disabled }), h('div', o.label, o.hint ? h('small', o.hint) : null))));
    else c = h('input.input', { type: f.type === 'datetime' ? 'datetime-local' : f.type || 'text', value: f.value ?? '', placeholder: f.placeholder || '', autocomplete: f.autocomplete || 'off', step: f.step, min: f.min, max: f.max, maxLength: f.type === 'number' ? undefined : f.maxLength || 300 });
    controls[f.name] = c;
    errs[f.name] = h('div.err');
    rows[f.name] = f.type === 'checkbox'
      ? h('label.check', c, h('div', f.label, f.hint ? h('small', f.hint) : null))
      : h('div.field', f.label ? h('label', f.label) : null, c, f.hint ? h('div.hint', f.hint) : null, errs[f.name]);
    el.append(rows[f.name]);
  }
  refresh();
  return {
    el, values, controls,
    setErrors(map = {}) { for (const f of fields) if (errs[f.name]) errs[f.name].textContent = map[f.name] || ''; },
  };
}

/** Modal with a form; onSubmit(values) may throw an ApiError (shown inline). Resolves with onSubmit's result. */
export function formModal({ title: heading, fields, submitLabel = 'Save', danger = false, intro, wide, onSubmit }) {
  return new Promise((resolve) => {
    let result;
    const form = buildForm(fields);
    const error = h('div.err', { style: { minHeight: '18px', color: 'var(--red)', fontSize: '13px' } });
    const submit = h('button.btn', { class: danger ? 'danger' : 'primary', onclick: go }, submitLabel);
    async function go() {
      submit.disabled = true;
      error.textContent = '';
      form.setErrors();
      try {
        result = (await onSubmit(form.values())) ?? true;
        m.close();
      } catch (err) {
        if (err?.code !== 'CANCELLED') error.textContent = err?.message || 'Something went wrong';
        form.setErrors(err?.fields);
      } finally {
        submit.disabled = false;
      }
    }
    form.el.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.tagName !== 'TEXTAREA') { e.preventDefault(); go(); } });
    const m = modal({
      title: heading, wide,
      body: h('div', intro ? h('p.muted', { style: { marginBottom: '14px' } }, intro) : null, form.el, error),
      footer: [h('button.btn.ghost', { onclick: () => m.close() }, 'Cancel'), submit],
      onClose: () => resolve(result),
    });
  });
}

/** Password (+2FA) confirmation used by api.js for sensitive actions. */
export function sudoPrompt(verify, needsCode) {
  return formModal({
    title: 'Confirm it’s you',
    intro: 'This is a sensitive action. Re-enter your password to continue — you will not be asked again for a few minutes.',
    submitLabel: 'Confirm',
    fields: [
      { name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' },
      ...(needsCode ? [{ name: 'code', label: 'Authentication code', placeholder: '6-digit code', autocomplete: 'one-time-code' }] : []),
    ],
    onSubmit: (v) => verify(v.password, v.code),
  }).then(Boolean);
}

// ───────── Data display ─────────
const CHIP = {
  active: 'green', completed: 'green', confirmed: 'green', approved: 'green', delivered: 'green', ok: 'green', success: 'green', owner: 'green',
  pending: 'amber', paused: 'amber', invited: 'amber', warning: 'amber', expired: 'amber', reseller: 'amber', retired: 'amber',
  banned: 'red', revoked: 'red', rejected: 'red', failed: 'red', suspended: 'red', critical: 'red', disabled: 'red',
  info: 'blue', staff: 'blue',
};
export const chip = (value, label) => h('span.chip', { class: CHIP[value] || 'gray' }, label ?? title(value));

export function copyButton(text, label) {
  const b = h('button.copy', { title: 'Copy', 'aria-label': 'Copy', onclick: async (e) => {
    e.stopPropagation();
    try { await navigator.clipboard.writeText(text); toast(label || 'Copied to clipboard'); } catch { toast('Copy failed — select and copy manually', 'error'); }
  } }, icon('copy', 14));
  return b;
}
export const mono = (text, copyable = true) => h('span.keycell', h('span.mono', text), copyable ? copyButton(text) : null);

export function emptyState(text, iconName = 'inbox') {
  return h('div.empty', icon(iconName, 30, 1.5), h('div', text));
}

/**
 * columns: [{ label, key, render(row), sort: 'name', class }]
 * opts: { onRow(row), sort, dir, onSort(key), empty }
 */
export function table(columns, rows, opts = {}) {
  if (!rows.length) return emptyState(opts.empty || 'Nothing here yet');
  return h('div.table-wrap', h('table.table',
    h('thead', h('tr', columns.map((c) => h('th', {
      class: c.sort ? 'sortable' : '',
      onclick: c.sort ? () => opts.onSort?.(c.sort) : null,
    }, c.label, c.sort && opts.sort === c.sort ? (opts.dir === 'asc' ? ' ↑' : ' ↓') : '')))),
    h('tbody', rows.map((r) => h('tr', { class: opts.onRow ? 'clickable' : '', onclick: opts.onRow ? (e) => { if (!e.target.closest('button, a, input, .copy')) opts.onRow(r); } : null },
      columns.map((c) => h('td', { class: c.class || '' }, c.render ? c.render(r) : r[c.key] ?? '—')))))));
}

export function pager({ page, pageSize, total }, onPage) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return h('div.pager',
    h('span', `${total.toLocaleString()} total`),
    h('span.right'),
    h('button.btn.sm', { disabled: page <= 1, onclick: () => onPage(page - 1) }, icon('chevronLeft', 14), 'Prev'),
    h('span', `Page ${page} of ${pages}`),
    h('button.btn.sm', { disabled: page >= pages, onclick: () => onPage(page + 1) }, 'Next', icon('chevronRight', 14)));
}

export function tabs(items, active, onSelect) {
  return h('div.tabs', { role: 'tablist' }, items.map((t) => h('button', { class: t.id === active ? 'on' : '', role: 'tab', onclick: () => onSelect(t.id) }, t.label, t.count !== undefined ? h('span.count', t.count) : null)));
}

export function segmented(items, active, onSelect) {
  const el = h('div.seg');
  const draw = (cur) => clear(el).append(...items.map((i) => h('button', { class: i.value === cur ? 'on' : '', onclick: () => { draw(i.value); onSelect(i.value); } }, i.label)));
  draw(active);
  return el;
}

/** Dropdown menu anchored to a button. items: [{ label, icon, danger, onClick } | 'sep'] */
export function menuButton(items, label) {
  const btn = h('button.btn.sm.ghost', { 'aria-label': 'Actions', onclick: (e) => {
    e.stopPropagation();
    document.querySelector('.menu')?.remove();
    const list = (typeof items === 'function' ? items() : items).filter(Boolean);
    const m = h('div.menu', list.map((i) => (i === 'sep' ? h('hr') : h('button', { class: i.danger ? 'danger' : '', onclick: () => { m.remove(); i.onClick(); } }, i.icon ? icon(i.icon, 15) : null, i.label))));
    document.body.append(m);
    const r = btn.getBoundingClientRect();
    m.style.top = `${Math.min(r.bottom + 6, window.innerHeight - m.offsetHeight - 10)}px`;
    m.style.left = `${Math.max(10, Math.min(r.right - m.offsetWidth, window.innerWidth - m.offsetWidth - 10))}px`;
    const off = (ev) => { if (!m.contains(ev.target)) { m.remove(); document.removeEventListener('mousedown', off); } };
    setTimeout(() => document.addEventListener('mousedown', off), 0);
  } }, label || icon('more', 16));
  return btn;
}

export function pageHead(heading, sub, ...actions) {
  return h('div.page-head', h('div', h('h1', heading), sub ? h('p', sub) : null), h('div.actions', actions));
}

export function card(heading, ...body) {
  const right = body[0]?.right;
  if (right) body.shift();
  return h('div.card', heading ? h('div.card-head', h('h3', heading), right ? h('div.right', right.right) : null) : null, body);
}
export const headRight = (...nodes) => ({ right: nodes });

export function kv(pairs) {
  return h('dl.kv', pairs.filter(Boolean).flatMap(([k, v]) => [h('dt', k), h('dd', v ?? '—')]));
}

/** Async section: shows a placeholder, then the rendered result or an error. */
export function lazy(loader, render) {
  const box = h('div', h('div.empty', 'Loading…'));
  const reload = async () => {
    try {
      const data = await loader();
      mount(box, render(data, reload));
    } catch (err) {
      mount(box, h('div.empty', icon('alert', 26), h('div', err.message || 'Failed to load')));
    }
  };
  reload();
  box.reload = reload;
  return box;
}

export const when = (t) => h('span.nowrap', { title: t ? new Date(t).toLocaleString() : '' }, fmtDateTime(t));

// ───────── Tooltip (charts) ─────────
let tip;
export function showTip(e, text) {
  if (!tip) { tip = h('div.tooltip'); document.body.append(tip); }
  tip.textContent = text;
  tip.classList.remove('hidden');
  const x = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = `${x}px`;
  tip.style.top = `${e.clientY - tip.offsetHeight - 10}px`;
}
export const hideTip = () => tip?.classList.add('hidden');
export const tipOn = (el, text) => {
  el.addEventListener('mousemove', (e) => showTip(e, typeof text === 'function' ? text() : text));
  el.addEventListener('mouseleave', hideTip);
  return el;
};
