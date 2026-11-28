// Pre-authentication screens: sign in, 2FA, first-run setup, invitations, password reset.
import { add, h, icon, mount } from '../lib/dom.js';
import { state, post, get, refreshState } from '../lib/api.js';
import { buildForm, toast, copyButton } from '../lib/ui.js';

let enrolment = null; // keep one secret while the owner is scanning it, even if the page re-renders

function frame(root, heading, sub, body) {
  mount(root, h('div.auth',
    h('section.auth-form', h('div.inner',
      h('div.brand', { style: { padding: 0 } }, h('div.brand-mark', icon('key', 18, 2.4)), h('span', state.appName)),
      h('h1', heading), h('p.muted', { style: { marginBottom: '22px' } }, sub), body)),
    h('section.auth-art.dark-card',
      h('h2', 'One place for every project, key and reseller.'),
      h('p.muted', 'Licensing, device binding, reseller balances and security monitoring — enforced server-side, signed end to end.'))));
}

function simpleForm({ fields, submitLabel, onSubmit, footer }) {
  const form = buildForm(fields);
  const error = h('div.err', { style: { color: 'var(--red)', minHeight: '20px', fontSize: '13px', marginBottom: '6px' } });
  const btn = h('button.btn.primary.block', { type: 'submit' }, submitLabel);
  form.el.append(error, btn, footer || '');
  form.el.addEventListener('submit', async () => {
    btn.disabled = true;
    error.textContent = '';
    form.setErrors();
    try {
      await onSubmit(form.values());
    } catch (err) {
      error.textContent = err.message;
      form.setErrors(err.fields);
    } finally {
      btn.disabled = false;
    }
  });
  return form.el;
}
const link = (href, text) => h('p.center.small', { style: { marginTop: '16px' } }, h('a', { href }, text));
const passwordHint = 'At least 10 characters. A long passphrase is best.';

export async function renderAuth(root, page, route, onSignedIn) {
  if (page === 'enroll') {
    const signOut = h('p.center.small', { style: { marginTop: '16px' } }, h('a', { href: '#/login', onclick: async (e) => { e.preventDefault(); await post('/api/auth/logout').catch(() => {}); enrolment = null; location.hash = '#/login'; location.reload(); } }, 'Sign out'));
    if (!enrolment) {
      try {
        enrolment = await post('/api/account/2fa/setup');
      } catch (err) {
        return frame(root, 'Two-factor authentication required', err.message, signOut);
      }
    }
    return frame(root, 'Set up two-factor authentication', 'Owner accounts must sign in with a password and an authenticator code. The dashboard stays locked until this is done.', h('div',
      h('div.col', { style: { alignItems: 'center', marginBottom: '16px' } },
        h('img', { src: enrolment.qr, alt: 'QR code for your authenticator app', width: 200, height: 200, style: { borderRadius: '12px', background: '#fff', padding: '8px' } }),
        h('div.small.muted', 'Scan with Google Authenticator, Authy, 1Password or similar — or enter the key by hand:'),
        h('div.row', h('span.mono', enrolment.secret), copyButton(enrolment.secret))),
      simpleForm({
        submitLabel: 'Verify and continue',
        fields: [{ name: 'code', label: '6-digit code from the app', placeholder: '123456', autocomplete: 'one-time-code' }],
        onSubmit: async (v) => {
          const r = await post('/api/account/2fa/enable', { code: (v.code || '').replace(/\s/g, '') });
          enrolment = null;
          const codes = r.recoveryCodes.join('\n');
          frame(root, 'Save your recovery codes', 'Each code signs you in once if you lose your authenticator. They are shown only now.', h('div',
            h('pre.secret.mono', { style: { columns: 2, margin: '0 0 16px' } }, codes),
            h('div.row',
              h('button.btn', { onclick: async () => { try { await navigator.clipboard.writeText(codes); toast('Recovery codes copied'); } catch { toast('Copy failed — write them down', 'error'); } } }, icon('copy', 15), 'Copy codes'),
              h('button.btn.primary.grow', { onclick: () => onSignedIn() }, 'I saved them — open the dashboard'))));
        },
        footer: signOut,
      })));
  }

  if (page === 'setup') {
    return frame(root, 'Create the owner account', 'First-time setup. This screen disappears once an owner exists.', simpleForm({
      submitLabel: 'Create owner account',
      fields: [
        { name: 'setupToken', label: 'Setup token', type: 'password', hint: 'SETUP_TOKEN from the server’s .env file — proves you control the server.' },
        { name: 'email', label: 'Email', type: 'email', autocomplete: 'email' },
        { name: 'username', label: 'Username', autocomplete: 'username' },
        { name: 'password', label: 'Password', type: 'password', autocomplete: 'new-password', hint: passwordHint },
      ],
      onSubmit: async (v) => {
        const r = await post('/api/auth/setup', v);
        await refreshState();
        toast(r.verificationRequired ? 'Owner created — check your email to verify the address, then sign in.' : 'Owner account created. Sign in to continue.');
        location.hash = '#/login';
        renderAuth(root, 'login', route, onSignedIn);
      },
    }));
  }

  if (page === 'mfa') {
    return frame(root, 'Two-factor authentication', 'Enter the 6-digit code from your authenticator app, or a recovery code.', simpleForm({
      submitLabel: 'Verify',
      fields: [{ name: 'code', label: 'Authentication code', autocomplete: 'one-time-code', placeholder: '123 456' }],
      onSubmit: async (v) => { await post('/api/auth/login/2fa', { code: v.code }); state.mfaPending = false; await onSignedIn(); },
      footer: h('p.center.small', { style: { marginTop: '16px' } }, h('a', { href: '#/login', onclick: async () => { await post('/api/auth/logout').catch(() => {}); state.mfaPending = false; state.csrf = null; renderAuth(root, 'login', route, onSignedIn); } }, 'Use a different account')),
    }));
  }

  if (page === 'forgot') {
    return frame(root, 'Reset your password', 'We’ll email a reset link if the address belongs to an account.', simpleForm({
      submitLabel: 'Send reset link',
      fields: [{ name: 'email', label: 'Email', type: 'email', autocomplete: 'email' }],
      onSubmit: async (v) => {
        await post('/api/auth/forgot', v);
        toast(state.mailConfigured ? 'If that account exists, a reset link is on its way.' : 'If that account exists, the reset link was written to the server console (no SMTP configured).', 'success', 8000);
        location.hash = '#/login';
      },
      footer: link('#/login', 'Back to sign in'),
    }));
  }

  if (page === 'reset') {
    return frame(root, 'Choose a new password', 'All other sessions will be signed out.', simpleForm({
      submitLabel: 'Update password',
      fields: [{ name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', hint: passwordHint }],
      onSubmit: async (v) => { await post('/api/auth/reset', { token: route.args[0], password: v.password }); toast('Password updated. Sign in with your new password.'); location.hash = '#/login'; },
      footer: link('#/login', 'Back to sign in'),
    }));
  }

  if (page === 'invite') {
    let info;
    try {
      info = await get(`/api/auth/invite/${encodeURIComponent(route.args[0] || '')}`);
    } catch (err) {
      return frame(root, 'Invitation unavailable', err.message, link('#/login', 'Go to sign in'));
    }
    return frame(root, `Welcome, ${info.username}`, `You were invited as ${info.role === 'owner' ? 'an owner' : `a ${info.role}`} (${info.email}). Set a password to activate your account.`, simpleForm({
      submitLabel: 'Activate account',
      fields: [{ name: 'password', label: 'Password', type: 'password', autocomplete: 'new-password', hint: passwordHint }],
      onSubmit: async (v) => { await post('/api/auth/invite/accept', { token: route.args[0], password: v.password }); toast('Account activated. Sign in to continue.'); location.hash = '#/login'; },
    }));
  }

  if (page === 'verify') {
    try {
      await post('/api/auth/verify-email', { token: route.args[0] });
      toast('Email address verified. You can sign in now.');
    } catch (err) {
      toast(err.message, 'error');
    }
    location.hash = '#/login';
    return undefined;
  }

  return frame(root, 'Welcome back', 'Sign in to manage your projects and license keys.', simpleForm({
    submitLabel: 'Sign in',
    fields: [
      { name: 'email', label: 'Email or username', autocomplete: 'username' },
      { name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' },
    ],
    onSubmit: async (v) => {
      const r = await post('/api/auth/login', v);
      if (r.mfaRequired) { state.mfaPending = true; return renderAuth(root, 'mfa', route, onSignedIn); }
      await onSignedIn();
      return undefined;
    },
    footer: link('#/forgot', 'Forgot your password?'),
  }));
}
