// Express application: security headers, routing, error handling.
import crypto from 'node:crypto';
import path from 'node:path';
import express from 'express';
import helmet from 'helmet';
import { config } from './config.js';
import './db.js';
import { HttpError } from './lib/errors.js';
import { rateLimit } from './lib/ratelimit.js';
import { sessionLoader, csrfProtection, ownerTwoFactorGate } from './middleware/auth.js';
import { cors } from './middleware/cors.js';
import { router as authRoutes } from './routes/auth.js';
import { router as accountRoutes } from './routes/account.js';
import { router as projectRoutes } from './routes/projects.js';
import { router as keyRoutes, appUsers as appUserRoutes } from './routes/keys.js';
import { router as userRoutes } from './routes/users.js';
import { router as overviewRoutes } from './routes/overview.js';
import { router as resellerRoutes, callbacks as paymentCallbacks } from './routes/reseller.js';
import { router as requestRoutes } from './routes/requests.js';
import { router as securityRoutes, notifications as notificationRoutes } from './routes/security.js';
import { router as clientApi, ERROR_CODES } from './routes/client.js';
import { router as serverApi } from './routes/serverapi.js';
import { router as discordRoutes } from './routes/discord.js';

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);
  app.set('query parser', 'simple');

  app.use((req, res, next) => {
    req.id = crypto.randomBytes(8).toString('hex');
    res.setHeader('X-Request-Id', req.id);
    next();
  });

  // CORS: OPTIONS preflights are answered here, before routing; every other response is stamped on the way through.
  app.use(cors);

  // HTTPS enforcement (behind a TLS-terminating proxy set TRUST_PROXY).
  if (config.forceHttps) {
    app.use((req, res, next) => {
      if (req.secure) return next();
      if (req.method === 'GET' || req.method === 'HEAD') return res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);
      res.status(400).json({ error: { code: 'HTTPS_REQUIRED', message: 'HTTPS is required' } });
    });
  }

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"], imgSrc: ["'self'", 'data:'], fontSrc: ["'self'"],
        connectSrc: ["'self'"], objectSrc: ["'none'"], baseUri: ["'none'"], frameAncestors: ["'none'"], formAction: ["'self'"],
        ...(config.forceHttps ? { upgradeInsecureRequests: [] } : {}),
      },
    },
    strictTransportSecurity: config.forceHttps ? { maxAge: 31536000, includeSubDomains: true } : false,
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginEmbedderPolicy: false,
  }));
  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    next();
  });

  // ── Public, session-less APIs (their own authentication; no cookies, no CSRF surface) ──
  const noStore = (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); };
  app.use('/api/v1/client', noStore, clientApi);
  app.use('/api/v1/server', noStore, serverApi);
  app.use('/api/payments/callback', noStore, paymentCallbacks);
  app.get('/api/v1/meta', (req, res) => res.json({ name: config.appName, apiVersion: 'v1', supportedVersions: ['v1'], time: Math.floor(Date.now() / 1000), errorCodes: Object.fromEntries(Object.entries(ERROR_CODES).map(([k, v]) => [k, { http: v[0], description: v[1] }])) }));
  app.get('/healthz', (req, res) => res.json({ ok: true }));

  // ── Dashboard API ──
  const api = express.Router();
  api.use(noStore, express.json({ limit: '100kb' }), sessionLoader, csrfProtection, ownerTwoFactorGate);
  api.use(rateLimit('api', (req) => (req.session ? `s:${req.session.id}` : `ip:${req.ip}`)));
  api.use('/auth', authRoutes);
  api.use('/account', accountRoutes);
  api.use('/overview', overviewRoutes);
  api.use('/projects', projectRoutes);
  api.use('/keys', keyRoutes);
  api.use('/app-users', appUserRoutes);
  api.use('/users', userRoutes);
  api.use('/resellers', resellerRoutes);
  api.use('/requests', requestRoutes);
  api.use('/notifications', notificationRoutes);
  api.use('/security', securityRoutes);
  api.use('/discord', discordRoutes);
  api.use((req, res) => res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Unknown API endpoint' } }));
  app.use('/api', api);

  // ── Static frontend ──
  const pub = path.join(config.root, 'public');
  app.use('/fonts', express.static(path.join(config.root, 'node_modules', '@fontsource-variable', 'plus-jakarta-sans', 'files'), { immutable: true, maxAge: '30d' }));
  app.use(express.static(pub, { index: 'index.html', maxAge: config.isProd ? '1h' : 0 }));
  app.get(/^(?!\/api\/).*/, (req, res) => res.sendFile(path.join(pub, 'index.html')));

  // ── Errors: never leak stack traces or SQL to clients ──
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err instanceof HttpError) {
      if (err.extra?.retryAfter) res.setHeader('Retry-After', String(err.extra.retryAfter));
      return res.status(err.status).json({ error: { code: err.code, message: err.message, ...(err.extra?.fields ? { fields: err.extra.fields } : {}) } });
    }
    if (err?.type === 'entity.parse.failed' || err?.type === 'entity.too.large') {
      return res.status(err.status || 400).json({ error: { code: 'BAD_REQUEST', message: 'Malformed or oversized request body' } });
    }
    console.error(`[error] ${req.method} ${req.originalUrl} (${req.id})`, err);
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Something went wrong. The error has been logged.', requestId: req.id } });
  });

  return app;
}
