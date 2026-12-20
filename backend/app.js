const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const fs = require('node:fs/promises');
const path = require('node:path');
const { createAuthStore } = require('./lib/auth');
const { createPythonRunner } = require('./lib/python-runner');
const { HttpError } = require('./lib/errors');

const text = z.string().trim().min(1).max(12000);
const url = z.string().trim().min(1).max(2048).refine(value => {
  try {
    const parsed = new URL(value.includes('://') ? value : 'https://' + value);
    return ['http:', 'https:'].includes(parsed.protocol) && Boolean(parsed.hostname);
  } catch { return false; }
}, 'Enter a valid HTTP or HTTPS address.');
const inputSchema = z.object({ input: text, context: z.string().trim().min(1).max(64).optional() }).strict();
const dataSchema = z.object({ input: text }).strict();
const sbomSchema = z.object({
  sbom: z.string().trim().min(1).max(512000).refine(value => {
    try {
      const document = JSON.parse(value);
      if (!document || typeof document !== 'object' || Array.isArray(document)) return false;
      if (String(document.bomFormat || '').toLowerCase() === 'cyclonedx') {
        return (document.components === undefined || Array.isArray(document.components)) &&
          (document.vulnerabilities === undefined || Array.isArray(document.vulnerabilities));
      }
      return Boolean(document.spdxVersion) && (document.packages === undefined || Array.isArray(document.packages));
    } catch { return false; }
  }, 'Supply valid CycloneDX JSON or SPDX JSON.'),
  device_criticality: z.enum(['life_sustaining', 'clinical', 'clinical_support', 'administrative']).default('clinical'),
}).strict();
const combinedSchema = z.object({ input: text.optional(), url: url.optional() }).strict().refine(value => value.input || value.url, 'Provide text or a URL.');
const passwordSchema = z.object({ password: z.string().min(12).max(128).refine(value => value.trim().length >= 12, 'Use at least 12 non-padding characters.') }).strict();
const asyncRoute = handler => (req, res, next) => Promise.resolve(handler(req, res)).catch(next);
const isVercelRuntime = Boolean(process.env.VERCEL);
function validate(schema) {
  return (req, res, next) => {
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({
      error: 'Check the supplied fields.', code: 'INVALID_REQUEST',
      fields: parsed.error.issues.map(issue => ({ field: issue.path.join('.'), message: issue.message })),
    });
    req.scanRequest = parsed.data;
    next();
  };
}

async function createApp(config = {}) {
  const app = express();
  const auth = await createAuthStore(config.dataDirectory || path.join(__dirname, '../.medishield'), config.apiKey);
  const runner = config.runner || createPythonRunner(config.scanner);
  app.disable('x-powered-by');
  app.set('trust proxy', isVercelRuntime ? 1 : false);
  app.use(helmet({
    strictTransportSecurity: false,
    contentSecurityPolicy: { directives: {
      defaultSrc: ["'self'"], scriptSrc: ["'self'"], scriptSrcAttr: ["'none'"], styleSrc: ["'self'"],
      fontSrc: ["'self'"], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"],
      frameAncestors: ["'none'"], baseUri: ["'self'"], formAction: ["'self'"], upgradeInsecureRequests: null,
    } },
  }));
  app.use((req, res, next) => {
    let hostname;
    try { hostname = new URL('http://' + req.headers.host).hostname; } catch {}
    const allowedHosts = String(process.env.MEDISHIELD_ALLOWED_HOSTS || '').split(',').map(value => value.trim()).filter(Boolean);
    const isLocalHost = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(hostname);
    const isVercelHost = isVercelRuntime && typeof hostname === 'string' &&
      (hostname.endsWith('.vercel.app') || hostname.endsWith('.vercel.sh') || allowedHosts.includes(hostname));
    if (!isLocalHost && !isVercelHost) return res.status(403).json({ error: 'This service accepts local hostnames only.', code: 'INVALID_HOST' });
    const expectedOrigin = req.protocol + '://' + req.headers.host;
    const publicNavigation = ['GET', 'HEAD'].includes(req.method) &&
      req.headers['sec-fetch-mode'] === 'navigate' && req.headers['sec-fetch-dest'] === 'document' &&
      !req.path.startsWith('/api');
    if (!publicNavigation && ((req.headers.origin && req.headers.origin !== expectedOrigin) || req.headers['sec-fetch-site'] === 'cross-site')) return res.status(403).json({ error: 'Cross-origin requests are not allowed.', code: 'INVALID_ORIGIN' });
    next();
  });
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (['POST', 'PUT', 'PATCH'].includes(req.method) && !req.is('application/json')) return res.status(415).json({ error: 'Send an application/json request.', code: 'JSON_REQUIRED' });
    next();
  });
  app.use(express.json({ limit: '2mb', strict: true }));
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, limit: 5, skipSuccessfulRequests: true,
    standardHeaders: 'draft-8', legacyHeaders: false,
    message: { error: 'Too many unsuccessful sign-in attempts. Try again later.', code: 'AUTH_RATE_LIMIT' },
  });
  const scanLimiter = rateLimit({
    windowMs: 60 * 1000, limit: config.rateLimit || 60,
    standardHeaders: 'draft-8', legacyHeaders: false,
    message: { error: 'Scan limit reached. Please wait before trying again.', code: 'SCAN_RATE_LIMIT' },
  });
  app.get('/api/health', (req, res) => res.json({
    status: 'ok', service: 'MediShield Toolkit', version: '2.0.0', modules: ['injection', 'phishing', 'data_protection', 'sbom_risk'],
  }));
  app.get('/api/auth/status', (req, res) => res.json({ configured: auth.configured(), authenticated: auth.authenticated(req) }));
  app.post('/api/auth/setup', authLimiter, validate(passwordSchema), asyncRoute(async (req, res) => {
    await auth.setup(req.scanRequest.password, res);
    res.status(201).json({ authenticated: true });
  }));
  app.post('/api/auth/login', authLimiter, validate(passwordSchema), asyncRoute(async (req, res) => {
    await auth.login(req.scanRequest.password, res);
    res.json({ authenticated: true });
  }));
  app.post('/api/auth/logout', auth.require, (req, res) => { auth.logout(req, res); res.json({ authenticated: false }); });
  app.get('/api/evaluation', asyncRoute(async (req, res) => {
    res.json(JSON.parse(await fs.readFile(path.join(__dirname, '../docs/evaluation.json'), 'utf8')));
  }));
  app.use('/api/scan', auth.require, scanLimiter);
  app.post('/api/scan/injection', validate(inputSchema), asyncRoute(async (req, res) => { res.json(await runner.run('inject', req.scanRequest)); }));
  app.post('/api/scan/data', validate(dataSchema), asyncRoute(async (req, res) => { res.json(await runner.run('data', req.scanRequest)); }));
  app.post('/api/scan/sbom', validate(sbomSchema), asyncRoute(async (req, res) => { res.json(await runner.run('sbom', req.scanRequest)); }));
  app.post('/api/scan/phishing', validate(combinedSchema), asyncRoute(async (req, res) => {
    const request = req.scanRequest;
    if (request.url && request.input) {
      const urlReport = await runner.run('phish', { url: request.url });
      const textReport = await runner.run('phish', { input: request.input });
      const primary = urlReport.risk_score >= textReport.risk_score ? urlReport : textReport;
      res.json({ ...primary, input_type: 'combined', indicators: [...urlReport.indicators, ...textReport.indicators],
        recommendations: [...new Set([...urlReport.recommendations, ...textReport.recommendations])] });
    } else res.json(await runner.run('phish', request));
  }));
  app.post('/api/scan/full', validate(combinedSchema), asyncRoute(async (req, res) => {
    const { input, url: address } = req.scanRequest;
    const results = {};
    if (input) {
      results.injection = await runner.run('inject', { input });
      results.data_protection = await runner.run('data', { input });
      results.phishing_text = await runner.run('phish', { input });
    }
    if (address) results.phishing_url = await runner.run('phish', { url: address });
    res.json({ scanned_at: new Date().toISOString(), results });
  }));
  app.use('/api', (req, res) => res.status(404).json({ error: 'API endpoint not found.', code: 'NOT_FOUND' }));
  app.use(express.static(path.join(__dirname, 'public'), { maxAge: 0, dotfiles: 'deny' }));
  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error.type === 'entity.too.large') return res.status(413).json({ error: 'Request body is too large.', code: 'BODY_TOO_LARGE' });
    if (error.type === 'entity.parse.failed') return res.status(400).json({ error: 'Request body must contain valid JSON.', code: 'INVALID_JSON' });
    if (error instanceof HttpError) return res.status(error.status).json({ error: error.message, code: error.code });
    console.error('MediShield request failed:', error.code || error.name || 'InternalError');
    res.status(500).json({ error: 'The request could not be completed.', code: 'INTERNAL_ERROR' });
  });
  app.locals.close = () => runner.close();
  return app;
}
let vercelAppPromise;
async function vercelHandler(req, res) {
  if (!vercelAppPromise) {
    const dataDirectory = process.env.MEDISHIELD_DATA_DIR ||
      (isVercelRuntime ? '/tmp/medishield' : path.join(__dirname, '../.medishield'));
    vercelAppPromise = createApp({
      dataDirectory,
      apiKey: process.env.MEDISHIELD_API_KEY,
    }).catch(error => {
      vercelAppPromise = undefined;
      throw error;
    });
  }
  const app = await vercelAppPromise;
  return app(req, res);
}

module.exports = vercelHandler;
module.exports.createApp = createApp;
