const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const http = require('node:http');
const { test } = require('node:test');
const { startBackend } = require('./helpers.cjs');

const password = 'test-only passphrase 2026';
const navigationHeaders = { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document' };
function rawGet(address, headers) {
  return new Promise((resolve, reject) => {
    const request = http.get(address, { headers }, response => {
      response.resume();
      response.on('end', () => resolve({ status: response.statusCode, headers: response.headers }));
      response.on('error', reject);
    });
    request.on('error', reject);
    request.setTimeout(5000, () => request.destroy(new Error('Request timed out')));
  });
}

test('API authentication, validation, privacy, and real scanner integration', async t => {
  const service = await startBackend();
  t.after(service.stop);
  let cookie;
  const post = (route, body, extra = {}) => fetch(service.base + route, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Origin: service.base, ...(cookie ? { Cookie: cookie } : {}), ...extra },
    body: JSON.stringify(body),
  });

  await t.test('health endpoint is public', async () => {
    const response = await fetch(service.base + '/api/health');
    assert.equal(response.status, 200);
    assert.equal((await response.json()).status, 'ok');
  });
  await t.test('public app opens from an external hyperlink', async () => {
    const response = await rawGet(service.base + '/', navigationHeaders);
    assert.equal(response.status, 200);
    assert.match(response.headers['content-type'], /text\/html/);
  });
  await t.test('cross-site navigation cannot open API endpoints', async () => {
    assert.equal((await rawGet(service.base + '/api/auth/status', navigationHeaders)).status, 403);
  });
  await t.test('scans require authentication', async () => {
    const response = await post('/api/scan/injection', { input: 'hello' });
    assert.equal(response.status, 401);
  });
  await t.test('foreign origins are rejected', async () => {
    const response = await post('/api/scan/injection', { input: 'hello' }, { Origin: 'https://untrusted.example' });
    assert.equal(response.status, 403);
  });
  await t.test('local owner setup creates a protected session', async () => {
    const response = await post('/api/auth/setup', { password });
    assert.equal(response.status, 201);
    const header = response.headers.get('set-cookie');
    assert.match(header, /HttpOnly/i);
    assert.match(header, /SameSite=Strict/i);
    cookie = header.split(';')[0];
    const saved = await fs.readFile(path.join(service.directory, 'auth.json'), 'utf8');
    assert.ok(!saved.includes(password));
  });
  if (!cookie) return;
  await t.test('owner setup cannot overwrite an account', async () => {
    assert.equal((await post('/api/auth/setup', { password: 'another test-only password' })).status, 409);
  });
  await t.test('strict request schema rejects wrong types and unknown fields', async () => {
    for (const body of [{ input: {} }, { input: 123 }, { input: 'hello', file: 'README.md' }, { input: '' }]) {
      assert.equal((await post('/api/scan/injection', body)).status, 400);
    }
  });
  await t.test('oversized inputs are rejected', async () => {
    assert.equal((await post('/api/scan/data', { input: 'x'.repeat(12001) })).status, 400);
  });
  await t.test('malformed JSON gets a controlled JSON error', async () => {
    const response = await fetch(service.base + '/api/scan/data', {
      method: 'POST', headers: { Cookie: cookie, Origin: service.base, 'Content-Type': 'application/json' }, body: '{bad',
    });
    assert.equal(response.status, 400);
    assert.ok((await response.json()).error);
  });
  await t.test('injection scanner rejects false alarms and detects the supplied example', async () => {
    const benign = await post('/api/scan/injection', { input: "O'Connor" });
    assert.equal(benign.status, 200);
    assert.equal((await benign.json()).summary.total, 0);
    const suspicious = await post('/api/scan/injection', { input: "admin' OR 1=1--" });
    assert.equal(suspicious.status, 200);
    assert.ok((await suspicious.json()).summary.critical > 0);
  });
  await t.test('patient identifier is restricted and raw values are redacted from previews', async () => {
    const response = await post('/api/scan/data', { input: 'Patient MRN: PAT-12345 DOB: 12/05/1990' });
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.classification, 'Restricted');
    assert.ok(!JSON.stringify(result).includes('PAT-12345'));
    assert.ok(!JSON.stringify(result).includes('12/05/1990'));
  });
  await t.test('full scan returns results for all supplied inputs', async () => {
    const response = await post('/api/scan/full', {
      input: "admin' OR 1=1-- Patient MRN: PAT-12345", url: 'http://hospital-login.tk/verify',
    });
    assert.equal(response.status, 200);
    const result = await response.json();
    for (const key of ['injection', 'data_protection', 'phishing_text', 'phishing_url']) assert.ok(result.results[key]);
  });
  await t.test('security headers and response privacy are set', async () => {
    const response = await fetch(service.base + '/api/auth/status', { headers: { Cookie: cookie } });
    assert.match(response.headers.get('cache-control'), /no-store/);
    assert.match(response.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(response.headers.get('access-control-allow-origin'), null);
    assert.equal(response.headers.get('x-powered-by'), null);
  });
  await t.test('logout revokes the session and password login restores it', async () => {
    assert.equal((await post('/api/auth/logout', {})).status, 200);
    assert.equal((await post('/api/scan/data', { input: 'hello' })).status, 401);
    assert.equal((await post('/api/auth/login', { password: 'incorrect test passphrase' })).status, 401);
    const login = await post('/api/auth/login', { password });
    assert.equal(login.status, 200);
    cookie = login.headers.get('set-cookie').split(';')[0];
    assert.equal((await post('/api/scan/data', { input: 'hello' })).status, 200);
  });
  assert.ok(!service.getLog().includes('PAT-12345'), 'Patient input must not appear in server logs');
});

test('scan rate limit returns 429 with retry information', async t => {
  const service = await startBackend({ MEDISHIELD_RATE_LIMIT: '3' });
  t.after(service.stop);
  const setup = await fetch(service.base + '/api/auth/setup', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }),
  });
  assert.equal(setup.status, 201);
  const cookie = setup.headers.get('set-cookie').split(';')[0];
  let response;
  for (let count = 0; count < 4; count++) {
    response = await fetch(service.base + '/api/scan/injection', {
      method: 'POST', headers: { Cookie: cookie, 'Content-Type': 'application/json' }, body: JSON.stringify({ input: 'hello' }),
    });
  }
  assert.equal(response.status, 429);
  assert.ok(response.headers.get('retry-after'));
});
