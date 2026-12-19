const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { promisify } = require('node:util');
const { HttpError } = require('./errors');
const scrypt = promisify(crypto.scrypt);
const COOKIE = 'medishield_session';
const TTL = 8 * 60 * 60 * 1000;
const PARAMETERS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const digest = value => crypto.createHash('sha256').update(value).digest();

async function createAuthStore(directory, apiKey) {
  if (apiKey && apiKey.length < 32) throw new Error('MEDISHIELD_API_KEY must contain at least 32 characters.');
  const file = path.join(directory, 'auth.json');
  let account, busy = false;
  const sessions = new Map();
  try {
    account = JSON.parse(await fs.readFile(file, 'utf8'));
    if (account.version !== 1 || !/^[a-f0-9]{32}$/.test(account.salt) || !/^[a-f0-9]{128}$/.test(account.hash)) throw new Error('Invalid local authentication configuration.');
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const apiDigest = apiKey ? digest(apiKey) : null;
  function tokenFrom(req) {
    const cookie = (req.headers.cookie || '').split(';').map(value => value.trim()).find(value => value.startsWith(COOKIE + '='));
    return cookie ? cookie.slice(COOKIE.length + 1) : '';
  }
  function prune() {
    for (const [key, expires] of sessions) if (expires <= Date.now()) sessions.delete(key);
  }
  function authenticated(req) {
    if (apiDigest && typeof req.headers.authorization === 'string') {
      const match = /^Bearer (.{1,512})$/.exec(req.headers.authorization);
      if (match && crypto.timingSafeEqual(digest(match[1]), apiDigest)) return true;
    }
    prune();
    const token = tokenFrom(req);
    return /^[A-Za-z0-9_-]{43}$/.test(token) && sessions.has(digest(token).toString('hex'));
  }
  function issue(res) {
    prune();
    if (sessions.size >= 64) sessions.delete(sessions.keys().next().value);
    const token = crypto.randomBytes(32).toString('base64url');
    sessions.set(digest(token).toString('hex'), Date.now() + TTL);
    res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'strict', secure: false, path: '/', maxAge: TTL });
  }
  async function setup(password, res) {
    if (account) throw new HttpError(409, 'ALREADY_CONFIGURED', 'An owner password has already been created.');
    if (busy) throw new HttpError(429, 'AUTH_BUSY', 'Please wait before trying again.');
    busy = true;
    try {
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = (await scrypt(password, salt, 64, PARAMETERS)).toString('hex');
      const record = { version: 1, salt, hash };
      await fs.mkdir(directory, { recursive: true, mode: 0o700 });
      try { await fs.writeFile(file, JSON.stringify(record) + '\n', { flag: 'wx', mode: 0o600 }); }
      catch (error) {
        if (error.code === 'EEXIST') throw new HttpError(409, 'ALREADY_CONFIGURED', 'An owner password has already been created.');
        throw error;
      }
      account = record;
      issue(res);
    } finally { busy = false; }
  }
  async function login(password, res) {
    if (!account) throw new HttpError(409, 'SETUP_REQUIRED', 'Create the owner password first.');
    if (busy) throw new HttpError(429, 'AUTH_BUSY', 'Please wait before trying again.');
    busy = true;
    try {
      const candidate = await scrypt(password, account.salt, 64, PARAMETERS);
      if (!crypto.timingSafeEqual(candidate, Buffer.from(account.hash, 'hex'))) throw new HttpError(401, 'INVALID_CREDENTIALS', 'The password is incorrect.');
      issue(res);
    } finally { busy = false; }
  }
  function logout(req, res) {
    const token = tokenFrom(req);
    if (token) sessions.delete(digest(token).toString('hex'));
    res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', path: '/' });
  }
  return {
    configured: () => Boolean(account), authenticated, setup, login, logout,
    require(req, res, next) {
      if (!authenticated(req)) return res.status(401).json({ error: 'Sign in to run scans.', code: 'AUTH_REQUIRED' });
      next();
    },
  };
}
module.exports = { createAuthStore };
