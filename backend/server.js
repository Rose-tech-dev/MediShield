const path = require('node:path');
const { createApp } = require('./app');

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) throw new Error('Invalid numeric server configuration.');
  return parsed;
}

async function main() {
  const host = process.env.HOST || '127.0.0.1';
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) {
    throw new Error('MediShield supports loopback hosting only. Use 127.0.0.1, ::1, or localhost.');
  }
  const port = boundedInteger(process.env.PORT, 3847, 1, 65535);
  const app = await createApp({
    dataDirectory: process.env.MEDISHIELD_DATA_DIR || path.join(__dirname, '../.medishield'),
    apiKey: process.env.MEDISHIELD_API_KEY,
    rateLimit: boundedInteger(process.env.MEDISHIELD_RATE_LIMIT, 60, 1, 600),
    scanner: {
      timeoutMs: boundedInteger(process.env.MEDISHIELD_SCAN_TIMEOUT_MS, 8000, 100, 30000),
      maxConcurrent: boundedInteger(process.env.MEDISHIELD_SCAN_CONCURRENCY, 4, 1, 8),
    },
  });
  const server = app.listen(port, host, () => {
    console.log('MediShield Toolkit running at http://localhost:' + port);
    console.log('Scans require the local owner password. Health: /api/health');
  });
  server.on('error', error => { console.error('MediShield could not listen:', error.code); process.exitCode = 1; });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => {
      app.locals.close();
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 2000).unref();
    });
  }
}

main().catch(error => {
  console.error('MediShield startup failed:', error.message);
  process.exitCode = 1;
});
