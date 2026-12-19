const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');
const { createPythonRunner } = require('../backend/lib/python-runner');
const fixture = name => path.join(__dirname, 'fixtures', name);

test('scanner timeout returns a controlled error and releases capacity', async () => {
  const runner = createPythonRunner({ script: fixture('slow_cli.py'), timeoutMs: 100, maxConcurrent: 1 });
  await assert.rejects(runner.run('inject', { input: 'hello' }), { code: 'SCANNER_TIMEOUT' });
  assert.equal(runner.activeCount(), 0);
});

test('concurrent scans are bounded', async () => {
  const runner = createPythonRunner({ script: fixture('slow_cli.py'), timeoutMs: 150, maxConcurrent: 1 });
  const first = runner.run('inject', { input: 'hello' });
  const firstResult = assert.rejects(first, { code: 'SCANNER_TIMEOUT' });
  await assert.rejects(runner.run('inject', { input: 'hello' }), { code: 'SCANNER_BUSY' });
  await firstResult;
});

test('missing Python executable becomes an error rather than crashing Node', async () => {
  const runner = createPythonRunner({ python: path.join(__dirname, 'does-not-exist-python'), timeoutMs: 2000 });
  await assert.rejects(runner.run('inject', { input: 'hello' }), { code: 'SCANNER_UNAVAILABLE' });
});

test('scanner output is bounded', async () => {
  const runner = createPythonRunner({ script: fixture('noisy_cli.py'), maxOutputBytes: 4096 });
  await assert.rejects(runner.run('inject', { input: 'hello' }), { code: 'SCANNER_OUTPUT_LIMIT' });
});

test('invalid scanner JSON is handled without reflecting output', async () => {
  const runner = createPythonRunner({ script: fixture('invalid_cli.py') });
  await assert.rejects(runner.run('inject', { input: 'hello' }), { code: 'SCANNER_INVALID_OUTPUT' });
});
