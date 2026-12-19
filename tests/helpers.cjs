const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

async function startBackend(overrides = {}) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'medishield-test-'));
  const probe = net.createServer();
  probe.listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = probe.address().port;
  await new Promise(resolve => probe.close(resolve));
  const child = spawn(process.execPath, [path.join(__dirname, '../backend/server.js')], {
    env: { ...process.env, HOST: '127.0.0.1', PORT: String(port), MEDISHIELD_DATA_DIR: directory, ...overrides },
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stdout.on('data', data => { log += data; });
  child.stderr.on('data', data => { log += data; });
  const base = `http://127.0.0.1:${port}`;
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
    const target = path.resolve(directory);
    if (path.dirname(target) !== path.resolve(os.tmpdir()) || !path.basename(target).startsWith('medishield-test-')) {
      throw new Error('Refusing to clean an unexpected test directory');
    }
    if ((await fs.lstat(target)).isSymbolicLink()) throw new Error('Refusing a linked test directory');
    await fs.rm(target, { recursive: true, force: true });
  };
  for (let attempt = 0; attempt < 100; attempt++) {
    if (child.exitCode !== null) { await stop(); throw new Error(log); }
    try {
      const response = await fetch(base + '/api/health');
      if (response.ok) return { base, directory, stop, getLog: () => log };
    } catch {}
    await delay(100);
  }
  await stop();
  throw new Error('Backend startup timed out: ' + log);
}

module.exports = { startBackend };
