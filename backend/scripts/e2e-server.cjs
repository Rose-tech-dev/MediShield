const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'medishield-browser-'));
process.env.MEDISHIELD_DATA_DIR = directory;
process.env.HOST = '127.0.0.1';
process.env.PORT = '3848';
process.on('exit', () => {
  const target = path.resolve(directory);
  if (path.dirname(target) !== path.resolve(os.tmpdir()) || !path.basename(target).startsWith('medishield-browser-')) return;
  if (fs.existsSync(target) && !fs.lstatSync(target).isSymbolicLink()) fs.rmSync(target, { recursive: true, force: true });
});
require('../server');
