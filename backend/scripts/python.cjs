const path = require('node:path');
const { spawnSync } = require('node:child_process');
const python = process.env.PYTHON || (process.platform === 'win32' ? 'py' : 'python3');
const result = spawnSync(python, ['-X', 'utf8', ...process.argv.slice(2)], {
  cwd: path.join(__dirname, '../..'), stdio: 'inherit', windowsHide: true,
});
if (result.error) console.error('Python could not be started. Set PYTHON to your Python executable.');
process.exitCode = result.status === null ? 1 : result.status;
