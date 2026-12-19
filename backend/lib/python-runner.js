const path = require('node:path');
const { spawn } = require('node:child_process');
const { HttpError } = require('./errors');

function createPythonRunner(options = {}) {
  const python = options.python || process.env.PYTHON || (process.platform === 'win32' ? 'py' : 'python3');
  const script = options.script || path.join(__dirname, '../../medishield_cli.py');
  const timeoutMs = options.timeoutMs || 8000;
  const maxOutputBytes = options.maxOutputBytes || 1024 * 1024;
  const maxConcurrent = options.maxConcurrent || 4;
  const children = new Set();
  let active = 0;
  function run(command, request) {
    if (!['inject', 'phish', 'data', 'sbom'].includes(command)) return Promise.reject(new HttpError(400, 'INVALID_SCAN', 'Unsupported scan type.'));
    if (active >= maxConcurrent) return Promise.reject(new HttpError(503, 'SCANNER_BUSY', 'All scan slots are busy. Try again shortly.'));
    active += 1;
    return new Promise((resolve, reject) => {
      let child, timer, finished = false, bytes = 0, stdout = '';
      const finish = (error, value) => {
        if (finished) return;
        finished = true;
        clearTimeout(timer);
        active -= 1;
        if (child) children.delete(child);
        if (error) reject(error);
        else resolve(value);
      };
      const terminate = error => {
        if (finished) return;
        if (child) child.kill();
        finish(error);
      };
      try {
        child = spawn(python, [script, command, '--request-stdin', '--json'], {
          cwd: path.join(__dirname, '../..'), windowsHide: true,
          stdio: ['pipe', 'pipe', 'pipe'],
          env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' },
        });
        children.add(child);
        timer = setTimeout(() => terminate(new HttpError(504, 'SCANNER_TIMEOUT', 'The scan exceeded its time limit. Try a shorter input.')), timeoutMs);
        const collect = (chunk, isOutput) => {
          bytes += chunk.length;
          if (bytes > maxOutputBytes) terminate(new HttpError(502, 'SCANNER_OUTPUT_LIMIT', 'The scan exceeded its output limit.'));
          else if (isOutput) stdout += chunk.toString('utf8');
        };
        child.stdout.on('data', chunk => collect(chunk, true));
        child.stderr.on('data', chunk => collect(chunk, false));
        child.on('error', () => finish(new HttpError(503, 'SCANNER_UNAVAILABLE', 'Python could not be started. Check the configured Python executable.')));
        child.stdin.on('error', () => {});
        child.on('close', code => {
          if (finished) return;
          if (code !== 0) return finish(new HttpError(502, 'SCANNER_FAILED', 'The scanner could not complete this request.'));
          try {
            const result = JSON.parse(stdout);
            if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('Invalid result');
            finish(null, result);
          } catch { finish(new HttpError(502, 'SCANNER_INVALID_OUTPUT', 'The scanner returned an invalid response.')); }
        });
        // Send payloads through stdin, never through visible process arguments.
        child.stdin.end(JSON.stringify(request));
      } catch { finish(new HttpError(503, 'SCANNER_UNAVAILABLE', 'Python could not be started.')); }
    });
  }
  return { run, activeCount: () => active, close: () => { for (const child of children) child.kill(); } };
}
module.exports = { createPythonRunner };
