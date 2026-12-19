import { api } from './js/api.js';
import { renderReport, renderError, renderEvaluation } from './js/render.js';
import { startAmbient } from './js/background.js';

const modules = {
  injection: { result: 'inject-result', input: "admin' OR 1=1--" },
  phishing: { result: 'phish-result', url: 'http://hospital-login.tk/verify' },
  data: { result: 'data-result', input: 'Patient MRN: PAT-12345 DOB: 12/05/1990' },
  sbom: { result: 'sbom-result', sbom: JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components: [{ 'bom-ref': 'demo-lib', type: 'library', name: 'demo-clinical-library', version: '1.2.0', purl: 'pkg:npm/demo-clinical-library@1.2.0' }], vulnerabilities: [{ id: 'DEMO-2026-0001', description: 'Synthetic example advisory for demonstrating SBOM triage.', ratings: [{ severity: 'high', score: 8.1 }], affects: [{ ref: 'demo-lib' }] }] }, null, 2) },
  full: { result: 'full-result', input: "admin' OR 1=1-- Patient MRN: PAT-12345 DOB: 12/05/1990", url: 'http://hospital-login.tk/verify' },
};
const state = { configured: false, authenticated: false, ready: false, pending: null, preview: 0, evaluation: false, generation: 0 };
const dialog = document.getElementById('auth-dialog');
const authForm = document.getElementById('auth-form');
const announce = text => { document.getElementById('app-announcement').textContent = text; };
startAmbient(document.getElementById('ambient-canvas'));

function fitTitles() {
  for (const title of document.querySelectorAll('.fit-line')) {
    if (title.closest('[hidden]') || (title.classList.contains('hero-title') && window.innerWidth <= 700)) {
      title.style.removeProperty('font-size');
      continue;
    }
    const target = title.classList.contains('hero-title') ? window.innerWidth : window.innerWidth - (window.innerWidth <= 700 ? 32 : 48);
    title.style.fontSize = '100px';
    const width = title.getBoundingClientRect().width;
    if (width) title.style.fontSize = (100 * target / width) + 'px';
  }
}
function route() {
  const hash = location.hash.slice(1);
  const engine = modules[hash] ? hash : 'injection';
  const view = modules[hash] || hash === 'toolkit' ? 'toolkit' : hash === 'evaluation' ? 'evaluation' : 'home';
  for (const id of ['home', 'toolkit', 'evaluation']) document.getElementById(id).hidden = id !== view;
  for (const [id, config] of Object.entries(modules)) {
    document.getElementById(id).hidden = id !== engine;
    const result = document.getElementById(config.result);
    result.hidden = id !== engine || !result.childElementCount;
  }
  document.querySelectorAll('[data-engine]').forEach(link => {
    if (view === 'toolkit' && link.dataset.engine === engine) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  document.querySelectorAll('[data-view]').forEach(link => {
    const selected = (view === 'home' && link.dataset.view === 'index') || (view === 'toolkit' && link.dataset.view === 'toolkit');
    if (selected) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  });
  fitTitles();
  window.scrollTo({ top: 0, behavior: 'instant' });
  if (hash === 'features') document.getElementById('features-title').scrollIntoView({ behavior: 'instant', block: 'start' });
  if (view === 'evaluation' && !state.evaluation) loadEvaluation();
}
window.addEventListener('hashchange', route);
window.addEventListener('resize', fitTitles);
document.fonts.ready.then(fitTitles);
route();

function updateCounts(form) {
  const input = form.querySelector('textarea');
  const output = form.querySelector('output');
  if (input && output) output.value = input.value.length.toLocaleString() + ' / ' + (input.maxLength > 0 ? input.maxLength : 12000).toLocaleString();
}
function updateAccountButtons() {
  document.querySelectorAll('[data-account]').forEach(button => {
    button.textContent = state.authenticated ? 'Sign out' : 'Unlock workspace';
  });
}
async function refreshSession() {
  const session = await api('/api/auth/status');
  Object.assign(state, session, { ready: true });
  updateAccountButtons();
}
function openAuth(pending = null) {
  state.pending = pending;
  const setup = !state.configured;
  authForm.reset();
  document.getElementById('auth-title').textContent = setup ? 'Make it yours.' : 'Welcome back.';
  document.getElementById('auth-description').textContent = setup ? 'Create an owner password to run scans. Use at least 12 characters.' : 'Enter your owner password to unlock the local workbench.';
  document.getElementById('confirm-field').hidden = !setup;
  document.getElementById('owner-confirm').required = setup;
  document.getElementById('owner-password').autocomplete = setup ? 'new-password' : 'current-password';
  document.getElementById('auth-submit').textContent = setup ? 'Create password' : 'Sign in';
  document.getElementById('auth-error').textContent = '';
  dialog.showModal();
  document.getElementById('owner-password').focus();
}
document.getElementById('auth-close').addEventListener('click', () => { state.pending = null; dialog.close(); });
dialog.addEventListener('cancel', () => { state.pending = null; });
authForm.addEventListener('submit', async event => {
  event.preventDefault();
  const password = document.getElementById('owner-password').value;
  const confirm = document.getElementById('owner-confirm').value;
  const error = document.getElementById('auth-error');
  if (!state.configured && password !== confirm) { error.textContent = 'The passwords do not match.'; return; }
  const submit = document.getElementById('auth-submit');
  submit.disabled = true;
  error.textContent = '';
  try {
    await api(state.configured ? '/api/auth/login' : '/api/auth/setup', { password });
    state.configured = true;
    state.authenticated = true;
    updateAccountButtons();
    const pending = state.pending;
    state.pending = null;
    authForm.reset();
    dialog.close();
    announce('Workbench unlocked.');
    if (pending) pending();
  } catch (failure) { error.textContent = failure.message; }
  finally { submit.disabled = false; }
});
document.querySelectorAll('[data-account]').forEach(button => button.addEventListener('click', async () => {
  if (!state.ready) { try { await refreshSession(); } catch { announce('The local service could not be reached.'); return; } }
  if (!state.authenticated) return openAuth();
  try {
    await api('/api/auth/logout', {});
    state.generation += 1;
    state.authenticated = false;
    for (const form of document.querySelectorAll('.scan-form')) { form.reset(); updateCounts(form); }
    for (const config of Object.values(modules)) { const result = document.getElementById(config.result); result.replaceChildren(); result.hidden = true; }
    updateAccountButtons();
    announce('Signed out. Input fields and results have been cleared.');
  } catch (failure) { announce(failure.message); }
}));

async function runScan(form) {
  const kind = form.dataset.scan;
  const result = document.getElementById(modules[kind].result);
  if (!state.ready) { try { await refreshSession(); } catch (error) { renderError(result, error.message); return; } }
  if (!state.authenticated) return openAuth(() => runScan(form));
  const payload = {};
  for (const field of form.querySelectorAll('textarea,input:not([type="file"])')) if (field.value.trim()) payload[field.name] = field.value.trim();
  if (kind === 'sbom') {
    const selectedFile = form.querySelector('[data-sbom-file]').files[0];
    if (selectedFile) {
      if (selectedFile.size > 512000) { renderError(result, 'SBOM files must be 512 KB or smaller.'); return; }
      try { payload.sbom = await selectedFile.text(); }
      catch { renderError(result, 'The selected SBOM file could not be read.'); return; }
    }
    if (!payload.sbom) { renderError(result, 'Choose an SBOM file or paste SBOM JSON.'); return; }
    if (payload.sbom.length > 512000) { renderError(result, 'SBOM content must be 512 KB or smaller.'); return; }
    payload.device_criticality = form.querySelector('[name="device_criticality"]').value;
  } else if (!payload.input && !payload.url) { renderError(result, 'Enter text or a URL before running a scan.'); return; }
  const controls = [...form.querySelectorAll('button,input,textarea,select')];
  const generation = state.generation;
  const submit = form.querySelector('[type="submit"]');
  controls.forEach(control => { control.disabled = true; });
  form.setAttribute('aria-busy', 'true');
  submit.textContent = kind === 'sbom' ? 'Reviewing…' : 'Scanning…';
  try {
    const report = await api('/api/scan/' + (kind === 'data' ? 'data' : kind), payload);
    if (!state.authenticated || generation !== state.generation) return;
    renderReport(result, kind, report);
    if (document.getElementById(kind).hidden) result.hidden = true;
    announce('Scan complete. Results are ready.');
  } catch (failure) {
    if (!state.authenticated || generation !== state.generation) return;
    if (failure.status === 401) {
      state.authenticated = false;
      updateAccountButtons();
      openAuth(() => runScan(form));
    } else {
      renderError(result, failure.message);
      if (document.getElementById(kind).hidden) result.hidden = true;
    }
  } finally {
    controls.forEach(control => { control.disabled = false; });
    form.removeAttribute('aria-busy');
    submit.textContent = kind === 'sbom' ? 'Review SBOM' : 'Run scan';
  }
}
document.querySelectorAll('.scan-form').forEach(form => {
  form.addEventListener('input', () => updateCounts(form));
  form.addEventListener('submit', event => { event.preventDefault(); runScan(form); });
  form.querySelector('[data-example]').addEventListener('click', () => {
    const example = modules[form.dataset.scan];
    for (const field of form.querySelectorAll('textarea,input:not([type="file"])')) field.value = example[field.name] || '';
    const file = form.querySelector('[data-sbom-file]');
    if (file) file.value = '';
    updateCounts(form);
  });
  form.querySelector('[data-clear]').addEventListener('click', () => {
    form.reset();
    updateCounts(form);
    const result = document.getElementById(modules[form.dataset.scan].result);
    result.replaceChildren();
    result.hidden = true;
    form.querySelector('textarea').focus();
  });
});
async function loadEvaluation() {
  const target = document.getElementById('evaluation-table');
  try { renderEvaluation(target, await api('/api/evaluation')); state.evaluation = true; }
  catch (failure) { target.textContent = failure.message; }
}
refreshSession().catch(() => { announce('The local service could not be reached.'); });
