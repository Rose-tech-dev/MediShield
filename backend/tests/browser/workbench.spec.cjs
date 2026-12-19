const { test, expect } = require('@playwright/test');
const password = 'browser-test-only passphrase 2026';

async function authenticate(page) {
  const dialog = page.locator('#auth-dialog');
  await expect(dialog).toBeVisible();
  await page.locator('#owner-password').fill(password);
  if (await page.locator('#confirm-field').isVisible()) await page.locator('#owner-confirm').fill(password);
  await page.locator('#auth-submit').click();
  await expect(dialog).not.toBeVisible();
}
async function unlock(page) {
  await page.locator('[data-account]').click();
  await authenticate(page);
}
async function go(page, engine) {
  await page.locator('[data-engine="' + engine + '"]').click();
  await expect(page.locator('#' + engine)).toBeVisible();
}
async function runExample(page, engine, result) {
  await go(page, engine);
  const form = page.locator('[data-scan="' + engine + '"]');
  await form.locator('[data-example]').click();
  await form.locator('[type="submit"]').click();
  await expect(page.locator(result)).toBeVisible();
}

test('home identity, native typography, engine preview, and responsive width', async ({ page }) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto('/');
  await page.evaluate(() => document.fonts.ready);
  await expect(page).toHaveTitle('MediShield — Security Analysis');
  await expect(page.locator('#home-title')).toHaveText('SECURITYANALYSIS');
  await expect(page.locator('#preview-index')).toHaveText('01 OF 03');
  await page.locator('#engine-preview').click();
  await expect(page.locator('#preview-index')).toHaveText('02 OF 03');
  await expect(page.locator('#preview-code')).toHaveText('hospital-login.tk');
  const typography = await page.locator('#home-title').evaluate(element => getComputedStyle(element).fontFamily);
  expect(typography).toContain('Editorial');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBeTruthy();
  expect(errors).toEqual([]);
});

test('owner setup/login and all four real scan workflows', async ({ page }) => {
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
  await page.goto('/#toolkit');
  const injection = page.locator('[data-scan="injection"]');
  await injection.locator('[data-example]').click();
  await injection.locator('[type="submit"]').click();
  await authenticate(page);
  await expect(page.locator('#inject-result')).toContainText('Sql Injection');
  await expect(page.locator('#inject-result')).toContainText('01 finding.');
  await page.locator('#inject-input').fill("O'Connor");
  await injection.locator('[type="submit"]').click();
  await expect(page.locator('#inject-result')).toContainText('00 findings.');
  await runExample(page, 'phishing', '#phish-result');
  await expect(page.locator('#phish-result')).toContainText('HEURISTIC SCORE');
  await expect(page.locator('#phish-result')).toContainText('45 / 100');
  await runExample(page, 'data', '#data-result');
  await expect(page.locator('#data-result')).toContainText('Restricted.');
  await expect(page.locator('#data-result')).not.toContainText('PAT-12345');
  await expect(page.locator('#data-result')).not.toContainText('12/05/1990');
  await runExample(page, 'full', '#full-result');
  await expect(page.locator('#full-result')).toContainText('3 engines.');
  await expect(page.locator('#full-result')).toContainText('Restricted');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBeTruthy();
  expect(errors).toEqual([]);
});

test('clear, safe result rendering, logout, and password dialog dismissal', async ({ page }) => {
  await page.goto('/#toolkit');
  await unlock(page);
  const form = page.locator('[data-scan="injection"]');
  await page.locator('#inject-input').fill('<script>window.untrustedExecuted=1</script>');
  await form.locator('[type="submit"]').click();
  await expect(page.locator('#inject-result')).toContainText('Xss');
  expect(await page.evaluate(() => window.untrustedExecuted)).toBeUndefined();
  await expect(page.locator('#inject-result script')).toHaveCount(0);
  await form.locator('[data-clear]').click();
  await expect(page.locator('#inject-input')).toHaveValue('');
  await expect(page.locator('#inject-result')).not.toBeVisible();
  await page.locator('#inject-input').fill('Patient ID');
  await form.locator('[type="submit"]').click();
  await expect(page.locator('#inject-result')).toContainText('00 findings.');
  await page.locator('[data-account]').click();
  await expect(page.locator('#inject-input')).toHaveValue('');
  await expect(page.locator('#inject-result')).not.toBeVisible();
  await page.locator('[data-account]').click();
  await expect(page.locator('#auth-dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('#auth-dialog')).not.toBeVisible();
});

test('evaluation page exposes measurements and their scope', async ({ page }) => {
  await page.goto('/#toolkit');
  await page.getByRole('link', { name: '[ VIEW EVALUATION ]', exact: true }).click();
  await expect(page.locator('#evaluation')).toBeVisible();
  await expect(page.locator('#evaluation-table tbody tr')).toHaveCount(3);
  await expect(page.locator('.evidence-count')).toHaveText('61 cases.');
  await expect(page.locator('#evaluation')).toContainText('not real-world accuracy');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBeTruthy();
});

test('signing out discards delayed scan errors without reopening authentication', async ({ page }) => {
  await page.goto('/#toolkit');
  await unlock(page);
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  await page.route('**/api/scan/injection', async route => {
    await gate;
    await route.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"Sign in to run scans.","code":"AUTH_REQUIRED"}' });
  });
  const request = page.waitForRequest('**/api/scan/injection');
  const form = page.locator('[data-scan="injection"]');
  await page.locator('#inject-input').fill('Patient ID');
  await form.locator('[type="submit"]').click();
  await request;
  await page.locator('[data-account]').click();
  await expect(page.locator('[data-account]')).toHaveText('[ UNLOCK WORKBENCH ]');
  release();
  await expect(form).not.toHaveAttribute('aria-busy', 'true');
  await expect(page.locator('#auth-dialog')).not.toBeVisible();
  await expect(page.locator('#inject-result')).not.toBeVisible();
});

test('reduced motion stops the background and the preview animation', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#ambient-canvas')).toHaveAttribute('data-frame', /\d+/);
  const frame = await page.locator('#ambient-canvas').getAttribute('data-frame');
  await page.waitForTimeout(180);
  expect(await page.locator('#ambient-canvas').getAttribute('data-frame')).toBe(frame);
  const animation = await page.locator('#engine-preview').evaluate(element => getComputedStyle(element).animationName);
  expect(animation).toBe('none');
});
