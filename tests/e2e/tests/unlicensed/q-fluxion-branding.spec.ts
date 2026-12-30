import { expect, test } from '@playwright/test';

const locales = ['ar', 'de', 'en', 'es', 'fr', 'it', 'pt', 'ru', 'th', 'zh'];
const logoPath = '/static/fluxion-logo.svg';

test('Fluxion name and logo appear on every translated login page', async ({ page }) => {
  for (const locale of locales) {
    await page.goto(`/login?lang=${locale}`);
    await expect(page.locator('html')).toHaveAttribute('lang', locale);
    await expect(page).toHaveTitle(/ · Fluxion\b/);
    await expect(page.getByRole('banner').getByRole('link', { name: /^Fluxion\b/ })).toBeVisible();
    const logo = page.locator(`header img[src="${logoPath}"]`);
    await expect(logo).toBeVisible();
    await expect(logo).toHaveJSProperty('complete', true);
    expect(await logo.evaluate((image: HTMLImageElement) => image.naturalWidth)).toBeGreaterThan(0);
    await expect(page.locator(`link[rel="icon"][href="${logoPath}"]`)).toHaveCount(1);
    await expect(page.locator('body')).not.toContainText('Forseti');
  }

  const logo = await page.request.get(logoPath);
  expect(logo.ok()).toBeTruthy();
  expect(logo.headers()['content-type']).toBe('image/svg+xml');
});

test('default legal links use the canonical Fluxion policies', async ({ page }) => {
  const origin = 'https://llm.fluxion-sys.ai';
  for (const path of ['/terms', '/privacy']) {
    const response = await page.request.get(`${path}?lang=zh`, { maxRedirects: 0 });
    expect(response.status()).toBe(307);
    expect(response.headers()['location']).toBe(`${origin}${path}`);
  }

  await page.goto('/login');
  const footer = page.getByRole('contentinfo');
  await expect(footer).toContainText(`@ ${new Date().getUTCFullYear()} Fluxion`);
  await expect(footer).not.toContainText(/Franz Geffke|\bv\d+\.\d+\.\d+\b/);
  await expect(footer.getByRole('link')).toHaveCount(2);
  await expect(footer.locator('a[href="/terms"]')).toBeVisible();
  await expect(footer.locator('a[href="/privacy"]')).toBeVisible();
});
