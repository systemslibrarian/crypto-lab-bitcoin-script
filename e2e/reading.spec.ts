import { expect, test } from '@playwright/test';

for (const width of [1280, 390, 320]) {
  test(`reading and card grids fit at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('.');
    const reading = page.locator('#further-reading');
    await expect(reading.getByRole('heading', { name: 'Further reading', exact: true })).toBeVisible();
    expect(await reading.evaluate(el => el.closest('main, details, [hidden]') === null)).toBe(true);
    await expect(reading.getByRole('listitem')).toHaveCount(9);
    const links = await reading.getByRole('link').evaluateAll(nodes => nodes.map(n => ({
      href: n.getAttribute('href'), text: n.textContent?.trim(),
    })));
    expect(links).toEqual([
      { href: 'https://doi.org/10.17487/RFC6979', text: 'doi:10.17487/RFC6979' },
      { href: 'https://doi.org/10.1007/978-3-030-32101-7_1', text: 'doi:10.1007/978-3-030-32101-7_1' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.180-4', text: 'doi:10.6028/NIST.FIPS.180-4' },
      { href: 'https://bips.dev/66/', text: 'Official BIP (no DOI listed)' },
      { href: 'https://doi.org/10.1007/978-3-319-11212-1_18', text: 'doi:10.1007/978-3-319-11212-1_18' },
      { href: 'https://bips.dev/341/', text: 'Official BIP (no DOI listed)' },
      { href: 'https://doi.org/10.1007/3-540-60865-6_44', text: 'doi:10.1007/3-540-60865-6_44' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.186-5', text: 'doi:10.6028/NIST.FIPS.186-5' },
      { href: 'https://doi.org/10.1007/978-3-319-89722-6_9', text: 'doi:10.1007/978-3-319-89722-6_9' },
    ]);
    const grids = page.locator('.playground-grid');
    expect(await grids.count()).toBeGreaterThan(0);
    expect(await grids.evaluateAll(nodes => nodes.every(grid => {
      const bounds = grid.getBoundingClientRect();
      return [...grid.children].every(child => {
        const rect = child.getBoundingClientRect();
        return rect.width === 0 || (rect.left >= bounds.left - 0.5 && rect.right <= bounds.right + 0.5);
      });
    }))).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}
