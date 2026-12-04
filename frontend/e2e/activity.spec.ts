import { test, expect } from '@playwright/test';
import { unlockApp } from './helpers';

// Read-only: never toggles capture (that restarts the router's DNS).
test.describe('Activity Page', () => {
  test.beforeEach(async ({ page }) => {
    await unlockApp(page);
    await page.locator('.sidebar-nav a:has-text("Activity")').click();
    await expect(page.locator('.activity-page')).toBeVisible({ timeout: 5_000 });
  });

  test('shows header, scope picker and range buttons', async ({ page }) => {
    await expect(page.locator('.page-header h2')).toContainText('Activity');
    await expect(page.locator('select[aria-label="Scope"]')).toHaveValue('all');
    await expect(page.locator('.ranges .range')).toHaveCount(6);
    await expect(page).toHaveURL(/#activity\/all/);
  });

  test('range buttons update the URL', async ({ page }) => {
    await page.locator('.ranges .range:has-text("7d")').click();
    await expect(page).toHaveURL(/range=7d/);
    await expect(page.locator('.ranges .range.active')).toHaveText(/7d/i);
  });

  test('overview renders KPIs when capture has data', async ({ page }) => {
    const banner = page.locator('.banner:has-text("Activity capture is off")');
    if (await banner.isVisible()) {
      await expect(banner.locator('button:has-text("Turn on")')).toBeVisible();
      return;
    }
    await expect(page.locator('.kpi').first()).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('.kpi .kl').first()).toHaveText(/DNS queries/i);
  });

  test('DNS and Connections tabs load their tables', async ({ page }) => {
    await page.locator('.tab:has-text("DNS")').click();
    await expect(page.locator('input[placeholder*="Search domain or client IP"]')).toBeVisible();
    await expect(page.locator('table thead')).toContainText('Domain');
    await page.locator('.tab:has-text("Connections")').click();
    await expect(page.locator('table thead')).toContainText('Destination');
  });

  test('switching scope to group selects a group and updates the URL', async ({ page }) => {
    await page.locator('select[aria-label="Scope"]').selectOption('group');
    await expect(page).toHaveURL(/#activity\/group\//);
    await expect(page.locator('select[aria-label="Scope target"]')).toBeVisible();
  });

  test('settings has an Activity tab with capture status', async ({ page }) => {
    await page.goto('/#settings/activity');
    await expect(page.locator('.section-title:has-text("Activity capture")')).toBeVisible({ timeout: 10_000 });
    await expect(page.locator('.state')).toHaveText(/On|Off/);
  });
});
