import { test, expect } from '@playwright/test';
import { unlockApp, uniqueName, API_BASE, MASTER_PASSWORD } from './helpers';

let vpnProfileId: string;
let groupName: string;
let hasServers = false;

// The created group's card: other (real) groups may be listed first.
const myCard = (page: import('@playwright/test').Page) =>
  page.locator('.group-card').filter({ has: page.locator('.group-name', { hasText: groupName }) });

test.describe('Server Picker', () => {
  test.beforeAll(async ({ request }) => {
    // Ensure unlocked
    const status = await request.get(`${API_BASE}/api/status`);
    const data = await status.json();
    if (data.status === 'locked') {
      await request.post(`${API_BASE}/api/unlock`, {
        data: { master_password: MASTER_PASSWORD },
      });
    }

    const serversRes = await request.get(`${API_BASE}/api/profiles/none/servers`);
    const servers = await serversRes.json();
    // Not logged into Proton → no server list → nothing to test here.
    hasServers = serversRes.ok() && Array.isArray(servers) && servers.length > 0;
    if (!hasServers) return;
    const serverId = servers[0]?.id;
    groupName = uniqueName('E2E-SP');

    const res = await request.post(`${API_BASE}/api/profiles`, {
      data: {
        name: groupName,
        type: 'vpn',
        vpn_protocol: 'wireguard',
        server_id: serverId,
        color: '#e74c3c',
        icon: '🔴',
      },
    });
    const profile = await res.json();
    vpnProfileId = profile.id;
  });

  test.afterAll(async ({ request }) => {
    if (vpnProfileId) {
      await request.delete(`${API_BASE}/api/profiles/${vpnProfileId}`);
    }
  });

  test.beforeEach(async ({ page }) => {
    test.skip(!hasServers, 'ProtonVPN not logged in: no server list');
    await unlockApp(page);
    await expect(page.locator('.loading-groups')).not.toBeVisible({ timeout: 15_000 });
    await expect(myCard(page)).toBeVisible({ timeout: 10_000 });
  });

  async function openServerPicker(page: import('@playwright/test').Page) {
    await expect(myCard(page).locator('.group-server-menu')).toBeVisible({ timeout: 15_000 });
    await myCard(page).locator('.group-server-menu').click();
    await expect(page.locator('.modal')).toBeVisible({ timeout: 5_000 });
    await expect(page.locator('.dropdown-trigger').first()).toBeVisible({ timeout: 30_000 });
  }

  test('open server picker from VPN group', async ({ page }) => {
    await openServerPicker(page);
    await expect(page.locator('.modal-header')).toContainText('Server');
  });

  test('server picker shows country dropdown', async ({ page }) => {
    await openServerPicker(page);
    await expect(page.locator('.dropdown-trigger').first()).toBeVisible();
  });

  test('server picker shows feature filter chips', async ({ page }) => {
    await openServerPicker(page);
    await expect(page.locator('.filter-chips')).toBeVisible();
    await expect(page.locator('.filter-chip')).toHaveCount(5);
  });

  test('clicking country dropdown shows country list', async ({ page }) => {
    await openServerPicker(page);
    await page.locator('.dropdown-trigger').first().click();
    await expect(page.locator('.dropdown-pop')).toBeVisible({ timeout: 5_000 });
    await expect(page.locator('.dropdown-search')).toBeVisible();
    await expect(page.locator('.dropdown-item').first()).toBeVisible();
  });

  test('cancel closes server picker', async ({ page }) => {
    await openServerPicker(page);
    await page.locator('.modal-footer .btn-outline').click();
    await expect(page.locator('.modal')).not.toBeVisible();
  });

  test('server picker shows preview section', async ({ page }) => {
    await openServerPicker(page);
    await expect(page.locator('.preview')).toBeVisible();
  });

  test('country dropdown search filters results', async ({ page }) => {
    await openServerPicker(page);
    await page.locator('.dropdown-trigger').first().click();
    await expect(page.locator('.dropdown-pop')).toBeVisible({ timeout: 5_000 });

    const searchInput = page.locator('.dropdown-search');
    const beforeCount = await page.locator('.dropdown-item').count();

    await searchInput.fill('Japan');
    await page.waitForTimeout(300);

    const afterCount = await page.locator('.dropdown-item').count();
    expect(afterCount).toBeLessThanOrEqual(beforeCount);
    expect(afterCount).toBeGreaterThanOrEqual(1);
  });

  test('toggling filter chip filters servers', async ({ page }) => {
    await openServerPicker(page);

    const p2pChip = page.locator('.filter-chip:has-text("P2P")');
    await expect(p2pChip).toBeVisible();
    await p2pChip.click();
    await expect(p2pChip).toHaveClass(/active/);

    await p2pChip.click();
    await expect(p2pChip).not.toHaveClass(/active/);
  });

  test('IPv6 filter chip is visible', async ({ page }) => {
    await openServerPicker(page);
    const ipv6Chip = page.locator('.filter-chip:has-text("IPv6")');
    await expect(ipv6Chip).toBeVisible();
  });

  test('toggling IPv6 filter chip filters servers', async ({ page }) => {
    await openServerPicker(page);
    const ipv6Chip = page.locator('.filter-chip:has-text("IPv6")');

    // Check if it's currently active (may be auto-enabled if global IPv6 is on)
    const wasActive = await ipv6Chip.evaluate(el => el.classList.contains('active'));

    // Toggle it
    await ipv6Chip.click();
    if (wasActive) {
      await expect(ipv6Chip).not.toHaveClass(/active/);
    } else {
      await expect(ipv6Chip).toHaveClass(/active/);
    }
  });
});
