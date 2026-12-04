import { describe, it, expect, vi, afterEach } from 'vitest';
import { render } from '@testing-library/svelte';
import { parseHash, activityHash, viewHash } from '../lib/routes';
import { deviceName, groupName, egressLabel, compact, duration, outcomeLabel, onlineTime, usageSub } from '../features/activity/format';
import { activityApi } from '../features/activity/api';
import ShareBar from '../features/activity/components/ShareBar.svelte';
import BarList from '../features/activity/components/BarList.svelte';

describe('routes', () => {
  it('parses the classic views', () => {
    expect(parseHash('').view).toBe('dashboard');
    expect(parseHash('#settings/adblock')).toMatchObject({ view: 'settings', tab: 'adblock' });
    expect(parseHash('#networks').view).toBe('networks');
  });

  it('parses activity scopes and range', () => {
    expect(parseHash('#activity/all').activity).toEqual({ scope: 'all', id: null, range: '24h' });
    expect(parseHash('#activity/device/aa%3Abb%3Acc%3Add%3Aee%3A01?range=7d').activity)
      .toEqual({ scope: 'device', id: 'aa:bb:cc:dd:ee:01', range: '7d' });
    expect(parseHash('#activity/group/g-1').activity.scope).toBe('group');
  });

  it('falls back to all when an id is missing or the scope is unknown', () => {
    expect(parseHash('#activity/device').activity.scope).toBe('all');
    expect(parseHash('#activity/planet/x').activity.scope).toBe('all');
  });

  it('round-trips activity hashes', () => {
    const h = activityHash({ scope: 'network', id: 'fvpn_iot', range: '30d' });
    expect(h).toBe('activity/network/fvpn_iot?range=30d');
    expect(parseHash('#' + h).activity).toEqual({ scope: 'network', id: 'fvpn_iot', range: '30d' });
    expect(activityHash({ scope: 'all' })).toBe('activity/all');
    expect(viewHash('settings', 'activity')).toBe('settings/activity');
    expect(viewHash('dashboard')).toBe('');
  });
});

describe('activity format', () => {
  const labels = { devices: { 'aa:bb:cc:dd:ee:01': 'Example-PC' }, groups: { g1: { name: 'Work', type: 'vpn', color: null, icon: null } }, networks: {} };

  it('formats usage rows with source and online time', () => {
    expect(onlineTime(0)).toBe('');
    expect(onlineTime(45)).toBe('45m');
    expect(onlineTime(120)).toBe('2h');
    expect(onlineTime(200)).toBe('3h 20m');
    const row = { mac: 'm', download: 2048, upload: 0, online_minutes: 90, last_online: null, source: 'connections' };
    expect(usageSub(row)).toMatch(/flows · 1h 30m online$/);
    expect(usageSub({ ...row, source: 'router', online_minutes: 0 })).not.toMatch(/flows|online/);
  });

  it('names entities with fallbacks', () => {
    expect(deviceName('aa:bb:cc:dd:ee:01', labels)).toBe('Example-PC');
    expect(deviceName('aa:bb:cc:dd:ee:02', labels)).toBe('aa:bb:cc:dd:ee:02');
    expect(deviceName(null, labels)).toBe('Unknown device');
    expect(groupName('g1', labels)).toBe('Work');
    expect(groupName(null, labels)).toBe('No group');
  });

  it('labels egress and outcomes', () => {
    expect(egressLabel('wan')).toBe('Direct (WAN)');
    expect(egressLabel('split:1')).toBe('Split VPN 1');
    expect(egressLabel('vpn:wgclient1')).toBe('VPN · wgclient1');
    expect(outcomeLabel('nxdomain')).toBe('No such domain');
    expect(egressLabel('vpn:wgclient1', { ...labels, egress: { 'vpn:wgclient1': 'Streaming' } })).toBe('VPN · Streaming');
  });

  it('formats numbers and durations', () => {
    expect(compact(950)).toBe('950');
    expect(compact(1500)).toBe('1.5k');
    expect(compact(2_500_000)).toBe('2.5M');
    expect(duration('2026-12-04T10:00:00Z', '2026-12-04T10:01:05Z')).toBe('1m 5s');
    expect(duration(null, '2026-12-04T10:00:00Z')).toBe('—');
  });
});

describe('activity api', () => {
  afterEach(() => vi.restoreAllMocks());

  it('builds scoped query strings', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(JSON.stringify({ total: 0, items: [] }), { status: 200 }));
    await activityApi.dns({ scope: 'device', id: 'aa:bb:cc:dd:ee:01', range: '7d' }, { q: 'exa', limit: 50 });
    const url = String(fetchMock.mock.calls[0][0]);
    expect(url).toContain('/api/activity/dns?');
    expect(url).toContain('scope=device');
    expect(url).toContain('id=aa%3Abb%3Acc%3Add%3Aee%3A01');
    expect(url).toContain('range=7d');
    expect(url).toContain('q=exa');
    await activityApi.summary({ scope: 'all', id: 'ignored', range: '24h' });
    expect(String(fetchMock.mock.calls[1][0])).not.toContain('id=');
  });

  it('sends capture toggles', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ capture_enabled: true }), { status: 200 }));
    await activityApi.setCapture(true);
    expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PUT', body: JSON.stringify({ enabled: true }) });
  });
});

describe('activity charts', () => {
  it('ShareBar folds the tail into Other and labels every segment', () => {
    const items = Array.from({ length: 10 }, (_, i) => ({ key: `k${i}`, label: `Item ${i}`, value: 10 - i }));
    const { container } = render(ShareBar, { props: { items, max: 3 } });
    const legend = [...container.querySelectorAll('.legend li .name')].map(n => n.textContent);
    expect(legend).toEqual(['Item 0', 'Item 1', 'Item 2', 'Other']);
    expect(container.querySelectorAll('.seg').length).toBe(4);
  });

  it('BarList shows labels and values, and an empty state', () => {
    const { container, getByText } = render(BarList, { props: { items: [{ key: 'a', label: 'example.com', value: 42 }] } });
    expect(getByText('example.com')).toBeTruthy();
    expect(getByText('42')).toBeTruthy();
    expect(container.querySelector('button').disabled).toBe(true);
    const empty = render(BarList, { props: { items: [], empty: 'Nothing yet' } });
    expect(empty.getByText('Nothing yet')).toBeTruthy();
  });
});
