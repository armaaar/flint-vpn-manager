<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { profiles, devices, showToast } from '../../lib/stores/app';
  import { api } from '../../lib/api';
  import { activityHash, type ActivityRoute, type ActivityScopeKind } from '../../lib/routes';
  import { timeAgo, formatBytes } from '../../lib/utils/format';
  import { activityApi, type Query } from './api';
  import type { CaptureStatus, Summary } from './types';
  import { RANGES, deviceName, groupName, networkName } from './format';
  import Overview from './components/Overview.svelte';
  import DnsTable from './components/DnsTable.svelte';
  import ConnectionsTable from './components/ConnectionsTable.svelte';
  import DomainDrawer from './components/DomainDrawer.svelte';

  interface Props { route: ActivityRoute; onback: () => void }
  let { route, onback }: Props = $props();

  const POLL_MS = 30_000;
  const tabs = [
    { id: 'overview', label: 'Overview', icon: '📊' },
    { id: 'dns', label: 'DNS', icon: '🔎' },
    { id: 'connections', label: 'Connections', icon: '🔌' },
  ];
  let tab = $state('overview');
  let summary: Summary | null = $state(null);
  let status: CaptureStatus | null = $state(null);
  let loading = $state(false);
  let error = $state('');
  let site: string | null = $state(null);
  let toggling = $state(false);
  let networks: { id: string; name: string }[] = $state([]);
  let timer: ReturnType<typeof setInterval> | undefined;

  const query: Query = $derived({ scope: route.scope, id: route.id, range: route.range });

  const scopeTitle = $derived.by(() => {
    const labels = summary?.labels ?? null;
    if (route.scope === 'device') return deviceName(route.id, labels) === route.id
      ? ($devices.find(d => d.mac === route.id)?.display_name || route.id || '') : deviceName(route.id, labels);
    if (route.scope === 'group') return $profiles.find(p => p.id === route.id)?.name || groupName(route.id, labels);
    if (route.scope === 'network') return networks.find(n => n.id === route.id)?.name || networkName(route.id, labels);
    return 'Whole network';
  });

  function go(next: Partial<ActivityRoute>) {
    window.location.hash = activityHash({ ...route, ...next });
  }

  function setScope(kind: ActivityScopeKind, id: string | null = null) {
    site = null;
    go({ scope: kind, id });
  }

  async function loadSummary() {
    loading = true;
    try {
      summary = await activityApi.summary(query);
      error = '';
    } catch (e) {
      error = (e as Error).message;
    }
    loading = false;
  }

  async function loadStatus() {
    try { status = await activityApi.status(); } catch { /* shown via summary error */ }
  }

  async function loadNetworks() {
    try {
      const data = await api.getNetworks() as unknown as { networks?: { id: string; ssids?: { name: string }[] }[] };
      networks = (data.networks || []).map(n => ({
        id: n.id, name: (n.ssids || []).map(s => s.name).filter(Boolean).join(' / ') || n.id,
      }));
    } catch { networks = []; }
  }

  async function setCapture(on: boolean) {
    toggling = true;
    try {
      status = await activityApi.setCapture(on);
      showToast(on ? 'Activity capture on — first data within a minute' : 'Activity capture off');
    } catch (e) {
      showToast((e as Error).message, true);
    }
    toggling = false;
  }

  $effect(() => {
    void query.scope; void query.id; void query.range;
    loadSummary();
  });

  function poll() {
    if (document.visibilityState !== 'visible') return;
    loadStatus();
    if (tab === 'overview') loadSummary();
  }

  onMount(() => {
    loadStatus();
    loadNetworks();
    timer = setInterval(poll, POLL_MS);
  });
  onDestroy(() => clearInterval(timer));

  function idsFor(kind: ActivityScopeKind): { id: string; name: string }[] {
    if (kind === 'group') return $profiles.map(p => ({ id: p.id, name: `${p.icon || ''} ${p.name}`.trim() }));
    if (kind === 'device') return [...$devices].sort((a, b) => a.display_name.localeCompare(b.display_name))
      .map(d => ({ id: d.mac, name: d.display_name }));
    if (kind === 'network') return networks;
    return [];
  }
  const scopeIds = $derived(idsFor(route.scope));

  // A kind picked before its list loaded: select its first entry once it arrives.
  let pendingKind: ActivityScopeKind | null = $state(null);
  $effect(() => {
    if (!pendingKind) return;
    const first = idsFor(pendingKind)[0];
    if (first) {
      const kind = pendingKind;
      pendingKind = null;
      setScope(kind, first.id);
    }
  });

  function onKindChange(e: Event) {
    const kind = (e.currentTarget as HTMLSelectElement).value as ActivityScopeKind;
    if (kind === 'all') { pendingKind = null; return setScope('all'); }
    pendingKind = kind;
  }
</script>

<div class="activity-page">
  <div class="page-header">
    <button class="back-btn" onclick={onback} title="Back to Dashboard">← Back</button>
    <h2>Activity <span class="scope-title">· {scopeTitle}</span></h2>
    {#if status?.capture_enabled}
      <span class="live" title="Last pulled from the router">
        <span class="dot" class:ok={status.service_running}></span>
        {status.last_collect ? `Updated ${timeAgo(status.last_collect)}` : 'Waiting for data'}
      </span>
    {/if}
  </div>

  {#if status && !status.capture_enabled}
    <div class="banner">
      <div>
        <b>Activity capture is off.</b>
        Turn it on to record DNS lookups, connections and usage per device. The router buffers up to
        50 MB while this app is offline. DNS restarts once (a few seconds).
      </div>
      <button class="btn-primary btn-sm" disabled={toggling} onclick={() => setCapture(true)}>
        {toggling ? 'Turning on…' : 'Turn on'}
      </button>
    </div>
  {:else if status && !status.service_running}
    <div class="banner warn">⚠ Capture is on but the router service isn't running — it is repaired automatically within 10 minutes.</div>
  {:else if status?.last_result?.safety_tripped}
    <div class="banner warn">⚠ Capture was switched off because router logs grew while the collector was down.</div>
  {/if}

  <div class="controls">
    <div class="scope">
      <select value={pendingKind || route.scope} onchange={onKindChange} aria-label="Scope">
        <option value="all">Whole network</option>
        <option value="network">Network</option>
        <option value="group">Group</option>
        <option value="device">Device</option>
      </select>
      {#if pendingKind}
        <select disabled aria-label="Scope target"><option>Loading…</option></select>
      {:else if route.scope !== 'all'}
        <select value={route.id} onchange={(e) => setScope(route.scope, (e.currentTarget as HTMLSelectElement).value)} aria-label="Scope target">
          {#if route.id && !scopeIds.some(s => s.id === route.id)}<option value={route.id}>{scopeTitle}</option>{/if}
          {#each scopeIds as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
        </select>
      {/if}
    </div>
    <div class="ranges" role="group" aria-label="Time range">
      {#each RANGES as r}
        <button class="range" class:active={route.range === r.id} onclick={() => go({ range: r.id })}>{r.label}</button>
      {/each}
    </div>
  </div>

  <div class="tab-bar">
    {#each tabs as t}
      <button class="tab" class:active={tab === t.id} onclick={() => tab = t.id}>
        <span class="tab-icon">{t.icon}</span>{t.label}
      </button>
    {/each}
  </div>

  {#if error}<div class="error">{error}</div>{/if}

  {#if tab === 'overview'}
    {#if summary}
      <div class:stale={loading}>
        <Overview data={summary} onsite={(s) => site = s} onscope={(k, id) => setScope(k, id)} />
      </div>
      {#if status}
        <div class="footer">
          {status.store.dns_queries.toLocaleString()} lookups · {status.store.connections.toLocaleString()} connections stored
          ({formatBytes(status.store.db_bytes)}) · router buffer {status.router.spool_files} chunk(s)
          {#if status.router.dropped_chunks} · {status.router.dropped_chunks} dropped by the router's size cap{/if}
        </div>
      {/if}
    {:else if loading}
      <div class="muted">Loading…</div>
    {/if}
  {:else if tab === 'dns'}
    <DnsTable {query} onsite={(s) => site = s} />
  {:else}
    <ConnectionsTable {query} onsite={(s) => site = s} />
  {/if}
</div>

<DomainDrawer {site} {query} onclose={() => site = null} ondevice={(mac) => setScope('device', mac)} />

<style>
  .activity-page { max-width: 1200px; margin: 0 auto; padding: 20px; }
  .page-header { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
  .page-header h2 { margin: 0; font-size: 1.3rem; color: var(--fg); }
  .scope-title { color: var(--fg2); font-weight: 400; }
  .back-btn { background: none; border: none; color: var(--accent); cursor: pointer; font-size: 1rem; padding: 4px 8px; border-radius: var(--radius-xs); }
  .back-btn:hover { background: var(--accent-bg); }
  .live { margin-left: auto; display: flex; align-items: center; gap: 6px; font-size: .75rem; color: var(--fg3); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--amber); }
  .dot.ok { background: var(--green); }
  .banner { display: flex; gap: 16px; align-items: center; justify-content: space-between; background: var(--accent-bg); border-radius: var(--radius-sm); padding: 12px 16px; margin-bottom: 16px; font-size: .84rem; color: var(--fg2); }
  .banner b { color: var(--fg); }
  .banner.warn { background: var(--amber-bg); }
  .controls { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin-bottom: 12px; }
  .scope { display: flex; gap: 8px; flex-wrap: wrap; }
  .scope select { min-width: 160px; width: auto; padding: 7px 12px; }
  .ranges { display: flex; gap: 2px; background: var(--surface); border-radius: var(--radius-sm); padding: 3px; }
  .range { background: none; border: none; color: var(--fg3); padding: 5px 12px; border-radius: var(--radius-xs); cursor: pointer; font-size: .78rem; font-weight: 500; text-transform: uppercase; letter-spacing: 0.2px; }
  .range:hover { color: var(--fg); }
  .range.active { background: var(--surface2); color: var(--fg); }
  .tab-bar { display: flex; gap: 2px; border-bottom: 2px solid var(--border); margin-bottom: 16px; flex-wrap: wrap; }
  .tab { background: none; border: none; border-bottom: 2px solid transparent; margin-bottom: -2px; padding: 10px 16px; color: var(--fg3); font-size: .85rem; font-weight: 500; cursor: pointer; transition: var(--transition); white-space: nowrap; display: flex; align-items: center; gap: 6px; }
  .tab:hover { color: var(--fg); }
  .tab.active { color: var(--accent); border-bottom-color: var(--accent); }
  .tab-icon { font-size: .9rem; }
  .stale { opacity: .7; transition: opacity var(--transition); }
  .footer { color: var(--fg3); font-size: .72rem; margin-top: 4px; }
  .muted { color: var(--fg3); padding: 24px; }
  .error { color: var(--red); font-size: .84rem; margin-bottom: 12px; }
</style>
