<script lang="ts">
  import type { Summary } from '../types';
  import type { ActivityScopeKind } from '../../../lib/routes';
  import TimeSeries from './TimeSeries.svelte';
  import BarList from './BarList.svelte';
  import ShareBar from './ShareBar.svelte';
  import { compact, deviceName, egressLabel, flag, groupName, networkName, outcomeLabel, OUTCOME_ORDER, usageSub } from '../format';
  import { formatBytes } from '../../../lib/utils/format';

  interface Props {
    data: Summary;
    onsite: (site: string) => void;
    onscope: (kind: ActivityScopeKind, id: string) => void;
  }
  let { data, onsite, onscope }: Props = $props();

  const k = $derived(data.kpis);
  const kind = $derived(data.scope.kind);
  const bytesTotal = $derived(k.bytes_down + k.bytes_up);
  const unattributedPct = $derived(bytesTotal ? Math.round((k.bytes_unattributed / bytesTotal) * 100) : 0);

  const outcomes = $derived(OUTCOME_ORDER.filter(o => data.outcomes[o])
    .map(o => ({ key: o, label: outcomeLabel(o), value: data.outcomes[o] })));
  const egress = $derived(data.egress.map(e => ({ key: String(e.egress), label: egressLabel(e.egress as string, data.labels), value: Number(e.bytes || 0) })));
  const categories = $derived(data.categories.filter(c => c.category && c.category !== 'unknown')
    .map(c => ({ key: String(c.category), label: String(c.category), value: Number(c.queries || 0) })));

  const countries = $derived(data.countries.filter(c => c.country && c.country !== '??'));

  function siteItems(rows: Summary['top_sites'], by: 'queries' | 'bytes') {
    return rows.map(r => ({
      key: r.site,
      label: r.site,
      value: by === 'queries' ? r.queries : r.bytes,
      icon: flag(r.country) || undefined,
      sub: [r.category, r.app, r.blocked ? `${r.blocked} blocked` : ''].filter(Boolean).join(' · ') || undefined,
    }));
  }
</script>

<div class="kpis">
  <div class="kpi"><span class="kv">{compact(k.queries)}</span><span class="kl">DNS queries</span></div>
  <div class="kpi"><span class="kv">{compact(k.blocked)}</span><span class="kl">Blocked</span></div>
  <div class="kpi"><span class="kv">{compact(k.sites)}</span><span class="kl">Sites</span></div>
  {#if kind !== 'device'}<div class="kpi"><span class="kv">{k.devices}</span><span class="kl">Devices</span></div>{/if}
  <div class="kpi"><span class="kv">{formatBytes(k.bytes_down)}</span><span class="kl">Downloaded</span></div>
  <div class="kpi"><span class="kv">{formatBytes(k.bytes_up)}</span><span class="kl">Uploaded</span></div>
  <div class="kpi"><span class="kv">{compact(k.connections)}</span><span class="kl">Connections</span></div>
</div>

{#if unattributedPct >= 20}
  <div class="note" role="note">
    ⓘ {unattributedPct}% of traffic has no domain: the device used encrypted DNS / a hard-coded IP, or the
    connection started before its lookup was captured. It is still counted by destination IP.
  </div>
{/if}

<div class="grid2">
  <section class="card">
    <h4>DNS queries</h4>
    <TimeSeries points={data.series.map(p => ({ t: p.t, value: p.queries }))} label="Queries"
                bucketSeconds={data.range.bucket_seconds} start={data.range.start} end={data.range.end} format={compact} />
  </section>
  <section class="card">
    <h4>Downloaded</h4>
    <TimeSeries points={data.series.map(p => ({ t: p.t, value: p.bytes_down }))} label="Downloaded"
                bucketSeconds={data.range.bucket_seconds} start={data.range.start} end={data.range.end} format={formatBytes} binary />
  </section>
</div>

<div class="grid2">
  <section class="card">
    <h4>Top sites · by lookups</h4>
    <BarList items={siteItems(data.top_sites, 'queries')} onselect={onsite} format={v => `${compact(v)} q`} empty="No lookups yet" />
  </section>
  <section class="card">
    <h4>Top sites · by data</h4>
    <BarList items={siteItems(data.top_sites_by_bytes.filter(r => r.bytes > 0), 'bytes')} onselect={onsite} format={formatBytes} empty="No traffic with a known domain yet" />
  </section>
</div>

<div class="grid2">
  <section class="card">
    <h4>DNS results</h4>
    <ShareBar items={outcomes} format={compact} />
  </section>
  <section class="card">
    <h4>Traffic by route</h4>
    <ShareBar items={egress} format={formatBytes} />
  </section>
</div>

{#if categories.length || countries.length}
  <div class="grid2">
    {#if categories.length}
      <section class="card">
        <h4>Categories · by lookups</h4>
        <ShareBar items={categories} format={compact} />
      </section>
    {/if}
    {#if countries.length}
      <section class="card">
        <h4>Server countries · by data</h4>
        <BarList items={countries.map(c => ({ key: String(c.country), label: String(c.country), icon: flag(String(c.country)), value: Number(c.bytes || 0) }))} format={formatBytes} />
        <a class="attr" href="https://db-ip.com" target="_blank" rel="noopener">IP geolocation by DB-IP</a>
      </section>
    {/if}
  </div>
{/if}

<div class="grid3">
  {#if kind !== 'device'}
    <section class="card">
      <h4>Devices</h4>
      <BarList items={(data.top_devices || []).filter(d => d.id).map(d => ({ key: d.id!, label: deviceName(d.id, data.labels), value: d.bytes_down + d.bytes_up, sub: `${compact(d.queries)} q` }))}
               format={formatBytes} onselect={(mac) => onscope('device', mac)} />
    </section>
  {/if}
  {#if kind === 'all' || kind === 'network'}
    <section class="card">
      <h4>Groups</h4>
      <BarList items={(data.top_groups || []).filter(d => d.id).map(d => ({ key: d.id!, label: groupName(d.id, data.labels), icon: data.labels.groups[d.id!]?.icon || undefined, value: d.bytes_down + d.bytes_up, sub: `${compact(d.queries)} q` }))}
               format={formatBytes} onselect={(id) => onscope('group', id)} />
    </section>
  {/if}
  {#if kind === 'all' || kind === 'group'}
    <section class="card">
      <h4>Networks</h4>
      <BarList items={(data.top_networks || []).filter(d => d.id).map(d => ({ key: d.id!, label: networkName(d.id, data.labels), value: d.bytes_down + d.bytes_up, sub: `${compact(d.queries)} q` }))}
               format={formatBytes} onselect={(z) => onscope('network', z)} />
    </section>
  {/if}
  <section class="card">
    <h4 title="Router counters where the router keeps them (main LAN, includes hardware-offloaded traffic); otherwise summed connection bytes (marked “flows”), which undercount offloaded traffic">Usage</h4>
    <BarList items={data.usage.filter(u => u.download + u.upload > 0).map(u => ({ key: u.mac, label: deviceName(u.mac, data.labels), value: u.download + u.upload, sub: usageSub(u) }))}
             format={formatBytes} onselect={kind !== 'device' ? (mac) => onscope('device', mac) : undefined} empty="Needs a few minutes of capture" />
  </section>
</div>

<style>
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .kpi { background: var(--surface); border-radius: var(--radius); padding: 12px 14px; display: flex; flex-direction: column; gap: 2px; }
  .kv { font-size: 1.35rem; font-weight: 600; color: var(--fg); font-variant-numeric: tabular-nums; }
  .kl { font-size: .72rem; color: var(--fg3); text-transform: uppercase; letter-spacing: .4px; }
  .note { background: var(--bg3); border-radius: var(--radius-sm); color: var(--fg2); font-size: .78rem; padding: 8px 12px; margin-bottom: 14px; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; margin-bottom: 14px; }
  .grid3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; margin-bottom: 14px; }
  .card { background: var(--surface); border-radius: var(--radius); padding: 14px; min-width: 0; }
  .attr { display: block; margin-top: 8px; font-size: .68rem; color: var(--fg3); text-decoration: none; }
  .attr:hover { color: var(--fg2); }
  h4 { font-size: .75rem; text-transform: uppercase; letter-spacing: .4px; color: var(--fg3); font-weight: 500; margin: 0 0 10px; }
</style>
