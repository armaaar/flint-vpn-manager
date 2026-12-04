<script lang="ts">
  import { activityApi, type Query } from '../api';
  import type { ConnRow, Labels } from '../types';
  import { deviceName, duration, egressLabel, flag, shortTime } from '../format';
  import { formatBytes } from '../../../lib/utils/format';

  interface Props { query: Query; onsite?: (site: string) => void }
  let { query, onsite }: Props = $props();

  const PAGE = 100;
  let search = $state('');
  let offset = $state(0);
  let rows: ConnRow[] = $state([]);
  let total = $state(0);
  let labels: Labels | null = $state(null);
  let loading = $state(false);
  let error = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function load() {
    loading = true;
    error = '';
    try {
      const r = await activityApi.connections(query, { q: search.trim(), limit: PAGE, offset });
      rows = r.items; total = r.total; labels = r.labels;
    } catch (e) {
      error = (e as Error).message;
    }
    loading = false;
  }

  $effect(() => {
    void query.scope; void query.id; void query.range; void offset;
    load();
  });

  function onSearch() {
    clearTimeout(timer);
    timer = setTimeout(() => { offset = 0; load(); }, 300);
  }
</script>

<div class="filters">
  <input type="search" placeholder="Search domain or destination IP" bind:value={search} oninput={onSearch} />
  <span class="count">{total.toLocaleString()} connections</span>
</div>

{#if error}<div class="error">{error}</div>{/if}
<div class="table-wrap" class:loading>
  <table>
    <thead><tr><th>Ended</th><th>Device</th><th>Destination</th><th>Port</th><th>Via</th><th class="num">Down</th><th class="num">Up</th><th>Duration</th></tr></thead>
    <tbody>
      {#each rows as r, i (i + r.ts_end + r.dst_ip)}
        <tr>
          <td class="mono nowrap">{shortTime(r.ts_end, query.range !== '1h' && query.range !== '6h')}</td>
          <td class="nowrap" title={r.src_ip}>{deviceName(r.mac, labels)}</td>
          <td class="dest">
            {#if r.domain}
              {#if r.site && onsite}<button class="link" onclick={() => onsite?.(r.site!)}>{r.domain}</button>{:else}{r.domain}{/if}
              <span class="ip mono">{r.dst_ip}</span>
            {:else}
              <span class="mono">{r.dst_ip}</span> <span class="ip" title="No DNS lookup through the router matched this IP (DoH, hard-coded IP, or looked up before capture started)">IP only</span>
            {/if}
            {#if r.country}<span class="geo" title={[r.city, r.org].filter(Boolean).join(' · ')}>{flag(r.country)} {r.country}</span>{/if}
          </td>
          <td class="mono">{r.proto}{r.dst_port ? `/${r.dst_port}` : ''}</td>
          <td class="nowrap">{egressLabel(r.egress, labels)}</td>
          <td class="num mono">{formatBytes(r.bytes_down)}</td>
          <td class="num mono">{formatBytes(r.bytes_up)}</td>
          <td class="mono nowrap">{duration(r.ts_start, r.ts_end)}</td>
        </tr>
      {:else}
        <tr><td colspan="8" class="empty">{loading ? 'Loading…' : 'No finished connections in this range'}</td></tr>
      {/each}
    </tbody>
  </table>
</div>
{#if total > PAGE}
  <div class="pager">
    <button class="btn-outline btn-sm" disabled={offset === 0} onclick={() => offset = Math.max(0, offset - PAGE)}>Newer</button>
    <span>{offset + 1}–{Math.min(offset + PAGE, total)} of {total.toLocaleString()}</span>
    <button class="btn-outline btn-sm" disabled={offset + PAGE >= total} onclick={() => offset += PAGE}>Older</button>
  </div>
{/if}

<style>
  .filters { display: flex; gap: 8px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
  .filters input { flex: 1 1 240px; width: auto; padding: 7px 12px; }
  .count { color: var(--fg3); font-size: .78rem; margin-left: auto; }
  .table-wrap { overflow-x: auto; background: var(--surface); border-radius: var(--radius); }
  .table-wrap.loading { opacity: .6; }
  table { width: 100%; border-collapse: collapse; font-size: .8rem; }
  th { text-align: left; color: var(--fg3); font-weight: 500; font-size: .72rem; text-transform: uppercase; letter-spacing: .4px; padding: 10px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  td { padding: 7px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .num { text-align: right; }
  .mono { font-family: var(--font-mono); font-size: .74rem; }
  .nowrap { white-space: nowrap; }
  .dest { word-break: break-all; }
  .ip { color: var(--fg3); font-size: .7rem; margin-left: 6px; }
  .geo { color: var(--fg2); font-size: .72rem; margin-left: 6px; white-space: nowrap; }
  .link { text-transform: none; letter-spacing: normal; background: none; border: none; color: var(--fg); font: inherit; cursor: pointer; padding: 0; text-align: left; word-break: break-all; }
  .link:hover { color: var(--accent); text-decoration: underline; }
  .empty { text-align: center; color: var(--fg3); padding: 24px; }
  .error { color: var(--red); font-size: .82rem; margin-bottom: 8px; }
  .pager { display: flex; gap: 12px; align-items: center; justify-content: flex-end; margin-top: 10px; font-size: .78rem; color: var(--fg3); }
</style>
