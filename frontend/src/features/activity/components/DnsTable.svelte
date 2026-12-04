<script lang="ts">
  import { activityApi, type Query } from '../api';
  import type { DnsRow, Labels } from '../types';
  import { deviceName, outcomeLabel, OUTCOME_ORDER, shortTime } from '../format';

  interface Props { query: Query; onsite?: (site: string) => void }
  let { query, onsite }: Props = $props();

  const PAGE = 100;
  let search = $state('');
  let outcome = $state('');
  let offset = $state(0);
  let rows: DnsRow[] = $state([]);
  let total = $state(0);
  let labels: Labels | null = $state(null);
  let loading = $state(false);
  let error = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function load() {
    loading = true;
    error = '';
    try {
      const r = await activityApi.dns(query, { q: search.trim(), outcome, limit: PAGE, offset });
      rows = r.items; total = r.total; labels = r.labels;
    } catch (e) {
      error = (e as Error).message;
    }
    loading = false;
  }

  $effect(() => {
    // re-run when the scope, range or filters change
    void query.scope; void query.id; void query.range; void outcome; void offset;
    load();
  });

  function onSearch() {
    clearTimeout(timer);
    timer = setTimeout(() => { offset = 0; load(); }, 300);
  }
</script>

<div class="filters">
  <input type="search" placeholder="Search domain or client IP" bind:value={search} oninput={onSearch} />
  <select bind:value={outcome} onchange={() => offset = 0}>
    <option value="">All outcomes</option>
    {#each OUTCOME_ORDER as o}<option value={o}>{outcomeLabel(o)}</option>{/each}
  </select>
  <span class="count">{total.toLocaleString()} queries</span>
</div>

{#if error}<div class="error">{error}</div>{/if}
<div class="table-wrap" class:loading>
  <table>
    <thead><tr><th>Time</th><th>Device</th><th>Domain</th><th>Type</th><th>Result</th><th>Answers</th></tr></thead>
    <tbody>
      {#each rows as r, i (i + r.ts + r.qname)}
        <tr>
          <td class="mono nowrap">{shortTime(r.ts, query.range !== '1h' && query.range !== '6h')}</td>
          <td class="nowrap" title={r.client_ip}>{deviceName(r.mac, labels)}</td>
          <td class="domain">
            {#if r.site && onsite}<button class="link" onclick={() => onsite?.(r.site!)}>{r.qname}</button>{:else}{r.qname}{/if}
            {#if r.category}<span class="tag">{r.category}</span>{/if}
          </td>
          <td class="mono">{r.qtype}</td>
          <td><span class="outcome o-{r.outcome}">{outcomeLabel(r.outcome)}</span></td>
          <td class="mono answers" title={(r.answers || []).join(', ')}>{(r.answers || []).slice(0, 2).join(', ')}{(r.answers?.length || 0) > 2 ? ` +${r.answers!.length - 2}` : ''}</td>
        </tr>
      {:else}
        <tr><td colspan="6" class="empty">{loading ? 'Loading…' : 'No DNS queries in this range'}</td></tr>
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
  .filters select { width: auto; padding: 7px 12px; }
  .count { color: var(--fg3); font-size: .78rem; margin-left: auto; }
  .table-wrap { overflow-x: auto; background: var(--surface); border-radius: var(--radius); }
  .table-wrap.loading { opacity: .6; }
  table { width: 100%; border-collapse: collapse; font-size: .8rem; }
  th { text-align: left; color: var(--fg3); font-weight: 500; font-size: .72rem; text-transform: uppercase; letter-spacing: .4px; padding: 10px 12px; border-bottom: 1px solid var(--border); }
  td { padding: 7px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--font-mono); font-size: .74rem; }
  .nowrap { white-space: nowrap; }
  .domain { word-break: break-all; }
  .answers { color: var(--fg3); max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .link { text-transform: none; letter-spacing: normal; background: none; border: none; color: var(--fg); font: inherit; cursor: pointer; padding: 0; text-align: left; word-break: break-all; }
  .link:hover { color: var(--accent); text-decoration: underline; }
  .tag { margin-left: 6px; font-size: .68rem; padding: 1px 6px; border-radius: 3px; background: var(--bg3); color: var(--fg2); }
  .outcome { font-size: .72rem; white-space: nowrap; color: var(--fg2); }
  .o-blocked { color: var(--red); }
  .o-nxdomain, .o-unanswered { color: var(--amber); }
  .empty { text-align: center; color: var(--fg3); padding: 24px; }
  .error { color: var(--red); font-size: .82rem; margin-bottom: 8px; }
  .pager { display: flex; gap: 12px; align-items: center; justify-content: flex-end; margin-top: 10px; font-size: .78rem; color: var(--fg3); }
</style>
