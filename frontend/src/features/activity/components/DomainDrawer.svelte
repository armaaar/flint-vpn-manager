<script lang="ts">
  import { activityApi, type Query } from '../api';
  import type { DomainDetail } from '../types';
  import BarList from './BarList.svelte';
  import { deviceName, flag, shortTime } from '../format';
  import { formatBytes } from '../../../lib/utils/format';

  interface Props { site: string | null; query: Query; onclose: () => void; ondevice?: (mac: string) => void }
  let { site, query, onclose, ondevice }: Props = $props();

  let detail: DomainDetail | null = $state(null);
  let error = $state('');

  $effect(() => {
    const s = site;
    void query.scope; void query.id; void query.range;
    detail = null; error = '';
    if (!s) return;
    activityApi.domain(s, query).then(d => { if (site === s) detail = d; })
      .catch(e => { error = (e as Error).message; });
  });

  function onKey(e: KeyboardEvent) { if (e.key === 'Escape' && site) onclose(); }
</script>

<svelte:window onkeydown={onKey} />

{#if site}
  <div class="overlay" onclick={onclose} role="presentation"></div>
  <aside class="drawer" aria-label="Domain details">
    <header>
      <div>
        <h3>{site}</h3>
        {#if detail}
          <div class="meta">
            {#if detail.category}<span class="tag">{detail.category}</span>{/if}
            {#if detail.app}<span class="tag">{detail.app}</span>{/if}
            <span>First {shortTime(detail.first_seen, true)} · last {shortTime(detail.last_seen, true)}</span>
          </div>
        {/if}
      </div>
      <button class="close" onclick={onclose} aria-label="Close">✕</button>
    </header>

    {#if error}<div class="error">{error}</div>
    {:else if !detail}<div class="muted">Loading…</div>
    {:else}
      <section>
        <h4>Devices</h4>
        <BarList
          items={detail.devices.map(d => ({ key: d.id || '?', label: deviceName(d.id, detail!.labels), value: d.queries,
                                            sub: d.bytes_down + d.bytes_up ? formatBytes(d.bytes_down + d.bytes_up) : undefined }))}
          format={v => `${v.toLocaleString()} q`}
          onselect={ondevice ? (k) => ondevice!(k) : undefined} />
      </section>
      <section>
        <h4>Names looked up</h4>
        <BarList items={detail.names.map(n => ({ key: n.qname, label: n.qname, value: n.queries,
                                                 sub: n.blocked ? `${n.blocked} blocked` : undefined }))} />
      </section>
      <section>
        <h4>Servers</h4>
        {#if detail.ips.length === 0}<div class="muted">No finished connections</div>{/if}
        <table>
          <tbody>
            {#each detail.ips as ip (ip.ip)}
              <tr>
                <td class="mono">{ip.ip}</td>
                <td>{flag(ip.country)} {[ip.city, ip.country].filter(Boolean).join(', ')}</td>
                <td class="org">{ip.org || ''}</td>
                <td class="num mono">{formatBytes(ip.bytes)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if detail.ips.some(i => i.country)}<a class="attr" href="https://db-ip.com" target="_blank" rel="noopener">IP geolocation by DB-IP</a>{/if}
      </section>
    {/if}
  </aside>
{/if}

<style>
  .overlay { position: fixed; inset: 0; background: var(--overlay-bg); z-index: 90; }
  .drawer { position: fixed; top: 0; right: 0; bottom: 0; width: min(520px, 100vw); background: var(--bg2); border-left: 1px solid var(--border); z-index: 91; overflow-y: auto; padding: 20px; box-shadow: var(--shadow-lg); }
  header { display: flex; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
  h3 { font-size: 1.1rem; word-break: break-all; }
  .meta { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; color: var(--fg3); font-size: .75rem; margin-top: 4px; }
  .tag { font-size: .7rem; padding: 1px 6px; border-radius: 3px; background: var(--bg3); color: var(--fg2); }
  .close { background: none; border: none; color: var(--fg3); font-size: 1rem; cursor: pointer; padding: 4px 8px; border-radius: var(--radius-xs); height: fit-content; }
  .close:hover { background: var(--surface2); color: var(--fg); }
  section { background: var(--surface); border-radius: var(--radius); padding: 12px; margin-bottom: 12px; }
  h4 { font-size: .75rem; text-transform: uppercase; letter-spacing: .4px; color: var(--fg3); font-weight: 500; margin: 0 0 8px 8px; }
  table { width: 100%; border-collapse: collapse; font-size: .78rem; }
  td { padding: 5px 8px; border-bottom: 1px solid var(--border); }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--font-mono); font-size: .72rem; }
  .num { text-align: right; white-space: nowrap; }
  .org { color: var(--fg3); }
  .attr { display: block; margin: 8px 0 0 8px; font-size: .68rem; color: var(--fg3); text-decoration: none; }
  .muted { color: var(--fg3); font-size: .82rem; padding: 8px; }
  .error { color: var(--red); font-size: .82rem; }
</style>
