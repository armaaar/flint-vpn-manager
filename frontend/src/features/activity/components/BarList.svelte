<script lang="ts">
  /** Ranked horizontal bars (one hue = magnitude). Label + value always visible. */
  export interface BarItem { key: string; label: string; value: number; sub?: string; icon?: string; title?: string }
  interface Props {
    items: BarItem[];
    format?: (v: number) => string;
    onselect?: (key: string) => void;
    empty?: string;
  }
  let { items, format = (v: number) => v.toLocaleString(), onselect, empty = 'No data' }: Props = $props();
  const max = $derived(Math.max(1, ...items.map(i => i.value)));
</script>

{#if items.length === 0}
  <div class="empty">{empty}</div>
{:else}
  <ul class="bars">
    {#each items as it (it.key)}
      <li>
        <button class="row" class:clickable={!!onselect} disabled={!onselect}
                title={it.title || `${it.label}: ${format(it.value)}`}
                onclick={() => onselect?.(it.key)}>
          <span class="label">
            {#if it.icon}<span class="icon">{it.icon}</span>{/if}
            <span class="name">{it.label}</span>
            {#if it.sub}<span class="sub">{it.sub}</span>{/if}
          </span>
          <span class="value">{format(it.value)}</span>
          <span class="track"><span class="fill" style="width:{Math.max(1, (it.value / max) * 100)}%"></span></span>
        </button>
      </li>
    {/each}
  </ul>
{/if}

<style>
  .bars { list-style: none; display: flex; flex-direction: column; gap: 2px; }
  .row { text-transform: none; letter-spacing: normal; display: grid; grid-template-columns: 1fr auto; grid-template-rows: auto 4px; gap: 3px 12px; width: 100%; padding: 6px 8px; background: none; border: none; border-radius: var(--radius-xs); color: var(--fg); font: inherit; text-align: left; }
  .row:disabled { cursor: default; color: var(--fg); }
  .row.clickable { cursor: pointer; }
  .row.clickable:hover { background: var(--surface2); }
  .label { display: flex; align-items: baseline; gap: 6px; min-width: 0; font-size: .82rem; }
  .icon { flex-shrink: 0; }
  .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sub { color: var(--fg3); font-size: .72rem; white-space: nowrap; }
  .value { font-size: .78rem; color: var(--fg2); font-variant-numeric: tabular-nums; }
  .track { grid-column: 1 / -1; height: 4px; background: var(--chart-grid); border-radius: 2px; overflow: hidden; }
  .fill { display: block; height: 100%; background: var(--chart-seq); border-radius: 2px; }
  .empty { color: var(--fg3); font-size: .82rem; padding: 12px 8px; }
</style>
