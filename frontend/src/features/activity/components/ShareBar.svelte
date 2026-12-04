<script lang="ts">
  /** Part-to-whole: one segmented bar + legend (identity never colour-alone). */
  export interface ShareItem { key: string; label: string; value: number }
  interface Props { items: ShareItem[]; format?: (v: number) => string; max?: number }
  let { items, format = (v: number) => v.toLocaleString(), max = 7 }: Props = $props();

  // Fixed slot order by the caller's order; past `max`, fold into "Other".
  const shown = $derived.by(() => {
    const nonzero = items.filter(i => i.value > 0);
    if (nonzero.length <= max + 1) return nonzero;
    const head = nonzero.slice(0, max);
    const rest = nonzero.slice(max).reduce((s, i) => s + i.value, 0);
    return [...head, { key: '__other', label: 'Other', value: rest }];
  });
  const total = $derived(shown.reduce((s, i) => s + i.value, 0));
  const color = (i: number, key: string) => key === '__other' ? 'var(--fg3)' : `var(--chart-${(i % 8) + 1})`;
</script>

{#if total === 0}
  <div class="empty">No data</div>
{:else}
  <div class="bar" role="img" aria-label={shown.map(s => `${s.label} ${format(s.value)}`).join(', ')}>
    {#each shown as s, i (s.key)}
      <span class="seg" style="flex:{s.value};background:{color(i, s.key)}"
            title="{s.label}: {format(s.value)} ({((s.value / total) * 100).toFixed(1)}%)"></span>
    {/each}
  </div>
  <ul class="legend">
    {#each shown as s, i (s.key)}
      <li>
        <span class="sw" style="background:{color(i, s.key)}"></span>
        <span class="name">{s.label}</span>
        <span class="val">{format(s.value)} · {((s.value / total) * 100).toFixed(0)}%</span>
      </li>
    {/each}
  </ul>
{/if}

<style>
  .bar { display: flex; gap: 2px; height: 12px; border-radius: 4px; overflow: hidden; background: var(--surface); }
  .seg { min-width: 3px; }
  .legend { list-style: none; display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 6px 16px; margin-top: 10px; }
  .legend li { display: flex; align-items: center; gap: 6px; font-size: .78rem; min-width: 0; }
  .sw { width: 10px; height: 10px; border-radius: 3px; flex-shrink: 0; }
  .name { color: var(--fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .val { color: var(--fg3); margin-left: auto; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .empty { color: var(--fg3); font-size: .82rem; padding: 4px 0; }
</style>
