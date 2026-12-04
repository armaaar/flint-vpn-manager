<script lang="ts">
  /** Single-series area chart with crosshair + tooltip. One axis only. */
  interface Point { t: string; value: number }
  interface Props {
    points: Point[];
    label: string;
    format?: (v: number) => string;
    bucketSeconds: number;
    start: string;
    end: string;
    height?: number;
    binary?: boolean;   // byte values: nice steps in 1024 units (100 MB, not 95.4 MB)
  }
  let { points, label, format = (v: number) => v.toLocaleString(), bucketSeconds, start, end, height = 160, binary = false }: Props = $props();

  let width = $state(600);
  let hover: number | null = $state(null);

  const PAD = { l: 60, r: 12, t: 10, b: 22 };

  // Fill empty buckets with 0 so gaps read as "nothing happened", not as interpolation.
  const filled = $derived.by(() => {
    const step = bucketSeconds * 1000;
    const s = Math.floor(Date.parse(start) / step) * step;
    const e = Date.parse(end);
    const byT = new Map(points.map(p => [Date.parse(p.t), p.value]));
    const out: { t: number; value: number }[] = [];
    for (let t = s; t < e && out.length < 400; t += step) out.push({ t, value: byT.get(t) ?? 0 });
    return out;
  });

  const max = $derived(Math.max(1, ...filled.map(p => p.value)));
  const niceMax = $derived.by(() => {
    let m = max;
    let unit = 1;
    if (binary) while (m >= 1024) { m /= 1024; unit *= 1024; }
    const pow = Math.pow(10, Math.floor(Math.log10(m)));
    for (const k of [1, 2, 2.5, 5, 10]) if (k * pow >= m) return k * pow * unit;
    return max;
  });
  const iw = $derived(Math.max(10, width - PAD.l - PAD.r));
  const ih = $derived(height - PAD.t - PAD.b);
  const x = (i: number) => PAD.l + (filled.length <= 1 ? iw / 2 : (i / (filled.length - 1)) * iw);
  const y = (v: number) => PAD.t + ih - (v / niceMax) * ih;

  const line = $derived(filled.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join(''));
  const area = $derived(filled.length ? `${line}L${x(filled.length - 1).toFixed(1)},${PAD.t + ih}L${x(0).toFixed(1)},${PAD.t + ih}Z` : '');
  const ticksY = $derived([0, niceMax / 2, niceMax]);
  const ticksX = $derived.by(() => {
    const n = filled.length;
    if (n < 2) return [];
    const want = Math.min(6, Math.max(2, Math.floor(iw / 110)));
    return Array.from({ length: want }, (_, k) => Math.round((k / (want - 1)) * (n - 1)));
  });

  function fmtTime(t: number): string {
    const d = new Date(t);
    if (bucketSeconds >= 86400) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    if (Date.parse(end) - Date.parse(start) > 86400e3) return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function onMove(e: PointerEvent) {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect();
    const px = e.clientX - r.left - PAD.l;
    if (filled.length === 0) return;
    hover = Math.max(0, Math.min(filled.length - 1, Math.round((px / iw) * (filled.length - 1))));
  }
</script>

<div class="ts" bind:clientWidth={width}>
  <svg {width} {height} role="img" aria-label={label}
       onpointermove={onMove} onpointerleave={() => hover = null}>
    {#each ticksY as v}
      <line class="grid" x1={PAD.l} x2={PAD.l + iw} y1={y(v)} y2={y(v)} />
      <text class="axis" x={PAD.l - 6} y={y(v)} text-anchor="end" dominant-baseline="middle">{format(v)}</text>
    {/each}
    {#each ticksX as i}
      <text class="axis" x={x(i)} y={height - 6}
            text-anchor={i === 0 ? 'start' : i === filled.length - 1 ? 'end' : 'middle'}>{fmtTime(filled[i].t)}</text>
    {/each}
    <path class="area" d={area} />
    <path class="line" d={line} />
    {#if hover !== null && filled[hover]}
      <line class="cross" x1={x(hover)} x2={x(hover)} y1={PAD.t} y2={PAD.t + ih} />
      <circle class="dot" cx={x(hover)} cy={y(filled[hover].value)} r="4" />
    {/if}
    <rect x={PAD.l} y={PAD.t} width={iw} height={ih} fill="transparent" />
  </svg>
  {#if hover !== null && filled[hover]}
    <div class="tip" style="left:{Math.min(x(hover) + 10, width - 150)}px">
      <div class="tip-t">{fmtTime(filled[hover].t)}</div>
      <div><span class="sw"></span>{label}: <b>{format(filled[hover].value)}</b></div>
    </div>
  {/if}
</div>

<style>
  .ts { position: relative; width: 100%; }
  svg { display: block; touch-action: none; }
  .grid { stroke: var(--chart-grid); stroke-width: 1; }
  .axis { fill: var(--chart-axis); font-size: 10px; font-family: var(--font-ui); }
  .area { fill: var(--chart-seq-weak); }
  .line { fill: none; stroke: var(--chart-seq); stroke-width: 2; stroke-linejoin: round; }
  .cross { stroke: var(--fg3); stroke-width: 1; stroke-dasharray: 3 3; }
  .dot { fill: var(--chart-seq); stroke: var(--surface); stroke-width: 2; }
  .tip { position: absolute; top: 4px; pointer-events: none; background: var(--bg3); border: 1px solid var(--border2); border-radius: var(--radius-xs); padding: 6px 10px; font-size: .75rem; color: var(--fg2); box-shadow: var(--shadow); white-space: nowrap; }
  .tip-t { color: var(--fg3); margin-bottom: 2px; }
  .tip b { color: var(--fg); }
  .sw { display: inline-block; width: 8px; height: 8px; border-radius: 2px; background: var(--chart-seq); margin-right: 6px; }
</style>
