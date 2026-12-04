# frontend/src/features — UI per backend module

One folder per `backend/modules/<name>`: `system`, `devices`, `vpn_routing`,
`lan_access`, `dns_filtering`, `vpn_bypass`, `split_vpn`, `activity`.
Reusable building blocks with no feature knowledge live in `src/lib/ui/`;
cross-feature helpers in `src/lib/utils/`, the global stores in
`src/lib/stores/`. A feature may import another feature's component (e.g.
`devices/DeviceListItem.svelte`) but never its internals (`api.ts`, stores).

- Older components still use Svelte 4 syntax (`export let`, `on:click`);
  convert when you touch them substantially, not as a drive-by.
- **Svelte 5 runes** (`$props`, `$state`, `$derived`, `$effect`) in new code;
  callback props (`onback`, `onselect`) instead of `createEventDispatcher`.
- Each feature owns `api.ts` (built on `request` from `lib/api.ts`),
  `types.ts` mirroring the module's JSON, and pure helpers in `format.ts`
  (unit-tested in `src/__tests__/<feature>.test.js`).
- Routes go through `lib/routes.ts` — add a parser case + hash builder there,
  never read `location.hash` in a component.
- Charts: hand-built SVG, no chart library. Read the dataviz rules first;
  colours only from `--chart-*` tokens (categorical slots in fixed order,
  never cycled; one hue for magnitude), one y-axis per chart, legend +
  labels so identity is never colour-alone, hover tooltip on every plot.
- Global `button` styles are uppercase with letter-spacing — reset
  `text-transform`/`letter-spacing` on buttons that show data (domains, names).
- Tokens only in `<style>` (see `docs/internals/design-system.md`).
- Rebuild (`npm run build` → `static/`) before testing in the browser; a
  hash-only navigation doesn't reload the bundle.
