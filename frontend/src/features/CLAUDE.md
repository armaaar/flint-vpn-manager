# frontend/src/features — UI per backend module

One folder per `backend/modules/<name>` (today: `activity`). Older UI still
lives in `src/lib/components/<area>` and moves here as its backend module
migrates (Phase 3).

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
