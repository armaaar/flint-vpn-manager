<script lang="ts">
  /** Settings → Activity: capture on/off and pipeline health. */
  import { onMount } from 'svelte';
  import { showToast } from '../../lib/stores/app';
  import { formatBytes, timeAgo } from '../../lib/utils/format';
  import { activityApi } from './api';
  import type { CaptureStatus } from './types';

  let status: CaptureStatus | null = $state(null);
  let busy = $state(false);
  let error = $state('');

  async function load() {
    try { status = await activityApi.status(); error = ''; } catch (e) { error = (e as Error).message; }
  }

  async function toggle() {
    if (!status) return;
    const on = !status.capture_enabled;
    if (!on && !confirm('Turn activity capture off? Buffered data is collected first; history is kept.')) return;
    busy = true;
    try {
      status = await activityApi.setCapture(on);
      showToast(on ? 'Activity capture on' : 'Activity capture off');
    } catch (e) {
      showToast((e as Error).message, true);
    }
    busy = false;
  }

  onMount(load);
</script>

<div class="settings-section">
  <h3 class="section-title">Activity capture</h3>
  <span class="hint">
    Records every device's DNS lookups, connections (destination, port, bytes) and online time.
    The router keeps a rolling buffer (max 50 MB, in RAM) that this app pulls every minute and
    deletes once saved; history is stored only on this machine. Switching it on or off restarts
    the router's DNS once.
  </span>
  {#if error}<div class="error">{error}</div>{/if}
  {#if status}
    <div class="row">
      <span class="state" class:on={status.capture_enabled}>{status.capture_enabled ? 'On' : 'Off'}</span>
      <button class={status.capture_enabled ? 'btn-outline btn-sm' : 'btn-primary btn-sm'} disabled={busy} onclick={toggle}>
        {busy ? 'Applying…' : status.capture_enabled ? 'Turn off' : 'Turn on'}
      </button>
    </div>
  {/if}
</div>

{#if status}
  <div class="settings-section">
    <h3 class="section-title">Status</h3>
    <dl>
      <dt>Router service</dt><dd>{status.service_running ? 'Running' : 'Not running'}</dd>
      <dt>Last pulled</dt><dd>{status.last_collect ? timeAgo(status.last_collect) : 'never'}</dd>
      <dt>Router buffer</dt><dd>{status.router.spool_files} chunk(s), {formatBytes(status.router.spool_bytes)} · live logs {formatBytes(status.router.live_log_bytes)}</dd>
      <dt>Dropped by router cap</dt><dd>{status.router.dropped_chunks}</dd>
      <dt>Stored</dt><dd>{status.store.dns_queries.toLocaleString()} lookups · {status.store.connections.toLocaleString()} connections · {formatBytes(status.store.db_bytes)}</dd>
      <dt>Since</dt><dd>{status.store.first_event ? new Date(status.store.first_event).toLocaleString() : '—'}</dd>
      {#if status.last_result?.errors.length}
        <dt>Last errors</dt><dd class="err">{status.last_result.errors.join('; ')}</dd>
      {/if}
    </dl>
    <button class="btn-outline btn-sm" onclick={load}>Refresh</button>
  </div>
{/if}

<style>
  .settings-section { background: var(--surface); border-radius: var(--radius); padding: 20px 24px; margin-bottom: 16px; }
  .section-title { font-size: .95rem; color: var(--fg2); margin: 0 0 12px 0; }
  .hint { display: block; color: var(--fg3); font-size: .8rem; margin-bottom: 14px; line-height: 1.5; }
  .row { display: flex; align-items: center; gap: 12px; }
  .state { font-size: .85rem; font-weight: 600; color: var(--fg3); }
  .state.on { color: var(--green); }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; font-size: .82rem; margin-bottom: 12px; }
  dt { color: var(--fg3); }
  dd { color: var(--fg); }
  .err, .error { color: var(--red); }
</style>
