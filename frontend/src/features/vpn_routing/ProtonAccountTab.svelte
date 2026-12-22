<script lang="ts">
  /** Settings → Proton Account: session status, and login (password → CAPTCHA → 2FA). */
  import { onMount } from 'svelte';
  import { ApiError } from '../../lib/api';
  import { protonLoggedIn, reloadData, showToast } from '../../lib/stores/app';
  import { protonApi, type LoginResult, type ProtonStatus } from './api';

  type Step = 'credentials' | 'captcha' | 'twofa';

  let account: ProtonStatus | null = $state(null);
  let step: Step = $state('credentials');
  let username = $state('');
  let password = $state('');
  let code = $state('');
  let captchaUrl = $state('');
  let captchaToken = $state('');
  let busy = $state(false);
  let error = $state('');

  async function loadStatus() {
    try {
      account = await protonApi.status();
      protonLoggedIn.set(account.logged_in);
    } catch (e) {
      error = (e as Error).message;
    }
  }

  function backToCredentials(message = '') {
    step = 'credentials';
    password = code = captchaUrl = captchaToken = '';
    error = message;
  }

  async function onLoggedIn() {
    backToCredentials();
    account = { logged_in: true };
    protonLoggedIn.set(true);
    showToast('Logged in to Proton');
    await loadStatus();
    try { await reloadData(); } catch (e) { showToast((e as Error).message, true); }
  }

  async function submitCredentials() {
    busy = true;
    error = '';
    const retried = step === 'captcha';
    try {
      const res: LoginResult = await protonApi.login(username.trim(), password, captchaToken || undefined);
      if (res.status === 'captcha_required') {
        captchaUrl = res.captcha_url;
        captchaToken = res.captcha_token;
        step = 'captcha';
        if (retried) error = 'Proton still wants a CAPTCHA. Open the new link and solve it again.';
      } else if (res.status === 'twofa_required') {
        password = captchaUrl = captchaToken = '';
        step = 'twofa';
      } else {
        await onLoggedIn();
      }
    } catch (e) {
      backToCredentials((e as Error).message);
    } finally {
      busy = false;
    }
  }

  async function submitCode() {
    busy = true;
    error = '';
    try {
      await protonApi.submit2fa(code.replace(/\s/g, ''));
      await onLoggedIn();
    } catch (e) {
      const message = (e as Error).message;
      if (e instanceof ApiError && e.data.restart) backToCredentials(message);
      else { code = ''; error = message; }
    } finally {
      busy = false;
    }
  }

  function onsubmit(e: SubmitEvent) {
    e.preventDefault();
    if (busy) return;
    if (step === 'twofa') submitCode();
    else submitCredentials();
  }

  onMount(loadStatus);
</script>

<div class="settings-section">
  <h3 class="section-title">Proton Account</h3>

  {#if account?.logged_in}
    <dl>
      <dt>Status</dt><dd class="on">Logged in</dd>
      {#if account.account_name}<dt>Account</dt><dd>{account.account_name}</dd>{/if}
      {#if account.tier_name}<dt>Plan</dt><dd>{account.tier_name}</dd>{/if}
      {#if account.server_count !== undefined}<dt>Servers</dt><dd>{account.server_count.toLocaleString()}</dd>{/if}
    </dl>
  {:else if account}
    <form {onsubmit}>
      {#if step === 'credentials'}
        <p class="intro">
          Log in to browse and switch servers, create VPN groups and renew certificates.
          Your password is sent to Proton and never saved.
        </p>
        <div class="form-group">
          <label for="pa-user" class="required">Proton username or email</label>
          <input id="pa-user" bind:value={username} autocomplete="username" autocapitalize="none" spellcheck="false" required>
        </div>
        <div class="form-group">
          <label for="pa-pass" class="required">Proton password</label>
          <input id="pa-pass" type="password" bind:value={password} autocomplete="current-password" required>
        </div>
      {:else if step === 'captcha'}
        <p class="intro">Proton wants to check that you're human. Solve the CAPTCHA in the new tab, then come back here.</p>
        <p class="intro"><a href={captchaUrl} target="_blank" rel="noopener">Open Proton's CAPTCHA</a></p>
      {:else}
        <div class="form-group">
          <label for="pa-code" class="required">Two-factor code</label>
          <!-- svelte-ignore a11y_autofocus -->
          <input id="pa-code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" autofocus required>
          <span class="hint">From your authenticator app</span>
        </div>
      {/if}

      <div class="actions">
        <button type="submit" class="btn-primary btn-sm" disabled={busy}>
          {#if busy}Logging in…{:else if step === 'captcha'}I solved it{:else if step === 'twofa'}Verify{:else}Log in{/if}
        </button>
        {#if step !== 'credentials'}
          <button type="button" class="btn-outline btn-sm" disabled={busy} onclick={() => backToCredentials()}>Start over</button>
        {/if}
      </div>
    </form>
  {:else if !error}
    <span class="hint">Loading…</span>
  {/if}

  {#if error}<div class="error-msg" role="alert">{error}</div>{/if}
</div>

<style>
  .settings-section { background: var(--surface); border-radius: var(--radius); padding: 20px 24px; margin-bottom: 16px; }
  .section-title { font-size: .95rem; color: var(--fg2); margin: 0 0 12px 0; }
  .intro { color: var(--fg2); font-size: .85rem; margin-bottom: 16px; }
  .intro a { color: var(--accent); }
  .actions { display: flex; gap: 10px; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; font-size: .85rem; }
  dt { color: var(--fg3); }
  dd { color: var(--fg); overflow-wrap: anywhere; }
  .on { color: var(--green); }
</style>
