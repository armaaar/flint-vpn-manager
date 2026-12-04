<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import { api } from '../../lib/api';
  import type { Device, Profile, SplitVpn, SplitVpnType } from '../../lib/types';
  import {
    SPLIT_VPN_TYPES, SPLIT_VPN_TYPE_LABELS, SPLIT_VPN_TUNNEL_MODES, SPLIT_VPN_MIN_GRACE_MIN, SPLIT_VPN_MAX_GRACE_MIN,
    initialSplitVpnForm, buildSplitVpnPayload, splitVpnEligibleGroups, settingSecret,
    parseGraceMinutes, deviceName, splitVpnDefaultPort, portForTypeChange, normalizeCertSha256,
  } from '../../lib/utils/splitVpn';

  export let vpn: SplitVpn | null = null;
  export let profiles: Profile[] = [];
  export let devices: Device[] = [];

  const dispatch = createEventDispatcher<{ saved: SplitVpn; close: void }>();

  let form = initialSplitVpnForm(vpn);
  let showAdvanced = !!vpn && (
    vpn.port !== splitVpnDefaultPort(vpn.type) ||
    (vpn.type !== 'netextender' && vpn.tunnel_mode !== 'TCP')
  );
  let saving = false;
  let error = '';

  // Switching the type on create moves the port to the new type's default,
  // unless the user typed a custom one.
  let prevType: SplitVpnType = form.type;
  $: if (form.type !== prevType) {
    form.port = portForTypeChange(form.port, prevType, form.type);
    prevType = form.type;
  }

  $: nx = form.type === 'netextender';
  $: certOk = !nx || normalizeCertSha256(form.cert_sha256) !== null;

  $: groups = splitVpnEligibleGroups(profiles);
  $: needsMaster = settingSecret(form);
  $: useSops = form.cred_source === 'sops';
  $: presence = form.auto_connect && form.connect_mode === 'presence';
  $: presenceOk = !presence || (form.presence_macs.length > 0 && parseGraceMinutes(form.presence_grace_min) !== null);
  // Known devices by name, plus any saved presence MAC the router no longer reports.
  $: presenceDevices = [
    ...[...devices]
      .map(d => ({ mac: d.mac.toLowerCase(), name: deviceName(d.mac, devices) }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    ...form.presence_macs
      .filter(m => !devices.some(d => d.mac.toLowerCase() === m))
      .map(m => ({ mac: m, name: m })),
  ];
  $: canSave =
    !!form.name.trim() && !!form.server.trim() && presenceOk && certOk &&
    (useSops
      ? !!form.secret_ref.trim()
      : !!form.username.trim() &&
        (vpn && !vpn.secret_ref ? true : (!!form.password && !!form.totp_secret.trim())) &&
        (!needsMaster || !!form.master_password));

  function toggleGroup(id: string) {
    form.group_ids = form.group_ids.includes(id)
      ? form.group_ids.filter(g => g !== id)
      : [...form.group_ids, id];
  }

  function togglePresence(mac: string) {
    form.presence_macs = form.presence_macs.includes(mac)
      ? form.presence_macs.filter(m => m !== mac)
      : [...form.presence_macs, mac];
  }

  /** Last two MAC octets, to tell same-named devices apart. */
  function macTail(mac: string): string {
    return mac.split(':').slice(-2).join(':');
  }

  async function save() {
    if (!canSave || saving) return;
    saving = true;
    error = '';
    try {
      const data = buildSplitVpnPayload(form, !vpn);
      const result = vpn ? await api.updateSplitVpn(vpn.id, data) : await api.createSplitVpn(data);
      dispatch('saved', result);
    } catch (err: any) {
      error = err?.message || 'Failed to save split VPN';
    }
    saving = false;
  }

  function close() {
    if (!saving) dispatch('close');
  }
</script>

<!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
<div class="modal-overlay active" on:click|self={close}>
  <div class="modal split-modal" role="dialog" aria-label={vpn ? 'Edit split VPN' : 'Add split VPN'}>
    <div class="modal-header">
      <h2>{vpn ? 'Edit Split VPN' : 'Add Split VPN'}</h2>
      <button class="modal-close" title="Close" on:click={close}>✕</button>
    </div>

    <form on:submit|preventDefault={save}>
      <div class="modal-body">
        <div class="type-note">
          <span class="type-badge" title={vpn ? 'The VPN type is fixed once created' : ''}>{SPLIT_VPN_TYPE_LABELS[form.type]}</span>
          <span>Runs on the router and carries only the destinations below for the selected groups. Everything else keeps using the group's normal route.</span>
        </div>

        {#if !vpn}
          <div class="form-group">
            <span class="field-label">VPN type</span>
            <div class="source-choice" role="radiogroup" aria-label="VPN type">
              {#each SPLIT_VPN_TYPES as t}
                <label class="source-option">
                  <input type="radio" name="sv-type" value={t} bind:group={form.type} />
                  <span>{SPLIT_VPN_TYPE_LABELS[t]}</span>
                </label>
              {/each}
            </div>
          </div>
        {/if}

        <div class="form-group">
          <label for="sv-name" class="required">Name</label>
          <input id="sv-name" type="text" bind:value={form.name} placeholder="e.g. Work VPN" maxlength="64" />
        </div>

        <div class="form-group">
          <label for="sv-server" class="required">Server</label>
          <input id="sv-server" type="text" bind:value={form.server} placeholder="vpn.example.com" autocomplete="off" />
          <button type="button" class="link-btn" on:click={() => showAdvanced = !showAdvanced}>
            {showAdvanced ? '▾' : '▸'} Advanced (port {form.port || splitVpnDefaultPort(form.type)}, {nx
              ? (form.cert_sha256.trim() ? 'certificate pinned' : 'certificate learned on connect')
              : form.tunnel_mode})
          </button>
        </div>

        {#if showAdvanced}
          <div class="form-row">
            <div class="form-group">
              <label for="sv-port">Port</label>
              <input id="sv-port" type="number" min="1" max="65535" bind:value={form.port} />
            </div>
            {#if !nx}
              <div class="form-group">
                <label for="sv-mode">Tunnel mode</label>
                <select id="sv-mode" bind:value={form.tunnel_mode}>
                  {#each SPLIT_VPN_TUNNEL_MODES as m}
                    <option value={m}>{m}</option>
                  {/each}
                </select>
              </div>
            {/if}
          </div>
          {#if nx}
            <div class="form-group">
              <label for="sv-cert">Server certificate (SHA-256)</label>
              <input id="sv-cert" class="mono-input" type="text" bind:value={form.cert_sha256} autocomplete="off"
                spellcheck="false" placeholder="Empty: learned on the next connect" aria-invalid={!certOk} />
              {#if !certOk}
                <span class="field-error" role="alert">Enter a SHA-256 fingerprint (64 hex digits, colons allowed) or leave it empty.</span>
              {/if}
              <span class="hint">
                The gateway's certificate is pinned on the first connect (trust on first use) and checked on every connect
                after that; a different certificate stops the connection. If the gateway's certificate was legitimately
                replaced, clear this field to learn the new one, or paste its fingerprint.
              </span>
              {#if form.cert_sha256.trim()}
                <button type="button" class="link-btn" on:click={() => form.cert_sha256 = ''}>Clear to re-learn</button>
              {/if}
            </div>
          {/if}
        {/if}

        {#if nx}
          <div class="form-group">
            <label for="sv-login-domain">Login domain</label>
            <input id="sv-login-domain" type="text" bind:value={form.login_domain} placeholder="ad.example.com"
              autocomplete="off" spellcheck="false" />
            <span class="hint">The domain NetExtender asks for, e.g. your company's AD domain.</span>
          </div>
        {/if}

        <div class="form-group">
          <span class="field-label">Credentials</span>
          <div class="source-choice" role="radiogroup" aria-label="Credentials source">
            <label class="source-option">
              <input type="radio" name="sv-cred-source" value="app" bind:group={form.cred_source} />
              <span>Stored in this app (encrypted)</span>
            </label>
            <label class="source-option">
              <input type="radio" name="sv-cred-source" value="sops" bind:group={form.cred_source} />
              <span>SOPS secrets file</span>
            </label>
          </div>
        </div>

        {#if useSops}
          <div class="form-row">
            <div class="form-group">
              <label for="sv-ref" class="required">SOPS reference</label>
              <input id="sv-ref" type="text" bind:value={form.secret_ref} placeholder="e.g. work" autocomplete="off" spellcheck="false" />
              <span class="hint">Entry under <code>split_vpns</code> in <code>secrets/flint.enc.yaml</code> with <code>password</code>, <code>totp_secret</code> and optionally <code>username</code>. Edit it with <code>sops secrets/flint.enc.yaml</code>.</span>
            </div>
            <div class="form-group">
              <label for="sv-user-sops">Username</label>
              <input id="sv-user-sops" type="text" bind:value={form.username} autocomplete="off" placeholder="from SOPS entry" />
            </div>
          </div>
          {#if vpn?.credentials_error}
            <div class="error-msg" role="alert">{vpn.credentials_error}</div>
          {/if}
        {:else}
        <div class="form-row">
          <div class="form-group">
            <label for="sv-user" class="required">Username</label>
            <input id="sv-user" type="text" bind:value={form.username} autocomplete="off" />
          </div>
          <div class="form-group">
            <label for="sv-pass" class:required={!vpn}>Password</label>
            <input id="sv-pass" type="password" bind:value={form.password} autocomplete="new-password"
              placeholder={vpn ? (vpn.has_password ? 'unchanged' : 'not set — enter password') : ''} />
          </div>
        </div>

        <div class="form-group">
          <label for="sv-totp" class:required={!vpn}>TOTP secret</label>
          <input id="sv-totp" type="password" bind:value={form.totp_secret} autocomplete="off" spellcheck="false"
            placeholder={vpn ? (vpn.has_totp ? 'unchanged' : 'not set — enter secret') : 'Base32 secret or otpauth://totp/… URI'} />
          <span class="hint">The secret behind your authenticator's code (the base32 key or the full otpauth:// link from the QR code). One-time codes are generated automatically from it on every connect.</span>
        </div>

        {#if needsMaster}
          <div class="form-group">
            <label for="sv-master" class="required">Master password</label>
            <input id="sv-master" type="password" bind:value={form.master_password} autocomplete="current-password" />
            <span class="hint">The password and TOTP secret are stored encrypted. Enter this app's master password to save them.</span>
          </div>
        {/if}
        {/if}

        <div class="form-group">
          <span class="field-label">Groups</span>
          <span class="hint hint-top">Devices in these groups reach the work destinations through this VPN.</span>
          <div class="group-chips">
            {#each groups as g (g.id)}
              <button type="button" class="group-chip" class:selected={form.group_ids.includes(g.id)}
                style="--chip-color: {g.color}" aria-pressed={form.group_ids.includes(g.id)}
                on:click={() => toggleGroup(g.id)}>
                <span class="chip-icon">{g.icon}</span>
                <span>{g.name}</span>
              </button>
            {/each}
            {#if groups.length === 0}
              <span class="hint">No groups with internet access yet.</span>
            {/if}
          </div>
        </div>

        <div class="form-row">
          <div class="form-group">
            <label for="sv-domains">Work domains</label>
            <textarea id="sv-domains" rows="5" bind:value={form.domainsText} placeholder={'corp.example.com\nintranet.example.org'}></textarea>
            <span class="hint">One per line. Subdomains are included.</span>
          </div>
          <div class="form-group">
            <label for="sv-cidrs">Extra IP ranges</label>
            <textarea id="sv-cidrs" rows="5" bind:value={form.cidrsText} placeholder={'10.20.0.0/16\n192.168.50.10'}></textarea>
            <span class="hint">One IPv4 address or CIDR per line.</span>
          </div>
        </div>

        <label class="toggle-row">
          <span class="toggle">
            <input type="checkbox" bind:checked={form.use_pushed_routes} />
            <span class="toggle-slider"></span>
          </span>
          <span>Also route networks pushed by the VPN server</span>
        </label>

        <label class="toggle-row">
          <span class="toggle">
            <input type="checkbox" bind:checked={form.auto_connect} />
            <span class="toggle-slider"></span>
          </span>
          <span>Connect automatically and reconnect when the tunnel drops</span>
        </label>

        {#if form.auto_connect}
          <div class="presence-block">
            <div class="form-group">
              <span class="field-label">Connect mode</span>
              <div class="source-choice" role="radiogroup" aria-label="Connect mode">
                <label class="source-option">
                  <input type="radio" name="sv-connect-mode" value="always" bind:group={form.connect_mode} />
                  <span>Always</span>
                </label>
                <label class="source-option">
                  <input type="radio" name="sv-connect-mode" value="presence" bind:group={form.connect_mode} />
                  <span>Only while these devices are home</span>
                </label>
              </div>
            </div>

            {#if presence}
              <span class="hint hint-top">The work account allows one session — the router releases it when the laptop leaves so you can connect from outside.</span>
              <div class="form-group">
                <span class="field-label required">Devices</span>
                <div class="group-chips" role="group" aria-label="Presence devices">
                  {#each presenceDevices as d (d.mac)}
                    <button type="button" class="group-chip" class:selected={form.presence_macs.includes(d.mac)}
                      aria-pressed={form.presence_macs.includes(d.mac)} title={d.mac}
                      on:click={() => togglePresence(d.mac)}>
                      <span>{d.name}</span>
                      {#if d.name !== d.mac}<span class="chip-mac">{macTail(d.mac)}</span>{/if}
                    </button>
                  {/each}
                  {#if presenceDevices.length === 0}
                    <span class="hint">No devices known yet.</span>
                  {/if}
                </div>
              </div>

              <div class="form-group grace-row">
                <label for="sv-grace">Release after</label>
                <input id="sv-grace" class="grace-input" type="number" min={SPLIT_VPN_MIN_GRACE_MIN} max={SPLIT_VPN_MAX_GRACE_MIN}
                  step="1" bind:value={form.presence_grace_min} />
                <span>minutes away</span>
              </div>

              <label class="toggle-row">
                <span class="toggle">
                  <input type="checkbox" bind:checked={form.yield_to_device_tunnel} />
                  <span class="toggle-slider"></span>
                </span>
                <span>Step aside while a device runs its own VPN client</span>
              </label>
            {/if}
          </div>
        {/if}

        <label class="toggle-row">
          <span class="toggle">
            <input type="checkbox" bind:checked={form.enabled} />
            <span class="toggle-slider"></span>
          </span>
          <span>Enabled</span>
        </label>

        {#if vpn && ((vpn.pushed_routes || []).length || (vpn.pushed_dns || []).length)}
          <div class="learned">
            <div class="field-label">Learned from server</div>
            {#if vpn.pushed_routes?.length}
              <div class="learned-row">
                <span class="learned-key">Routes</span>
                <span class="learned-vals">{#each vpn.pushed_routes as r}<code>{r}</code>{/each}</span>
              </div>
            {/if}
            {#if vpn.pushed_dns?.length}
              <div class="learned-row">
                <span class="learned-key">DNS</span>
                <span class="learned-vals">{#each vpn.pushed_dns as d}<code>{d}</code>{/each}</span>
              </div>
            {/if}
          </div>
        {/if}

        {#if error}
          <div class="error-msg" role="alert">{error}</div>
        {/if}
      </div>

      <div class="modal-footer">
        <button type="button" class="btn-outline btn-sm" on:click={close} disabled={saving}>Cancel</button>
        <button type="submit" class="btn-primary btn-sm" disabled={!canSave || saving}>
          {saving ? 'Saving…' : (vpn ? 'Save Changes' : 'Create Split VPN')}
        </button>
      </div>
    </form>
  </div>
</div>

<style>
  .split-modal { max-width: 680px; }

  .type-note {
    display: flex; gap: 10px; align-items: flex-start; margin-bottom: 18px; padding: 10px 12px;
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
    color: var(--fg2); font-size: .8rem;
  }
  .type-badge {
    flex-shrink: 0; font-size: .7rem; font-weight: 600; padding: 2px 8px; border-radius: var(--radius-xs);
    background: var(--accent-bg); color: var(--accent); text-transform: uppercase; letter-spacing: 0.2px;
  }

  .form-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .field-label { display: block; margin-bottom: 5px; font-size: .825rem; font-weight: 500; color: var(--fg2); }
  .hint-top { margin: -2px 0 8px; }
  .hint code { font-family: var(--font-mono); font-size: .75rem; color: var(--fg); }
  .mono-input { font-family: var(--font-mono); font-size: .8rem; }
  .field-error { display: block; margin-top: 4px; color: var(--red); font-size: .75rem; }

  .source-choice { display: flex; flex-wrap: wrap; gap: 8px; }
  .source-option {
    display: inline-flex; align-items: center; gap: 8px; padding: 8px 12px; cursor: pointer;
    background: var(--surface); color: var(--fg2); border: 1.5px solid var(--border);
    border-radius: var(--radius-xs); font-size: .825rem;
  }
  .source-option:has(input:checked) { border-color: var(--accent); background: var(--accent-bg); color: var(--fg); }
  .source-option input { width: auto; margin: 0; accent-color: var(--accent); }

  textarea {
    width: 100%; resize: vertical; background: var(--bg); color: var(--fg);
    border: 1.5px solid var(--border); border-radius: var(--radius-xs); padding: 10px 14px;
    font-family: var(--font-mono); font-size: .8rem; transition: var(--transition);
  }
  textarea:focus { outline: none; border-color: var(--accent); box-shadow: var(--focus-ring); }
  textarea::placeholder, input::placeholder { color: var(--fg3); }

  .link-btn {
    background: none; border: none; padding: 6px 0 0; color: var(--accent); font-size: .75rem;
    font-weight: 500; text-transform: uppercase; letter-spacing: 0.2px;
  }
  .link-btn:hover { color: var(--fg); }

  .group-chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .group-chip {
    display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px;
    background: var(--surface); color: var(--fg2); border: 1.5px solid var(--border);
    border-left: 4px solid var(--chip-color, var(--border2)); border-radius: var(--radius-xs);
    font-size: .8rem; text-transform: none; letter-spacing: normal;
  }
  .group-chip:hover { border-color: var(--accent); border-left-color: var(--chip-color, var(--accent)); }
  .group-chip.selected { background: var(--accent-bg); color: var(--fg); border-color: var(--accent); border-left-color: var(--chip-color, var(--accent)); font-weight: 600; }
  .chip-icon { font-size: .95rem; line-height: 1; }
  .field-label.required::after { content: ' *'; color: var(--red); }
  .chip-mac { font-family: var(--font-mono); font-size: .7rem; color: var(--fg3); }

  .presence-block { margin: -4px 0 12px 48px; }
  .presence-block .hint-top { display: block; margin-bottom: 10px; }
  .grace-row { display: flex; align-items: center; gap: 8px; font-size: .825rem; color: var(--fg2); }
  .grace-row label { margin: 0; }
  .grace-input { width: 80px; padding: 6px 10px; }

  .toggle-row { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; color: var(--fg); font-size: .875rem; cursor: pointer; }
  .toggle { position: relative; display: inline-block; width: 36px; height: 20px; flex-shrink: 0; }
  .toggle input { opacity: 0; width: 0; height: 0; padding: 0; border: none; }
  .toggle-slider { position: absolute; inset: 0; background: var(--bg3); border: 1px solid var(--border2); border-radius: 20px; transition: var(--transition); }
  .toggle-slider::before {
    content: ''; position: absolute; height: 14px; width: 14px; left: 2px; top: 2px;
    background: var(--fg3); border-radius: 50%; transition: var(--transition);
  }
  .toggle input:checked + .toggle-slider { background: var(--green); border-color: var(--green); }
  .toggle input:checked + .toggle-slider::before { transform: translateX(16px); background: var(--fg); }
  .toggle input:focus-visible + .toggle-slider { box-shadow: var(--focus-ring); }

  .learned {
    margin-top: 6px; padding: 12px; background: var(--surface); border: 1px solid var(--border);
    border-radius: var(--radius-sm);
  }
  .learned-row { display: flex; gap: 10px; align-items: baseline; padding: 3px 0; }
  .learned-key { min-width: 56px; color: var(--fg3); font-size: .75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.2px; }
  .learned-vals { display: flex; flex-wrap: wrap; gap: 6px; }
  .learned-vals code { font-family: var(--font-mono); font-size: .75rem; color: var(--fg); background: var(--bg3); padding: 1px 6px; border-radius: var(--radius-xs); }

  @media (max-width: 600px) {
    .form-row { grid-template-columns: 1fr; }
  }
</style>
