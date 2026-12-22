import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/svelte';
import { protonLoggedIn, toastMessage, profiles } from '../lib/stores/app';
import ProtonAccountTab from '../features/vpn_routing/ProtonAccountTab.svelte';
import SettingsPage from '../features/system/SettingsPage.svelte';

const CAPTCHA = { status: 'captcha_required', captcha_url: 'https://verify.example.com/?token=t1', captcha_token: 't1' };
const ACCOUNT = { logged_in: true, account_name: 'alice', tier_name: 'Plus', server_count: 1500 };

let loggedIn, loginReplies, codeReplies, bodies;

beforeEach(() => {
  cleanup();
  loggedIn = false;
  loginReplies = [];
  codeReplies = [];
  bodies = [];
  protonLoggedIn.set(false);
  toastMessage.set(null);
  profiles.set([]);
  vi.stubGlobal('fetch', vi.fn(async (path, opts) => {
    let status = 200, data = [];
    if (path === '/api/vpn-status') data = loggedIn ? ACCOUNT : { logged_in: false };
    else if (path === '/api/profiles') data = [{ id: 'p1' }];
    else if (path.startsWith('/api/proton/')) {
      bodies.push(JSON.parse(opts.body));
      [status, data] = (path.endsWith('/2fa') ? codeReplies : loginReplies).shift();
      if (data.status === 'logged_in') loggedIn = true;
    }
    return { ok: status < 400, status, json: async () => data };
  }));
});

async function submitPassword() {
  await fireEvent.input(await screen.findByLabelText('Proton username or email'), { target: { value: ' alice ' } });
  await fireEvent.input(screen.getByLabelText('Proton password'), { target: { value: 'pw' } });
  await fireEvent.submit(screen.getByLabelText('Proton password').closest('form'));
}

async function submitCode(value) {
  const input = await screen.findByLabelText('Two-factor code');
  await fireEvent.input(input, { target: { value } });
  await fireEvent.submit(input.closest('form'));
}

describe('ProtonAccountTab', () => {
  it('shows the account when logged in', async () => {
    loggedIn = true;
    render(ProtonAccountTab);
    expect(await screen.findByText('alice')).toBeTruthy();
    expect(screen.getByText('Plus')).toBeTruthy();
    expect(screen.getByText((1500).toLocaleString())).toBeTruthy();
    expect(screen.queryByLabelText('Proton password')).toBeNull();
  });

  it('logs in with a password and refreshes the app', async () => {
    loginReplies = [[200, { status: 'logged_in' }]];
    render(ProtonAccountTab);
    await submitPassword();
    expect(await screen.findByText('alice')).toBeTruthy();
    expect(bodies).toEqual([{ username: 'alice', password: 'pw' }]);
    expect(get(protonLoggedIn)).toBe(true);
    expect(get(toastMessage).error).toBe(false);
    await waitFor(() => expect(get(profiles)).toEqual([{ id: 'p1' }]));
  });

  it('shows a bad-credentials error and clears the password', async () => {
    loginReplies = [[401, { error: 'Wrong username or password' }]];
    render(ProtonAccountTab);
    await submitPassword();
    expect((await screen.findByRole('alert')).textContent).toBe('Wrong username or password');
    expect(screen.getByLabelText('Proton password').value).toBe('');
    expect(screen.getByLabelText('Proton username or email').value).toBe(' alice ');
  });

  it('resubmits the same credentials with the CAPTCHA token, then asks for 2FA', async () => {
    loginReplies = [[200, CAPTCHA], [200, { status: 'twofa_required' }]];
    codeReplies = [[200, { status: 'logged_in' }]];
    render(ProtonAccountTab);
    await submitPassword();
    const link = await screen.findByRole('link');
    expect(link.getAttribute('href')).toBe(CAPTCHA.captcha_url);
    expect(link.getAttribute('target')).toBe('_blank');
    expect(link.getAttribute('rel')).toContain('noopener');
    await fireEvent.submit(link.closest('form'));
    await submitCode('123 456');
    expect(await screen.findByText('alice')).toBeTruthy();
    expect(bodies).toEqual([
      { username: 'alice', password: 'pw' },
      { username: 'alice', password: 'pw', captcha_token: 't1' },
      { code: '123456' },
    ]);
  });

  it('uses the new link and token when Proton asks for another CAPTCHA', async () => {
    const second = { ...CAPTCHA, captcha_url: 'https://verify.example.com/?token=t2', captcha_token: 't2' };
    loginReplies = [[200, CAPTCHA], [200, second], [200, { status: 'logged_in' }]];
    render(ProtonAccountTab);
    await submitPassword();
    await fireEvent.submit((await screen.findByRole('link')).closest('form'));
    await screen.findByRole('alert');
    expect(screen.getByRole('link').getAttribute('href')).toBe(second.captcha_url);
    await fireEvent.submit(screen.getByRole('link').closest('form'));
    await screen.findByText('alice');
    expect(bodies[2].captcha_token).toBe('t2');
  });

  it('stays on the code step after a wrong code', async () => {
    loginReplies = [[200, { status: 'twofa_required' }]];
    codeReplies = [[401, { error: 'Wrong code', restart: false }]];
    render(ProtonAccountTab);
    await submitPassword();
    await submitCode('000000');
    expect((await screen.findByRole('alert')).textContent).toBe('Wrong code');
    expect(screen.getByLabelText('Two-factor code').value).toBe('');
  });

  it('goes back to an empty password when the session must restart', async () => {
    loginReplies = [[200, { status: 'twofa_required' }]];
    codeReplies = [[401, { error: 'Log in again', restart: true }]];
    render(ProtonAccountTab);
    await submitPassword();
    await submitCode('000000');
    expect((await screen.findByLabelText('Proton password')).value).toBe('');
    expect(screen.getByRole('alert').textContent).toBe('Log in again');
  });
});

describe('SettingsPage', () => {
  it('opens the Proton tab when the route changes while already open', async () => {
    const { rerender } = render(SettingsPage, { props: { initialTab: 'security' } });
    expect(screen.getByText('Change Master Password', { selector: 'h3' })).toBeTruthy();
    await rerender({ initialTab: 'proton' });
    expect(await screen.findByLabelText('Proton password')).toBeTruthy();
  });
});
