import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/svelte';

vi.mock('../lib/api', () => ({
  api: {
    connectSplitVpn: vi.fn(),
    getSplitVpnLog: vi.fn(),
    createSplitVpn: vi.fn(),
    updateSplitVpn: vi.fn(),
  },
}));
import { api } from '../lib/api';
import SplitVpnConnectModal from '../lib/components/splitvpn/SplitVpnConnectModal.svelte';
import SplitVpnModal from '../lib/components/splitvpn/SplitVpnModal.svelte';

const VPN = {
  id: 'sv_1', type: 'barracuda', slot: 0, name: 'Work', server: 'vpn.corp.com', port: 691,
  tunnel_mode: 'TCP', username: 'alice', group_ids: ['g1'], domains: ['corp.com'], cidrs: [],
  use_pushed_routes: true, auto_connect: true, enabled: true,
  pushed_routes: ['10.1.0.0/16'], pushed_dns: ['10.1.0.53'],
  has_password: true, has_totp: true,
};

const PROFILES = [
  { id: 'g1', type: 'vpn', name: 'Laptops', icon: '💻', color: '#336699' },
  { id: 'g2', type: 'no_internet', name: 'IoT', icon: '🔌', color: '#663399' },
];

beforeEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('SplitVpnConnectModal', () => {
  it('connects automatically with an empty body when not in manual mode', async () => {
    api.connectSplitVpn.mockResolvedValue({ connected: true, state: 'CONNECTED', ip: '10.9.0.2' });
    const onConnected = vi.fn();
    render(SplitVpnConnectModal, { props: { vpn: VPN }, events: { connected: onConnected } });
    await waitFor(() => expect(onConnected).toHaveBeenCalled());
    expect(api.connectSplitVpn).toHaveBeenCalledWith('sv_1');
  });

  it('manual mode autofocuses the code field and submits the OTP on Enter', async () => {
    api.connectSplitVpn.mockResolvedValue({ connected: true, state: 'CONNECTED' });
    const onConnected = vi.fn();
    render(SplitVpnConnectModal, { props: { vpn: VPN, manualCode: true }, events: { connected: onConnected } });
    const input = screen.getByLabelText('One-time code');
    expect(document.activeElement).toBe(input);
    expect(api.connectSplitVpn).not.toHaveBeenCalled();
    await fireEvent.input(input, { target: { value: '123 456' } });
    await fireEvent.submit(input.closest('form'));
    await waitFor(() => expect(onConnected).toHaveBeenCalled());
    expect(api.connectSplitVpn).toHaveBeenCalledWith('sv_1', '123456');
  });

  it('shows the error and log tail when the connection fails', async () => {
    api.connectSplitVpn.mockResolvedValue({ connected: false, state: 'FAILED', error: 'Auth rejected', log: 'line1\nline2' });
    render(SplitVpnConnectModal, { props: { vpn: VPN } });
    expect((await screen.findByRole('alert')).textContent).toContain('Auth rejected');
    expect(screen.getByText('Client log')).toBeTruthy();
    expect(screen.getByText(/line1/)).toBeTruthy();
    // Offers the manual-code fallback
    await fireEvent.click(screen.getByText('Connect with a code…'));
    expect(screen.getByLabelText('One-time code')).toBeTruthy();
  });
});

describe('SplitVpnModal', () => {
  it('on edit, omits password/totp_secret/master_password when unchanged', async () => {
    api.updateSplitVpn.mockResolvedValue(VPN);
    const onSaved = vi.fn();
    render(SplitVpnModal, { props: { vpn: VPN, profiles: PROFILES }, events: { saved: onSaved } });
    expect(screen.queryByLabelText('Master password')).toBeNull();
    expect(screen.getByLabelText('Password').getAttribute('placeholder')).toBe('unchanged');
    expect(screen.getByLabelText('TOTP secret').getAttribute('placeholder')).toBe('unchanged');
    await fireEvent.click(screen.getByText('Save Changes'));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    const [id, body] = api.updateSplitVpn.mock.calls[0];
    expect(id).toBe('sv_1');
    expect(body).not.toHaveProperty('password');
    expect(body).not.toHaveProperty('totp_secret');
    expect(body).not.toHaveProperty('master_password');
    expect(body.group_ids).toEqual(['g1']);
  });

  it('requires the master password once a new password is typed', async () => {
    api.updateSplitVpn.mockResolvedValue(VPN);
    render(SplitVpnModal, { props: { vpn: VPN, profiles: PROFILES } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'newpass' } });
    const master = screen.getByLabelText('Master password');
    const save = screen.getByText('Save Changes');
    expect(save.disabled).toBe(true);
    await fireEvent.input(master, { target: { value: 'mp' } });
    expect(save.disabled).toBe(false);
    await fireEvent.click(save);
    await waitFor(() => expect(api.updateSplitVpn).toHaveBeenCalled());
    const body = api.updateSplitVpn.mock.calls[0][1];
    expect(body.password).toBe('newpass');
    expect(body.master_password).toBe('mp');
  });

  it('only offers groups with internet access', () => {
    render(SplitVpnModal, { props: { vpn: null, profiles: PROFILES } });
    expect(screen.getByText('Laptops')).toBeTruthy();
    expect(screen.queryByText('IoT')).toBeNull();
  });

  it('shows the backend error inline and keeps the form open', async () => {
    api.updateSplitVpn.mockRejectedValue(new Error('Wrong master password'));
    const onSaved = vi.fn();
    render(SplitVpnModal, { props: { vpn: VPN, profiles: PROFILES }, events: { saved: onSaved } });
    await fireEvent.click(screen.getByText('Save Changes'));
    expect((await screen.findByRole('alert')).textContent).toContain('Wrong master password');
    expect(onSaved).not.toHaveBeenCalled();
  });
});

describe('SplitVpnModal presence settings', () => {
  const DEVICES = [
    { mac: 'aa:bb:cc:dd:ee:ff', label: 'Work laptop', hostname: 'wl' },
    { mac: '11:22:33:44:55:66', label: '', hostname: 'pixel' },
  ];

  it('hides presence fields in always mode and sends connect_mode', async () => {
    api.updateSplitVpn.mockResolvedValue(VPN);
    render(SplitVpnModal, { props: { vpn: VPN, profiles: PROFILES, devices: DEVICES } });
    expect(screen.getByLabelText('Always').checked).toBe(true);
    expect(screen.queryByLabelText('Release after')).toBeNull();
    await fireEvent.click(screen.getByText('Save Changes'));
    await waitFor(() => expect(api.updateSplitVpn).toHaveBeenCalled());
    const body = api.updateSplitVpn.mock.calls[0][1];
    expect(body.connect_mode).toBe('always');
    expect(body).not.toHaveProperty('presence_macs');
  });

  it('picks presence devices and sends them', async () => {
    api.updateSplitVpn.mockResolvedValue(VPN);
    render(SplitVpnModal, { props: { vpn: VPN, profiles: PROFILES, devices: DEVICES } });
    await fireEvent.click(screen.getByLabelText('Only while these devices are home'));
    const save = screen.getByText('Save Changes');
    expect(save.disabled).toBe(true); // no device picked yet
    await fireEvent.click(screen.getByText('Work laptop'));
    expect(save.disabled).toBe(false);
    await fireEvent.input(screen.getByLabelText('Release after'), { target: { value: '10' } });
    await fireEvent.click(save);
    await waitFor(() => expect(api.updateSplitVpn).toHaveBeenCalled());
    expect(api.updateSplitVpn.mock.calls[0][1]).toMatchObject({
      connect_mode: 'presence', presence_macs: ['aa:bb:cc:dd:ee:ff'], presence_grace_min: 10, yield_to_device_tunnel: true,
    });
  });
});

describe('SplitVpnModal client type', () => {
  const PIN = 'cd'.repeat(32);
  const NX = {
    ...VPN, id: 'sv_2', type: 'netextender', port: 4433, server: 'vpn.example.com',
    login_domain: 'ad.example.com', cert_sha256: PIN,
  };

  it('on create, choosing NetExtender switches the port, hides tunnel mode and sends the type', async () => {
    api.createSplitVpn.mockResolvedValue(NX);
    render(SplitVpnModal, { props: { vpn: null, profiles: PROFILES } });
    await fireEvent.click(screen.getByText(/Advanced/));
    expect(screen.getByLabelText('Port').value).toBe('691');
    expect(screen.getByLabelText('Tunnel mode')).toBeTruthy();
    expect(screen.queryByLabelText('Login domain')).toBeNull();

    await fireEvent.click(screen.getByLabelText('SonicWall NetExtender'));
    expect(screen.getByLabelText('Port').value).toBe('4433');
    expect(screen.queryByLabelText('Tunnel mode')).toBeNull();
    expect(screen.getByLabelText('Server certificate (SHA-256)')).toBeTruthy();
    expect(document.querySelector('.type-badge').textContent).toBe('SonicWall NetExtender');

    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Work' } });
    await fireEvent.input(screen.getByLabelText('Server'), { target: { value: 'vpn.example.com' } });
    await fireEvent.input(screen.getByLabelText('Login domain'), { target: { value: 'ad.example.com' } });
    await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'alice' } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    await fireEvent.input(screen.getByLabelText('TOTP secret'), { target: { value: 'JBSWY3DPEHPK3PXP' } });
    await fireEvent.input(screen.getByLabelText('Master password'), { target: { value: 'mp' } });
    await fireEvent.click(screen.getByText('Create Split VPN'));
    await waitFor(() => expect(api.createSplitVpn).toHaveBeenCalled());
    expect(api.createSplitVpn.mock.calls[0][0]).toMatchObject({
      type: 'netextender', port: 4433, tunnel_mode: 'TCP', login_domain: 'ad.example.com', cert_sha256: '',
    });
  });

  it('keeps a custom port when switching type', async () => {
    render(SplitVpnModal, { props: { vpn: null, profiles: PROFILES } });
    await fireEvent.click(screen.getByText(/Advanced/));
    await fireEvent.input(screen.getByLabelText('Port'), { target: { value: '8443' } });
    await fireEvent.click(screen.getByLabelText('SonicWall NetExtender'));
    expect(screen.getByLabelText('Port').value).toBe('8443');
  });

  it('on edit, shows the type read-only and never sends it', async () => {
    api.updateSplitVpn.mockResolvedValue(NX);
    render(SplitVpnModal, { props: { vpn: NX, profiles: PROFILES } });
    expect(screen.queryByLabelText('SonicWall NetExtender')).toBeNull();
    expect(document.querySelector('.type-badge').textContent).toBe('SonicWall NetExtender');
    expect(screen.getByLabelText('Login domain').value).toBe('ad.example.com');
    await fireEvent.click(screen.getByText('Save Changes'));
    await waitFor(() => expect(api.updateSplitVpn).toHaveBeenCalled());
    const body = api.updateSplitVpn.mock.calls[0][1];
    expect(body).not.toHaveProperty('type');
    expect(body).toMatchObject({ login_domain: 'ad.example.com' });
    // an unchanged pin isn't sent (a pin learned meanwhile must not be overwritten)
    expect(body).not.toHaveProperty('cert_sha256');
  });

  it('clearing the pinned certificate sends an empty pin; an invalid one blocks saving', async () => {
    api.updateSplitVpn.mockResolvedValue(NX);
    render(SplitVpnModal, { props: { vpn: NX, profiles: PROFILES } });
    await fireEvent.click(screen.getByText(/Advanced/));
    const cert = screen.getByLabelText('Server certificate (SHA-256)');
    expect(cert.value).toBe(PIN);
    await fireEvent.input(cert, { target: { value: 'not-a-hash' } });
    expect(screen.getByText('Save Changes').disabled).toBe(true);
    await fireEvent.input(cert, { target: { value: 'x' } });
    await fireEvent.click(screen.getByText('Clear to re-learn'));
    expect(cert.value).toBe('');
    await fireEvent.click(screen.getByText('Save Changes'));
    await waitFor(() => expect(api.updateSplitVpn).toHaveBeenCalled());
    expect(api.updateSplitVpn.mock.calls[0][1].cert_sha256).toBe('');
  });
});
