/** Proton account API client. */

import { request } from '../../lib/api';

export interface ProtonStatus {
  logged_in: boolean;
  account_name?: string;
  tier_name?: string;
  server_count?: number;
}

export type LoginResult =
  | { status: 'logged_in' }
  | { status: 'twofa_required' }
  | { status: 'captcha_required'; captcha_url: string; captcha_token: string };

export const protonApi = {
  status: () => request<ProtonStatus>('/api/vpn-status'),
  login: (username: string, password: string, captchaToken?: string) =>
    request<LoginResult>('/api/proton/login', {
      method: 'POST',
      body: { username, password, ...(captchaToken ? { captcha_token: captchaToken } : {}) },
    }),
  submit2fa: (code: string) =>
    request<{ status: 'logged_in' }>('/api/proton/2fa', { method: 'POST', body: { code } }),
};
