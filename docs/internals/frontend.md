# Frontend (Svelte 5 + Vite + TypeScript)

Built with Svelte 5, Vite 8, and TypeScript. Source in `frontend/src/`, builds to `static/`.

## Directory Structure

```
src/
├── app.css                              # Global design tokens + layout styles
├── App.svelte                           # Entry: status check → Setup/Unlock/Dashboard
├── main.js                              # Vite entry point
│
├── screens/                             # Full-page views
│   ├── Dashboard.svelte                 # Main shell: sidebar + group cards + DnD + hash routing
│   ├── SetupScreen.svelte               # First-time credential setup
│   └── UnlockScreen.svelte              # Master password entry
│
├── lib/
│   ├── types.ts                         # Shared TypeScript interfaces (Profile, Device, Server, etc.)
│   ├── api.ts                           # Typed REST client (all fetch calls to Flask backend)
│   ├── emojiData.js                     # Emoji categories + keywords for picker
│   │
│   ├── stores/
│   │   └── app.ts                       # Global stores: profiles, devices, SSE, toast, reloadData()
│   │
│   ├── utils/
│   │   ├── splitVpn.ts                  # Split VPN form state + payload builder (omits unchanged secrets), per-type defaults
│   │   ├── format.ts                    # timeAgo, formatBytes, formatSpeed, loadBarColor
│   │   ├── device.ts                    # isOnline, isStale, deviceIcon, DEVICE_TYPES
│   │   ├── country.ts                   # countryFlag, countryFlagUrl, countryName
│   │   ├── color.ts                     # hexToHSL, buildGradient (extracted from GroupCard)
│   │   ├── profile.ts                   # derivedConnState, getStatusClass/Label/BorderColor
│   │   └── index.ts                     # Barrel re-export for backward compatibility
│   │
│   ├── routes.ts                        # Hash routing: parse + build (#activity/..., #settings/...)
│   │
│   └── ui/                              # Reusable building blocks (no feature knowledge)
│       ├── HelpTooltip.svelte           # Info popover (hover/click, auto-position)
│       ├── Toast.svelte                 # Notification toast (driven by toastMessage store)
│       ├── EmojiPicker.svelte           # Categorized emoji grid with search
│       └── ColorPicker.svelte           # Color palette + custom hex input
│
├── features/                            # One folder per backend module (backend/modules/<name>)
│   ├── system/
│   │   ├── SettingsPage.svelte          # Tab shell (routes to every module's tab)
│   │   ├── GeneralTab.svelte            # Router IP, alternative routing, global IPv6
│   │   ├── SecurityTab.svelte           # Update credentials, change master password
│   │   └── LogsModal.svelte             # Log viewer with tabs (app.log, error.log, access.log)
│   │
│   ├── devices/
│   │   ├── DeviceRow.svelte             # Device list item: icon, name, online dot, speed
│   │   ├── DeviceListItem.svelte        # Compact device row used by LAN / bypass pickers
│   │   └── DeviceModal.svelte           # Device detail: label, type, group assignment, reserved IP
│   │
│   ├── vpn_routing/
│   │   ├── GroupCard.svelte             # Group card: gradient header, server, connect/disconnect, DnD devices
│   │   ├── GroupModal.svelte            # Create/edit group: type, protocol, VPN options, name, icon, color
│   │   ├── ServerPicker.svelte          # 3-level server browser: Country → City → Server
│   │   ├── ProtonAccountTab.svelte      # Settings tab: Proton session status, login (password → CAPTCHA → 2FA)
│   │   ├── api.ts                       # Proton account client (/api/vpn-status, /api/proton/*)
│   │   └── ServersTab.svelte            # Settings tab: auto-optimize, server preferences
│   │
│   ├── lan_access/
│   │   ├── LanAccessPage.svelte         # Network cards, WiFi settings, access rules, exceptions
│   │   └── ExceptionModal.svelte        # LAN access exception editor
│   │
│   ├── dns_filtering/
│   │   └── AdblockTab.svelte            # Blocklist presets, custom URLs/domains, domain viewer
│   │
│   ├── vpn_bypass/
│   │   ├── VpnBypassPage.svelte         # VPN bypass exceptions: list, presets, dnsmasq status
│   │   └── BypassExceptionModal.svelte  # Create/edit bypass exception (preset picker, scope, rules)
│   │
│   ├── split_vpn/
│   │   ├── SplitVpnPage.svelte          # Split VPNs: list, per-type runtime banners
│   │   ├── SplitVpnModal.svelte         # Create/edit: type, server, credentials + TOTP secret, groups, domains/CIDRs
│   │   ├── SplitVpnConnectModal.svelte  # Connect progress (auto TOTP or manual code), error + client log tail
│   │   └── SplitVpnLogModal.svelte      # Client connect log viewer
│   │
│   └── activity/                        # Activity page, Settings tab, api.ts/types.ts/format.ts, SVG charts
│
├── __tests__/                           # Vitest unit tests
│   ├── api.test.js                      # API client wrapper tests
│   ├── stores.test.js                   # Core store tests
│   ├── stores-extended.test.js          # SSE handling, reloadData, devicesForProfile
│   ├── utils.test.js                    # Format, device, country utility tests
│   ├── color.test.js                    # hexToHSL, gradient generation tests
│   ├── profile.test.js                  # connState, statusLabel, statusClass tests
│   ├── splitVpn.test.js                 # Split VPN API client + form helper tests
│   └── splitVpnComponents.test.js       # Split VPN connect dialog + form component tests (@testing-library/svelte)
│
e2e/                                     # Playwright E2E tests (against real backend + router)
├── helpers.ts                           # unlockApp(), lockApp(), uniqueName(), API helpers
├── unlock.spec.ts                       # Lock/unlock flow, wrong password error
├── dashboard.spec.ts                    # Sidebar, groups, unassigned devices, refresh
├── navigation.spec.ts                   # Hash routing, Settings/Networks/Logs navigation
├── groups.spec.ts                       # Group CRUD, VPN form options, protocol cards
├── devices.spec.ts                      # Device modal, labels, private MAC badge
├── server-picker.spec.ts               # Country/city dropdowns, search, filter chips
├── vpn-group-card.spec.ts              # Status, badges, VPN options toggle, server info
├── settings.spec.ts                     # All settings tabs, credential forms
├── adblock.spec.ts                      # Blocklist presets, custom inputs, domain count
├── lan-access.spec.ts                   # Network cards, isolation, access rules, devices
├── logs.spec.ts                         # Log tabs, content, refresh
└── location.spec.ts                     # IP widget, Proton API status, router count
```

## TypeScript

The frontend uses TypeScript for all utility/store/API modules. Svelte components are incrementally migrated to `<script lang="ts">`.

- **`types.ts`** — Shared interfaces: `Profile`, `Device`, `ServerInfo`, `RouterInfo`, `VpnOptions`, `SSEEvent`, `AppSettings`, `LanNetwork`, `LanException`, etc.
- **`api.ts`** — Every API method has typed return values (e.g., `getProfiles(): Promise<Profile[]>`)
- **`stores/app.ts`** — Typed writable stores (`writable<Profile[]>`, `writable<Device[]>`)
- **`utils/*.ts`** — All utility functions have typed parameters and return values

## Stores (`lib/stores/app.ts`)

| Store | Type | Purpose |
|-------|------|---------|
| `appStatus` | `AppStatus` | `'loading' \| 'setup-needed' \| 'locked' \| 'unlocked'` |
| `profiles` | `Profile[]` | All profiles (VPN + non-VPN) |
| `devices` | `Device[]` | All devices (SSE-updated every 10s) |
| `protonLoggedIn` | `boolean` | Whether Proton API session is active |
| `toastMessage` | `ToastMessage \| null` | Current toast notification |
| `movingDevices` | `Set<string>` | MACs of devices being drag-dropped |
| `smartProtocolStatus` | `Record<string, SmartProtocolStatus>` | Smart protocol retry state per profile |

**Derived:** `unassignedDevices` — devices with no `profile_id`.

**Functions:** `startSSE()`, `stopSSE()`, `showToast(text, error?)`, `reloadData()`, `devicesForProfile(id)`.

## API Client (`lib/api.ts`)

Typed `fetch()` wrapper. One method per Flask endpoint. All methods return typed promises. Error responses throw `Error` with the backend's error message.

## Design Tokens (`app.css`)

Sentry-inspired dark theme. All colors, fonts, shadows, and radii defined as CSS custom properties in `:root`. Components use `var(--token)` — never hardcode values. See [design-tokens.md](design-tokens.md).

## Routing

Hash routing is parsed in one place, `lib/routes.ts` (`parseHash`, `viewHash`,
`activityHash`, `openActivity`); `Dashboard.svelte` only renders the view:
- `#/` or `#` → Dashboard view (group cards)
- `#networks` → LanAccessPage
- `#bypass` → VpnBypassPage
- `#split-vpns` → SplitVpnPage
- `#settings` or `#settings/{tab}` → SettingsPage (`#settings/activity` = capture on/off, `#settings/proton` = Proton login)
- `#activity/{all|network|group|device}/{id}?range=7d` → ActivityPage

## Features (`src/features/`)

New UI is built per backend module in `src/features/<module>/` (Svelte 5
runes, own `api.ts` on top of the exported `request` from `lib/api.ts`, own
`types.ts`). See `src/features/CLAUDE.md`. `features/activity/`:
`ActivityPage` (scope + range pickers, Overview / DNS / Connections tabs,
30s refresh while visible), `ActivityTab` (Settings), and hand-built SVG
charts in `components/` (`TimeSeries`, `BarList`, `ShareBar`) using the
`--chart-*` tokens. Entry points: 📈 on group cards and network cards, and
the Activity button in DeviceModal.

## Key Patterns

- **SSE for live updates**: `startSSE()` subscribes to `/api/stream`. Updates health, kill switch, names, servers, and devices every 10s.
- **Drag-and-drop**: `svelte-dnd-action` for group reordering and device assignment.
- **Optimistic UI**: Connect/disconnect updates health to `'connecting'` immediately, before the API response.
- **`reloadData()`**: Centralized profiles+devices fetch. Replaces duplicated `Promise.all([getProfiles, getDevices])` blocks.

- `lib/utils/splitVpn.ts` also holds `splitVpnAutoStatus(vpn, devices, now)` — the pure helper that renders the presence-mode status line ("Connected — Work laptop at home", "Releasing in N min", …) on the Split VPN card.
- **Split VPN client types**: a split VPN is `barracuda` (Barracuda CloudGen) or `netextender` (SonicWall NetExtender), picked on create in `SplitVpnModal` and shown read-only (the `.type-note` badge) on edit; `buildSplitVpnPayload(form, create)` only sends `type` on create. Per-type differences live in `splitVpn.ts`: `SPLIT_VPN_DEFAULT_PORTS` (691 / 4433; `portForTypeChange` moves the port with the type unless the user customised it), tunnel mode is Barracuda-only (NetExtender always sends `"TCP"`), and NetExtender adds `login_domain` (the SonicWall login domain, not the DNS split domains) and `cert_sha256` (pinned gateway certificate in Advanced; empty = trust on first use, clear to re-learn; `normalizeCertSha256` accepts colons / upper case and gates Save). The overview's `runtime` is keyed by type; `SplitVpnPage` shows one install banner per type from `splitVpnRuntimeTypesToShow(vpns, runtime)` (uninstalled types in use, or every uninstalled type while there are no VPNs), calls `api.installSplitVpnRuntime(type)`, and gates Connect on the runtime of that VPN's type. Barracuda's install needs local files in `runtime/` (button disabled while missing); NetExtender's downloads what is missing, so its button never waits on `local_files`.
