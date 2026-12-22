# Proton API Gotchas

Non-obvious behaviors and limitations of the ProtonVPN API and `proton-vpn-api-core` library.

## Persistent vs Session certificates

- **Persistent mode** (`Mode: "persistent"`, 365 days): no Local Agent required. The router is fully standalone after config upload. This is what Flint VPN Manager uses.
- **Session mode** (`Mode: "session"`, 7 days): requires a Local Agent at `10.2.0.1:65432` (JSON over mutual TLS) to authenticate after WG handshake. Without the agent, the server keeps the connection in `HARD_JAILED` state — WG handshake succeeds but the exit gateway drops all forwarded traffic.

## Certificate deletion is not possible via API

`DELETE /vpn/v1/certificate` requires `password` scope and returns 403 with a normal VPN session token. The only way to delete registered persistent cert devices is through the Proton web dashboard: account.protonvpn.com → Downloads → WireGuard configurations.

## Library attribute renames

The installed `proton-vpn-api-core` (from the GTK app) renamed `country.cities` to `country.locations` in a recent update. Always check the installed library source at system Python paths, not the online docs.

## OpenVPN username suffixes

VPN options are encoded differently per protocol:
- **WireGuard**: certificate features (baked in at cert registration time)
- **OpenVPN**: username suffixes: `+f{level}` (NetShield), `+nr` (Moderate NAT), `+pmp` (NAT-PMP), `+nst` (no split tunneling / VPN Accelerator)

## Alternative Routing (DoH fallback)

When enabled, Proton API calls fall back to DNS-over-HTTPS through Google/Quad9 DNS when Proton servers are directly unreachable. Handled by the library's `AutoTransport` — no application code needed beyond `set_alternative_routing(True)`.

## Signing in from the dashboard

`ProtonAPI.sign_in()` / `sign_in_2fa()` back `POST /api/proton/login` and `/api/proton/2fa`. Not obvious from the library:

- **CAPTCHA** (HTTP 422, code 9001): likely on a fresh login. The error carries a `HumanVerificationToken`. The user solves `https://verify.proton.me/?methods=captcha&token=<token>`, then the login is repeated with the **same** token in `x-pm-human-verification-token` plus `x-pm-human-verification-token-type: captcha`. The library's `async_human_verif_provide_token()` is an empty stub and `VPNSession.login()` takes no headers, so we call `async_authenticate(additional_headers=…)` directly. The library's `HumanVerificationMethods` property only reads `Details.Methods`; we also accept `Details.HumanVerificationMethods`.
- The server keeps nothing between the CAPTCHA steps: the browser sends the username and password again with the token.
- **A wrong 2FA code usually ends the session** (code 8002 clears it). The API answers `restart: true` and the user starts again from the password.
- `get_session_for()` creates a new session object, so per-session choices (alternative routing) are applied again.
- `is_logged_in` is true before the account data is loaded. If `fetch_session_data()` fails, signing in again only repeats that fetch.
- Never log request bodies or exception text from this path, only types and codes.

## Old library versions are refused (HTTP 422, code 5003)

Proton rejects retired `proton-vpn-api-core` versions: "This version of the app is no longer supported". The version sent (`x-pm-appversion`) is the installed library's, so the fix is to update the library, never to fake the header. 4.19.1 was refused in December 2026; 7.0.0 is accepted. An unauthenticated `GET /vpn/v1/location` shows whether a version is accepted, without logging in.

Since 5.x, `ProtonVPNAPI()` imports the desktop backends (NetworkManager through `gi`, kill switch) when it is created. `ProtonAPI` passes an empty `Registry()` instead: the router makes the connections, and `gi` is not in the venv. This needs `proton-vpn-api-core` 5.2.5 or newer.
