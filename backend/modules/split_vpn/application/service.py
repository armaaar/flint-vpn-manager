"""Split VPN Service — CRUD, credentials, runtime install and tunnel control.

A split VPN is a third-party VPN (Barracuda CloudGen / TINA, or SonicWall
NetExtender SSL VPN) that
runs on the router and carries only selected destinations for selected
groups; the groups keep their Proton tunnel for everything else. See
``adapters/outbound/router_split_vpn.py`` for the router-side design and
``docs/internals/split-vpn-internals.md``.

Storage:
  * ``config.json`` → ``split_vpns.vpns``: settings + last pushed routes/DNS
  * ``secrets.enc`` → ``split_vpn_credentials``: {vpn_id: {password, totp}}
    where ``totp`` is the parsed TOTP secret. Writing it needs the master
    password; after unlock the credentials live in memory only.
  * One-time codes are generated on demand from the TOTP secret (or passed
    explicitly) and never stored.
"""

from __future__ import annotations

import logging
import threading
import time

from consts import PROFILE_TYPE_NO_VPN, PROFILE_TYPE_VPN
from modules.split_vpn.application.ports import (
    CredentialVault, GroupDirectory, Resolver, RuntimeArtifacts, SopsCredentials,
    SplitVpnRouter, VpnStore,
)
from modules.split_vpn.domain import vpns as dv
from modules.split_vpn.domain.constants import SPLITVPN_MAX, SPLITVPN_TYPES
from modules.split_vpn.domain.totp import parse_totp, seconds_left, totp_code

log = logging.getLogger("flintvpn")

# Don't submit a code that expires mid-handshake (emulated client + AD auth)
_MIN_CODE_LIFETIME = 10
# Auto-reconnect backoff
_BACKOFF_START = 120
_BACKOFF_MAX = 3600


class SplitVpnService:
    def __init__(self, router: SplitVpnRouter, store: VpnStore, vault: CredentialVault,
                 sops: SopsCredentials, groups: GroupDirectory, runtime: RuntimeArtifacts,
                 resolve: Resolver):
        self._router = router
        self._store = store
        self._vault = vault
        self._sops = sops
        self._groups = groups
        self._runtime = runtime
        self._resolve = resolve
        self._creds: dict[str, dict] = {}
        self._lock = threading.RLock()          # serialises connect/disconnect
        self._backoff: dict[str, tuple[float, float]] = {}  # id -> (next_try, delay)
        # presence mode: id -> {"last_present": ts, "state", "code", "devices", "since", "release_at"}
        self._auto: dict[str, dict] = {}
        self._gw_cache: dict[str, tuple[float, list[str]]] = {}

    # ── Secrets ───────────────────────────────────────────────────────────

    def load_secrets(self, secrets: dict) -> None:
        """Called on unlock with the decrypted secrets."""
        self._creds = {k: dict(v) for k, v in (secrets.get("split_vpn_credentials") or {}).items()}

    def _save_credentials(self, vpn_id: str, master_password: str,
                          password: str | None = None, totp: dict | None = None,
                          delete: bool = False) -> None:
        if not master_password:
            raise ValueError("Master password is required to store VPN credentials")
        try:
            secrets = self._vault.unlock(master_password)
        except ValueError as e:
            raise ValueError("Wrong master password") from e
        creds = {k: dict(v) for k, v in (secrets.get("split_vpn_credentials") or {}).items()}
        if delete:
            creds.pop(vpn_id, None)
        else:
            entry = creds.setdefault(vpn_id, {})
            if password is not None:
                entry["password"] = password
            if totp is not None:
                entry["totp"] = totp
        self._vault.update(master_password, split_vpn_credentials=creds)
        self._creds = creds

    def _credentials(self, vpn: dict) -> dict:
        """Resolve {username, password, totp} for a VPN.

        With ``secret_ref`` the values come from the SOPS secrets file
        (``split_vpns.<ref>``), decrypted on demand; otherwise from the
        app's encrypted store. Raises ValueError if SOPS can't be read.
        """
        ref = vpn.get("secret_ref")
        if ref:
            entry = self._sops(ref)
            totp = parse_totp(entry["totp_secret"]) if entry.get("totp_secret") else None
            return {
                "username": entry.get("username") or vpn.get("username", ""),
                "password": entry.get("password"),
                "totp": totp,
            }
        creds = self._creds.get(vpn["id"], {})
        return {"username": vpn.get("username", ""), "password": creds.get("password"),
                "totp": creds.get("totp")}

    def _forget_credentials(self, vpn_id: str) -> None:
        """Drop from memory; the encrypted copy is removed on the next save
        that has the master password (stale entries are harmless)."""
        self._creds.pop(vpn_id, None)

    # ── Read ──────────────────────────────────────────────────────────────

    def _vpns(self) -> list[dict]:
        return list(self._store.read().get("vpns", []))

    def _save_vpns(self, vpns: list[dict]) -> None:
        self._store.mutate(lambda sv: sv.__setitem__("vpns", vpns))

    def _find(self, vpn_id: str) -> dict:
        for v in self._vpns():
            if v["id"] == vpn_id:
                return v
        raise ValueError(f"Split VPN not found: {vpn_id}")

    def _public(self, vpn: dict, live: dict | None = None) -> dict:
        out = {k: v for k, v in vpn.items()}
        out["credentials_source"] = "sops" if vpn.get("secret_ref") else "app"
        try:
            creds = self._credentials(vpn)
            out["credentials_error"] = None
        except ValueError as e:
            creds = {}
            out["credentials_error"] = str(e)
        out["has_password"] = bool(creds.get("password"))
        out["has_totp"] = bool(creds.get("totp"))
        out["auto_state"] = self._auto_state_public(vpn)
        if live is not None:
            out["status"] = live
        return out

    def get_overview(self, live: bool = True) -> dict:
        vpns = []
        for v in self._vpns():
            st = None
            if live:
                try:
                    st = self._router.status(v["slot"], v.get("type", "barracuda"))
                    st["connected"] = dv.is_connected(st)
                except Exception as e:
                    st = {"state": "UNKNOWN", "error": str(e), "connected": False}
            vpns.append(self._public(v, st))
        return {"vpns": vpns, "runtime": self.runtime_status(), "max": SPLITVPN_MAX}

    def runtime_status(self, vpn_type: str | None = None) -> dict:
        """Runtime state per client type ({type: {...}}), or one type's."""
        if vpn_type is None:
            return {t: self.runtime_status(t) for t in SPLITVPN_TYPES}
        try:
            hashes = self._router.runtime_status(vpn_type)
        except Exception as e:
            return {"installed": False, "error": str(e)}
        expected = self._runtime.expected_hashes(vpn_type)
        files = {}
        for name, want in expected.items():
            # qemu has no fixed hash (local build): present is enough if the
            # local build artefact is gone
            files[name] = (hashes.get(name) == want) if want else bool(hashes.get(name))
        return {"installed": all(files.values()), "files": files,
                "local_files": self._runtime.local_state(vpn_type)}

    # ── CRUD ──────────────────────────────────────────────────────────────

    def create(self, data: dict) -> dict:
        vpns = self._vpns()
        vpn = dv.new_vpn(vpns, data.get("type") or "barracuda")
        self._apply_fields(vpn, data)
        if vpn["secret_ref"]:
            creds = self._credentials(vpn)   # fail early if SOPS can't supply them
            if not creds.get("password"):
                raise ValueError(f"SOPS entry split_vpns.{vpn['secret_ref']} has no password")
        else:
            password = data.get("password")
            if not password:
                raise ValueError("password is required (or set a SOPS secret reference)")
            totp = parse_totp(data["totp_secret"]) if data.get("totp_secret") else None
            self._save_credentials(vpn["id"], data.get("master_password", ""), password=password, totp=totp)
        self._router.write_client_config(vpn["slot"], vpn)
        vpns.append(vpn)
        self._save_vpns(vpns)
        self.reapply_all()
        log.info(f"Split VPN '{vpn['name']}' created (slot {vpn['slot']})")
        return self._public(vpn)

    def update(self, vpn_id: str, data: dict) -> dict:
        vpns = self._vpns()
        vpn = next((v for v in vpns if v["id"] == vpn_id), None)
        if not vpn:
            raise ValueError(f"Split VPN not found: {vpn_id}")
        self._apply_fields(vpn, data)
        if data.get("password") or data.get("totp_secret"):
            totp = parse_totp(data["totp_secret"]) if data.get("totp_secret") else None
            self._save_credentials(vpn_id, data.get("master_password", ""),
                                   password=data.get("password") or None, totp=totp)
        self._router.write_client_config(vpn["slot"], vpn)
        self._save_vpns(vpns)
        self.reapply_all()
        log.info(f"Split VPN '{vpn['name']}' updated")
        return self._public(vpn)

    def delete(self, vpn_id: str) -> dict:
        vpns = self._vpns()
        vpn = next((v for v in vpns if v["id"] == vpn_id), None)
        if not vpn:
            raise ValueError(f"Split VPN not found: {vpn_id}")
        try:
            self._router.disconnect(vpn["slot"], teardown=True)
        except Exception as e:
            log.warning(f"Split VPN teardown failed: {e}")
        self._router.remove_slot_files(vpn["slot"])
        vpns = [v for v in vpns if v["id"] != vpn_id]
        self._save_vpns(vpns)
        self._forget_credentials(vpn_id)
        self._backoff.pop(vpn_id, None)
        self.reapply_all()
        log.info(f"Split VPN '{vpn['name']}' deleted")
        return {"success": True}

    def _apply_fields(self, vpn: dict, data: dict) -> None:
        dv.apply_fields(vpn, data, self._validate_groups)

    def _validate_groups(self, group_ids: list) -> list[str]:
        return dv.check_groups(group_ids, self._groups.groups(),
                               (PROFILE_TYPE_VPN, PROFILE_TYPE_NO_VPN))

    # ── Tunnel control ────────────────────────────────────────────────────

    def connect(self, vpn_id: str, otp: str | None = None) -> dict:
        """Connect. Without ``otp`` the code is generated from the stored
        TOTP secret (waiting for a fresh window if the current code is about
        to expire)."""
        with self._lock:
            vpn = self._find(vpn_id)
            creds = self._credentials(vpn)
            password = creds.get("password")
            if not password:
                raise ValueError("No stored password for this VPN — edit it and enter the password")
            if not creds.get("username"):
                raise ValueError("No username for this VPN")
            otp = str(otp or "").strip()
            if not otp:
                totp = creds.get("totp")
                if not totp:
                    raise ValueError("No TOTP secret stored — add it to the VPN or pass a one-time code")
                left = seconds_left(totp)
                if left < _MIN_CODE_LIFETIME:
                    time.sleep(left + 0.5)
                otp = totp_code(totp)
            vpn_type = vpn.get("type", "barracuda")
            if not self.runtime_status(vpn_type).get("installed"):
                raise ValueError("The VPN client runtime is not installed on the router")
            self._router.write_client_config(vpn["slot"], vpn)
            log.info(f"Split VPN '{vpn['name']}' connecting")
            result = self._router.connect(vpn["slot"], creds["username"], password, otp, vpn_type)
            result["connected"] = dv.is_connected(result)
            if result.get("error"):
                log.warning(f"Split VPN '{vpn['name']}': {result['error']}")
            # trust on first use: remember the gateway certificate we saw
            if vpn_type == "netextender" and result.get("cert_sha256") and not vpn.get("cert_sha256"):
                self._set_field(vpn_id, "cert_sha256", result["cert_sha256"])
                log.info(f"Split VPN '{vpn['name']}': pinned server certificate sha256={result['cert_sha256']}")
            if result["connected"]:
                self._record_pushed(vpn_id, result)
                self._backoff.pop(vpn_id, None)
                log.info(
                    f"Split VPN '{vpn['name']}' connected: ip={result.get('ip')} "
                    f"routes={result.get('routes')} dns={result.get('dns')}"
                )
            else:
                log.warning(f"Split VPN '{vpn['name']}' failed to connect (state={result.get('state')})")
            self.reapply_all()
            return result

    def disconnect(self, vpn_id: str) -> dict:
        with self._lock:
            vpn = self._find(vpn_id)
            self._router.disconnect(vpn["slot"], teardown=True)
            # a manual disconnect pauses auto-reconnect until the next connect
            self._backoff[vpn_id] = (float("inf"), _BACKOFF_START)
        log.info(f"Split VPN '{vpn['name']}' disconnected")
        return {"success": True}

    def get_log(self, vpn_id: str) -> dict:
        vpn = self._find(vpn_id)
        return {"log": self._router.connect_log(vpn["slot"], 200)}

    def _set_field(self, vpn_id: str, key: str, value) -> None:
        vpns = self._vpns()
        for v in vpns:
            if v["id"] == vpn_id:
                v[key] = value
        self._save_vpns(vpns)

    def _record_pushed(self, vpn_id: str, status: dict) -> None:
        vpns = self._vpns()
        routes = list(status.get("routes") or [])
        usable = dv.usable_pushed(routes)
        if len(usable) != len(routes) or status.get("tunnel_all"):
            log.warning(
                f"Split VPN {vpn_id}: the server tunnels everything (pushed "
                f"{[r for r in routes if r not in usable] or 'tunnel-all'}); only the "
                f"configured domains and ranges are routed through it"
            )
        for v in vpns:
            if v["id"] == vpn_id:
                v["pushed_routes"] = usable
                v["tunnel_all"] = bool(status.get("tunnel_all")) or len(usable) != len(routes)
                v["pushed_dns"] = list(status.get("dns") or [])
                v["last_connected_at"] = int(time.time())
        self._save_vpns(vpns)

    # ── Routing (re)application ───────────────────────────────────────────

    def reapply_all(self) -> None:
        """Rebuild host routing + DNS for all enabled split VPNs. Called on
        unlock and after every change. Applied whether or not the tunnel is
        up: marked traffic fails closed (blackhole) while it's down."""
        vpns = [v for v in self._vpns() if v.get("enabled") and v.get("group_ids")]
        if not vpns:
            self._router.apply_routing([])
            return
        ipsets = self._groups.ipsets()
        ifaces = self._safe(self._groups.dnsmasq_ifaces, "dnsmasq instances")
        members = self._safe(self._groups.members, "group members")
        self._router.apply_routing([
            dv.routing_instance(v, ipsets, members, ifaces, self._gateway_ips(v["server"]))
            for v in vpns
        ])

    @staticmethod
    def _safe(fn, what: str) -> dict:
        try:
            return fn()
        except Exception as e:
            log.warning(f"Split VPN: could not resolve {what}: {e}")
            return {}

    def on_assignment_changed(self) -> None:
        """A device moved between groups: refresh the split VPNs' device sets."""
        if any(v.get("enabled") and v.get("group_ids") for v in self._vpns()):
            self.reapply_all()

    def on_group_deleted(self, profile_id: str) -> None:
        vpns = self._vpns()
        changed = False
        for v in vpns:
            if profile_id in v.get("group_ids", []):
                v["group_ids"] = [g for g in v["group_ids"] if g != profile_id]
                changed = True
        if changed:
            self._save_vpns(vpns)
            self.reapply_all()

    # ── Auto-connect monitor ──────────────────────────────────────────────

    def check_and_reconnect(self, now: float | None = None) -> list[str]:
        """One monitor pass. Returns the ids it tried to connect."""
        now = time.time() if now is None else now
        tried = []
        for v in self._vpns():
            vid = v["id"]
            if not v.get("enabled"):
                self._set_auto(vid, "off", "disabled", now=now)
                continue
            if not v.get("auto_connect", True):
                self._set_auto(vid, "off", "disabled", now=now)
                continue
            next_try, delay = self._backoff.get(vid, (0.0, _BACKOFF_START))
            if next_try == float("inf"):
                self._set_auto(vid, "paused", "manual", now=now)
                continue
            try:
                creds = self._credentials(v)
            except ValueError as e:
                log.warning(f"Split VPN '{v['name']}' credentials unavailable: {e}")
                continue
            if not (creds.get("password") and creds.get("totp")):
                continue
            try:
                st = self._router.status(v["slot"], v.get("type", "barracuda"))
            except Exception as e:
                log.warning(f"Split VPN '{v['name']}' status check failed: {e}")
                continue
            up = dv.is_connected(st)
            want, devices = self._decide(v, up, now)
            if want and not up:
                if now < next_try:
                    continue
                tried.append(vid)
                self._set_auto(vid, "connecting", self._auto.get(vid, {}).get("code", "always"),
                               devices, now=now)
                log.info(f"Split VPN '{v['name']}' is down — auto-connecting")
                try:
                    ok = self.connect(vid).get("connected")
                except Exception as e:
                    log.warning(f"Split VPN '{v['name']}' auto-connect error: {e}")
                    ok = False
                if not ok:
                    # exponential backoff so a wrong password/secret can't lock the account
                    self._backoff[vid] = (time.time() + delay, min(delay * 2, _BACKOFF_MAX))
                else:
                    code = "home" if v.get("connect_mode") == "presence" else "always"
                    self._set_auto(vid, "connected", code, devices, now=time.time())
            elif not want and up:
                code = self._auto.get(vid, {}).get("code", "away")
                why = "is using its own VPN" if code == "own_tunnel" else "left"
                log.info(f"Split VPN '{v['name']}': presence device {why} — releasing the session")
                try:
                    with self._lock:
                        self._router.disconnect(v["slot"], teardown=True)
                except Exception as e:
                    log.warning(f"Split VPN '{v['name']}' release failed: {e}")
        return tried

    # ── Presence mode ("the router steps aside") ─────────────────────────

    def _decide(self, v: dict, up: bool, now: float) -> tuple[bool, list[str]]:
        """Should the router hold the session right now? Updates auto_state.

        The work account allows one session, so in presence mode the router
        only holds it while a presence device is home and *not* running its
        own client; after the devices leave it keeps the session for the
        grace period (WiFi blips) and then releases it, so the laptop can
        connect from anywhere without being kicked.
        """
        vid = v["id"]
        if v.get("connect_mode") != "presence":
            self._set_auto(vid, "connected" if up else "connecting", "always", now=now)
            return True, []
        macs = v.get("presence_macs") or []
        if not macs:
            self._set_auto(vid, "standby", "no_devices", now=now)
            return False, []
        try:
            snap = self._router.presence(macs, self._gateway_ips(v["server"]))
        except Exception as e:
            log.warning(f"Split VPN '{v['name']}' presence check failed: {e}")
            return up, []   # keep whatever we have; never flap on a probe error
        present = [m for m, d in snap.items() if d["online"]]
        own = [m for m, d in snap.items() if d["own_tunnel"]]
        st = self._auto.setdefault(vid, {"last_present": now})
        if present:
            st["last_present"] = now
        if own and v.get("yield_to_device_tunnel", True):
            self._set_auto(vid, "standby", "own_tunnel", own, now=now)
            return False, own
        if present:
            self._set_auto(vid, "connected" if up else "connecting", "home", present, now=now)
            return True, present
        release_at = st.get("last_present", now) + v.get("presence_grace_min", 5) * 60
        if up and now < release_at:
            self._set_auto(vid, "releasing", "away", macs, now=now, release_at=release_at)
            return True, macs
        self._set_auto(vid, "standby", "away", macs, now=now)
        return False, macs

    def _set_auto(self, vid: str, state: str, code: str, devices: list[str] | None = None,
                  now: float | None = None, release_at: float | None = None) -> None:
        st = self._auto.setdefault(vid, {"last_present": now or time.time()})
        if st.get("state") != state or st.get("code") != code:
            st["since"] = int(now or time.time())
        st.update(state=state, code=code, devices=list(devices or []),
                  release_at=int(release_at) if release_at else None)

    def _auto_state_public(self, vpn: dict) -> dict | None:
        st = self._auto.get(vpn["id"])
        if not st or "state" not in st:
            return None
        return {k: st.get(k) for k in ("state", "code", "devices", "since", "release_at")}

    def _gateway_ips(self, server: str) -> list[str]:
        cached = self._gw_cache.get(server)
        if cached and time.time() - cached[0] < 600:
            return cached[1]
        try:
            ips = sorted(set(self._resolve(server)))
        except OSError:
            ips = cached[1] if cached else []
        self._gw_cache[server] = (time.time(), ips)
        return ips

    # ── Runtime install ───────────────────────────────────────────────────

    def install_runtime(self, vpn_type: str = "barracuda") -> dict:
        """Install a client type's runtime on the router (see the helpers)."""
        if vpn_type == "netextender":
            return self._install_netextender_runtime()
        if vpn_type != "barracuda":
            raise ValueError(f"Unsupported VPN type: {vpn_type}")
        return self._install_barracuda_runtime()

    def _install_netextender_runtime(self) -> dict:
        for name, data in self._runtime.netextender_files().items():
            log.info(f"Split VPN runtime (NetExtender): uploading {name} ({len(data)} bytes)")
            self._router.install_runtime_file(name, data, "netextender")
        status = self.runtime_status("netextender")
        log.info(f"Split VPN NetExtender runtime installed: {status}")
        return status

    def _install_barracuda_runtime(self) -> dict:
        for name, data in self._runtime.barracuda_files().items():
            log.info(f"Split VPN runtime: uploading {name} ({len(data)} bytes)")
            self._router.install_runtime_file(name, data)
        self._router.remove_stale_runtime_files()
        status = self.runtime_status("barracuda")
        log.info(f"Split VPN runtime installed: {status}")
        return status
