import ipaddress
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, Optional, Tuple, List, Set

# =========================
# CONFIG (edit these)
# =========================
DRY_RUN = False                   # True = no changes, just plan + artifacts
LISTEN_PORT = 14235

NETMASK = "255.255.254.0"
DNS = "1.1.1.1"

# If blank, we default to <static_base>.254 (you can override to .1 if that's your real gateway)
GATEWAY_OVERRIDE = ""

# UI: "auto" prefers msvcrt only in a real console. "line" is PyCharm-safe.
UI_MODE = "auto"                  # "auto", "msvcrt", "line"

# Assignment slots
START_SLOT = 1
MAX_SLOT = 254

# Auto-reserve IPs so you don't accidentally assign them
RESERVE_LOCAL_IP = True
RESERVE_GATEWAY_IP = True

# HTTP / verify tuning (biggest “failed move” fixes)
HTTP_GET_TIMEOUT_S = 2.0
HTTP_SET_TIMEOUT_S = 12.0
VERIFY_TIMEOUT_S = 180.0
VERIFY_REQUIRE_IP_MATCH = False   # some firmwares report ipaddress weirdly right after move
VERIFY_POLL_INTERVAL_S = 1.0

# If a set request fails, try alternate known IPs once (src_ip / reported_ip)
RETRY_SET_USING_ALTERNATE_IPS = True
# =========================


try:
    import msvcrt  # Windows-only; non-blocking console input (works in real console, not PyCharm)
except Exception:
    msvcrt = None


def is_pycharm() -> bool:
    return os.environ.get("PYCHARM_HOSTED") == "1"


def should_use_msvcrt() -> bool:
    if UI_MODE == "line":
        return False
    if UI_MODE == "msvcrt":
        return msvcrt is not None
    # auto
    if msvcrt is None:
        return False
    if is_pycharm():
        return False
    if not sys.stdin.isatty():
        return False
    return True


@dataclass
class Miner:
    mac: str
    reported_ip: str              # from UDP payload (can be wrong)
    first_seen_ts: float
    last_seen_ts: float
    current_ip: str = ""          # the IP we should actually talk to
    src_ip: str = ""              # UDP source IP (more trustworthy)
    nettype: str = ""             # DHCP/Static from get_system_info
    serinum: str = ""             # optional
    minertype: str = ""           # optional


@dataclass
class PlanEntry:
    slot: int
    target_ip: str
    mac: Optional[str]            # None means blank


def run_powershell_json(ps_script: str):
    cmd = ["powershell", "-NoProfile", "-Command", ps_script]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    out = out.strip()
    if not out:
        return None
    return json.loads(out)


def select_real_ethernet_ipv4() -> Tuple[str, int, str, str]:
    routes = run_powershell_json(r"""
        Get-NetRoute -DestinationPrefix "0.0.0.0/0" |
        Sort-Object RouteMetric |
        Select-Object -First 15 InterfaceIndex,RouteMetric |
        ConvertTo-Json -Depth 4
    """)
    if routes is None:
        raise RuntimeError("Could not query Windows routes")
    if isinstance(routes, dict):
        routes = [routes]

    ignore = ["tailscale", "warp", "cloudflare", "vpn", "wireguard", "virtual", "loopback"]
    best = None

    for r in routes:
        idx = r.get("InterfaceIndex")
        if idx is None:
            continue

        cfg = run_powershell_json(fr"""
            $c = Get-NetIPConfiguration -InterfaceIndex {idx};
            $ipv4 = $c.IPv4Address | Select-Object -First 1 IPAddress,PrefixLength;
            [pscustomobject]@{{
                InterfaceIndex = {idx};
                InterfaceAlias = $c.InterfaceAlias;
                InterfaceDescription = $c.InterfaceDescription;
                IPv4 = $ipv4.IPAddress;
                Prefix = $ipv4.PrefixLength
            }} | ConvertTo-Json -Depth 6
        """)
        if not cfg:
            continue

        ip = cfg.get("IPv4")
        prefix = cfg.get("Prefix")
        alias = (cfg.get("InterfaceAlias") or "")
        desc = (cfg.get("InterfaceDescription") or "")

        if not ip or prefix is None:
            continue

        alias_l = alias.lower()
        desc_l = desc.lower()
        if any(t in alias_l or t in desc_l for t in ignore):
            continue

        addr = ipaddress.ip_address(ip)
        if not addr.is_private or addr.is_link_local:
            continue

        score = 0
        if "ethernet" in alias_l:
            score += 500
        if int(prefix) == 23:
            score += 400
        score += max(0, 200 - int(r.get("RouteMetric", 999)))

        if best is None or score > best[0]:
            best = (score, ip, int(prefix), alias, desc)

    if not best:
        raise RuntimeError("No suitable Ethernet IPv4 interface found (excluding Tailscale/WARP/VPN/etc).")

    _, ip, prefix, alias, desc = best
    return ip, prefix, alias, desc


def paired_subnets(local_ip: str) -> Tuple[str, str]:
    parts = local_ip.split(".")
    if len(parts) != 4:
        raise ValueError(f"Bad local IP: {local_ip}")

    a, b, c, _ = parts
    third = int(c)

    dhcp_third = third if (third % 2 == 0) else third - 1
    static_third = dhcp_third + 1

    base2 = f"{a}.{b}"
    dhcp_base = f"{base2}.{dhcp_third}"
    static_base = f"{base2}.{static_third}"
    return dhcp_base, static_base


def ip_in_allowed_pair(ip: str, dhcp_base: str, static_base: str) -> bool:
    try:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        base3 = ".".join(parts[:3])
        return base3 == dhcp_base or base3 == static_base
    except Exception:
        return False


def ping(ip: str) -> bool:
    try:
        return subprocess.call(
            ["ping", "-n", "1", "-w", "250", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ) == 0
    except Exception:
        return False


def ensure_requests() -> bool:
    try:
        import requests  # noqa
        from requests.auth import HTTPDigestAuth  # noqa
        return True
    except Exception:
        return False


def http_get_system_info(ip: str, timeout_s: float = HTTP_GET_TIMEOUT_S, auth_ok: bool = True) -> Optional[dict]:
    import requests
    from requests.auth import HTTPDigestAuth

    url = f"http://{ip}/cgi-bin/get_system_info.cgi"
    try:
        r = requests.get(url, timeout=timeout_s)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass

    if auth_ok:
        try:
            r = requests.get(url, timeout=timeout_s, auth=HTTPDigestAuth("root", "root"))
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass

    return None


def http_set_static_ip(curr_ip: str, new_ip: str, netmask: str, gateway: str, dns: str, dry_run: bool):
    if dry_run:
        return

    import requests
    from requests.auth import HTTPDigestAuth

    url = f"http://{curr_ip}/cgi-bin/set_network_conf.cgi"
    payload = {
        "ipHost": "Antminer",
        "ipPro": 2,
        "ipAddress": new_ip,
        "ipSub": netmask,
        "ipGateway": gateway,
        "ipDns": dns,
    }
    r = requests.post(url, json=payload, timeout=HTTP_SET_TIMEOUT_S, auth=HTTPDigestAuth("root", "root"))
    r.raise_for_status()


def wait_for_miner(expected_ip: str, expected_mac: str) -> Tuple[bool, str]:
    start = time.time()
    want_mac = expected_mac.lower()

    while time.time() - start < VERIFY_TIMEOUT_S:
        info = http_get_system_info(expected_ip, timeout_s=HTTP_GET_TIMEOUT_S, auth_ok=True)
        if info:
            mac = (info.get("macaddr") or "").lower().strip()
            ipaddr = (info.get("ipaddress") or "").strip()
            if mac == want_mac:
                if not VERIFY_REQUIRE_IP_MATCH:
                    return True, "verified_mac"
                if ipaddr == expected_ip:
                    return True, "verified_mac_and_ip"
                return True, f"verified_mac_only_reported_ip={ipaddr}"
        time.sleep(VERIFY_POLL_INTERVAL_S)

    return False, "verify_timeout"


class MsvcrtUI:
    def __init__(self):
        self._lock = threading.Lock()
        self._buf = ""
        self._last_target = None

    def _redraw_prompt(self, target_ip: str):
        sys.stdout.write("\r" + " " * 140 + "\r")
        sys.stdout.write(f"Target IP: {target_ip}\n> {self._buf}")
        sys.stdout.flush()
        self._last_target = target_ip

    def log(self, line: str, target_ip: str):
        with self._lock:
            sys.stdout.write("\r" + " " * 140 + "\r")
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
            self._redraw_prompt(target_ip)

    def ensure_prompt(self, target_ip: str):
        with self._lock:
            if self._last_target != target_ip:
                self._redraw_prompt(target_ip)

    def poll_command(self, target_ip: str) -> Optional[str]:
        if msvcrt is None:
            return None

        changed = False
        with self._lock:
            while msvcrt.kbhit():
                ch = msvcrt.getwch()

                if ch in ("\r", "\n"):
                    cmd = self._buf
                    self._buf = ""
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return cmd.strip()

                if ch == "\b":
                    if self._buf:
                        self._buf = self._buf[:-1]
                        changed = True
                    else:
                        # Empty buffer + backspace = undo previous slot immediately
                        return "__BACK__"

                elif ch == "\x03":
                    raise KeyboardInterrupt

                else:
                    if ch.isprintable():
                        self._buf += ch
                        changed = True

            if changed:
                sys.stdout.write("\r" + " " * 140 + "\r")
                sys.stdout.write(f"> {self._buf}")
                sys.stdout.flush()

        return None


class LineInputUI:
    def __init__(self):
        self._cmd_q: "queue.Queue[str]" = queue.Queue()
        self._last_target = None
        self._prompt_dirty = True
        t = threading.Thread(target=self._reader, daemon=True)
        t.start()

    def _reader(self):
        while True:
            try:
                line = sys.stdin.readline()
            except Exception:
                return
            if line == "":
                time.sleep(0.05)
                continue
            self._cmd_q.put(line.rstrip("\r\n"))

    def log(self, line: str, target_ip: str):
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
        self._prompt_dirty = True

    def ensure_prompt(self, target_ip: str):
        if self._last_target != target_ip:
            self._prompt_dirty = True
        if self._prompt_dirty:
            sys.stdout.write(f"Target IP: {target_ip}\n> ")
            sys.stdout.flush()
            self._last_target = target_ip
            self._prompt_dirty = False

    def poll_command(self, target_ip: str) -> Optional[str]:
        try:
            return self._cmd_q.get_nowait()
        except queue.Empty:
            return None


class ProgressBar:
    def __init__(self, total: int, label: str):
        self.total = max(1, int(total))
        self.label = label
        self.done = 0
        self._last_print = 0.0
        self._tty = sys.stdout.isatty() and not is_pycharm()
        self._start = time.time()

    def _render(self) -> str:
        width = 32
        frac = min(1.0, self.done / self.total) if self.total else 1.0
        filled = int(width * frac)
        bar = ("#" * filled) + ("-" * (width - filled))
        elapsed = max(0.001, time.time() - self._start)
        rate = self.done / elapsed
        return f"{self.label} [{bar}] {self.done}/{self.total} ({rate:.2f}/s)"

    def bump_total_if_needed(self, min_total: int):
        if min_total > self.total:
            self.total = min_total

    def update(self, inc: int = 1):
        self.done += inc
        now = time.time()

        if self._tty:
            sys.stdout.write("\r" + self._render())
            sys.stdout.flush()
            return

        if now - self._last_print >= 0.25 or self.done == self.total:
            sys.stdout.write(self._render() + "\n")
            sys.stdout.flush()
            self._last_print = now

    def finish(self):
        if self._tty:
            sys.stdout.write("\r" + self._render() + "\n")
            sys.stdout.flush()


def find_free_ip_by_ping(base3: str, used: Set[str], start_hint: int = 2) -> str:
    for i in range(start_hint, 255):
        ip = f"{base3}.{i}"
        if ip in used:
            continue
        if ping(ip):
            continue
        return ip
    for i in range(2, start_hint):
        ip = f"{base3}.{i}"
        if ip in used:
            continue
        if ping(ip):
            continue
        return ip
    raise RuntimeError(f"No free IP found in {base3}.0/24")


def store_run_artifacts(out_dir: str, miners_by_mac: Dict[str, Miner], plan: List[PlanEntry], results: dict):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "discoveries.json"), "w", encoding="utf-8") as f:
        json.dump({k: asdict(v) for k, v in miners_by_mac.items()}, f, indent=2)
    with open(os.path.join(out_dir, "plan.json"), "w", encoding="utf-8") as f:
        json.dump([asdict(p) for p in plan], f, indent=2)
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)


def main():
    if not DRY_RUN and not ensure_requests():
        print("Missing dependency: requests. Run: pip install requests")
        sys.exit(1)

    http_available = ensure_requests()

    local_ip, prefix, if_alias, if_desc = select_real_ethernet_ipv4()
    dhcp_base, static_base = paired_subnets(local_ip)

    gateway = GATEWAY_OVERRIDE.strip() if GATEWAY_OVERRIDE.strip() else f"{static_base}.254"
    allowed_desc = f"{dhcp_base}.x (DHCP) and {static_base}.x (Static)"

    reserved_ips: Set[str] = set()
    if RESERVE_LOCAL_IP:
        reserved_ips.add(local_ip)
    if RESERVE_GATEWAY_IP and gateway:
        reserved_ips.add(gateway)

    print("\n=== DRY RUN MODE ENABLED ===" if DRY_RUN else "\n=== LIVE MODE ===")
    print("No network changes will be made.\n" if DRY_RUN else "Miners WILL be reconfigured.\n")
    print(f"Selected interface : {if_alias} ({if_desc})")
    print(f"Local IP          : {local_ip} (/{prefix})")
    print(f"Allowed subnets   : {allowed_desc}")
    print(f"Static base       : {static_base}.0/24 (paired inside /23)")
    print(f"Gateway (static)  : {gateway}")
    print(f"Listening UDP     : 0.0.0.0:{LISTEN_PORT}")
    if reserved_ips:
        print(f"Reserved IPs      : {', '.join(sorted(reserved_ips))}")
    print()

    print("Interactive assignment:")
    print("Discoveries auto-assign to the current target IP in order received.")
    print("Press Enter to skip the current target slot (leave it blank).")
    print("Type 2 (or end) then Enter to stop assignment and begin configuring.")
    print("Undo: Backspace on an empty prompt (console) or type back/undo (PyCharm) to go back a slot.\n")

    discoveries_q: "queue.Queue[Tuple[str, str, str]]" = queue.Queue()
    stop_evt = threading.Event()

    miners_by_mac: Dict[str, Miner] = {}
    plan: List[PlanEntry] = []
    desired_ip_for_mac: Dict[str, str] = {}
    used_ips: Set[str] = {local_ip, gateway} if gateway else {local_ip}

    target_slot = START_SLOT
    assignment_active = True
    warnings: List[str] = []

    ui = MsvcrtUI() if should_use_msvcrt() else LineInputUI()

    def listener():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", LISTEN_PORT))
        sock.settimeout(0.5)

        while not stop_evt.is_set():
            try:
                data, addr = sock.recvfrom(1024)
            except socket.timeout:
                continue
            except Exception:
                continue

            src_ip = addr[0]

            try:
                decoded = data.decode(errors="ignore").strip()
                ip_str, mac_str = decoded.split(",", 1)
                ip_str = ip_str.strip()
                mac_str = mac_str.strip().lower()
            except Exception:
                continue

            if not (ip_in_allowed_pair(ip_str, dhcp_base, static_base) or ip_in_allowed_pair(src_ip, dhcp_base, static_base)):
                continue

            now = time.time()
            if mac_str in miners_by_mac:
                miners_by_mac[mac_str].last_seen_ts = now
                miners_by_mac[mac_str].src_ip = src_ip
                miners_by_mac[mac_str].current_ip = src_ip
                continue

            m = Miner(
                mac=mac_str,
                reported_ip=ip_str,
                first_seen_ts=now,
                last_seen_ts=now,
                current_ip=src_ip,
                src_ip=src_ip,
            )
            miners_by_mac[mac_str] = m
            discoveries_q.put((mac_str, ip_str, f"{src_ip}:{addr[1]}"))

    t = threading.Thread(target=listener, daemon=True)
    t.start()

    def current_target_ip() -> str:
        return f"{static_base}.{target_slot}"

    def auto_skip_reserved_slots():
        nonlocal target_slot
        while target_slot <= MAX_SLOT and current_target_ip() in reserved_ips:
            tip = current_target_ip()
            plan.append(PlanEntry(slot=target_slot, target_ip=tip, mac=None))
            ui.log(f"[=] Auto-skipped reserved slot {target_slot} ({tip})", tip)
            target_slot += 1

    pending_macs = deque()
    pause_auto_assign = False  # becomes True after undo so you can fix the slot

    def assign_next_pending_into_current_slot() -> bool:
        nonlocal target_slot
        if target_slot > MAX_SLOT:
            return False
        while pending_macs:
            mac_str = pending_macs.popleft()
            if mac_str in desired_ip_for_mac:
                continue

            target_ip = current_target_ip()
            desired_ip_for_mac[mac_str] = target_ip
            plan.append(PlanEntry(slot=target_slot, target_ip=target_ip, mac=mac_str))
            used_ips.add(target_ip)

            m = miners_by_mac.get(mac_str)
            src_ip = m.src_ip if m else "?"
            rep_ip = m.reported_ip if m else "?"
            ui.log(f"[+] Discovered {mac_str} (src {src_ip}, reported {rep_ip}) -> assigned {target_ip}", target_ip)

            target_slot += 1
            return True
        return False

    def undo_last_entry():
        nonlocal target_slot, pause_auto_assign
        while plan:
            last = plan.pop()
            target_slot = last.slot

            if last.mac:
                mac = last.mac
                desired_ip_for_mac.pop(mac, None)
                used_ips.discard(last.target_ip)
                pending_macs.appendleft(mac)

            # Don't land on a reserved slot; undo past it
            if current_target_ip() in reserved_ips:
                continue

            pause_auto_assign = True
            ui.log(f"[<] Went back to slot {target_slot} ({current_target_ip()})", current_target_ip())
            return

        pause_auto_assign = True
        ui.log("[!] Nothing to undo.", current_target_ip())

    try:
        auto_skip_reserved_slots()
        ui.ensure_prompt(current_target_ip())

        while assignment_active:
            drained = 0
            while drained < 50:
                try:
                    mac_str, _ip_str, _src = discoveries_q.get_nowait()
                except queue.Empty:
                    break

                if mac_str in desired_ip_for_mac:
                    continue

                pending_macs.append(mac_str)
                drained += 1

                if pause_auto_assign:
                    m = miners_by_mac.get(mac_str)
                    src_ip = m.src_ip if m else "?"
                    rep_ip = m.reported_ip if m else "?"
                    ui.log(f"[+] Discovered {mac_str} (src {src_ip}, reported {rep_ip}) queued (pending={len(pending_macs)})", current_target_ip())

            if not pause_auto_assign:
                while pending_macs:
                    auto_skip_reserved_slots()
                    if target_slot > MAX_SLOT:
                        ui.log("[!] Reached max slot; stopping assignment.", current_target_ip())
                        assignment_active = False
                        break
                    if not assign_next_pending_into_current_slot():
                        break

            if not assignment_active:
                break

            auto_skip_reserved_slots()
            if target_slot > MAX_SLOT:
                assignment_active = False
                break

            target_ip = current_target_ip()
            ui.ensure_prompt(target_ip)

            cmd = ui.poll_command(target_ip)
            if cmd is None:
                time.sleep(0.05)
                continue

            cmd_l = cmd.strip().lower()

            if cmd_l in ("__back__", "back", "b", "undo", "u", "prev", "p"):
                undo_last_entry()
                continue

            if cmd_l == "":
                plan.append(PlanEntry(slot=target_slot, target_ip=target_ip, mac=None))
                ui.log(f"[=] Skipped slot {target_slot} ({target_ip})", target_ip)
                target_slot += 1
                pause_auto_assign = False
                continue

            if cmd_l in ("a", "assign"):
                auto_skip_reserved_slots()
                if target_slot > MAX_SLOT:
                    assignment_active = False
                    break
                if not assign_next_pending_into_current_slot():
                    ui.log("[!] No pending discoveries to assign yet. Wait for a miner, or press Enter to skip.", current_target_ip())
                    pause_auto_assign = True
                else:
                    pause_auto_assign = False
                continue

            if cmd_l in ("2", "end"):
                assignment_active = False
                break

            ui.log("Unknown input. Enter=skip, 2/end=finish, back/undo=b go back, a/assign=assign next pending.", target_ip)

    except KeyboardInterrupt:
        assignment_active = False
        warnings.append("KeyboardInterrupt: assignment ended early.")

    stop_evt.set()
    t.join(timeout=1.0)

    print("\n=== Assignment plan (in receive/slot order) ===")
    for p in plan:
        if p.mac is None:
            print(f"{p.target_ip}  (blank)")
        else:
            m = miners_by_mac.get(p.mac)
            src_ip = m.src_ip if m else "?"
            rep_ip = m.reported_ip if m else "?"
            print(f"{p.target_ip}  <=  {p.mac}  (src {src_ip}, reported {rep_ip})")

    run_dir = os.path.join(os.getcwd(), "ipr_runs", datetime.now().strftime("%Y%m%d-%H%M%S"))
    results = {
        "mode": "dry-run" if DRY_RUN else "live",
        "local_ip": local_ip,
        "dhcp_base": dhcp_base,
        "static_base": static_base,
        "gateway": gateway,
        "listen_port": LISTEN_PORT,
        "warnings": [],
        "moves": [],
        "left_on_temp": [],
        "skipped": [asdict(p) for p in plan if p.mac is None],
        "conflict_events": [],
    }

    def log_conflict(msg: str):
        print(msg)
        results["conflict_events"].append({"ts": time.time(), "msg": msg})

    def allowed_or_die(ip: str):
        if not ip_in_allowed_pair(ip, dhcp_base, static_base):
            raise RuntimeError(f"Refusing to access out-of-range IP: {ip}")

    move_macs = [p.mac for p in plan if p.mac is not None]
    move_macs = [m for m in move_macs if m is not None]

    if http_available:
        for mac in move_macs:
            miner = miners_by_mac.get(mac)
            if not miner:
                continue

            cand_ips = []
            if miner.src_ip:
                cand_ips.append(miner.src_ip)
            if miner.current_ip and miner.current_ip not in cand_ips:
                cand_ips.append(miner.current_ip)
            if miner.reported_ip and miner.reported_ip not in cand_ips:
                cand_ips.append(miner.reported_ip)

            for ip in cand_ips:
                if not ip_in_allowed_pair(ip, dhcp_base, static_base):
                    continue
                info = http_get_system_info(ip, timeout_s=HTTP_GET_TIMEOUT_S, auth_ok=True)
                if info:
                    miner.nettype = (info.get("nettype") or "").strip()
                    miner.serinum = (info.get("serinum") or "").strip()
                    miner.minertype = (info.get("minertype") or "").strip()
                    macaddr = (info.get("macaddr") or "").lower().strip()
                    ipaddr = (info.get("ipaddress") or "").strip()
                    if macaddr and macaddr != miner.mac:
                        warnings.append(f"MAC mismatch at {ip}: expected {miner.mac}, got {macaddr}")
                    miner.current_ip = ip
                    if ipaddr and ip_in_allowed_pair(ipaddr, dhcp_base, static_base):
                        miner.reported_ip = ipaddr
                    break

    desired_ip_to_mac: Dict[str, str] = {}
    temp_only: Set[str] = set()
    deferred: Set[str] = set()

    for p in plan:
        if p.mac is None:
            continue
        mac = p.mac
        desired = p.target_ip

        if desired in reserved_ips:
            temp_only.add(mac)
            warnings.append(f"{mac} desired {desired} is reserved (local/gateway); will keep on temp DHCP IP.")
            continue

        if not desired.startswith(static_base + "."):
            raise RuntimeError(f"Desired IP {desired} is not inside static range {static_base}.0/24")

        if desired in desired_ip_to_mac and desired_ip_to_mac[desired] != mac:
            raise RuntimeError(f"Duplicate desired IP {desired} for {desired_ip_to_mac[desired]} and {mac}")
        desired_ip_to_mac[desired] = mac

    def rebuild_owner_map() -> Dict[str, str]:
        m = {}
        for mac, miner in miners_by_mac.items():
            if miner.current_ip:
                m[miner.current_ip] = mac
        return m

    owner_map = rebuild_owner_map()

    def ip_occupied_by_unknown(ip: str) -> bool:
        if ip in owner_map:
            return False
        if ip in reserved_ips:
            return True
        if http_available:
            info = http_get_system_info(ip, timeout_s=1.0, auth_ok=True)
            if info:
                return True
        return ping(ip)

    temp_scan_hint = 2

    def alloc_temp_ip() -> str:
        nonlocal temp_scan_hint
        while True:
            tmp = find_free_ip_by_ping(dhcp_base, used_ips, start_hint=temp_scan_hint)
            temp_scan_hint = int(tmp.split(".")[3]) + 1
            used_ips.add(tmp)

            if http_available:
                info = http_get_system_info(tmp, timeout_s=0.9, auth_ok=True)
                if info:
                    continue

            return tmp

    progress = ProgressBar(total=max(1, len(move_macs) * 2), label="Configuring IPs")

    def desired_for(mac: str) -> Optional[str]:
        d = desired_ip_for_mac.get(mac)
        if not d:
            return None
        if d in reserved_ips:
            return None
        if d.startswith(static_base + "."):
            return d
        return None

    def move_miner_to(mac: str, new_ip: str, reason: str) -> bool:
        miner = miners_by_mac[mac]
        old_ip = miner.current_ip

        allowed_or_die(new_ip)

        if DRY_RUN:
            results["moves"].append({"mac": mac, "from": old_ip, "to": new_ip, "reason": reason, "dry_run": True})
            miner.current_ip = new_ip
            owner_map.pop(old_ip, None)
            owner_map[new_ip] = mac
            progress.update(1)
            return True

        attempted_ips = []
        candidate_ips = [old_ip]
        if RETRY_SET_USING_ALTERNATE_IPS:
            if miner.src_ip and miner.src_ip not in candidate_ips:
                candidate_ips.append(miner.src_ip)
            if miner.reported_ip and miner.reported_ip not in candidate_ips:
                candidate_ips.append(miner.reported_ip)

        set_ok = False
        set_err = ""

        for curr in candidate_ips:
            if not curr or curr in attempted_ips:
                continue
            attempted_ips.append(curr)

            if not ip_in_allowed_pair(curr, dhcp_base, static_base):
                continue

            try:
                http_set_static_ip(curr, new_ip, NETMASK, gateway, DNS, dry_run=False)
                set_ok = True
                miner.current_ip = curr
                break
            except Exception as e:
                set_err = f"{type(e).__name__}: {e}"

        if not set_ok:
            msg = f"{mac} set_network_conf failed (tried {attempted_ips}) -> {new_ip}: {set_err}"
            warnings.append(msg)
            results["moves"].append({"mac": mac, "from": old_ip, "to": new_ip, "reason": reason, "error": msg})
            progress.update(1)
            return False

        if not http_available:
            miner.current_ip = new_ip
            owner_map.pop(old_ip, None)
            owner_map[new_ip] = mac
            results["moves"].append({"mac": mac, "from": old_ip, "to": new_ip, "reason": reason, "verify": "skipped_no_requests"})
            progress.update(1)
            return True

        ok, how = wait_for_miner(new_ip, mac)
        if ok:
            miner.current_ip = new_ip
            owner_map.pop(old_ip, None)
            owner_map[new_ip] = mac
            results["moves"].append({"mac": mac, "from": old_ip, "to": new_ip, "reason": reason, "verify": how})
            progress.update(1)
            return True

        msg = f"{mac} verify failed at {new_ip} (reason={how}) after setting from {attempted_ips}"
        warnings.append(msg)
        results["moves"].append({"mac": mac, "from": old_ip, "to": new_ip, "reason": reason, "error": msg})
        progress.update(1)
        return False

    for mac in list(temp_only):
        miner = miners_by_mac.get(mac)
        if not miner:
            continue

        log_conflict(f"Attempting to resolve conflict: {mac} target collides with reserved IP; moving to temp DHCP.")
        tmp = alloc_temp_ip()
        ok = move_miner_to(mac, tmp, reason="reserved_ip_collision_temp")
        results["left_on_temp"].append({"mac": mac, "ip": tmp, "reason": "reserved_ip_collision", "moved": ok})
        log_conflict(f"Conflict status: {'resolved' if ok else 'failed'} (temp={tmp})")

    pending: Set[str] = set([mac for mac in move_macs if mac not in temp_only])
    staged: Set[str] = set()

    pending = set([m for m in pending if desired_for(m) is not None])

    while pending:
        progressed = False

        for mac in list(pending):
            dst = desired_for(mac)
            if not dst:
                pending.remove(mac)
                progressed = True
                continue

            miner = miners_by_mac.get(mac)
            if miner and miner.current_ip == dst:
                pending.remove(mac)
                progressed = True
                continue

            occupant_mac = owner_map.get(dst)

            if occupant_mac is None:
                if ip_occupied_by_unknown(dst):
                    log_conflict(f"Attempting to resolve conflict: {mac} wants {dst} but destination is occupied by unknown/reserved.")
                    if mac not in staged:
                        tmp = alloc_temp_ip()
                        ok = move_miner_to(mac, tmp, reason=f"dest_blocked_stage_temp:{dst}")
                        if ok:
                            staged.add(mac)
                            deferred.add(mac)
                        results["left_on_temp"].append({"mac": mac, "ip": tmp, "reason": f"destination_blocked:{dst}", "moved": ok})
                        log_conflict(f"Conflict status: {'resolved' if ok else 'failed'} (staged_temp={tmp}, deferred_final={dst})")
                    pending.remove(mac)
                    progressed = True
                    continue

                ok = move_miner_to(mac, dst, reason="direct_final_move")
                if not ok:
                    warnings.append(f"{mac} failed final move to {dst}")
                pending.remove(mac)
                progressed = True
                continue

            if occupant_mac == mac:
                pending.remove(mac)
                progressed = True
                continue

            if occupant_mac in pending:
                continue

            log_conflict(f"Attempting to resolve conflict: {mac} wants {dst} but {occupant_mac} already owns it (unplanned).")
            if mac not in staged:
                tmp = alloc_temp_ip()
                ok = move_miner_to(mac, tmp, reason=f"dst_owned_by_unplanned_stage_temp:{dst}:{occupant_mac}")
                if ok:
                    staged.add(mac)
                    deferred.add(mac)
                    results["left_on_temp"].append({"mac": mac, "ip": tmp, "reason": f"destination_owned_by_unplanned:{dst}:{occupant_mac}", "moved": ok})
                log_conflict(f"Conflict status: {'resolved' if ok else 'failed'} (staged_temp={tmp}, deferred_final={dst})")
            pending.remove(mac)
            progressed = True

        if progressed:
            continue

        mac = next(iter(pending))
        dst = desired_for(mac)
        log_conflict(f"Attempting to resolve conflict: cycle detected; staging {mac} to temp to break cycle (final {dst}).")

        tmp = alloc_temp_ip()
        ok = move_miner_to(mac, tmp, reason="cycle_break_stage_temp")
        if ok:
            staged.add(mac)
            log_conflict(f"Conflict status: resolved (staged_temp={tmp})")
        else:
            pending.remove(mac)
            deferred.add(mac)
            log_conflict(f"Conflict status: failed (could not stage_temp={tmp}); leaving deferred")
            warnings.append(f"{mac} failed staging to temp {tmp}")

    retry_rounds = 6
    for _ in range(retry_rounds):
        if not deferred:
            break
        newly_done = set()

        for mac in list(deferred):
            dst = desired_for(mac)
            if not dst:
                newly_done.add(mac)
                continue

            if owner_map.get(dst) is not None:
                continue
            if ip_occupied_by_unknown(dst):
                continue

            log_conflict(f"Attempting to resolve conflict: retrying deferred final for {mac} -> {dst}.")
            ok = move_miner_to(mac, dst, reason="deferred_final_retry")
            log_conflict(f"Conflict status: {'resolved' if ok else 'failed'} (final={dst})")
            if ok:
                newly_done.add(mac)

        deferred -= newly_done
        time.sleep(1.0)

    if deferred:
        for mac in deferred:
            miner = miners_by_mac.get(mac)
            if miner:
                warnings.append(f"{mac} could not claim final {desired_for(mac)}; kept at {miner.current_ip}")

    progress.finish()

    results["warnings"].extend(warnings)
    store_run_artifacts(run_dir, miners_by_mac, plan, results)

    print(f"\nArtifacts saved to: {run_dir}")
    if warnings:
        print("\nWarnings:")
        for w in warnings:
            print(w)

    print("\nDone.")


if __name__ == "__main__":
    main()
