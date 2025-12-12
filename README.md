# Antminer IP Report IP Reassignment Tool (Windows)

This is a Windows Python script that listens for Antminer “IP Report” UDP broadcasts, lets you map each discovered miner to a target static IP, then reconfigures miners over HTTP while automatically resolving IP collisions (including multi-miner swap cycles) by staging devices onto temporary DHCP-range IPs when needed.

It’s designed for Antminer firmware that supports:
- `GET /cgi-bin/get_system_info.cgi`
- `POST /cgi-bin/set_network_conf.cgi` (Digest auth, root/root)

If your firmware doesn’t expose those endpoints or uses different credentials, moves may fail.

## What it does

It runs in two phases:

1. Discovery + assignment  
   You press the physical IP REPORT button on each Antminer. The script captures the report and assigns that miner to the next target static IP slot (or you can skip/undo slots interactively).

2. Reconfiguration + verification  
   The script computes an “optimal” sequence of moves to avoid collisions and performs the network changes. This planning and collision resolution can take a bit, especially with lots of miners or messy current IP states.

## Important constraints

Only compatible with Antminer devices that support the endpoints above.

If your PC’s local IP is the same as a miner’s intended destination IP, that destination is treated as reserved and the miner will not be moved there. You must manually resolve that conflict.

If a miner does not flash when you press IP REPORT: check whether the script logged a discovery for it. If it did not, skip it and resolve manually (firewall, VLAN, button behavior, or miner firmware differences are common causes).

## Requirements

Windows (the script uses PowerShell networking cmdlets and optionally `msvcrt` for console input).

Python 3.9+ recommended.

Network: your PC must be able to receive UDP broadcasts from miners on the miner LAN/VLAN, and must be able to reach miners over HTTP.

## Setup

1) Put the script in a folder, for example:
```powershell
mkdir antminer-ip-tool
cd antminer-ip-tool
````

2. Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
```

3. Install dependencies:

```powershell
pip install requests
```

## Configuration

Edit the “CONFIG” section at the top of the script.

Common ones you’ll care about:

* `DRY_RUN`
  Set to `True` first if you want to generate a plan and artifacts without changing anything.

* `LISTEN_PORT`
  UDP port to listen for IP Report packets (default `14235`). Make sure Windows Firewall allows inbound UDP on this port.

* `NETMASK`, `DNS`, `GATEWAY_OVERRIDE`
  The static network settings that will be applied to miners. If `GATEWAY_OVERRIDE` is blank, it defaults to `<static_base>.254`.

* `VERIFY_TIMEOUT_S`
  How long the script will wait for a miner to come back on its new IP and verify by MAC.

Notes about subnet logic:

* The script assumes a paired /23 where DHCP is the even third octet and static is the next odd third octet.
  Example: if your PC is `10.111.1.43`, then DHCP base is `10.111.0.x` and static base is `10.111.1.x`.

## Usage

1. Connect your PC to the miner network and run the script:

```powershell
python .\your_script_name.py
```

2. On each Antminer, press the physical IP REPORT button.

3. Wait for the miner’s indicator lights to flash (that’s the usual sign it sent the report).

4. Watch the terminal. Each discovery is assigned to the current target IP slot in the order received.

5. While assigning, you can control the slot flow:

* Press Enter to skip the current slot (leave it blank).
* Type `2` or `end` then Enter to finish assignment and begin configuration.
* Undo:

  * In a real Windows console, hit Backspace on an empty prompt to go back one slot.
  * In PyCharm / line-input mode, type `back` or `undo` then Enter.

6. Let the tool run. It may pause a bit while it computes collision-safe move order, stages miners to temporary IPs, and verifies them.

## What happens during collision resolution

* If a miner’s desired IP is reserved (your PC’s IP or the gateway IP), that miner is moved to a temporary DHCP IP and left there. You’ll see a warning and you’ll need to fix the reserved-IP situation manually.

* If a desired destination IP is occupied by something unknown (not one of the miners the tool can identify), the tool will stage the miner to a temporary DHCP IP and defer its final move. If the destination later clears, the tool retries the final move a few times.

* If multiple miners form an IP swap cycle (A wants B’s IP, B wants C’s IP, etc.), the tool breaks the cycle by moving one miner to a temporary DHCP IP, then completes the chain.

## Output and artifacts

Every run creates a timestamped folder under:
`./ipr_runs/YYYYMMDD-HHMMSS/`

Files:

* `discoveries.json`
  What the tool saw (MACs, source IPs, reported IPs, timestamps).

* `plan.json`
  The slot-to-IP assignment plan you built interactively.

* `results.json`
  Full move log, warnings, deferred items, and conflict events.

If something goes sideways, `results.json` is the first thing to inspect.

## Troubleshooting

No miners are being discovered:

* Confirm you’re on the correct physical NIC and VLAN.
* Allow inbound UDP on `LISTEN_PORT` in Windows Firewall.
* Make sure you’re pressing IP REPORT on the miner and that the miner actually flashes.
* Some environments don’t forward broadcasts across VLANs. This tool expects the report to reach the PC directly.

Miner doesn’t flash when pressing IP REPORT:

* If the tool logged it anyway, you’re fine.
* If the tool did not log it, skip it and handle that miner manually. Common causes are firmware differences, button behavior changes, or network isolation.

Moves fail or verification times out:

* Make sure the miner’s web UI is reachable from your PC.
* This script assumes Digest auth `root/root`. If your miners use different credentials, the set call will fail.
* Some firmware reports `ipaddress` inconsistently right after a change. There’s a setting `VERIFY_REQUIRE_IP_MATCH` that can be toggled if you need stricter matching.

PC local IP collides with a miner destination:

* The tool will skip that destination and warn. You must change your PC IP or redesign the slot plan so miners don’t need the PC’s address.

## Safety notes

This tool changes network configuration on miners in LIVE mode. Use DRY_RUN first if you want to confirm the plan and understand what will happen.

Run it on the correct network. If you point it at the wrong LAN, it can’t “accidentally” move random devices because it only uses Antminer endpoints, but you can still cause downtime for miners if you misconfigure netmask/gateway/DNS.

## License

Software is provided as-is and offers no warranty. Check the license tab for more information.

```
MIT
```
