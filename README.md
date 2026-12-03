# KaliGuard-Firewall-Manager

nano kaliguard.py

#!/usr/bin/env python3
"""
KALIGUARD FIREWALL MANAGER V2.0
Kali Linux nftables management tool.
"""

import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path

# ==================================================
# CONFIGURATION
# ==================================================

TABLE = "kaliguard"
CHAIN = "input"

ROOT = Path.home() / ".local" / "share" / "kaliguard"
STATE_FILE = ROOT / "state.json"
PRESETS = Path.home() / "kaliguard" / "presets"
LOG_FILE = ROOT / "audit.log"

ROOT.mkdir(parents=True, exist_ok=True)
PRESETS.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
RED = "\033[1;31m"
YELLOW = "\033[1;33m"
RESET = "\033[0m"


# ==================================================
# KALIGUARD STARTUP LOGO
# ==================================================

def show_logo():

    os.system("clear")

    print(GREEN + r"""
 _  __    _    _     ___ ____ _   _  ____  
| |/ /   / \  | |   |_ _/ ___| | | |/ ___|
| ' /   / _ \ | |    | | |  _| | | | |  _
| . \  / ___ \| |___ | | | |_| | |_| | |_|
|_|\_\/_/   \_\_____|___|\____|\___/ \____|

""" + RESET)

    print(CYAN + """
    +--------------------------------------+
    |       KALIGUARD FIREWALL              |
    |         SECURITY MANAGER              |
    +--------------------------------------+
""" + RESET)

    print(GREEN + """
       [ SYSTEM INITIALIZING... ]
       [ NETWORK SECURITY ACTIVE ]
""" + RESET)

    print(CYAN + "       VERSION 2.0")
    print("       PLATFORM: KALI LINUX")
    print("       FIREWALL: NFTABLES" + RESET)
    print()


# ==================================================
# COMMAND EXECUTION
# ==================================================

def run_nft(args, check=True):

    result = subprocess.run(
        ["sudo", "nft", *args],
        text=True,
        capture_output=True,
        timeout=15
    )

    if check and result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "NFT command failed"
        )

    return result


# ==================================================
# STATE VALIDATION
# ==================================================

def validate_state(data):

    if not isinstance(data, dict):
        raise ValueError("Invalid state format")

    ips = data.get("blocked_ips")
    ports = data.get("ports")

    if not isinstance(ips, list):
        raise ValueError("Invalid blocked IP list")

    if not isinstance(ports, list):
        raise ValueError("Invalid ports list")

    validated_ips = []

    for address in ips:
        validated_ips.append(
            str(ipaddress.IPv4Address(address))
        )

    validated_ports = []

    for item in ports:

        if not isinstance(item, dict):
            raise ValueError("Invalid port rule")

        protocol = item.get("protocol")
        port = item.get("port")

        if protocol not in ("tcp", "udp"):
            raise ValueError("Invalid protocol")

        if isinstance(port, bool):
            raise ValueError("Invalid port")

        port = int(port)

        if not 1 <= port <= 65535:
            raise ValueError("Invalid port number")

        validated_ports.append({
            "protocol": protocol,
            "port": port
        })

    if len(validated_ips) != len(set(validated_ips)):
        raise ValueError("Duplicate blocked IP addresses")

    if len({
        (item["protocol"], item["port"])
        for item in validated_ports
    }) != len(validated_ports):
        raise ValueError("Duplicate port rules")

    return {
        "blocked_ips": validated_ips,
        "ports": validated_ports
    }


def load_state():

    if not STATE_FILE.exists():

        return {
            "blocked_ips": [],
            "ports": []
        }

    data = json.loads(STATE_FILE.read_text())

    return validate_state(data)


def save_state(state):

    state = validate_state(state)

    temp = STATE_FILE.with_suffix(".tmp")

    temp.write_text(
        json.dumps(state, indent=4)
    )

    temp.replace(STATE_FILE)


# ==================================================
# FIREWALL INITIALIZATION
# ==================================================

def ensure_firewall():

    result = run_nft(
        ["list", "table", "inet", TABLE],
        check=False
    )

    if result.returncode == 0:
        return

    tables = run_nft(
        ["list", "tables"],
        check=False
    )

    if tables.returncode != 0:
        raise RuntimeError(tables.stderr.strip())

    if re.search(
        r"\btable inet " + TABLE + r"\b",
        tables.stdout
    ):
        raise RuntimeError(
            "Could not inspect KaliGuard table"
        )

    script = (
        f"add table inet {TABLE}\n"
        f"add chain inet {TABLE} {CHAIN} "
        "{ type filter hook input priority 10; policy accept; }\n"
    )

    result = subprocess.run(
        ["sudo", "nft", "-f", "-"],
        input=script,
        text=True,
        capture_output=True,
        timeout=15
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())


# ==================================================
# APPLY FIREWALL RULES
# ==================================================

def apply_state(state):

    state = validate_state(state)

    lines = [
        f"flush chain inet {TABLE} {CHAIN}"
    ]

    for address in state["blocked_ips"]:

        lines.append(
            f'add rule inet {TABLE} {CHAIN} '
            f'ip saddr {address} '
            'counter log prefix "KaliGuard blocked: " drop'
        )

    for item in state["ports"]:

        protocol = item["protocol"]
        port = item["port"]

        lines.append(
            f"add rule inet {TABLE} {CHAIN} "
            f"{protocol} dport {port} counter accept"
        )

    result = subprocess.run(
        ["sudo", "nft", "-f", "-"],
        input="\n".join(lines) + "\n",
        text=True,
        capture_output=True,
        timeout=15
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())


# ==================================================
# AUDIT SYSTEM
# ==================================================

def audit(message):

    logging.info("%s", message)

    print(GREEN + "[KALIGUARD] " + message + RESET)


# ==================================================
# BLOCK IP ADDRESS
# ==================================================

def add_block():

    state = load_state()

    raw = input(
        "\nEnter IPv4 address to block: "
    ).strip()

    address = str(ipaddress.IPv4Address(raw))

    if address in state["blocked_ips"]:

        print(YELLOW + "IP already blocked." + RESET)
        return

    confirm = input(
        f"Block incoming traffic from {address}? [y/N]: "
    ).strip().lower()

    if confirm != "y":
        print("Cancelled.")
        return

    state["blocked_ips"].append(address)

    apply_state(state)
    save_state(state)

    audit(f"Blocked IPv4 address: {address}")


# ==================================================
# UNBLOCK IP ADDRESS
# ==================================================

def remove_block():

    state = load_state()

    print("\nBlocked IP addresses:")

    for address in state["blocked_ips"]:
        print(" -", address)

    if not state["blocked_ips"]:
        print("No blocked IP addresses.")
        return

    raw = input(
        "\nEnter IPv4 address to unblock: "
    ).strip()

    address = str(ipaddress.IPv4Address(raw))

    if address not in state["blocked_ips"]:

        print(RED + "IP not found." + RESET)
        return

    state["blocked_ips"].remove(address)

    apply_state(state)
    save_state(state)

    audit(f"Unblocked IPv4 address: {address}")


# ==================================================
# ADD TCP / UDP PORT RULE
# ==================================================

def add_port_rule():

    state = load_state()

    protocol = input(
        "\nProtocol (tcp/udp): "
    ).strip().lower()

    if protocol not in ("tcp", "udp"):

        print(RED + "Invalid protocol." + RESET)
        return

    port = int(
        input("Destination port (1-65535): ").strip()
    )

    if not 1 <= port <= 65535:

        print(RED + "Invalid port number." + RESET)
        return

    item = {
        "protocol": protocol,
        "port": port
    }

    if item in state["ports"]:

        print("Rule already exists.")
        return

    print(
        "\nThis adds an explicit ACCEPT rule in KaliGuard's input chain."
    )

    print(
        "It does not start a service or override drops in other chains."
    )

    confirm = input(
        "Continue? [y/N]: "
    ).strip().lower()

    if confirm != "y":
        return

    state["ports"].append(item)

    apply_state(state)
    save_state(state)

    audit(
        f"Added {protocol} port ACCEPT rule: {port}"
    )


# ==================================================
# LIST FIREWALL RULES
# ==================================================

def list_rules():

    state = load_state()

    print(CYAN + "\n========== BLOCKED IP ADDRESSES ==========" + RESET)

    for address in state["blocked_ips"]:
        print(" -", address)

    if not state["blocked_ips"]:
        print("No blocked addresses.")

    print(CYAN + "\n========== PORT ACCEPT RULES ==========" + RESET)

    for item in state["ports"]:

        print(
            f" - {item['protocol']} port {item['port']}"
        )

    if not state["ports"]:
        print("No port rules.")

    print(CYAN + "\n========== LIVE NFTABLES RULES ==========" + RESET)

    result = run_nft(
        ["-a", "list", "table", "inet", TABLE],
        check=False
    )

    print(
        result.stdout or result.stderr or "No rules available."
    )


# ==================================================
# NETWORK MONITOR
# ==================================================

def monitor():

    print(CYAN + "\n========== LISTENING SOCKETS ==========" + RESET)

    subprocess.run(
        ["ss", "-lntup"],
        check=False
    )

    print(CYAN + "\n========== ACTIVE TCP CONNECTIONS ==========" + RESET)

    subprocess.run(
        ["ss", "-tn"],
        check=False
    )


# ==================================================
# AUDIT AND KERNEL LOGS
# ==================================================

def show_logs():

    print(CYAN + "\n========== KALIGUARD AUDIT LOGS ==========" + RESET)

    if LOG_FILE.exists():

        print(
            LOG_FILE.read_text()[-12000:]
        )

    else:
        print("No audit events recorded.")

    print(CYAN + "\n========== KERNEL FIREWALL EVENTS ==========" + RESET)

    subprocess.run(
        [
            "sudo",
            "journalctl",
            "-k",
            "-g",
            "KaliGuard blocked:",
            "-n",
            "20",
            "--no-pager"
        ],
        check=False
    )


# ==================================================
# SAVE PRESET
# ==================================================

def save_preset():

    name = input(
        "\nPreset name: "
    ).strip()

    if not re.fullmatch(
        r"[A-Za-z0-9_-]{1,40}",
        name
    ):

        print("Invalid preset name.")
        return

    path = PRESETS / f"{name}.json"

    if path.exists():

        confirm = input(
            "Preset exists. Overwrite? [y/N]: "
        ).strip().lower()

        if confirm != "y":
            return

    path.write_text(
        json.dumps(load_state(), indent=4)
    )

    audit(f"Saved preset: {name}")


# ==================================================
# RESTORE PRESET
# ==================================================

def load_preset():

    name = input(
        "\nPreset name to restore: "
    ).strip()

    if not re.fullmatch(
        r"[A-Za-z0-9_-]{1,40}",
        name
    ):

        print("Invalid preset name.")
        return

    path = PRESETS / f"{name}.json"

    if not path.is_file():

        print("Preset not found.")
        return

    state = validate_state(
        json.loads(path.read_text())
    )

    print(
        "\nRestoring this preset replaces KaliGuard's current rules."
    )

    confirm = input(
        "Continue? [y/N]: "
    ).strip().lower()

    if confirm != "y":
        return

    apply_state(state)
    save_state(state)

    audit(f"Restored preset: {name}")


# ==================================================
# MAIN MENU
# ==================================================

def main():

    show_logo()

    if not shutil.which("nft"):
        raise RuntimeError("Install nftables first.")

    if not shutil.which("sudo"):
        raise RuntimeError("Install sudo first.")

    ensure_firewall()

    while True:

        print(CYAN + """
================================================
             KALIGUARD MAIN MENU
================================================

  1. List firewall rules
  2. Block IPv4 address
  3. Unblock IPv4 address
  4. Add TCP/UDP port ACCEPT rule
  5. Monitor network connections
  6. View audit and kernel logs
  7. Save firewall preset
  8. Restore firewall preset
  9. Exit

================================================
""" + RESET)

        choice = input(
            GREEN + "KaliGuard >> " + RESET
        ).strip()

        actions = {
            "1": list_rules,
            "2": add_block,
            "3": remove_block,
            "4": add_port_rule,
            "5": monitor,
            "6": show_logs,
            "7": save_preset,
            "8": load_preset
        }

        if choice == "9":

            print(
                GREEN + "\nKaliGuard closed successfully." + RESET
            )
            break

        action = actions.get(choice)

        if action is None:

            print(RED + "Invalid choice. Select 1-9." + RESET)
            continue

        try:

            action()

        except (
            ValueError,
            KeyError,
            TypeError,
            json.JSONDecodeError
        ) as exc:

            print(
                RED + "Invalid input or saved data: " + str(exc) + RESET
            )

        except (
            RuntimeError,
            OSError,
            subprocess.TimeoutExpired
        ) as exc:

            print(
                RED + "Operation failed: " + str(exc) + RESET
            )


# ==================================================
# PROGRAM START
# ==================================================

if __name__ == "__main__":

    try:
        main()

    except (
        RuntimeError,
        OSError,
        json.JSONDecodeError
    ) as exc:

        print(
            RED + "\nKaliGuard could not start: " + str(exc) + RESET
        )


				cd ~/kaliguard
source .venv/bin/activate
python3 kaliguard.py
