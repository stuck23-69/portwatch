#!/usr/bin/env python3
"""Watch one host and report which ports opened or closed since the last scan.

Edit the settings, the Ollama prompt, and the animation frames in the block
below. Everything under "implementation" is the machinery that uses them.

Examples:
  python3 portwatch.py 192.168.1.10
  python3 portwatch.py 192.168.1.10 --interval 300
  python3 portwatch.py 192.168.1.10 --ai
  python3 portwatch.py 192.168.1.10 --tor
  python3 portwatch.py 192.168.1.10 --no-banner
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

# --- edit these -------------------------------------------------------------

# Fast SYN scan of the top 100 ports. -sS needs root (or CAP_NET_RAW).
# Change "-sS" to "-sT" for a connect scan that runs without root.
NMAP_FLAGS = ["-Pn", "-sT", "-T4", "-F"]

# Tor mode. SYN packets cannot pass through a SOCKS proxy, so this is a
# connect scan. Nmap's --proxies flag speaks SOCKS4; Tor accepts SOCKS4 on
# the same port as SOCKS5. -oG is added later, only to make the output parseable.
TOR_NMAP_FLAGS = ["-Pn", "-sT", "-T4", "-F"]
TOR_HOST = "127.0.0.1"
TOR_PORT = 9050

SCAN_TIMEOUT = 180
TOR_SCAN_TIMEOUT = 300
TOR_CHECK_TIMEOUT = 3

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "qwen2.5:1.5b"
OLLAMA_TIMEOUT = 90
OLLAMA_OPTIONS = {"temperature": 0.2, "num_predict": 200}

# {{summary}} is replaced with the port-change report. Keep this prompt plain.
AI_PROMPT = """You are helping a system administrator review one port-scan comparison.
Use only the facts in the report. Do not invent confirmations, owners, or causes.
Do not suggest exploits, attacks, payloads, or intrusion steps.

Reply in exactly this shape:
Summary: <one or two sentences on ports that opened, ports that closed, or that nothing changed>
Next step: <one careful check, such as confirming the service, checking who owns the host, or reviewing the firewall>

Report:
{{summary}}
"""

# How many scans to keep for each target in portwatch.json.
HISTORY_LIMIT = 10
HISTORY_NAME = "portwatch.json"

# Banner. Plain ASCII, one frame per string. The player clears once, redraws
# from the top-left, waits ANIMATION_DELAY seconds, and loops ANIMATION_LOOPS times.
ANIMATION_DELAY = 0.1
ANIMATION_LOOPS = 2
ANIMATION_FRAMES = [
    """\
  portwatch
  101100101100101100
                                              +----------+
    010011010010110010                        |  TARGET  |
                                              +----------+
      110010101100101101
""",
    """\
  portwatch
        101100101100101100
                                              +----------+
          010011010010110010                  |  TARGET  |
                                              +----------+
            110010101100101101
""",
    """\
  portwatch
              101100101100101100
                                              +----------+
                010011010010110010            |  TARGET  |
                                              +----------+
                  110010101100101101
""",
    """\
  portwatch
                    101100101100101100
                                              +----------+
                      010011010010110010      |  TARGET  |
                                              +----------+
                        110010101100101101
""",
    """\
  portwatch
                          101100101100101100
                                              +----------+
                            010011010010110010|  TARGET  |
                                              +----------+
                              1100101011001011
""",
    """\
  portwatch
                                10110010110010
                                              +----------+
                                  01001101>>>>|  TARGET  |
                                              +----------+
                                    1100101011
""",
    """\
  portwatch
                                      10110010
                                              +----------+
                                        01>>>>|  TARGET  |
                                              +----------+
                                          1100
""",
    """\
  portwatch
                                            10
                                              +----------+
                                              |  TARGET  |
                                              +----------+

""",
]

# --- implementation ---------------------------------------------------------

# Nmap grepable port field: port/state/proto/owner/service/rpc/version
# Host: 127.0.0.1 (localhost)	Ports: 8080/open/tcp//http-proxy///	Ignored State: closed (99)
TARGET_RE = re.compile(r"[A-Za-z0-9._:-]+\Z")
PRIVILEGE_MARKERS = ("requires root", "privileges")


class PortwatchError(Exception):
    """A problem we can explain in one message, without a traceback."""


def history_file() -> Path:
    return Path(__file__).resolve().parent / HISTORY_NAME


def fail(message: str) -> int:
    print("error: " + str(message).replace("\n", "\n  "), file=sys.stderr)
    return 1


def color(text: str, code: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"\033[{code}m{text}\033[0m"


def padded_frames(frames: list[str]) -> list[str]:
    rows = [frame.strip("\n").splitlines() for frame in frames]
    height = max((len(lines) for lines in rows), default=0)
    width = max((len(line) for lines in rows for line in lines), default=0)
    padded = []
    for lines in rows:
        body = [line.ljust(width) for line in lines]
        while len(body) < height:
            body.append(" " * width)
        padded.append("\n".join(body) + "\n")
    return padded


def paint_frame(frame: str) -> str:
    painted = []
    for line in frame.splitlines():
        stripped = line.strip()
        if "TARGET" in line or stripped.startswith("+") or stripped.startswith("|"):
            painted.append(f"\033[1;37m{line}\033[0m")
        elif "portwatch" in line:
            painted.append(f"\033[1;36m{line}\033[0m")
        else:
            painted.append(f"\033[32m{line}\033[0m")
    return "\n".join(painted) + "\n"


def play_animation() -> None:
    """Play the banner. One clear, then redraw in place so the screen does not flicker."""
    if not sys.stdout.isatty():
        return
    frames = [paint_frame(frame) for frame in padded_frames(ANIMATION_FRAMES)]
    if not frames:
        return
    loops = ANIMATION_LOOPS if ANIMATION_LOOPS > 0 else 1
    try:
        sys.stdout.write("\033[?25l\033[2J\033[H")
        sys.stdout.flush()
        for _ in range(loops):
            for frame in frames:
                sys.stdout.write("\033[H")
                sys.stdout.write(frame)
                sys.stdout.flush()
                time.sleep(ANIMATION_DELAY)
    finally:
        sys.stdout.write("\033[?25h\033[2J\033[H")
        sys.stdout.flush()


def validate_target(raw: str) -> str:
    target = raw.strip()
    if not target:
        raise PortwatchError("Give a target IP address or hostname.")
    if target.startswith("-"):
        raise PortwatchError("The target must not start with '-'.")
    if len(target) > 253 or not TARGET_RE.fullmatch(target):
        raise PortwatchError(
            "That target does not look like a hostname or IP address.\n"
            "Use letters, digits, dots, hyphens, or an IPv6 address."
        )
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        return target.lower().rstrip(".")


def empty_history() -> dict:
    return {"version": 1, "targets": {}}


def load_history(path: Path) -> dict:
    if not path.exists():
        return empty_history()
    if not path.is_file():
        raise PortwatchError(f"{path} exists and is not a file.")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PortwatchError(f"Could not read {path}: {exc}") from exc
    try:
        data = json.loads(raw) if raw.strip() else empty_history()
    except json.JSONDecodeError:
        print(
            f"warning: {path} is not valid JSON. A new history file will replace it.",
            file=sys.stderr,
        )
        return empty_history()
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        print(
            f"warning: {path} has an unexpected layout. A new history file will replace it.",
            file=sys.stderr,
        )
        return empty_history()
    data.setdefault("version", 1)
    return data


def save_history(path: Path, data: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    except OSError as exc:
        raise PortwatchError(f"Could not write {path}: {exc}") from exc


def coerce_ports(items: object) -> list[dict]:
    if not isinstance(items, list):
        return []
    ports = []
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            number = int(item.get("port"))
        except (TypeError, ValueError):
            continue
        if not 0 <= number <= 65535:
            continue
        proto = str(item.get("proto") or "tcp").strip() or "tcp"
        service = str(item.get("service") or "").strip()
        key = (number, proto)
        if key in seen:
            continue
        seen.add(key)
        ports.append({"port": number, "proto": proto, "service": service})
    ports.sort(key=lambda port: (port["proto"], port["port"]))
    return ports


def coerce_scan(entry: object) -> dict | None:
    if not isinstance(entry, dict):
        return None
    when = str(entry.get("time") or "").strip() or "unknown"
    via = str(entry.get("via") or "direct").strip() or "direct"
    return {"time": when, "via": via, "ports": coerce_ports(entry.get("ports"))}


def scans_for(history: dict, target: str) -> list[dict]:
    raw = history.get("targets", {}).get(target, [])
    if not isinstance(raw, list):
        return []
    scans = []
    for entry in raw:
        scan = coerce_scan(entry)
        if scan is not None:
            scans.append(scan)
    return scans


def remember_scan(history: dict, target: str, scan: dict) -> list[dict]:
    scans = scans_for(history, target)
    scans.append(scan)
    limit = HISTORY_LIMIT if HISTORY_LIMIT > 0 else 1
    scans = scans[-limit:]
    history.setdefault("targets", {})
    history["targets"][target] = scans
    return scans


def parse_open_ports(grepable: str) -> list[dict]:
    found = []
    for line in grepable.splitlines():
        if "Ports:" not in line or line.lstrip().startswith("#"):
            continue
        field = line.split("Ports:", 1)[1].split("\t", 1)[0]
        for chunk in field.split(","):
            parts = [piece.strip() for piece in chunk.strip().split("/")]
            if len(parts) < 3 or parts[1] != "open":
                continue
            try:
                number = int(parts[0])
            except ValueError:
                continue
            service = parts[4] if len(parts) > 4 else ""
            found.append(
                {"port": number, "proto": parts[2] or "tcp", "service": service}
            )
    return coerce_ports(found)


def nmap_command(target: str, via_tor: bool) -> list[str]:
    command = ["nmap"]
    if via_tor:
        command += list(TOR_NMAP_FLAGS)
        command += ["--proxies", f"socks4://{TOR_HOST}:{TOR_PORT}"]
    else:
        command += list(NMAP_FLAGS)
    command += ["-oG", "-", target]
    return command


def check_tor() -> None:
    address = f"{TOR_HOST}:{TOR_PORT}"
    try:
        sock = socket.create_connection((TOR_HOST, TOR_PORT), timeout=TOR_CHECK_TIMEOUT)
    except OSError:
        raise PortwatchError(
            f"Tor is not running. Nothing is listening on {address}.\n"
            "Start Tor, then run this command again."
        ) from None
    with sock:
        try:
            sock.settimeout(TOR_CHECK_TIMEOUT)
            # SOCKS5 greeting: version 5, one method, no authentication.
            sock.sendall(b"\x05\x01\x00")
            reply = sock.recv(2)
        except OSError as exc:
            raise PortwatchError(
                f"Connected to {address}, but the SOCKS5 handshake failed ({exc}).\n"
                "Make sure Tor is the program listening on that port."
            ) from exc
    if reply != b"\x05\x00":
        raise PortwatchError(
            f"{address} is open, but it did not accept a SOCKS5 connection.\n"
            "portwatch expects Tor listening there with no authentication."
        )


def scan_found_nothing(stdout: str, stderr: str) -> bool:
    """True when nmap never selected a host, usually because the name did not resolve."""
    blob = f"{stdout}\n{stderr}"
    return (
        "Failed to resolve" in blob
        or "0 IP addresses" in blob
        or "No targets were specified" in blob
    )


def run_nmap(target: str, via_tor: bool) -> tuple[list[dict], list[str]]:
    if shutil.which("nmap") is None:
        raise PortwatchError(
            "nmap is not installed or not on PATH.\n"
            "Install nmap, then run this command again."
        )
    command = nmap_command(target, via_tor)
    timeout = TOR_SCAN_TIMEOUT if via_tor else SCAN_TIMEOUT
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise PortwatchError(
            "nmap is not installed or not on PATH.\n"
            "Install nmap, then run this command again."
        ) from None
    except subprocess.TimeoutExpired:
        raise PortwatchError(f"nmap timed out after {timeout} seconds.") from None

    detail = (completed.stderr or completed.stdout or "").strip()
    lowered = detail.lower()
    if completed.returncode != 0 and any(marker in lowered for marker in PRIVILEGE_MARKERS):
        raise PortwatchError(
            "This scan uses nmap -sS, which needs root or the NET_RAW capability.\n"
            "Run the same command with sudo, or edit NMAP_FLAGS at the top of\n"
            "portwatch.py and change -sS to -sT."
        )
    if completed.returncode != 0:
        tail = "\n".join(detail.splitlines()[-20:]) or "nmap produced no output."
        raise PortwatchError(f"nmap failed (exit {completed.returncode}).\n{tail}")
    if scan_found_nothing(completed.stdout, completed.stderr):
        tail = "\n".join(detail.splitlines()[-20:]) or f"Could not resolve {target}."
        raise PortwatchError(f"Could not scan {target}.\n{tail}")
    return parse_open_ports(completed.stdout), command


def port_label(port: dict) -> str:
    return f"{port['port']}/{port['proto']}"


def format_port_lines(ports: list[dict], width: int | None = None) -> list[str]:
    if not ports:
        return []
    if width is None:
        width = max(len(port_label(port)) for port in ports)
    lines = []
    for port in ports:
        service = port.get("service") or "unknown"
        lines.append(f"{port_label(port):<{width}}  {service}")
    return lines


def label_width(*groups: list[dict]) -> int:
    labels = [len(port_label(port)) for group in groups for port in group]
    return max(labels) if labels else 0


def changed_ports(previous: dict | None, current: list[dict]) -> tuple[list[dict], list[dict]] | None:
    if previous is None:
        return None
    old = {(port["port"], port["proto"]): port for port in previous["ports"]}
    new = {(port["port"], port["proto"]): port for port in current}

    def sort_key(key: tuple[int, str]) -> tuple[str, int]:
        port, proto = key
        return (proto, port)

    opened = [new[key] for key in sorted(new, key=sort_key) if key not in old]
    closed = [old[key] for key in sorted(old, key=sort_key) if key not in new]
    return opened, closed


def change_summary(
    target: str,
    via: str,
    current: list[dict],
    previous: dict | None,
    opened: list[dict],
    closed: list[dict],
) -> str:
    open_now = ", ".join(format_port_lines(current)) or "none"
    lines = [f"Target: {target}", f"Path: {via}", f"Open now: {open_now}"]
    if previous is None:
        lines.append("Previous scan: none. This run is the baseline.")
        return "\n".join(lines)
    lines.append(f"Previous scan: {previous['time']} via {previous.get('via', 'direct')}")
    lines.append("Newly open: " + (", ".join(format_port_lines(opened)) or "none"))
    lines.append("Now closed: " + (", ".join(format_port_lines(closed)) or "none"))
    return "\n".join(lines)


def print_report(
    target: str,
    via: str,
    when: str,
    command: list[str],
    current: list[dict],
    previous: dict | None,
    opened: list[dict],
    closed: list[dict],
    kept: int,
    path: Path,
) -> None:
    print(f"target   {target}")
    print(f"time     {when}")
    print(f"via      {via}")
    print(f"command  {shlex.join(command)}")
    print(f"history  {path}")
    print()
    width = label_width(current, opened, closed)
    if current:
        print(f"open ports ({len(current)})")
        for line in format_port_lines(current, width):
            print(f"  {line}")
    else:
        print("open ports (0)")
        print("  none")
    print()
    if previous is None:
        print("No earlier scan for this target. Saved this run as the baseline.")
    else:
        print(f"changes since {previous['time']}")
        if not opened and not closed:
            print("  no port changes")
        for line in format_port_lines(opened, width):
            print(color(f"  opened  {line}", "32"))
        for line in format_port_lines(closed, width):
            print(color(f"  closed  {line}", "31"))
    print()
    print(f"saved {kept} scan(s) for this target (keeping the last {HISTORY_LIMIT}).")


def ask_ollama(summary: str) -> str:
    try:
        import requests
    except ImportError as exc:
        raise PortwatchError(
            "The --ai option needs the Python package 'requests'.\n"
            "Install it with: python3 -m pip install requests"
        ) from exc

    prompt = AI_PROMPT.replace("{{summary}}", summary)
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "prompt": prompt,
                "stream": False,
                "options": OLLAMA_OPTIONS,
            },
            timeout=OLLAMA_TIMEOUT,
        )
    except requests.Timeout:
        raise PortwatchError(
            f"Ollama did not answer within {OLLAMA_TIMEOUT:.0f}s at {OLLAMA_URL}."
        ) from None
    except requests.ConnectionError:
        raise PortwatchError(
            f"Ollama is not reachable at {OLLAMA_URL}.\n"
            "Start it with: ollama serve"
        ) from None
    except requests.RequestException as exc:
        raise PortwatchError(f"Could not reach Ollama: {exc}") from exc

    if response.status_code == 404:
        raise PortwatchError(
            f"Ollama has no model named {OLLAMA_MODEL}.\n"
            f"Pull it with: ollama pull {OLLAMA_MODEL}"
        )
    if response.status_code >= 400:
        snippet = response.text.strip().splitlines()
        detail = snippet[0][:300] if snippet else ""
        message = f"Ollama returned HTTP {response.status_code}."
        if detail:
            message = f"{message} {detail}"
        raise PortwatchError(message)
    try:
        body = response.json()
    except ValueError:
        raise PortwatchError("Ollama returned a response that was not JSON.") from None
    if not isinstance(body, dict):
        raise PortwatchError("Ollama returned unexpected JSON.")
    text = str(body.get("response") or "").strip()
    if not text:
        raise PortwatchError("Ollama returned an empty summary.")
    return text


def run_once(target: str, via_tor: bool, use_ai: bool) -> None:
    via = "tor" if via_tor else "direct"
    ports, command = run_nmap(target, via_tor)
    when = datetime.now().astimezone().isoformat(timespec="seconds")
    path = history_file()
    history = load_history(path)
    previous_scans = scans_for(history, target)
    previous = previous_scans[-1] if previous_scans else None
    diff = changed_ports(previous, ports)
    opened, closed = ([], []) if diff is None else diff
    scan = {"time": when, "via": via, "ports": ports}
    kept = remember_scan(history, target, scan)

    print_report(target, via, when, command, ports, previous, opened, closed, len(kept), path)
    save_history(path, history)

    if not use_ai:
        return
    summary = change_summary(target, via, ports, previous, opened, closed)
    print()
    print(f"ollama ({OLLAMA_MODEL})")
    print(ask_ollama(summary))


def positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("interval must be a number of seconds") from exc
    if seconds != seconds or seconds in (float("inf"), float("-inf")) or seconds < 1:
        raise argparse.ArgumentTypeError("interval must be at least 1 second")
    return seconds


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="portwatch",
        description="Watch a host and report open-port changes between nmap scans.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 portwatch.py 192.168.1.10\n"
            "  python3 portwatch.py 192.168.1.10 --interval 300\n"
            "  python3 portwatch.py 192.168.1.10 --ai\n"
            "  python3 portwatch.py 192.168.1.10 --tor\n"
            "  python3 portwatch.py 192.168.1.10 --no-banner"
        ),
    )
    parser.add_argument("target", metavar="TARGET", help="IP address or hostname to scan")
    parser.add_argument(
        "--interval",
        type=positive_seconds,
        metavar="SECONDS",
        help="scan once, then keep scanning after this many seconds",
    )
    parser.add_argument(
        "--tor",
        action="store_true",
        help=f"connect through Tor SOCKS5 at {TOR_HOST}:{TOR_PORT}",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help=f"summarize the changes with Ollama model {OLLAMA_MODEL}",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="skip the startup animation",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except (AttributeError, OSError):
        pass
    try:
        args = parse_args(argv)
        target = validate_target(args.target)
        if shutil.which("nmap") is None:
            raise PortwatchError(
                "nmap is not installed or not on PATH.\n"
                "Install nmap, then run this command again."
            )
        if args.tor:
            check_tor()
        if not args.no_banner:
            try:
                play_animation()
            except Exception as exc:
                sys.stdout.write("\033[?25h")
                sys.stdout.flush()
                print(f"warning: skipped the banner ({exc})", file=sys.stderr)

        while True:
            run_once(target, args.tor, args.ai)
            if args.interval is None:
                break
            print()
            print(f"Next scan in {args.interval:g}s. Press Ctrl+C to stop.")
            time.sleep(args.interval)
            print()
        return 0
    except PortwatchError as exc:
        return fail(exc)
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
