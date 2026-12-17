#!/usr/bin/env python3
"""
Network Monitor - passive network monitor for suspicious activity.

What it does
------------
* Lets you pick a network interface interactively.
* Captures live traffic with tshark and logs timestamped events to a text log
  and CSV file.
* Heuristically flags possible port scans, host sweeps, repeated connections,
  beaconing, DNS-query floods and long/high-label DNS names (tunnelling hints).
* Sends Telegram alerts for suspicious events (optional).
* Can block suspect IPv4/IPv6 addresses manually or automatically with
  iptables/ip6tables, with protected/allowlist safeguards.

This is a defensive monitoring tool. It only observes traffic and adds
firewall rules on the local host. It does not attack or scan remote systems.

Requirements:
  * root (or CAP_NET_RAW/CAP_NET_ADMIN) for capture and firewall changes
  * tshark (wireshark-cli / wireshark package)

Typical use:
  sudo python3 network_monitor.py
  sudo python3 network_monitor.py --iface wlan0 --duration 300
  sudo python3 network_monitor.py --block 203.0.113.10
  sudo python3 network_monitor.py --unblock 203.0.113.10
"""

import urllib.parse
import urllib.request
import argparse
import csv
import getpass
import ipaddress
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import traceback
from collections import defaultdict, deque
from datetime import datetime

APP_NAME = "Network Monitor"
LOG_DIR = "/var/log/network-monitor"
CONFIG_PATH = "/etc/network-monitor.json"
BLOCKS_PATH = "/var/lib/network-monitor/blocks.json"

WINDOW = 60.0              # seconds for detection windows
ALERT_COOLDOWN = 600.0     # 10 minutes per rule/endpoint
LONG_DNS_COOLDOWN = 3600.0

CSV_FIELDS = [
    "timestamp", "event", "severity", "rule", "src", "src_port", "dst",
    "dst_port", "proto", "detail", "event_time", "action",
]

MAX_LOG_BYTES = 10 * 1024 * 1024

CONFIG_DEFAULTS = {
    "telegram_bot_token": "ISI BOT TOKEN DI SINI",
    "telegram_chat_id": "ISI CHAT ID Di SINI",
    "auto_block": False,
    "auto_block_max": 5,
    "allowlist": [],
    "log_connections": True,
    "port_threshold": 30,
    "host_threshold": 25,
    "conn_threshold": 50,
    "dns_threshold": 200,
}

CONFIG = {}
LOGGER = None
STATE_LOCK = threading.RLock()
ALERT_QUEUE = queue.Queue()
LOCAL_IPS = set()
GATEWAY = ""
CURRENT_IFACE = ""
TELGRAM_WARNED = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def iso_from_epoch(ts):
    try:
        return datetime.fromtimestamp(float(ts)).astimezone().isoformat(timespec="seconds")
    except Exception:
        return "-"


def ensure_dirs():
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(BLOCKS_PATH), exist_ok=True)
    try:
        os.chmod(LOG_DIR, 0o750)
        os.chmod(os.path.dirname(BLOCKS_PATH), 0o750)
    except OSError:
        pass


def load_config():
    cfg = dict(CONFIG_DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                cfg.update(data)
        except Exception as exc:
            print(f"[!] Gagal baca config: {exc}")
    # Basic type/coercion fixes.
    cfg["auto_block"] = bool(cfg.get("auto_block", False))
    try:
        cfg["auto_block_max"] = max(0, int(cfg.get("auto_block_max", 5)))
    except Exception:
        cfg["auto_block_max"] = 5
    if not isinstance(cfg.get("allowlist"), list):
        cfg["allowlist"] = []
    for key in ("port_threshold", "host_threshold", "conn_threshold", "dns_threshold"):
        try:
            cfg[key] = max(1, int(cfg.get(key, CONFIG_DEFAULTS[key])))
        except Exception:
            cfg[key] = CONFIG_DEFAULTS[key]
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def load_blocks():
    with STATE_LOCK:
        if not os.path.exists(BLOCKS_PATH):
            return []
        try:
            with open(BLOCKS_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and isinstance(data.get("blocks"), list):
                return data["blocks"]
        except Exception:
            pass
        return []


def save_blocks(blocks):
    tmp = BLOCKS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "blocks": blocks}, fh, indent=2)
    os.chmod(tmp, 0o640)
    os.replace(tmp, BLOCKS_PATH)


def is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except Exception:
        return False
    return addr.is_global and not addr.is_multicast


def is_allowed_ip(ip):
    for cidr in CONFIG.get("allowlist", []):
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
            if ipaddress.ip_address(ip) in net:
                return True
        except Exception:
            continue
    return False


def is_protected_ip(ip):
    if ip in ("127.0.0.1", "::1"):
        return True
    if ip in LOCAL_IPS or ip == GATEWAY:
        return True
    return False


def iptables_bin(ip):
    return "ip6tables" if ":" in ip else "iptables"


def match_flag(match):
    return {"src": "-s", "dst": "-d"}.get(match, match)


def block_ip(ip, reason, auto=False, chain=None, match=None, manual=False):
    """Add firewall DROP rules. Returns (success, message)."""
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return False, "IP tidak sah"

    if auto:
        if not is_public_ip(ip):
            return False, "bukan IP awam"
        if is_allowed_ip(ip):
            return False, "ada dalam allowlist"
    if is_protected_ip(ip):
        return False, "dilindungi (lokal/gateway/loopback)"

    blocks = load_blocks()
    if any(b.get("ip") == ip for b in blocks):
        return False, "sudah diblok"
    if auto and len(blocks) >= int(CONFIG.get("auto_block_max", 5)):
        return False, "maksimum blok automatik dicapai"

    if chain and match:
        targets = [(chain, match, ip)]
    else:
        targets = [("INPUT", "src", ip), ("OUTPUT", "dst", ip)]

    comment = f"netmon {now_iso()} {reason}"[:200]
    bin_path = iptables_bin(ip)
    added = []

    try:
        for chain_name, match_type, target in targets:
            cmd = [
                bin_path, "-I", chain_name, "1",
                match_flag(match_type), target,
                "-m", "comment", "--comment", comment,
                "-j", "DROP",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                # Roll back whatever was added.
                for item in reversed(added):
                    try:
                        subprocess.run(
                            [bin_path, "-D", item["chain"], match_flag(item["match"]),
                             item["target"], "-m", "comment",
                             "--comment", item["comment"], "-j", "DROP"],
                            capture_output=True, text=True,
                        )
                    except Exception:
                        pass
                msg = (res.stderr or res.stdout or "iptables gagal").strip()
                return False, msg[:300]
            added.append({
                "chain": chain_name,
                "match": match_type,
                "target": target,
                "comment": comment,
            })
    except Exception as exc:
        return False, str(exc)[:300]

    entry = {
        "ip": ip,
        "created": now_iso(),
        "reason": reason[:300],
        "auto": bool(auto),
        "rules": added,
    }
    with STATE_LOCK:
        blocks = load_blocks()
        blocks.append(entry)
        save_blocks(blocks)
    return True, ""


def unblock_ip(ip):
    blocks = load_blocks()
    entry = next((b for b in blocks if b.get("ip") == ip), None)
    if not entry:
        return False, "tidak ada rekod blok"
    errors = []
    for rule in entry.get("rules", []):
        bin_path = iptables_bin(ip)
        cmd = [
            bin_path, "-D", rule["chain"], match_flag(rule["match"]), rule["target"],
            "-m", "comment", "--comment", rule.get("comment", ""), "-j", "DROP",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            errors.append((rule["chain"], (res.stderr or res.stdout).strip()[:200]))
    if errors:
        return False, "sebahagian rule masih ada: " + "; ".join(f"{c}: {m}" for c, m in errors)
    with STATE_LOCK:
        blocks = load_blocks()
        save_blocks([b for b in blocks if b.get("ip") != ip])
    return True, ""


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

class Logger:
    def __init__(self, log_dir):
        self.log_dir = log_dir
        self.log_path = os.path.join(log_dir, "network-monitor.log")
        self.csv_path = os.path.join(log_dir, "network-monitor.csv")
        self.lock = threading.Lock()
        self._ensure_csv()

    def _ensure_csv(self):
        try:
            if not os.path.exists(self.csv_path) or os.path.getsize(self.csv_path) == 0:
                with open(self.csv_path, "w", newline="", encoding="utf-8") as fh:
                    writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
                    writer.writeheader()
        except OSError:
            pass

    def _rotate_if_needed(self, path):
        try:
            if os.path.exists(path) and os.path.getsize(path) > MAX_LOG_BYTES:
                backup = path + ".1"
                if os.path.exists(backup):
                    os.remove(backup)
                os.replace(path, backup)
        except OSError:
            pass

    def event(self, level, event, **fields):
        parts = [now_iso(), level.upper(), event]
        for key, value in fields.items():
            value = str(value).replace("\t", " ").replace("\n", " ")
            parts.append(f"{key}={value}")
        line = " ".join(parts)
        try:
            with self.lock:
                self._rotate_if_needed(self.log_path)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
        except OSError:
            pass
        return line

    def csv_row(self, event, severity="", rule="", src="-", src_port="",
                dst="-", dst_port="", proto="", detail="", event_time="",
                action=""):
        row = {
            "timestamp": now_iso(),
            "event": event,
            "severity": severity,
            "rule": rule,
            "src": src,
            "src_port": src_port,
            "dst": dst,
            "dst_port": dst_port,
            "proto": proto,
            "detail": detail,
            "event_time": event_time,
            "action": action,
        }
        try:
            with self.lock:
                self._rotate_if_needed(self.csv_path)
                with open(self.csv_path, "a", newline="", encoding="utf-8") as fh:
                    writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
                    writer.writerow(row)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------

def send_telegram(text):
    token = str(CONFIG.get("telegram_bot_token", "")).strip()
    chat_id = str(CONFIG.get("telegram_chat_id", "")).strip()
    if not token or not chat_id:
        return False, "telegram tidak dikonfigurasi"

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = (
        f"chat_id={chat_id}&text={urllib.parse.quote(str(text)[:4000])}"
        "&disable_web_page_preview=true"
    ).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                ok = json.loads(body).get("ok", False)
            except Exception:
                ok = resp.status == 200
            return ok, "" if ok else body[:300]
    except Exception as exc:
        return False, str(exc)[:300]


def alert_worker():
    while True:
        item = ALERT_QUEUE.get()
        if item is None:
            break
        ok, err = send_telegram(item.get("text", ""))
        if ok:
            LOGGER.event("INFO", "telegram_sent", chat_id="configured")
        else:
            LOGGER.event("WARNING", "telegram_failed", error=err or "unknown")


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def is_beaconing(times, min_count=20):
    if len(times) < min_count:
        return False
    stamps = sorted(float(t) for t in times)
    deltas = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
    if len(deltas) < min_count // 2:
        return False
    deltas.sort()
    median = deltas[len(deltas) // 2]
    if median < 5 or median > 900:
        return False
    close = sum(1 for d in deltas if 0.5 * median <= d <= 2.0 * median)
    return close >= 0.8 * len(deltas)


def prune_deque(dq, now, window=WINDOW):
    while dq and dq[0] < now - window:
        dq.popleft()


class Monitor:
    def __init__(self, iface, cfg, logger):
        self.iface = iface
        self.cfg = cfg
        self.logger = logger
        self.proc = None
        self.running = False
        self.duration = 0
        self.reader = None
        self.checker = None

        self.packets = 0
        self.connections = 0
        self.alerts = 0

        self.flows = {}
        self.last_conn_log = {}
        self.last_alert = {}
        self.last_suppress = {}
        self.long_dns_alert = {}

        # (src,dst) -> dport -> deque(ts)
        self.src_dst_ports = defaultdict(lambda: defaultdict(deque))
        # src -> dst -> deque(ts)
        self.src_dst_ips = defaultdict(lambda: defaultdict(deque))
        # src -> deque(ts) of connection starts
        self.conn_times = defaultdict(deque)
        # (dst,dport) -> {(src,sport): first_ts}
        self.endpoint_conns = defaultdict(dict)
        # src -> name -> deque(ts) of DNS queries
        self.dns_times = defaultdict(lambda: defaultdict(deque))

    # -- capture lifecycle -------------------------------------------------

    def run(self, duration=0):
        if not shutil.which("tshark"):
            print("[!] tshark tidak dijumpai. Pasang dahulu: sudo apt install tshark")
            return
        self.duration = duration
        cmd = [
            "tshark", "-i", self.iface, "-n", "-l", "-T", "fields",
            "-E", "separator=\t", "-E", "quote=n",
            "-e", "frame.time_epoch",
            "-e", "ip.src",
            "-e", "tcp.srcport",
            "-e", "udp.srcport",
            "-e", "ip.dst",
            "-e", "tcp.dstport",
            "-e", "udp.dstport",
            "-e", "frame.len",
            "-e", "dns.qry.name",
            "-e", "tcp.flags.syn",
            "-e", "tcp.flags.ack",
        ]
        self.logger.event("INFO", "monitor_start", iface=self.iface,
                          duration=duration if duration else "until Ctrl+C")
        print(f"[*] Mula memantau {self.iface} ... tekan Ctrl+C untuk berhenti.")
        try:
            self.proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
        except Exception as exc:
            self.logger.event("ERROR", "monitor_start_failed", error=str(exc))
            print(f"[!] Tdapat tshark: {exc}")
            return

        self.running = True
        self.reader = threading.Thread(target=self._reader, daemon=True)
        self.checker = threading.Thread(target=self._checker_loop, daemon=True)
        self.reader.start()
        self.checker.start()

        deadline = time.time() + duration if duration > 0 else None
        try:
            while self.running:
                if self.proc.poll() is not None:
                    print("[!] tshark berhenti tiba-tiba.")
                    break
                if deadline and time.time() >= deadline:
                    break
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[*] Menghentikan pemantauan...")
        finally:
            self.running = False
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            if self.reader:
                self.reader.join(timeout=3)
            if self.checker:
                self.checker.join(timeout=3)
            self.logger.event(
                "INFO", "monitor_stop",
                packets=self.packets, connections=self.connections,
                alerts=self.alerts,
            )
            print(f"[*] Selesai. Paket: {self.packets}, koneksi: {self.connections}, amar: {self.alerts}")
            print(f"[*] Log: {self.logger.log_path}")
            print(f"[*] CSV: {self.logger.csv_path}")

    def _reader(self):
        try:
            for line in self.proc.stdout:
                if not self.running:
                    break
                self._handle_line(line.rstrip("\n"))
        except Exception as exc:
            if self.running:
                self.logger.event("ERROR", "reader_error", error=str(exc))
        finally:
            if self.proc and self.proc.poll() is not None:
                self.running = False

    def _checker_loop(self):
        while self.running:
            time.sleep(2)
            if not self.running:
                break
            try:
                self.check()
            except Exception as exc:
                self.logger.event("ERROR", "checker_error",
                                  error=str(exc),
                                  traceback=traceback.format_exc())

    # -- packet parsing ----------------------------------------------------

    def _handle_line(self, line):
        if not line.strip():
            return
        parts = line.split("\t")
        if len(parts) < 11:
            return
        parts = [p.strip().strip('"') for p in parts]
        try:
            ts = float(parts[0])
        except ValueError:
            return

        src = parts[1]
        tcp_sport = int(parts[2]) if parts[2] else 0
        udp_sport = int(parts[3]) if parts[3] else 0
        dst = parts[4]
        tcp_dport = int(parts[5]) if parts[5] else 0
        udp_dport = int(parts[6]) if parts[6] else 0
        try:
            length = int(parts[7])
        except ValueError:
            length = 0
        dns_name = parts[8]
        syn = 1 if parts[9].strip().lower() in ("1", "true", "yes") else 0
        ack = 1 if parts[10].strip().lower() in ("1", "true", "yes") else 0

        if not src or not dst or src in ("0.0.0.0", "::") or dst in ("0.0.0.0", "::"):
            return

        if tcp_sport or tcp_dport:
            proto = "tcp"
            sport, dport = tcp_sport, tcp_dport
        elif udp_sport or udp_dport:
            proto = "udp"
            sport, dport = udp_sport, udp_dport
        else:
            return

        self.packets += 1
        key = (src, sport, dst, dport, proto)
        flow = self.flows.get(key)
        if flow is None:
            flow = {"first": ts, "last": ts, "packets": 0, "bytes": 0, "syn": 0}
            self.flows[key] = flow
        flow["last"] = ts
        flow["packets"] += 1
        flow["bytes"] += max(0, length)

        is_syn = proto == "tcp" and syn == 1 and ack == 0
        if is_syn:
            flow["syn"] += 1
            if ts - self.last_conn_log.get(key, -1e30) > 60:
                self.connections += 1
                self.last_conn_log[key] = ts
                if CONFIG.get("log_connections", True):
                    self.logger.csv_row(
                        "new_conn", src=src, src_port=sport, dst=dst,
                        dst_port=dport, proto=proto, detail="connection start",
                        event_time=iso_from_epoch(ts),
                    )

            self.src_dst_ports[(src, dst)][dport].append(ts)
            self.src_dst_ips[src][dst].append(ts)
            self.conn_times[src].append(ts)

            endpoint = (dst, dport)
            prev = self.endpoint_conns[endpoint].get((src, sport))
            if prev is None or ts < prev:
                self.endpoint_conns[endpoint][(src, sport)] = ts

        # DNS queries (UDP or TCP port 53) only.
        if dns_name and dns_name not in ("-", "") and (proto == "udp" and dport == 53 or proto == "tcp" and dport == 53):
            self.dns_times[src][dns_name].append(ts)

    # -- detection ---------------------------------------------------------

    def check(self):
        now = time.time()
        with self._state_lock():
            self._prune(now)
            hits = self._detect(now)
        for hit in hits:
            self._handle_hit(hit)

    def _state_lock(self):
        # A small dedicated lock to keep detection state consistent.
        if not hasattr(self, "_lock"):
            self._lock = threading.RLock()
        return self._lock

    def _prune(self, now):
        for (src, dst), ports in list(self.src_dst_ports.items()):
            for dport, dq in list(ports.items()):
                prune_deque(dq, now)
                if not dq:
                    del ports[dport]
            if not ports:
                del self.src_dst_ports[(src, dst)]
        for src, dsts in list(self.src_dst_ips.items()):
            for dst, dq in list(dsts.items()):
                prune_deque(dq, now)
                if not dq:
                    del dsts[dst]
            if not dsts:
                del self.src_dst_ips[src]
        for src, dq in list(self.conn_times.items()):
            prune_deque(dq, now)
            if not dq:
                del self.conn_times[src]
        for endpoint, conns in list(self.endpoint_conns.items()):
            for pair, ts in list(conns.items()):
                if ts < now - WINDOW * 10:
                    del conns[pair]
            if not conns:
                del self.endpoint_conns[endpoint]
        for src, names in list(self.dns_times.items()):
            for name, dq in list(names.items()):
                prune_deque(dq, now)
                if not dq:
                    del names[name]
            if not names:
                del self.dns_times[src]
        cutoff = now - 600
        self.flows = {k: v for k, v in self.flows.items() if v["last"] >= cutoff}
        self.last_conn_log = {k: t for k, t in self.last_conn_log.items() if t >= cutoff}

    def _detect(self, now):
        hits = []
        port_threshold = int(self.cfg.get("port_threshold", 30))
        host_threshold = int(self.cfg.get("host_threshold", 25))
        conn_threshold = int(self.cfg.get("conn_threshold", 50))
        dns_threshold = int(self.cfg.get("dns_threshold", 200))

        # Port scan: one source to one destination across many ports.
        for (src, dst), ports in self.src_dst_ports.items():
            if len(ports) >= port_threshold:
                first = min((dq[0] for dq in ports.values() if dq), default=now)
                hits.append({
                    "severity": "high",
                    "rule": "possible port scan",
                    "src": src, "dst": dst, "sport": "-", "dport": "-",
                    "proto": "tcp",
                    "detail": f"{len(ports)} distinct destination ports in {int(WINDOW)}s",
                    "event_time": first,
                    "auto_eligible": len(ports) >= 50,
                })

        # Host sweep: one source to many destinations.
        for src, dsts in self.src_dst_ips.items():
            if len(dsts) >= host_threshold:
                first = min((dq[0] for dq in dsts.values() if dq), default=now)
                hits.append({
                    "severity": "medium",
                    "rule": "possible host sweep",
                    "src": src, "dst": "-", "sport": "-", "dport": "-",
                    "proto": "tcp",
                    "detail": f"{len(dsts)} distinct destination hosts in {int(WINDOW)}s",
                    "event_time": first,
                    "auto_eligible": False,
                })

        # Repeated connections to one endpoint (distinct source ports).
        for (dst, dport), conns in self.endpoint_conns.items():
            if len(conns) >= conn_threshold:
                times = sorted(conns.values())
                hits.append({
                    "severity": "medium",
                    "rule": "repeated connections",
                    "src": "-", "dst": dst, "sport": "-", "dport": str(dport),
                    "proto": "tcp",
                    "detail": f"{len(conns)} distinct source ports to one endpoint",
                    "event_time": times[0],
                    "auto_eligible": False,
                })
                if is_beaconing(times):
                    hits.append({
                        "severity": "low",
                        "rule": "possible beaconing",
                        "src": "-", "dst": dst, "sport": "-", "dport": str(dport),
                        "proto": "tcp",
                        "detail": f"{len(conns)} connections with near-regular intervals (low confidence)",
                        "event_time": times[0],
                        "auto_eligible": False,
                    })

        # DNS query volume / suspicious names.
        for src, names in self.dns_times.items():
            for name, times in names.items():
                if len(times) >= dns_threshold:
                    hits.append({
                        "severity": "high",
                        "rule": "possible DNS query flood",
                        "src": src, "dst": "-", "sport": "-", "dport": "53",
                        "proto": "udp",
                        "detail": f"{len(times)} queries for {name}",
                        "event_time": times[0],
                        "auto_eligible": False,
                    })
                labels = name.split(".")
                if (len(name) > 60 or len(labels) >= 6):
                    key = (src, name)
                    if now - self.long_dns_alert.get(key, 0) > LONG_DNS_COOLDOWN:
                        self.long_dns_alert[key] = now
                        hits.append({
                            "severity": "medium",
                            "rule": "long/high-label DNS name",
                            "src": src, "dst": "-", "sport": "-", "dport": "53",
                            "proto": "udp",
                            "detail": f"query name length/labels suggest tunnelling: {name}",
                            "event_time": times[0],
                            "auto_eligible": False,
                        })
        return hits

    def _auto_target(self, hit):
        src, dst = hit.get("src", "-"), hit.get("dst", "-")
        if src != "-" and is_public_ip(src) and is_private_ip(dst):
            return src, "INPUT", "src"
        if dst != "-" and is_public_ip(dst) and is_private_ip(src):
            return dst, "OUTPUT", "dst"
        if src != "-" and is_public_ip(src):
            return src, "INPUT", "src"
        if dst != "-" and is_public_ip(dst):
            return dst, "OUTPUT", "dst"
        return None, None, None

    def _handle_hit(self, hit):
        key = (hit["rule"], hit.get("src", "-"), hit.get("dst", "-"))
        now = time.time()
        if now - self.last_alert.get(key, 0) < ALERT_COOLDOWN:
            if now - self.last_suppress.get(key, 0) > 300:
                self.last_suppress[key] = now
                self.logger.event(
                    "INFO", "alert_suppressed", rule=hit["rule"],
                    src=hit.get("src", "-"), dst=hit.get("dst", "-"),
                    detail="cooldown",
                )
            return
        self.last_alert[key] = now

        action = "-"
        if hit.get("auto_eligible") and CONFIG.get("auto_block"):
            ip, chain, match = self._auto_target(hit)
            if ip:
                ok, msg = block_ip(ip, f"auto: {hit['rule']}", auto=True,
                                   chain=chain, match=match)
                if ok:
                    action = f"Diblock automatik: {ip} ({chain} {match_flag(match)})"
                else:
                    action = f"Auto-block gagal: {msg}"

        event_time = iso_from_epoch(hit.get("event_time", now))
        severity = hit["severity"]
        rule = hit["rule"]
        self.logger.event(
            "WARNING", "alert",
            severity=severity, rule=rule,
            src=hit.get("src", "-"), dst=hit.get("dst", "-"),
            detail=hit.get("detail", ""), event_time=event_time, action=action,
        )
        self.logger.csv_row(
            "alert", severity=severity, rule=rule,
            src=hit.get("src", "-"), dst=hit.get("dst", "-"),
            detail=hit.get("detail", ""), event_time=event_time, action=action,
        )
        self.alerts += 1

        text = (
            "AMAR Network Monitor\n"
            f"Masa trafik: {event_time}\n"
            f"Kadar: {severity.upper()}\n"
            f"Rule: {rule}\n"
            f"Sumber: {hit.get('src', '-')}\n"
            f"Destinasi: {hit.get('dst', '-')}\n"
            f"Butir: {hit.get('detail', '')}\n"
            f"Tindakan: {action}"
        )
        ALERT_QUEUE.put({"text": text})


def is_private_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Interfaces / menus
# ---------------------------------------------------------------------------

def list_interfaces():
    try:
        out = subprocess.check_output(["ip", "-br", "addr", "show"],
                                      text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return []
    result = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        iface = parts[0]
        state = parts[1] if len(parts) > 1 else "?"
        addrs = [p for p in parts[2:] if "/" in p]
        result.append((iface, state, addrs))
    return result


def choose_interface():
    ifaces = list_interfaces()
    if not ifaces:
        print("[!] Tiada interface dijumpai.")
        return None
    print("\nSenarai interface:")
    for i, (iface, state, addrs) in enumerate(ifaces, 1):
        addr_text = " ".join(addrs) if addrs else "-"
        print(f"  {i}) {iface:<20} {state:<10} {addr_text}")
    print(f"  {len(ifaces) + 1}) Tepuk nama interface lain")
    while True:
        choice = input("Pilih interface (nombor/nama): ").strip()
        if not choice:
            continue
        if choice.isdigit():
            n = int(choice)
            if 1 <= n <= len(ifaces):
                return ifaces[n - 1][0]
            if n == len(ifaces) + 1:
                return input("Nama interface: ").strip() or None
        else:
            if any(iface == choice for iface, _, _ in ifaces):
                return choice
            print("[!] Interface tidak dijumpai.")


def configure_telegram():
    global TELGRAM_WARNED
    print("\n-- Telegram --")
    print("Cara ringkas: bina bot di @BotFather, jalankan /newbot,")
    print(" dapat bot token, dan dapat chat ID dengan mengirim mesej ke bot")
    print(" kemudian panggil: https://api.telegram.org/bot<TOKEN>/getUpdates")
    token = getpass.getpass("Bot token (disembunyikan, enter untuk batal): ").strip()
    if not token:
        print("Dibatalkan.")
        return
    chat_id = input("Chat ID: ").strip()
    if not chat_id:
        print("Dibatalkan.")
        return
    cfg = dict(CONFIG)
    cfg["telegram_bot_token"] = token
    cfg["telegram_chat_id"] = chat_id
    save_config(cfg)
    print("[*] Simpan. Pilih '3' untuk test alert Telegram.")


def test_telegram():
    ok, err = send_telegram("Test dari Network Monitor - jika anda menerima mesej ini, integrasi berfungsi.")
    if ok:
        print("[*] Alert Telegram dihantar.")
    else:
        print(f"[!] Gagal hantar: {err or 'unknown error'}")


def configure_auto_block():
    global CONFIG
    print("\n-- Auto-block --")
    print("Auto-block akan menambah rule iptables untuk IP awam yang memanggil")
    print("high-severity heuristic (contoh port scan 50+ port). IP berikut")
    print("sentinel: private/reserved, allowlist, localhost, IP sendiri, gateway.")
    print(f"Status: {'ON' if CONFIG.get('auto_block') else 'OFF'}")
    print(f"Maksimum blok automatik: {CONFIG.get('auto_block_max', 5)}")
    answer = input("Dayakan auto-block? [y/N]: ").strip().lower()
    if answer in ("y", "yes"):
        try:
            max_blocks = int(input("Maksimum IP blok automatik [5]: ").strip() or "5")
            max_blocks = max(0, max_blocks)
        except ValueError:
            max_blocks = 5
        CONFIG["auto_block"] = True
        CONFIG["auto_block_max"] = max_blocks
        save_config(CONFIG)
        print("[*] Auto-block aktif.")
    else:
        CONFIG["auto_block"] = False
        save_config(CONFIG)
        print("[*] Auto-block dimatikan.")


def manual_block_menu():
    print("\n-- Sekat manual --")
    ip = input("IP untuk disekat: ").strip()
    try:
        ipaddress.ip_address(ip)
    except Exception:
        print("[!] IP tidak sah.")
        return
    if is_protected_ip(ip):
        print("[!] IP ini dilindungi (loopback/IP sendiri/gateway). Batal.")
        return
    if is_private_ip(ip) and not is_public_ip(ip):
        print("[*] Perhatian: IP bukan IP awam (private/reserved).")
    if input(f"Sekat dua arah {ip}? [y/N]: ").strip().lower() not in ("y", "yes"):
        print("Dibatalkan.")
        return
    ok, msg = block_ip(ip, "manual", auto=False)
    if ok:
        print(f"[*] {ip} disekat (INPUT+OUTPUT). Guna option 6 untuk buat larangan.")
    else:
        print(f"[!] Gagal: {msg or 'unknown error'}")


def manage_blocks():
    print("\n-- Senarai blok --")
    blocks = load_blocks()
    if not blocks:
        print("Tiada IP dalam rekod blok.")
        return
    for i, block in enumerate(blocks, 1):
        state = "auto" if block.get("auto") else "manual"
        print(f"  {i}) {block.get('ip')} - {block.get('reason', '-')} [{state}] {block.get('created', '-')}")
    choice = input("Pilih nombor untuk buat larangan (0 batal): ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(blocks)):
        print("Dibatalkan.")
        return
    ip = blocks[int(choice) - 1].get("ip")
    if not ip:
        print("Rekod tidak sah.")
        return
    if input(f"Buat larangan {ip}? [y/N]: ").strip().lower() not in ("y", "yes"):
        print("Dibatalkan.")
        return
    ok, msg = unblock_ip(ip)
    if ok:
        print(f"[*] Larangan untuk {ip} dicampakkan.")
    else:
        print(f"[!] Gagal: {msg or 'unknown error'}")


def show_log():
    print("\n-- Log --")
    print(f"Text: {LOGGER.log_path}")
    print(f"CSV : {LOGGER.csv_path}")
    if os.path.exists(LOGGER.log_path):
        try:
            with open(LOGGER.log_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            print("\n50 baris terakhir:")
            for line in lines[-50:]:
                print(line.rstrip())
        except OSError as exc:
            print(f"[!] Gagal baca log: {exc}")
    else:
        print("Belum ada log.")


def start_monitoring():
    global CURRENT_IFACE
    if not CURRENT_IFACE:
        print("[!] Pilih interface dahulu (option 1).")
        return
    if not shutil.which("tshark"):
        print("[!] tshark tidak dijumpai. Pasang: sudo apt install tshark")
        return
    Monitor(CURRENT_IFACE, CONFIG, LOGGER).run(0)


def interactive():
    global CURRENT_IFACE
    while True:
        print("\n" + "=" * 62)
        print(" NETWORK MONITOR - pasif / heuristic")
        print("=" * 62)
        print(f" Interface : {CURRENT_IFACE or '-'}")
        print(f" Telegram  : {'configured' if CONFIG.get('telegram_bot_token') and CONFIG.get('telegram_chat_id') else 'belum'}")
        print(f" Auto-block: {'ON' if CONFIG.get('auto_block') else 'OFF'} (max {CONFIG.get('auto_block_max', 5)})")
        print(" 1) Pilih interface")
        print(" 2) Set Telegram")
        print(" 3) Test Telegram")
        print(" 4) Mula pemantauan (Ctrl+C untuk berhenti)")
        print(" 5) Sekat IP (manual)")
        print(" 6) Senarai / buat larangan blok")
        print(" 7) Set auto-block")
        print(" 8) Lihat log 50 baris terakhir")
        print(" 0) Keluar")
        choice = input("Pilihan: ").strip()
        if choice == "1":
            CURRENT_IFACE = choose_interface() or CURRENT_IFACE
        elif choice == "2":
            configure_telegram()
        elif choice == "3":
            test_telegram()
        elif choice == "4":
            start_monitoring()
        elif choice == "5":
            manual_block_menu()
        elif choice == "6":
            manage_blocks()
        elif choice == "7":
            configure_auto_block()
        elif choice == "8":
            show_log()
        elif choice in ("0", "q", "exit", "keluar"):
            print("Selamat tinggal.")
            return
        else:
            print("[!] Pilihan tidak sah.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    global CONFIG, LOGGER, LOCAL_IPS, GATEWAY
    parser = argparse.ArgumentParser(description="Passive network monitor with Telegram alerts and IP blocking.")
    parser.add_argument("--iface", help="interface to monitor (non-interactive)")
    parser.add_argument("--duration", type=int, default=0,
                        help="seconds to monitor (0 = until Ctrl+C)")
    parser.add_argument("--block", metavar="IP", help="block IP manually and exit")
    parser.add_argument("--unblock", metavar="IP", help="remove IP block and exit")
    parser.add_argument("--test-telegram", action="store_true",
                        help="send a Telegram test message and exit")
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Perlu root untuk capture/firewall. Jalankan: sudo python3 <script>")
        return 2

    ensure_dirs()
    CONFIG = load_config()
    LOGGER = Logger(LOG_DIR)

    # Telegram alert sender (daemon; survives multiple monitor runs).
    threading.Thread(target=alert_worker, daemon=True).start()

    # Discover local IPs and gateway for protection/allowlist decisions.
    try:
        out = subprocess.check_output(["ip", "-o", "addr", "show"],
                                      text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            for i, part in enumerate(parts):
                if part in ("inet", "inet6") and i + 1 < len(parts):
                    LOCAL_IPS.add(parts[i + 1].split("/")[0])
    except Exception:
        pass
    try:
        route = subprocess.check_output(["ip", "route", "show", "default"],
                                        text=True, stderr=subprocess.DEVNULL)
        if " via " in route:
            GATEWAY = route.split("via", 1)[1].split()[0]
    except Exception:
        pass

    LOGGER.event("INFO", "app_start", uid=os.geteuid())

    if args.block:
        ok, msg = block_ip(args.block, "CLI", auto=False)
        print(("[*] IP disekat." if ok else f"[!] Gagal: {msg or 'unknown error'}"))
        return 0 if ok else 1

    if args.unblock:
        ok, msg = unblock_ip(args.unblock)
        print(("[*] Larangan dicampakkan." if ok else f"[!] Gagal: {msg or 'unknown error'}"))
        return 0 if ok else 1

    if args.test_telegram:
        ok, err = send_telegram("Test dari Network Monitor")
        print("[*] Alert dihantar." if ok else f"[!] Gagal: {err or 'unknown error'}")
        return 0 if ok else 1

    if args.iface:
        Monitor(args.iface, CONFIG, LOGGER).run(args.duration)
        return 0

    interactive()
    return 0


if __name__ == "__main__":
    sys.exit(main())
