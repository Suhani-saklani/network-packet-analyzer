"""
Shared packet capture logic for Task-05: Network Packet Analyzer.

Educational use only. Capture traffic only on networks you own or have
explicit permission to monitor. Unauthorized sniffing may be illegal.
"""

from __future__ import annotations

import random
import socket
import string
import threading
import time
from datetime import datetime

try:
    from scapy.all import IP, ICMP, TCP, UDP, Raw, sniff
    from scapy.error import Scapy_Exception

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    Scapy_Exception = Exception

PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

DEMO_PROTOCOLS = ("TCP", "UDP", "ICMP")
DEMO_PORTS = (80, 443, 53, 8080, 22, 3306)


def _format_payload(raw: bytes, limit: int = 256) -> dict:
    """Return hex and printable views of packet payload."""
    if not raw:
        return {"hex": "", "text": "", "length": 0}

    clipped = raw[:limit]
    hex_str = clipped.hex(" ")
    printable = "".join(
        chr(b) if 32 <= b < 127 else "." for b in clipped
    )
    return {
        "hex": hex_str,
        "text": printable,
        "length": len(raw),
        "truncated": len(raw) > limit,
    }


def _protocol_from_packet(pkt) -> str:
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(IP):
        return PROTO_NAMES.get(int(pkt[IP].proto), f"IP-{pkt[IP].proto}")
    return "OTHER"


def _extract_payload(pkt) -> bytes:
    if pkt.haslayer(Raw):
        return bytes(pkt[Raw].load)
    if pkt.haslayer(TCP):
        return bytes(pkt[TCP].payload)
    if pkt.haslayer(UDP):
        return bytes(pkt[UDP].payload)
    if pkt.haslayer(ICMP):
        return bytes(pkt[ICMP].payload)
    return b""


def _parse_scapy_packet(pkt, packet_id: int) -> dict | None:
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    protocol = _protocol_from_packet(pkt)
    payload = _extract_payload(pkt)

    record = {
        "id": packet_id,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "protocol": protocol,
        "payload": _format_payload(payload),
    }

    if pkt.haslayer(TCP):
        record["src_port"] = int(pkt[TCP].sport)
        record["dst_port"] = int(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        record["src_port"] = int(pkt[UDP].sport)
        record["dst_port"] = int(pkt[UDP].dport)

    return record


def _random_ip() -> str:
    return f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"


def _random_payload(protocol: str) -> bytes:
    if protocol == "ICMP":
        return b"echo-reply demo payload"
    sample = "".join(random.choices(string.ascii_letters + string.digits, k=random.randint(8, 48)))
    return sample.encode("ascii")


class PacketSniffer:
    """Thread-safe packet sniffer with optional demo mode."""

    def __init__(self, max_packets: int = 500) -> None:
        self.max_packets = max_packets
        self._lock = threading.Lock()
        self._packets: list[dict] = []
        self._next_id = 1
        self._running = False
        self._demo_mode = False
        self._session_started: datetime | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._interface: str | None = None
        self._filter: str | None = None
        self._last_error: str | None = None

    @property
    def running(self) -> bool:
        with self._lock:
            return self._running

    def _status_snapshot(self) -> dict:
        return {
            "running": self._running,
            "demo_mode": self._demo_mode,
            "packet_count": len(self._packets),
            "session_started": (
                self._session_started.isoformat(timespec="seconds")
                if self._session_started
                else None
            ),
            "interface": self._interface,
            "filter": self._filter,
            "scapy_available": SCAPY_AVAILABLE,
            "last_error": self._last_error,
        }

    def get_status(self) -> dict:
        with self._lock:
            return self._status_snapshot()

    def get_packets(self, since_id: int = 0) -> list[dict]:
        with self._lock:
            return [p for p in self._packets if p["id"] > since_id]

    def clear_packets(self) -> None:
        with self._lock:
            if self._running:
                raise RuntimeError("Stop capture before clearing packets.")
            self._packets.clear()
            self._next_id = 1

    def export_packets(self) -> list[dict]:
        with self._lock:
            return list(self._packets)

    def start(
        self,
        *,
        consent: bool,
        demo_mode: bool = False,
        interface: str | None = None,
        bpf_filter: str | None = None,
    ) -> dict:
        if not consent:
            raise ValueError("Consent is required before starting capture.")

        with self._lock:
            if self._running:
                return self._status_snapshot()

            self._stop_event.clear()
            self._last_error = None
            self._demo_mode = demo_mode or not SCAPY_AVAILABLE
            self._interface = interface or None
            self._filter = bpf_filter or None
            self._session_started = datetime.now()
            self._running = True

            target = self._run_demo if self._demo_mode else self._run_live
            self._thread = threading.Thread(target=target, daemon=True)
            self._thread.start()

            return self._status_snapshot()

    def stop(self) -> dict:
        with self._lock:
            if not self._running:
                return self._status_snapshot()

            self._stop_event.set()
            thread = self._thread

        if thread and thread.is_alive():
            thread.join(timeout=3.0)

        with self._lock:
            self._running = False
            self._thread = None
            return self._status_snapshot()

    def _append_packet(self, record: dict) -> None:
        with self._lock:
            self._packets.append(record)
            if len(self._packets) > self.max_packets:
                overflow = len(self._packets) - self.max_packets
                self._packets = self._packets[overflow:]

    def _next_packet_id(self) -> int:
        with self._lock:
            packet_id = self._next_id
            self._next_id += 1
            return packet_id

    def _run_live(self) -> None:
        if not SCAPY_AVAILABLE:
            with self._lock:
                self._last_error = "Scapy is not installed. Use demo mode instead."
                self._running = False
            return

        def handle_packet(pkt) -> None:
            if self._stop_event.is_set():
                return
            record = _parse_scapy_packet(pkt, self._next_packet_id())
            if record:
                self._append_packet(record)

        try:
            sniff(
                iface=self._interface,
                filter=self._filter,
                prn=handle_packet,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except PermissionError:
            with self._lock:
                self._last_error = (
                    "Permission denied. Run as administrator and ensure Npcap is installed."
                )
                self._running = False
        except Scapy_Exception as exc:
            with self._lock:
                self._last_error = f"Capture failed: {exc}"
                self._running = False
        except OSError as exc:
            with self._lock:
                self._last_error = f"Network error: {exc}"
                self._running = False
        finally:
            with self._lock:
                self._running = False

    def _run_demo(self) -> None:
        """Generate synthetic packets for environments without live capture."""
        local_ip = "127.0.0.1"
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            pass

        while not self._stop_event.is_set():
            protocol = random.choice(DEMO_PROTOCOLS)
            src = local_ip if random.random() > 0.5 else _random_ip()
            dst = _random_ip() if src == local_ip else local_ip
            payload = _random_payload(protocol)

            record = {
                "id": self._next_packet_id(),
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "src_ip": src,
                "dst_ip": dst,
                "protocol": protocol,
                "payload": _format_payload(payload),
            }

            if protocol in ("TCP", "UDP"):
                record["src_port"] = random.choice(DEMO_PORTS)
                record["dst_port"] = random.choice(DEMO_PORTS)

            self._append_packet(record)
            time.sleep(random.uniform(0.4, 1.2))

        with self._lock:
            self._running = False
