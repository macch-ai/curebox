from __future__ import annotations

import argparse
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Enrollment, SoakConfig
from .receipt import load_trusted_keys, verify_receipt
from .storage import append_jsonl, read_json, utc_now, write_json_atomic


BOX_IP = "192.168.77.2"
STATION_IP = "192.168.77.3"
RECEIPT_PATH = "/.well-known/curebox/v1/receipt"
RECEIPT_MEDIA_TYPE = "application/vnd.curebox.receipt+json; version=1"
INDICATORS = {"eth.drpc.org"}
@dataclass(frozen=True)
class ParsedPacket:
    source_mac: str
    source: str
    destination: str
    protocol: str
    source_port: int | None
    destination_port: int | None
    length: int


def ethernet_source_mac(packet: bytes) -> str | None:
    if len(packet) < 12:
        return None
    return ":".join(f"{byte:02x}" for byte in packet[6:12])


def parse_packet(packet: bytes) -> ParsedPacket | None:
    if len(packet) < 34 or struct.unpack("!H", packet[12:14])[0] != 0x0800:
        return None
    ip_start = 14
    version_ihl = packet[ip_start]
    if version_ihl >> 4 != 4:
        return None
    header_length = (version_ihl & 0x0F) * 4
    if header_length < 20 or len(packet) < ip_start + header_length:
        return None
    total_length = struct.unpack("!H", packet[ip_start + 2:ip_start + 4])[0]
    protocol_number = packet[ip_start + 9]
    source = socket.inet_ntoa(packet[ip_start + 12:ip_start + 16])
    destination = socket.inet_ntoa(packet[ip_start + 16:ip_start + 20])
    source_port = None
    destination_port = None
    protocol = {6: "tcp", 17: "udp", 1: "icmp"}.get(protocol_number, str(protocol_number))
    transport = ip_start + header_length
    if protocol_number in {6, 17} and len(packet) >= transport + 4:
        source_port, destination_port = struct.unpack("!HH", packet[transport:transport + 4])
    source_mac = ethernet_source_mac(packet)
    if source_mac is None:
        return None
    return ParsedPacket(source_mac, source, destination, protocol, source_port, destination_port, total_length)


def destination_is_blocked(destination: str) -> bool:
    address = ipaddress.ip_address(destination)
    return not address.is_global


def udp_is_allowed(packet: ParsedPacket) -> bool:
    if packet.protocol != "udp":
        return True
    if packet.destination == STATION_IP and packet.destination_port == 53:
        return True
    return packet.destination_port in {53, 123, 443} and not destination_is_blocked(packet.destination)


def is_expected_local_discovery(packet: ParsedPacket) -> bool:
    return packet.protocol == "udp" and packet.destination_port in {1900, 5353} and packet.destination in {
        "224.0.0.251", "239.255.255.250",
    }


def is_station_control_traffic(packet: ParsedPacket) -> bool:
    if packet.destination != STATION_IP:
        return False
    if packet.protocol == "udp" and packet.destination_port == 53:
        return True
    if packet.protocol != "tcp":
        return False
    # Android may try classic DNS or DNS-over-TLS against the DHCP-advertised
    # station resolver. These packets terminate inside the isolated namespace;
    # they are not attempts to reach a private network beyond the station.
    if packet.destination_port in {53, 853}:
        return True
    return packet.source_port in {3232, 3222, 40000, 5555}


def fetch_receipt() -> bytes:
    connection = http.client.HTTPConnection(
        BOX_IP,
        3232,
        timeout=3,
        source_address=(STATION_IP, 0),
    )
    try:
        connection.request("GET", RECEIPT_PATH, headers={"Accept": RECEIPT_MEDIA_TYPE})
        response = connection.getresponse()
        body = response.read(64 * 1024 + 1)
        if response.status != 200 or response.getheader("Content-Type") != RECEIPT_MEDIA_TYPE or len(body) > 64 * 1024:
            raise RuntimeError(f"receipt-http-invalid:{response.status}")
        return body
    finally:
        connection.close()


def port_open(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(1.5)
    try:
        probe.bind((STATION_IP, 0))
        return probe.connect_ex((BOX_IP, port)) == 0
    finally:
        probe.close()


class Monitor:
    def __init__(self, run_directory: Path):
        self.run_directory = run_directory
        self.config = SoakConfig.from_dict(read_json(run_directory / "config.json"))
        self.enrollment = Enrollment.from_dict(read_json(run_directory / "enrollment.json"))
        self.repository_root = Path(__file__).resolve().parents[2]
        self.trusted_keys = load_trusted_keys(self.repository_root)
        self.events_path = run_directory / "events.jsonl"
        self.samples_path = run_directory / "samples.jsonl"
        self.flows_path = run_directory / "flows.jsonl"
        self.state_path = run_directory / "state.json"
        self.started_monotonic = time.monotonic()
        self.started_at = utc_now()
        self.stop_requested = False
        self.quarantine_reason: str | None = None
        self.receipt_failures = 0
        self.upload_over_seconds = 0
        self.packets_over_seconds = 0
        self.last_rate_counters = self._counters()
        self.last_rate_at = self.started_monotonic
        self.last_sample_at = self.started_monotonic
        self.latest_upload_bps = 0
        self.latest_upload_pps = 0
        self.latest_download_bps = 0
        self.last_receipt_at = 0.0
        self.last_ports_at = 0.0
        self.last_flow_flush = self.started_monotonic
        self.last_retention = self.started_monotonic
        self.last_dns_offset = 0
        self.flow_totals: dict[tuple[str, str, int | None], list[int]] = defaultdict(lambda: [0, 0])
        self.recent_destinations: deque[tuple[float, str]] = deque()
        self.recent_flows: deque[tuple[float, tuple[str, str, int | None]]] = deque()
        self.peak_upload_bps = 0
        self.peak_upload_pps = 0
        self.receipt_checks = 0
        self.port_checks = 0
        self.maintenance_window: dict[str, Any] | None = None
        self._packet_socket: socket.socket | None = None

    def _counters(self) -> tuple[int, int, int, int]:
        root = Path(f"/sys/class/net/{self.config.box_interface}/statistics")
        return tuple(int((root / name).read_text()) for name in ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets"))  # type: ignore[return-value]

    def _event(self, code: str, severity: str, **facts: Any) -> None:
        append_jsonl(self.events_path, {
            "schemaVersion": 1,
            "timestamp": utc_now(),
            "code": code,
            "severity": severity,
            "facts": facts,
        })

    def _state(self, status: str, **extra: Any) -> None:
        write_json_atomic(self.state_path, {
            "schemaVersion": 1,
            "runId": self.run_directory.name,
            "status": status,
            "startedAt": self.started_at,
            "updatedAt": utc_now(),
            "elapsedSeconds": int(time.monotonic() - self.started_monotonic),
            "durationSeconds": self.config.duration_seconds,
            "receiptChecks": self.receipt_checks,
            "consecutiveReceiptFailures": self.receipt_failures,
            "portChecks": self.port_checks,
            "peakUploadBitsPerSecond": self.peak_upload_bps,
            "peakUploadPacketsPerSecond": self.peak_upload_pps,
            "quarantineReason": self.quarantine_reason,
            "maintenanceWindow": self.maintenance_window,
            **extra,
        })

    def _quarantine(self, reason: str, **facts: Any) -> None:
        if self.quarantine_reason:
            return
        self.quarantine_reason = reason
        self._event(reason, "critical", **facts)
        subprocess.run(["ip", "link", "set", self.config.box_interface, "down"], check=False)
        self._state("QUARANTINED")

    def _open_packet_socket(self) -> None:
        packet_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        packet_socket.bind((self.config.box_interface, 0))
        packet_socket.setblocking(False)
        self._packet_socket = packet_socket

    def _handle_packet(self, raw: bytes, now: float, *, incoming: bool = True) -> None:
        source_mac = ethernet_source_mac(raw)
        if incoming and source_mac and source_mac != self.enrollment.mac:
            self._quarantine(
                "unexpected-device-mac",
                expectedMac=self.enrollment.mac,
                observedMac=source_mac,
            )
            return
        packet = parse_packet(raw)
        if packet is None:
            return
        if packet.source != BOX_IP:
            return
        if is_station_control_traffic(packet):
            return
        flow = (packet.destination, packet.protocol, packet.destination_port)
        totals = self.flow_totals[flow]
        totals[0] += 1
        totals[1] += packet.length
        self.recent_destinations.append((now, packet.destination))
        self.recent_flows.append((now, flow))
        if is_expected_local_discovery(packet):
            return
        if destination_is_blocked(packet.destination):
            self._quarantine("private-or-special-destination-attempt", destination=packet.destination, protocol=packet.protocol)
            return
        if not udp_is_allowed(packet):
            self._quarantine("forbidden-udp-attempt", destination=packet.destination, port=packet.destination_port)

    def _check_scan_window(self, now: float) -> None:
        while self.recent_destinations and self.recent_destinations[0][0] < now - 60:
            self.recent_destinations.popleft()
        while self.recent_flows and self.recent_flows[0][0] < now - 60:
            self.recent_flows.popleft()
        destination_count = len({item[1] for item in self.recent_destinations})
        flow_count = len({item[1] for item in self.recent_flows})
        if destination_count > self.config.thresholds.distinct_destinations_per_minute:
            self._quarantine("destination-scan-threshold", distinctDestinations=destination_count)
        elif flow_count > self.config.thresholds.new_flows_per_minute:
            self._quarantine("new-flow-threshold", distinctFlows=flow_count)

    def _rate_tick(self, now: float) -> None:
        counters = self._counters()
        interval = max(0.001, now - self.last_rate_at)
        self.latest_upload_bps = max(0, int((counters[0] - self.last_rate_counters[0]) * 8 / interval))
        self.latest_upload_pps = max(0, int((counters[1] - self.last_rate_counters[1]) / interval))
        self.latest_download_bps = max(0, int((counters[2] - self.last_rate_counters[2]) * 8 / interval))
        self.peak_upload_bps = max(self.peak_upload_bps, self.latest_upload_bps)
        self.peak_upload_pps = max(self.peak_upload_pps, self.latest_upload_pps)
        self.upload_over_seconds = self.upload_over_seconds + 1 \
            if self.latest_upload_bps > self.config.thresholds.upload_bits_per_second else 0
        self.packets_over_seconds = self.packets_over_seconds + 1 \
            if self.latest_upload_pps > self.config.thresholds.packets_per_second else 0
        self.last_rate_counters = counters
        self.last_rate_at = now
        if self.upload_over_seconds >= self.config.thresholds.upload_seconds:
            self._quarantine("upload-rate-threshold", bitsPerSecond=self.latest_upload_bps)
        elif self.packets_over_seconds >= self.config.thresholds.packets_seconds:
            self._quarantine("packet-rate-threshold", packetsPerSecond=self.latest_upload_pps)

    def _sample(self, now: float) -> None:
        append_jsonl(self.samples_path, {
            "schemaVersion": 1,
            "timestamp": utc_now(),
            "intervalSeconds": now - self.last_sample_at,
            "uploadBitsPerSecond": self.latest_upload_bps,
            "uploadPacketsPerSecond": self.latest_upload_pps,
            "downloadBitsPerSecond": self.latest_download_bps,
            "linkUp": Path(f"/sys/class/net/{self.config.box_interface}/carrier").read_text().strip() == "1",
        })
        self.last_sample_at = now

    def _maintenance_active(self) -> bool:
        return bool(self.maintenance_window and time.time() < float(self.maintenance_window["endsAtEpoch"]))

    def _consume_maintenance_request(self) -> None:
        request_path = self.run_directory / "maintenance-request.json"
        if self.maintenance_window or not request_path.exists():
            return
        request = read_json(request_path)
        duration = int(request.get("durationSeconds", 0))
        if request.get("kind") != "factory-reset" or not 60 <= duration <= 900:
            self._quarantine("invalid-maintenance-request")
            return
        started_epoch = time.time()
        self.maintenance_window = {
            "schemaVersion": 1,
            "kind": "factory-reset",
            "requestedAt": request.get("requestedAt"),
            "startedAt": utc_now(),
            "endsAtEpoch": started_epoch + duration,
            "durationSeconds": duration,
        }
        request_path.unlink(missing_ok=True)
        self._event("maintenance-window-started", "info", **self.maintenance_window)

    def _finish_expired_maintenance(self) -> None:
        if not self.maintenance_window or self._maintenance_active():
            return
        completed = self.maintenance_window
        self.maintenance_window = None
        self._event("maintenance-window-ended", "info", **completed)
        self._check_receipt(required=True)
        if not self.quarantine_reason:
            self._check_ports(required_receipt=True)
        self.last_receipt_at = time.monotonic()
        self.last_ports_at = self.last_receipt_at

    def _check_receipt(self, *, required: bool = False) -> None:
        self.receipt_checks += 1
        try:
            raw = fetch_receipt()
        except Exception as error:
            if self._maintenance_active() and not required:
                self._event("receipt-unavailable-during-maintenance", "info", error=str(error))
                return
            self.receipt_failures += 1
            self._event("receipt-check-failed", "warning", error=str(error), consecutive=self.receipt_failures)
            if required:
                self._quarantine("post-maintenance-receipt-unavailable", error=str(error))
            elif self.receipt_failures >= self.config.thresholds.receipt_failures:
                self._quarantine("receipt-failure-threshold", error=str(error))
            return
        try:
            verified = verify_receipt(raw, self.trusted_keys)
        except Exception as error:
            self._quarantine("receipt-verification-error", error=str(error))
            return
        if not verified:
            self._quarantine("receipt-signature-or-schema-invalid")
            return
        digest = hashlib.sha256(raw).hexdigest()
        if digest != self.enrollment.receipt_sha256:
            self._quarantine(
                "receipt-bytes-changed",
                expectedSha256=self.enrollment.receipt_sha256,
                observedSha256=digest,
            )
            return
        if verified.payload != self.enrollment.receipt:
            self._quarantine("receipt-payload-changed")
            return
        self.receipt_failures = 0
        self._event("receipt-valid", "info", sha256=digest, receiptId=verified.payload["receiptId"])

    def _check_ports(self, *, required_receipt: bool = False) -> None:
        self.port_checks += 1
        observed = {str(port): port_open(port) for port in (3232, 3222, 40000, 5555)}
        self._event("port-check", "info", ports=observed)
        forbidden = [port for port in (3222, 40000, 5555) if observed[str(port)]]
        if forbidden:
            self._quarantine("forbidden-listener-open", ports=forbidden)
        elif not observed["3232"] and self._maintenance_active() and not required_receipt:
            self._event("receipt-listener-closed-during-maintenance", "info")
        elif not observed["3232"]:
            self._event("receipt-listener-closed", "warning")
            if required_receipt:
                self._quarantine("post-maintenance-receipt-listener-closed")

    def _flush_flows(self) -> None:
        timestamp = utc_now()
        for (destination, protocol, port), (packets, byte_count) in sorted(self.flow_totals.items()):
            append_jsonl(self.flows_path, {
                "schemaVersion": 1,
                "timestamp": timestamp,
                "kind": "network",
                "destination": destination,
                "protocol": protocol,
                "destinationPort": port,
                "packets": packets,
                "bytes": byte_count,
            })
        self.flow_totals.clear()
        self._consume_dns_log()

    def _consume_dns_log(self) -> None:
        path = self.run_directory / "dnsmasq.log"
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(self.last_dns_offset)
                lines = handle.readlines()
                self.last_dns_offset = handle.tell()
        except FileNotFoundError:
            return
        for line in lines:
            match = re.search(r"query\[[A-Z0-9]+\] ([^ ]+) from 192\.168\.77\.2", line)
            if not match:
                continue
            name = match.group(1).lower().rstrip(".")
            append_jsonl(self.flows_path, {
                "schemaVersion": 1,
                "timestamp": utc_now(),
                "kind": "dns",
                "query": name,
                "indicator": name in INDICATORS,
            })
            if name in INDICATORS:
                self._event("historical-indicator-query", "high", query=name, attribution=False)

    def _enforce_capture_retention(self) -> None:
        capture = self.run_directory / "pcap"
        files = sorted((path for path in capture.glob("segment-*.pcap*") if path.is_file()), key=lambda path: path.stat().st_mtime)
        if self.config.observer_group:
            observer_gid = grp.getgrnam(self.config.observer_group).gr_gid
            for path in files:
                os.chown(path, -1, observer_gid)
                path.chmod(0o640)
        if len(files) > 1:
            for path in files[:-1]:
                if path.suffix == ".pcap":
                    subprocess.run(["zstd", "-q", "--rm", str(path)], check=False)
        files = sorted((path for path in capture.glob("segment-*.pcap*") if path.is_file()), key=lambda path: path.stat().st_mtime)
        total = sum(path.stat().st_size for path in files)
        for path in files:
            if total <= self.config.capture.maximum_bytes or path == files[-1]:
                break
            size = path.stat().st_size
            path.unlink(missing_ok=True)
            total -= size
            self._event("capture-retention-pruned", "info", file=path.name, bytes=size)

    def run(self) -> int:
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "stop_requested", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "stop_requested", True))
        self._open_packet_socket()
        self._event("monitor-started", "info", interface=self.config.box_interface, mac=self.enrollment.mac)
        self._state("RUNNING")
        try:
            while not self.stop_requested and not self.quarantine_reason:
                now = time.monotonic()
                if now - self.started_monotonic >= self.config.duration_seconds:
                    self._event("duration-complete", "info")
                    self._state("COMPLETE")
                    return 0
                if (self.run_directory / "quarantine-request.json").exists():
                    request = read_json(self.run_directory / "quarantine-request.json")
                    self._quarantine(
                        str(request.get("code", "operator-quarantine")),
                        requestedReason=request.get("reason"),
                    )
                    break
                self._consume_maintenance_request()
                self._finish_expired_maintenance()
                if self.quarantine_reason:
                    break
                readable, _, _ = select.select([self._packet_socket], [], [], 1.0)
                if readable and self._packet_socket:
                    for _ in range(4096):
                        try:
                            packet, address = self._packet_socket.recvfrom(65_535)
                        except BlockingIOError:
                            break
                        packet_type = address[2] if len(address) > 2 else None
                        self._handle_packet(packet, now, incoming=packet_type != socket.PACKET_OUTGOING)
                        if self.quarantine_reason:
                            break
                self._check_scan_window(now)
                if now - self.last_rate_at >= 1:
                    self._rate_tick(now)
                if now - self.last_sample_at >= 10:
                    self._sample(now)
                if now - self.last_receipt_at >= 60:
                    self._check_receipt()
                    self.last_receipt_at = now
                if now - self.last_ports_at >= 300:
                    self._check_ports()
                    self.last_ports_at = now
                if now - self.last_flow_flush >= 60:
                    self._flush_flows()
                    self.last_flow_flush = now
                if now - self.last_retention >= 60:
                    self._enforce_capture_retention()
                    self.last_retention = now
                self._state("RUNNING")
            if self.quarantine_reason:
                self._state("QUARANTINED")
                return 2
            self._event("monitor-stopped", "info")
            self._state("STOPPED")
            return 0
        except Exception as error:
            self.quarantine_reason = "monitor-crash"
            self._event("monitor-crash", "critical", error=str(error))
            subprocess.run(["ip", "link", "set", self.config.box_interface, "down"], check=False)
            self._state("RECOVERY_REQUIRED", error=str(error))
            return 3
        finally:
            if self._packet_socket:
                self._packet_socket.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("fetch-receipt")
    monitor_parser = subparsers.add_parser("monitor")
    monitor_parser.add_argument("--run-directory", type=Path, required=True)
    arguments = parser.parse_args(argv)
    if arguments.command == "fetch-receipt":
        sys.stdout.buffer.write(fetch_receipt())
        return 0
    return Monitor(arguments.run_directory).run()


if __name__ == "__main__":
    raise SystemExit(main())
