from __future__ import annotations

import grp
import os
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.curebox_soak.models import Thresholds
from tools.curebox_soak.worker import (
    Monitor,
    destination_is_blocked,
    ethernet_source_mac,
    is_expected_local_discovery,
    is_station_control_traffic,
    parse_packet,
    udp_is_allowed,
)


def ipv4_packet(
    source: str, destination: str, protocol: int, source_port: int, destination_port: int,
    source_mac: bytes = b"\x02\x00\x00\x00\x00\x01",
) -> bytes:
    ethernet = b"\x00" * 6 + source_mac + struct.pack("!H", 0x0800)
    payload = struct.pack("!HH", source_port, destination_port) + b"\x00" * 8
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, protocol, 0,
        socket.inet_aton(source), socket.inet_aton(destination),
    )
    return ethernet + header + payload


class WorkerTest(unittest.TestCase):
    def test_parses_box_udp_flow(self) -> None:
        packet = parse_packet(ipv4_packet("192.168.77.2", "8.8.8.8", 17, 40000, 443))
        self.assertIsNotNone(packet)
        assert packet
        self.assertEqual((packet.protocol, packet.destination_port), ("udp", 443))
        self.assertEqual(packet.source_mac, "02:00:00:00:00:01")
        self.assertTrue(udp_is_allowed(packet))

    def test_arbitrary_udp_is_forbidden(self) -> None:
        packet = parse_packet(ipv4_packet("192.168.77.2", "8.8.8.8", 17, 40000, 9999))
        assert packet
        self.assertFalse(udp_is_allowed(packet))

    def test_private_and_cgnat_destinations_are_blocked(self) -> None:
        self.assertTrue(destination_is_blocked("192.168.1.1"))
        self.assertTrue(destination_is_blocked("100.100.100.100"))
        self.assertTrue(destination_is_blocked("203.0.113.1"))
        self.assertFalse(destination_is_blocked("1.1.1.1"))

    def test_expected_local_discovery_is_not_a_quarantine_signal(self) -> None:
        packet = parse_packet(ipv4_packet("192.168.77.2", "224.0.0.251", 17, 5353, 5353))
        assert packet
        self.assertTrue(is_expected_local_discovery(packet))

    def test_extracts_mac_from_non_ip_frame_for_device_pinning(self) -> None:
        frame = b"\xff" * 6 + b"\x02\xaa\xbb\xcc\xdd\xee" + struct.pack("!H", 0x0806)
        self.assertEqual(ethernet_source_mac(frame), "02:aa:bb:cc:dd:ee")
        monitor = Monitor.__new__(Monitor)
        monitor.enrollment = SimpleNamespace(mac="02:00:00:00:00:01")
        quarantines: list[str] = []
        monitor._quarantine = lambda reason, **_facts: quarantines.append(reason)
        monitor._handle_packet(frame, time.monotonic(), incoming=True)
        self.assertEqual(quarantines, ["unexpected-device-mac"])

    def test_receipt_and_probe_responses_are_station_control_traffic(self) -> None:
        receipt = parse_packet(ipv4_packet("192.168.77.2", "192.168.77.3", 6, 3232, 49152))
        forbidden_probe = parse_packet(ipv4_packet("192.168.77.2", "192.168.77.3", 6, 5555, 49153))
        local_dot = parse_packet(ipv4_packet("192.168.77.2", "192.168.77.3", 6, 43012, 853))
        unsolicited = parse_packet(ipv4_packet("192.168.77.2", "192.168.77.3", 6, 40001, 22))
        assert receipt and forbidden_probe and local_dot and unsolicited
        self.assertTrue(is_station_control_traffic(receipt))
        self.assertTrue(is_station_control_traffic(forbidden_probe))
        self.assertTrue(is_station_control_traffic(local_dot))
        self.assertFalse(is_station_control_traffic(unsolicited))

    def test_invalid_receipt_quarantines_even_during_reset_window(self) -> None:
        monitor = Monitor.__new__(Monitor)
        monitor.receipt_checks = 0
        monitor.receipt_failures = 0
        monitor.config = SimpleNamespace(thresholds=Thresholds())
        monitor.trusted_keys = {}
        monitor.enrollment = SimpleNamespace(receipt_sha256="0" * 64, receipt={})
        monitor.maintenance_window = {"endsAtEpoch": time.time() + 60}
        quarantines: list[str] = []
        monitor._event = lambda *_args, **_kwargs: None
        monitor._quarantine = lambda reason, **_facts: quarantines.append(reason)
        with patch("tools.curebox_soak.worker.fetch_receipt", return_value=b"{}"), \
                patch("tools.curebox_soak.worker.verify_receipt", return_value=None):
            monitor._check_receipt()
        self.assertEqual(quarantines, ["receipt-signature-or-schema-invalid"])

    def test_receipt_unavailability_is_bounded_during_reset_window(self) -> None:
        monitor = Monitor.__new__(Monitor)
        monitor.receipt_checks = 0
        monitor.receipt_failures = 0
        monitor.config = SimpleNamespace(thresholds=Thresholds())
        monitor.maintenance_window = {"endsAtEpoch": time.time() + 60}
        events: list[str] = []
        quarantines: list[str] = []
        monitor._event = lambda code, _severity, **_facts: events.append(code)
        monitor._quarantine = lambda reason, **_facts: quarantines.append(reason)
        with patch("tools.curebox_soak.worker.fetch_receipt", side_effect=RuntimeError("offline")):
            monitor._check_receipt()
        self.assertEqual(events, ["receipt-unavailable-during-maintenance"])
        self.assertEqual(quarantines, [])

    def test_capture_evidence_is_readable_by_the_observer_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "pcap"
            capture.mkdir()
            segment = capture / "segment-test.pcap.zst"
            segment.write_bytes(b"capture")
            monitor = Monitor.__new__(Monitor)
            monitor.run_directory = Path(directory)
            monitor.config = SimpleNamespace(
                observer_group=grp.getgrgid(os.getgid()).gr_name,
                capture=SimpleNamespace(maximum_bytes=1024),
            )
            monitor._event = lambda *_args, **_kwargs: None
            monitor._enforce_capture_retention()
            self.assertEqual(segment.stat().st_gid, os.getgid())
            self.assertEqual(segment.stat().st_mode & 0o777, 0o640)


if __name__ == "__main__":
    unittest.main()
