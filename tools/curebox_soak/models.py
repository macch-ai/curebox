from __future__ import annotations

import json
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{7,63}$")


class ConfigurationError(ValueError):
    pass


@dataclass(frozen=True)
class Thresholds:
    upload_bits_per_second: int = 1_000_000
    upload_seconds: int = 10
    packets_per_second: int = 1_000
    packets_seconds: int = 5
    distinct_destinations_per_minute: int = 20
    new_flows_per_minute: int = 50
    receipt_failures: int = 3


@dataclass(frozen=True)
class CapturePolicy:
    snap_length: int = 256
    segment_seconds: int = 900
    maximum_bytes: int = 8 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class AcceptancePolicy:
    require_factory_reset_checkpoint: bool = True
    minimum_post_reset_seconds: int = 24 * 60 * 60
    maximum_monitoring_gap_seconds: int = 5 * 60


@dataclass(frozen=True)
class SoakConfig:
    schema_version: int
    box_interface: str
    uplink_interface: str
    duration_seconds: int
    data_directory: Path
    exposure_policy: str
    expected_bundle_ids: tuple[str, ...]
    dns_servers: tuple[str, ...]
    upload_cap_bits_per_second: int
    thresholds: Thresholds = field(default_factory=Thresholds)
    capture: CapturePolicy = field(default_factory=CapturePolicy)
    acceptance: AcceptancePolicy = field(default_factory=AcceptancePolicy)
    observer_group: str | None = None
    allow_host_forwarding_change: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SoakConfig":
        expected = {
            "schemaVersion", "boxInterface", "uplinkInterface", "durationSeconds",
            "dataDirectory", "exposurePolicy", "expectedBundleIds", "dnsServers",
            "uploadCapBitsPerSecond", "thresholds", "capture", "acceptance", "observerGroup",
            "allowHostForwardingChange",
        }
        if set(raw) != expected:
            raise ConfigurationError(f"configuration keys differ: {sorted(set(raw) ^ expected)}")
        if type(raw["schemaVersion"]) is not int or raw["schemaVersion"] != 1:
            raise ConfigurationError("unsupported configuration schema")
        if not isinstance(raw["boxInterface"], str) or not isinstance(raw["uplinkInterface"], str):
            raise ConfigurationError("Linux interface names must be strings")
        box_interface = raw["boxInterface"]
        uplink_interface = raw["uplinkInterface"]
        if not INTERFACE_RE.fullmatch(box_interface) or not INTERFACE_RE.fullmatch(uplink_interface):
            raise ConfigurationError("invalid Linux interface name")
        if box_interface == uplink_interface:
            raise ConfigurationError("box and uplink interfaces must differ")
        if type(raw["durationSeconds"]) is not int:
            raise ConfigurationError("durationSeconds must be an integer")
        duration = raw["durationSeconds"]
        if duration < 300 or duration > 31 * 24 * 60 * 60:
            raise ConfigurationError("duration must be between five minutes and 31 days")
        if raw["exposurePolicy"] not in {"controlled-internet-idle", "isolated"}:
            raise ConfigurationError("unsupported exposure policy")
        if not isinstance(raw["expectedBundleIds"], list):
            raise ConfigurationError("expectedBundleIds must be an array")
        bundle_ids = tuple(raw["expectedBundleIds"])
        if not bundle_ids or any(
            not isinstance(item, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{7,127}", item)
            for item in bundle_ids
        ) or len(set(bundle_ids)) != len(bundle_ids):
            raise ConfigurationError("expectedBundleIds must contain bounded strings")
        if not isinstance(raw["dnsServers"], list):
            raise ConfigurationError("dnsServers must be an array")
        dns_servers = tuple(raw["dnsServers"])
        if not dns_servers or any(not isinstance(item, str) for item in dns_servers) \
                or len(set(dns_servers)) != len(dns_servers):
            raise ConfigurationError("at least one DNS server is required")
        try:
            if any(ipaddress.ip_address(server).version != 4 for server in dns_servers):
                raise ValueError
        except ValueError as error:
            raise ConfigurationError("dnsServers must contain IPv4 literals") from error
        threshold_keys = {
            "uploadBitsPerSecond", "uploadSeconds", "packetsPerSecond", "packetsSeconds",
            "distinctDestinationsPerMinute", "newFlowsPerMinute", "receiptFailures",
        }
        if not isinstance(raw["thresholds"], dict) or set(raw["thresholds"]) != threshold_keys \
                or any(type(value) is not int for value in raw["thresholds"].values()):
            raise ConfigurationError("thresholds do not match schema v1")
        thresholds = Thresholds(
            upload_bits_per_second=raw["thresholds"]["uploadBitsPerSecond"],
            upload_seconds=raw["thresholds"]["uploadSeconds"],
            packets_per_second=raw["thresholds"]["packetsPerSecond"],
            packets_seconds=raw["thresholds"]["packetsSeconds"],
            distinct_destinations_per_minute=raw["thresholds"]["distinctDestinationsPerMinute"],
            new_flows_per_minute=raw["thresholds"]["newFlowsPerMinute"],
            receipt_failures=raw["thresholds"]["receiptFailures"],
        )
        if min(asdict(thresholds).values()) <= 0:
            raise ConfigurationError("all thresholds must be positive")
        capture_keys = {"snapLength", "segmentSeconds", "maximumBytes"}
        if not isinstance(raw["capture"], dict) or set(raw["capture"]) != capture_keys \
                or any(type(value) is not int for value in raw["capture"].values()):
            raise ConfigurationError("capture does not match schema v1")
        capture = CapturePolicy(
            snap_length=raw["capture"]["snapLength"],
            segment_seconds=raw["capture"]["segmentSeconds"],
            maximum_bytes=raw["capture"]["maximumBytes"],
        )
        if not 64 <= capture.snap_length <= 65_535:
            raise ConfigurationError("capture snapLength is outside the safe range")
        if not 60 <= capture.segment_seconds <= 86_400 or capture.maximum_bytes < 1024 * 1024:
            raise ConfigurationError("invalid capture retention policy")
        acceptance_keys = {
            "requireFactoryResetCheckpoint", "minimumPostResetSeconds", "maximumMonitoringGapSeconds",
        }
        if not isinstance(raw["acceptance"], dict) or set(raw["acceptance"]) != acceptance_keys \
                or type(raw["acceptance"]["requireFactoryResetCheckpoint"]) is not bool \
                or any(type(raw["acceptance"][key]) is not int for key in (
                    "minimumPostResetSeconds", "maximumMonitoringGapSeconds",
                )):
            raise ConfigurationError("acceptance does not match schema v1")
        acceptance = AcceptancePolicy(
            require_factory_reset_checkpoint=raw["acceptance"]["requireFactoryResetCheckpoint"],
            minimum_post_reset_seconds=raw["acceptance"]["minimumPostResetSeconds"],
            maximum_monitoring_gap_seconds=raw["acceptance"]["maximumMonitoringGapSeconds"],
        )
        if not 0 <= acceptance.minimum_post_reset_seconds <= 7 * 24 * 60 * 60:
            raise ConfigurationError("minimumPostResetSeconds is outside the supported range")
        if not 60 <= acceptance.maximum_monitoring_gap_seconds <= 3600:
            raise ConfigurationError("maximumMonitoringGapSeconds is outside the supported range")
        observer_group = raw["observerGroup"]
        if observer_group is not None and (
            not isinstance(observer_group, str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", observer_group)
        ):
            raise ConfigurationError("observerGroup must be null or a bounded Linux group name")
        if type(raw["uploadCapBitsPerSecond"]) is not int:
            raise ConfigurationError("uploadCapBitsPerSecond must be an integer")
        upload_cap = raw["uploadCapBitsPerSecond"]
        if upload_cap < thresholds.upload_bits_per_second:
            raise ConfigurationError("upload cap must not hide the quarantine threshold")
        data_directory = Path(raw["dataDirectory"]).expanduser() if isinstance(raw["dataDirectory"], str) else Path()
        if not isinstance(raw["dataDirectory"], str) or not raw["dataDirectory"] or not data_directory.is_absolute():
            raise ConfigurationError("dataDirectory must be an absolute path")
        if type(raw["allowHostForwardingChange"]) is not bool:
            raise ConfigurationError("allowHostForwardingChange must be a boolean")
        return cls(
            schema_version=1,
            box_interface=box_interface,
            uplink_interface=uplink_interface,
            duration_seconds=duration,
            data_directory=data_directory,
            exposure_policy=raw["exposurePolicy"],
            expected_bundle_ids=bundle_ids,
            dns_servers=dns_servers,
            upload_cap_bits_per_second=upload_cap,
            thresholds=thresholds,
            capture=capture,
            acceptance=acceptance,
            observer_group=observer_group,
            allow_host_forwarding_change=raw["allowHostForwardingChange"],
        )

    @classmethod
    def load(cls, path: Path) -> "SoakConfig":
        parsed = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ConfigurationError("configuration must be a JSON object")
        return cls.from_dict(parsed)

    def as_json(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1,
            "boxInterface": self.box_interface,
            "uplinkInterface": self.uplink_interface,
            "durationSeconds": self.duration_seconds,
            "dataDirectory": str(self.data_directory),
            "exposurePolicy": self.exposure_policy,
            "expectedBundleIds": list(self.expected_bundle_ids),
            "dnsServers": list(self.dns_servers),
            "uploadCapBitsPerSecond": self.upload_cap_bits_per_second,
            "thresholds": {
                "uploadBitsPerSecond": self.thresholds.upload_bits_per_second,
                "uploadSeconds": self.thresholds.upload_seconds,
                "packetsPerSecond": self.thresholds.packets_per_second,
                "packetsSeconds": self.thresholds.packets_seconds,
                "distinctDestinationsPerMinute": self.thresholds.distinct_destinations_per_minute,
                "newFlowsPerMinute": self.thresholds.new_flows_per_minute,
                "receiptFailures": self.thresholds.receipt_failures,
            },
            "capture": {
                "snapLength": self.capture.snap_length,
                "segmentSeconds": self.capture.segment_seconds,
                "maximumBytes": self.capture.maximum_bytes,
            },
            "acceptance": {
                "requireFactoryResetCheckpoint": self.acceptance.require_factory_reset_checkpoint,
                "minimumPostResetSeconds": self.acceptance.minimum_post_reset_seconds,
                "maximumMonitoringGapSeconds": self.acceptance.maximum_monitoring_gap_seconds,
            },
            "observerGroup": self.observer_group,
            "allowHostForwardingChange": self.allow_host_forwarding_change,
        }


@dataclass(frozen=True)
class Enrollment:
    schema_version: int
    mac: str
    receipt_sha256: str
    receipt: dict[str, Any]
    enrolled_at: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Enrollment":
        expected = {"schemaVersion", "mac", "receiptSha256", "receipt", "enrolledAt"}
        if set(raw) != expected or raw.get("schemaVersion") != 1:
            raise ConfigurationError("invalid enrollment schema")
        mac = str(raw["mac"]).lower()
        if not MAC_RE.fullmatch(mac):
            raise ConfigurationError("invalid enrolled MAC")
        digest = str(raw["receiptSha256"])
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ConfigurationError("invalid enrolled receipt digest")
        if not isinstance(raw["receipt"], dict):
            raise ConfigurationError("invalid enrolled receipt")
        return cls(1, mac, digest, raw["receipt"], str(raw["enrolledAt"]))

    def as_json(self) -> dict[str, Any]:
        return {
            "schemaVersion": 1,
            "mac": self.mac,
            "receiptSha256": self.receipt_sha256,
            "receipt": self.receipt,
            "enrolledAt": self.enrolled_at,
        }
