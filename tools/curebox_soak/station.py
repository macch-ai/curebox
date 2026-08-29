from __future__ import annotations

import json
import grp
import os
import shutil
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .adapters import StationAdapter
from .linux import LinuxStationAdapter
from .models import Enrollment, SoakConfig
from .storage import read_json, utc_now, write_json_atomic, write_text_atomic


DEFAULT_DATA_DIRECTORY = Path("/var/lib/curebox-soak")


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    parsed: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            parsed.append(value)
    return parsed


class SoakStation:
    """Deep module that owns the complete soak lifecycle and evidence contract."""

    def __init__(self, repository_root: Path | None = None, adapter: StationAdapter | None = None):
        self.repository_root = repository_root or Path(__file__).resolve().parents[2]
        self.adapter = adapter or LinuxStationAdapter(self.repository_root)

    def doctor(self, config_path: Path | None = None) -> dict[str, Any]:
        config = SoakConfig.load(config_path) if config_path else None
        return self.adapter.doctor(config)

    def enroll(self, config_path: Path) -> dict[str, Any]:
        config = SoakConfig.load(config_path)
        self._prepare_data_directory(config)
        enrollment = self.adapter.enroll(config)
        write_json_atomic(config.data_directory / "enrollment.json", enrollment.as_json())
        return enrollment.as_json()

    @staticmethod
    def _prepare_data_directory(config: SoakConfig) -> None:
        config.data_directory.mkdir(parents=True, exist_ok=True)
        if config.observer_group:
            try:
                group_id = grp.getgrnam(config.observer_group).gr_gid
            except KeyError as error:
                raise RuntimeError(f"observer-group-not-found:{config.observer_group}") from error
            os.chown(config.data_directory, -1, group_id)
        config.data_directory.chmod(0o2750)

    def start(self, config_path: Path) -> dict[str, Any]:
        config = SoakConfig.load(config_path)
        self._prepare_data_directory(config)
        current_path = config.data_directory / "current.json"
        if current_path.exists():
            current = read_json(current_path)
            parent_pid = int(current.get("parentPid", 0))
            try:
                os.kill(parent_pid, 0)
                alive = parent_pid > 1
            except (ProcessLookupError, PermissionError):
                alive = False
            if alive:
                raise RuntimeError(f"soak-run-already-active:{current.get('runId')}")
            try:
                self.adapter.quarantine(config.data_directory, "stale-run-requires-explicit-stop")
            except Exception:
                pass
            raise RuntimeError("stale-run-requires-stop-before-restart")
        enrollment_path = config.data_directory / "enrollment.json"
        if not enrollment_path.exists():
            raise RuntimeError("enrollment-required")
        enrollment = Enrollment.from_dict(read_json(enrollment_path))
        if enrollment.receipt.get("bundleId") not in config.expected_bundle_ids:
            raise RuntimeError("enrollment-bundle-not-allowed-by-config")
        now = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_id = f"soak-{now.lower()}-{uuid4().hex[:8]}"
        handle = self.adapter.run(config, enrollment, run_id)
        final_report = self.report(config.data_directory, persist=True)
        return {
            "schemaVersion": 1,
            "runId": handle.run_id,
            "runDirectory": str(handle.run_directory),
            "workerExitCode": handle.worker_exit_code,
            "state": self.status(config.data_directory),
            "report": final_report,
        }

    def _current_run_directory(self, data_directory: Path) -> Path | None:
        current = data_directory / "current.json"
        if current.exists():
            return Path(read_json(current)["runDirectory"])
        runs = data_directory / "runs"
        if not runs.exists():
            return None
        candidates = sorted((path for path in runs.iterdir() if path.is_dir()), reverse=True)
        return candidates[0] if candidates else None

    def status(self, data_directory: Path = DEFAULT_DATA_DIRECTORY) -> dict[str, Any]:
        run_directory = self._current_run_directory(data_directory)
        if run_directory is None:
            return {"schemaVersion": 1, "status": "NOT_STARTED", "dataDirectory": str(data_directory)}
        state_path = run_directory / "state.json"
        if not state_path.exists():
            return {
                "schemaVersion": 1,
                "status": "STARTING",
                "runId": run_directory.name,
                "runDirectory": str(run_directory),
            }
        return {**read_json(state_path), "runDirectory": str(run_directory)}

    def report(
        self, data_directory: Path = DEFAULT_DATA_DIRECTORY, cursor: int = 0, *, persist: bool = False,
    ) -> dict[str, Any]:
        run_directory = self._current_run_directory(data_directory)
        if run_directory is None:
            return {"schemaVersion": 1, "status": "NOT_STARTED", "events": [], "nextCursor": 0}
        state = self.status(data_directory)
        all_events = _load_jsonl(run_directory / "events.jsonl")
        samples = _load_jsonl(run_directory / "samples.jsonl")
        flows = _load_jsonl(run_directory / "flows.jsonl")
        config_path = run_directory / "config.json"
        config = SoakConfig.from_dict(read_json(config_path)) if config_path.exists() else None
        cursor = max(0, min(cursor, len(all_events)))
        upload_rates = [int(sample.get("uploadBitsPerSecond", 0)) for sample in samples]
        packet_rates = [int(sample.get("uploadPacketsPerSecond", 0)) for sample in samples]
        dns_queries = [flow for flow in flows if flow.get("kind") == "dns"]
        network_flows = [flow for flow in flows if flow.get("kind") == "network"]
        top_flows = sorted(network_flows, key=lambda flow: int(flow.get("bytes", 0)), reverse=True)[:10]
        warnings = [event for event in all_events if event.get("severity") in {"warning", "high", "critical"}]
        acceptance_warnings = [
            event for event in warnings if event.get("code") != "historical-indicator-query"
        ]
        state_status = str(state.get("status"))
        maximum_gap = max((float(sample.get("intervalSeconds", 0)) for sample in samples), default=0.0)
        if state_status == "RUNNING":
            last_observation = samples[-1].get("timestamp") if samples else state.get("startedAt")
            try:
                observed_at = datetime.fromisoformat(str(last_observation).replace("Z", "+00:00"))
                maximum_gap = max(
                    maximum_gap,
                    max(0.0, (datetime.now(timezone.utc) - observed_at).total_seconds()),
                )
            except (TypeError, ValueError):
                maximum_gap = max(maximum_gap, 365 * 24 * 60 * 60)
        reset_events = [event for event in all_events if event.get("code") == "maintenance-window-ended"]
        post_reset_seconds = None
        if reset_events:
            try:
                reset_at = datetime.fromisoformat(str(reset_events[-1]["timestamp"]).replace("Z", "+00:00"))
                post_reset_seconds = max(0, int((datetime.now(timezone.utc) - reset_at).total_seconds()))
            except (KeyError, ValueError):
                pass
        required_reset = bool(config and config.acceptance.require_factory_reset_checkpoint)
        required_post_reset = config.acceptance.minimum_post_reset_seconds if config else 0
        maximum_allowed_gap = config.acceptance.maximum_monitoring_gap_seconds if config else 300
        completed_reset_failure = state_status == "COMPLETE" and (
            (required_reset and not reset_events)
            or (required_reset and (post_reset_seconds is None or post_reset_seconds < required_post_reset))
        )
        if state_status in {"QUARANTINED", "RECOVERY_REQUIRED"} \
                or acceptance_warnings or maximum_gap > maximum_allowed_gap or completed_reset_failure:
            acceptance = "FAIL"
        elif state_status == "COMPLETE":
            acceptance = "PASS"
        elif state_status == "RUNNING":
            acceptance = "IN_PROGRESS"
        else:
            acceptance = "INCOMPLETE"
        report = {
            "schemaVersion": 1,
            "generatedAt": utc_now(),
            "runId": run_directory.name,
            "status": state.get("status"),
            "elapsedSeconds": state.get("elapsedSeconds", 0),
            "durationSeconds": state.get("durationSeconds"),
            "receiptChecks": state.get("receiptChecks", 0),
            "portChecks": state.get("portChecks", 0),
            "sampleCount": len(samples),
            "uploadBitsPerSecond": {
                "maximum": max(upload_rates, default=0),
                "p95": int(statistics.quantiles(upload_rates, n=20)[18]) if len(upload_rates) >= 20 else max(upload_rates, default=0),
            },
            "uploadPacketsPerSecond": {"maximum": max(packet_rates, default=0)},
            "dnsQueryCount": len(dns_queries),
            "historicalIndicatorQueries": sorted({
                str(flow.get("query")) for flow in dns_queries if flow.get("indicator")
            }),
            "topFlows": top_flows,
            "warningCount": len(warnings),
            "acceptanceWarningCount": len(acceptance_warnings),
            "maximumMonitoringGapSeconds": maximum_gap,
            "maximumAllowedMonitoringGapSeconds": maximum_allowed_gap,
            "factoryResetCheckpointCount": len(reset_events),
            "postResetSeconds": post_reset_seconds,
            "minimumRequiredPostResetSeconds": required_post_reset,
            "acceptance": acceptance,
            "quarantineReason": state.get("quarantineReason"),
            "events": all_events,
            "nextCursor": len(all_events),
        }
        if persist:
            write_json_atomic(run_directory / "report.json", report)
            write_text_atomic(run_directory / "report.md", self.report_markdown(report))
        return {**report, "events": all_events[cursor:]}

    @staticmethod
    def report_markdown(report: dict[str, Any]) -> str:
        hours = float(report.get("elapsedSeconds", 0)) / 3600
        lines = [
            f"# CureBox soak report: {report.get('runId', 'unknown')}",
            "",
            f"- Status: **{report.get('status')}**",
            f"- Acceptance: **{report.get('acceptance')}**",
            f"- Observed: {hours:.2f} hours",
            f"- Receipt checks: {report.get('receiptChecks', 0)}",
            f"- Forbidden-port checks: {report.get('portChecks', 0)}",
            f"- Peak upload: {report.get('uploadBitsPerSecond', {}).get('maximum', 0)} bit/s",
            f"- Peak upload packet rate: {report.get('uploadPacketsPerSecond', {}).get('maximum', 0)} packet/s",
            f"- Warning/high/critical events: {report.get('warningCount', 0)}",
            f"- Maximum monitoring gap: {report.get('maximumMonitoringGapSeconds', 0):.1f} seconds",
            f"- Factory-reset checkpoints: {report.get('factoryResetCheckpointCount', 0)}",
            f"- Post-reset observation: {report.get('postResetSeconds') or 0} seconds",
            f"- Quarantine reason: {report.get('quarantineReason') or 'none'}",
            "",
            "Safety controls such as filtering and shaping are not evidence that the firmware cure worked.",
            "The supported conclusion remains remediated with residual risk, not permanently tamper-proof.",
        ]
        return "\n".join(lines) + "\n"

    def quarantine(self, data_directory: Path, reason: str) -> dict[str, Any]:
        return self.adapter.quarantine(data_directory, reason)

    def stop(self, data_directory: Path) -> dict[str, Any]:
        return self.adapter.stop(data_directory)

    def checkpoint(self, data_directory: Path, kind: str, duration_seconds: int) -> dict[str, Any]:
        if kind != "factory-reset":
            raise ValueError("unsupported-checkpoint-kind")
        if not 60 <= duration_seconds <= 900:
            raise ValueError("checkpoint-duration-must-be-60-to-900-seconds")
        run_directory = self._current_run_directory(data_directory)
        if run_directory is None or self.status(data_directory).get("status") != "RUNNING":
            raise RuntimeError("running-soak-required")
        request_path = run_directory / "maintenance-request.json"
        if request_path.exists():
            raise RuntimeError("checkpoint-already-requested")
        request = {
            "schemaVersion": 1,
            "kind": kind,
            "durationSeconds": duration_seconds,
            "requestedAt": utc_now(),
        }
        write_json_atomic(request_path, request)
        return {"status": "CHECKPOINT_REQUESTED", **request}

    def install_systemd(self, config_path: Path) -> dict[str, Any]:
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            raise RuntimeError("linux-root-required")
        config = SoakConfig.load(config_path)
        install_root = Path("/opt/curebox-soak")
        if install_root.exists():
            shutil.rmtree(install_root)
        (install_root / "tools").mkdir(parents=True)
        shutil.copytree(self.repository_root / "tools/curebox_soak", install_root / "tools/curebox_soak")
        shutil.copy2(self.repository_root / "tools/__init__.py", install_root / "tools/__init__.py")
        (install_root / "resources").mkdir()
        shutil.copy2(self.repository_root / "resources/cure-mark-trust.json", install_root / "resources/cure-mark-trust.json")
        etc = Path("/etc/curebox-soak")
        etc.mkdir(parents=True, exist_ok=True)
        shutil.copy2(config_path, etc / "config.json")
        wrapper = Path("/usr/local/bin/curebox-soak")
        wrapper.write_text(
            "#!/bin/sh\nPYTHONPATH=/opt/curebox-soak exec python3 -m tools.curebox_soak \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        unit = Path("/etc/systemd/system/curebox-soak.service")
        shutil.copy2(self.repository_root / "tools/curebox_soak/systemd/curebox-soak.service", unit)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        return {
            "schemaVersion": 1,
            "status": "INSTALLED",
            "config": str(etc / "config.json"),
            "unit": str(unit),
            "enabled": False,
            "instruction": "Review `curebox-soak doctor --config /etc/curebox-soak/config.json --json`, then explicitly enable/start the unit.",
        }

    def uninstall(self, data_directory: Path) -> dict[str, Any]:
        return self.adapter.uninstall(data_directory)
