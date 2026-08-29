from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .station import DEFAULT_DATA_DIRECTORY, SoakStation


def _data_directory(value: str | None) -> Path:
    return Path(value or os.environ.get("CUREBOX_SOAK_DATA_DIRECTORY", DEFAULT_DATA_DIRECTORY))


def _print(value: Any, json_output: bool = True) -> None:
    if json_output:
        print(json.dumps(value, indent=2, sort_keys=True))
    else:
        print(value, end="" if str(value).endswith("\n") else "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="curebox-soak", description="Generic Linux CureBox soak station")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    doctor = subparsers.add_parser("doctor")
    doctor.add_argument("--config", type=Path)
    doctor.add_argument("--json", action="store_true")
    enroll = subparsers.add_parser("enroll")
    enroll.add_argument("--config", type=Path, required=True)
    start = subparsers.add_parser("start")
    start.add_argument("--config", type=Path, required=True)
    for command in ("status", "stop", "uninstall"):
        child = subparsers.add_parser(command)
        child.add_argument("--data-directory")
        if command == "status":
            child.add_argument("--json", action="store_true")
    report = subparsers.add_parser("report")
    report.add_argument("--data-directory")
    report.add_argument("--cursor", type=int, default=0)
    report.add_argument("--json", action="store_true")
    report.add_argument("--persist", action="store_true")
    quarantine = subparsers.add_parser("quarantine")
    quarantine.add_argument("--data-directory")
    quarantine.add_argument("--reason", required=True)
    checkpoint = subparsers.add_parser("checkpoint")
    checkpoint.add_argument("--data-directory")
    checkpoint.add_argument("--kind", choices=("factory-reset",), required=True)
    checkpoint.add_argument("--duration-seconds", type=int, default=600)
    install = subparsers.add_parser("install-systemd")
    install.add_argument("--config", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    station = SoakStation()
    try:
        if arguments.command == "doctor":
            result = station.doctor(arguments.config)
            _print(result, True)
            return 0 if result["ready"] else 2
        if arguments.command == "enroll":
            _print(station.enroll(arguments.config))
            return 0
        if arguments.command == "start":
            _print(station.start(arguments.config))
            return 0
        if arguments.command == "status":
            _print(station.status(_data_directory(arguments.data_directory)))
            return 0
        if arguments.command == "report":
            result = station.report(
                _data_directory(arguments.data_directory), arguments.cursor, persist=arguments.persist,
            )
            _print(result if arguments.json else station.report_markdown(result), arguments.json)
            return 0
        if arguments.command == "quarantine":
            _print(station.quarantine(_data_directory(arguments.data_directory), arguments.reason))
            return 0
        if arguments.command == "stop":
            _print(station.stop(_data_directory(arguments.data_directory)))
            return 0
        if arguments.command == "checkpoint":
            _print(station.checkpoint(
                _data_directory(arguments.data_directory), arguments.kind, arguments.duration_seconds,
            ))
            return 0
        if arguments.command == "install-systemd":
            _print(station.install_systemd(arguments.config))
            return 0
        if arguments.command == "uninstall":
            _print(station.uninstall(_data_directory(arguments.data_directory)))
            return 0
    except Exception as error:
        _print({"schemaVersion": 1, "status": "ERROR", "error": str(error)})
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
