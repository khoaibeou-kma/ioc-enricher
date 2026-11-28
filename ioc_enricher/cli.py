"""Command-line entry point and batch orchestration."""

import argparse
import math
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from .demo_data import DEMO_IOCS, lookup_demo
from .detector import IOC, non_public_reason, parse_ioc
from .output import ReportRow, check_output_path, public_rows, render_table, terminal_text, write_output
from .providers import ProviderResult, provider_session
from .providers.abuseipdb import AbuseIPDB
from .providers.virustotal import DEFAULT_INTERVAL, VirusTotal
from .security import (
    InputError, configured_key, contains_key, read_batch_bytes, validate_ioc_count, validate_line_length,
)
from .verdict import Verdict, classify


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise InputError("Invalid arguments. Run python -m ioc_enricher --help.")


@dataclass(frozen=True)
class InputRecord:
    ioc: IOC | None
    line: int | None
    note: str | None = None


def _interval(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value) or value < 0 or value > 86_400:
        raise argparse.ArgumentTypeError("Expected a delay from 0 to 86400 seconds.")
    return value


def _parser() -> ArgumentParser:
    parser = ArgumentParser(prog="python -m ioc_enricher", description="Look up IP, domain and file-hash reputation.",
                            allow_abbrev=False)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("ioc", nargs="?", help="One IP address, domain or file hash")
    inputs.add_argument("-f", "--file", type=Path, help="UTF-8 file with one IOC per line")
    outputs = parser.add_mutually_exclusive_group()
    outputs.add_argument("--csv", type=Path, metavar="PATH", help="Write a CSV report to PATH")
    outputs.add_argument("--json", type=Path, metavar="PATH", help="Write a JSON report to PATH")
    parser.add_argument("--force", action="store_true", help="Replace an existing report")
    parser.add_argument("--demo", action="store_true", help="Use offline fixtures, with sample IOCs by default")
    parser.add_argument("--vt-interval", type=_interval, default=DEFAULT_INTERVAL, metavar="SECONDS",
                        help=f"Seconds between VirusTotal requests (0–86400, default {DEFAULT_INTERVAL:g})")
    return parser


def _record(raw: str, line: int | None, secrets: tuple[str, ...]) -> InputRecord:
    try:
        ioc = parse_ioc(raw)
    except InputError as error:
        return InputRecord(None, line, str(error))
    if contains_key(ioc.value, secrets):
        return InputRecord(None, line, "IOC matches a configured secret.")
    return InputRecord(ioc, line)


def _read_batch(path: Path, secrets: tuple[str, ...]) -> list[InputRecord]:
    try:
        blob = read_batch_bytes(path)
    except OSError:
        raise InputError("Input file could not be read.") from None
    try:
        text = blob.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("Input file must be valid UTF-8.") from None
    records = []
    for number, raw in enumerate(text.split("\n"), 1):
        raw = raw.removesuffix("\r")
        try:
            validate_line_length(raw)
        except InputError as error:
            records.append(InputRecord(None, number, str(error)))
        else:
            trimmed = raw.strip(" \t")
            if not trimmed or trimmed.startswith("#"):
                continue
            records.append(_record(raw, number, secrets))
        validate_ioc_count(len(records))
    if not records:
        raise InputError("Input file contains no IOCs.")
    return records


def _enrich(
    records: list[InputRecord], vt: VirusTotal | None, abuse: AbuseIPDB | None, *, demo: bool
) -> list[ReportRow]:
    unavailable = ProviderResult("skipped", message="chưa cấu hình")
    skipped = ProviderResult("skipped")
    not_applicable = ProviderResult("not_applicable")
    cache: dict[IOC, tuple[ProviderResult, ProviderResult]] = {}
    rows = []
    for record in records:
        ioc = record.ioc
        if ioc is None:
            rows.append(ReportRow(None, None, record.line, Verdict.UNKNOWN, skipped, skipped, record.note))
            continue
        reason = non_public_reason(ioc)
        if reason:
            rows.append(ReportRow(None, ioc.kind, record.line, Verdict.UNKNOWN, skipped, skipped, f"Skipped {reason}."))
            continue
        if ioc not in cache:
            if demo:
                cache[ioc] = lookup_demo(ioc)
            else:
                vt_result = vt.lookup(ioc) if vt else unavailable
                abuse_result = (abuse.lookup(ioc) if abuse else unavailable) if ioc.is_ip else not_applicable
                cache[ioc] = vt_result, abuse_result
        vt_result, abuse_result = cache[ioc]
        rows.append(ReportRow(ioc.value, ioc.kind, record.line, classify(vt_result, abuse_result), vt_result, abuse_result))
    return rows


def main(argv: list[str] | None = None) -> int:
    stderr = Console(stderr=True, markup=False, highlight=False)
    try:
        args = _parser().parse_args(argv)
        output_path = args.csv or args.json
        if args.force and output_path is None:
            raise InputError("--force requires --csv or --json.")
        if args.ioc is None and args.file is None and not args.demo:
            raise InputError("Provide an IOC, a batch file or --demo.")
        if output_path is not None:
            check_output_path(output_path, force=args.force)

        vt_key = configured_key("VT_API_KEY")
        abuse_key = configured_key("ABUSEIPDB_API_KEY")
        secrets = tuple(key for key in (vt_key, abuse_key) if key)
        if args.file is not None:
            records = _read_batch(args.file, secrets)
        else:
            values = (args.ioc,) if args.ioc is not None else DEMO_IOCS
            records = [_record(raw, None, secrets) for raw in values]

        with ExitStack() as resources:
            vt = abuse = None
            if args.demo:
                stderr.print("Demo mode. Results are simulated.")
            else:
                if not vt_key:
                    stderr.print(terminal_text("VirusTotal: chưa cấu hình", stderr), style="yellow")
                if not abuse_key:
                    stderr.print(terminal_text("AbuseIPDB: chưa cấu hình", stderr), style="yellow")
                if vt_key or abuse_key:
                    session = resources.enter_context(provider_session())
                    vt = VirusTotal(session, vt_key, interval=args.vt_interval) if vt_key else None
                    abuse = AbuseIPDB(session, abuse_key) if abuse_key else None
            rows = public_rows(_enrich(records, vt, abuse, demo=args.demo), secrets, demo=args.demo)

        if output_path is None:
            render_table(rows, Console(markup=False, highlight=False))
        else:
            write_output(output_path, rows, format_name="csv" if args.csv is not None else "json", force=args.force)
            stderr.print(f"Wrote {len(rows)} row(s).")
        return int(any(record.ioc is None for record in records))
    except InputError as error:
        stderr.print(str(error), style="red")
        return 2
    except (OSError, RuntimeError, ValueError):
        stderr.print("Input or output could not be accessed.", style="red")
        return 2
    except KeyboardInterrupt:
        stderr.print("Interrupted.")
        return 130
