"""Render and export sanitized enrichment reports."""

import csv
import io
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .providers import ProviderResult
from .security import InputError, redact_text, require_non_dotenv_path, require_regular_file, safe_csv_cell
from .verdict import Verdict

VT_FIELDS = ("malicious", "suspicious", "harmless", "reputation", "country", "as_owner")
ABUSE_FIELDS = ("abuseConfidenceScore", "totalReports", "countryCode", "isp", "usageType", "lastReportedAt")
PROVIDER_FIELDS = {"virustotal": VT_FIELDS, "abuseipdb": ABUSE_FIELDS}
ROW_FIELDS = ("ioc", "type", "line", "verdict", "note", "mode")
VERDICT_STYLES = {
    Verdict.MALICIOUS: "bold red", Verdict.SUSPICIOUS: "bold yellow",
    Verdict.CLEAN: "bold green", Verdict.UNKNOWN: "dim",
}


@dataclass(frozen=True)
class ReportRow:
    ioc: str | None
    kind: str | None
    line: int | None
    verdict: Verdict
    virustotal: ProviderResult
    abuseipdb: ProviderResult
    note: str | None = None


def public_rows(rows: list[ReportRow], secrets: tuple[str, ...], *, demo: bool) -> list[dict]:
    def safe(value):
        if isinstance(value, str):
            return redact_text(value, secrets)
        if type(value) is int:
            cleaned = redact_text(str(value), secrets)
            return value if cleaned == str(value) else cleaned
        return value

    def provider(result: ProviderResult, fields: tuple[str, ...]) -> dict:
        return {
            "status": safe(result.status), "message": safe(result.message),
            "data": {key: safe(result.data[key]) for key in fields if key in result.data},
        }

    return [{
        "ioc": safe(row.ioc),
        "type": safe(row.kind),
        "line": safe(row.line), "verdict": safe(row.verdict), "note": safe(row.note),
        "mode": safe("demo" if demo else "live"),
        "virustotal": provider(row.virustotal, VT_FIELDS),
        "abuseipdb": provider(row.abuseipdb, ABUSE_FIELDS),
    } for row in rows]


def _status_text(result: dict) -> str:
    return result["message"] or result["status"].replace("_", " ")


def _summary(result: dict, labels: dict, groups: tuple[tuple[str, ...], ...]) -> str:
    if result["status"] != "ok":
        return _status_text(result)
    data = result["data"]
    lines = ["  ".join(f"{labels[key]} {data[key]}".lstrip() for key in group if key in data) for group in groups]
    return "\n".join(line for line in lines if line) or "No verdict data"


def terminal_text(text: str, console: Console) -> str:
    return text.encode(console.encoding, errors="backslashreplace").decode(console.encoding)


def render_table(rows: list[dict], console: Console) -> None:
    table = Table(show_lines=True)
    table.add_column("IOC", ratio=3, overflow="fold")
    table.add_column("Type", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("VirusTotal", ratio=2)
    table.add_column("AbuseIPDB", ratio=2)
    vt_labels = dict(malicious="M", suspicious="S", harmless="H", reputation="Rep", country="", as_owner="")
    abuse_labels = dict(abuseConfidenceScore="Score", totalReports="Reports", countryCode="", isp="",
                        usageType="", lastReportedAt="Last")
    for row in rows:
        line = f"Line {row['line']}" if row["line"] is not None else "Input"
        ioc = row["ioc"] or line
        if row["note"]:
            ioc = f"{ioc}\n{row['note']}"
        vt = _summary(row["virustotal"], vt_labels, (VT_FIELDS[:3], VT_FIELDS[3:5], VT_FIELDS[5:]))
        abuse = _summary(row["abuseipdb"], abuse_labels, (ABUSE_FIELDS[:2], ABUSE_FIELDS[2:4],
                                                        ABUSE_FIELDS[4:5], ABUSE_FIELDS[5:]))
        cells = (ioc, row["type"] or "-", row["verdict"], vt, abuse)
        text = [Text(terminal_text(cell, console)) for cell in cells]
        text[2].style = VERDICT_STYLES.get(row["verdict"], "")
        table.add_row(*text)
    console.print(table)


def check_output_path(path: Path, *, force: bool) -> None:
    require_non_dotenv_path(path)
    try:
        existing = path.lstat()
    except FileNotFoundError:
        pass
    else:
        require_regular_file(existing)
        if not force:
            raise InputError("Output file exists. Use --force to replace it.")
    if not path.parent.is_dir():
        raise InputError("Output directory does not exist.")


def _csv_document(rows: list[dict]) -> str:
    fields = list(ROW_FIELDS)
    for name, provider_fields in PROVIDER_FIELDS.items():
        fields.extend(f"{name}_{key}" for key in ("status", "message", *provider_fields))
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields)
    writer.writeheader()
    for row in rows:
        flat = {key: row[key] for key in ROW_FIELDS}
        for name in PROVIDER_FIELDS:
            result = row[name]
            flat.update({f"{name}_{key}": value for key, value in result["data"].items()})
            flat[f"{name}_status"] = result["status"]
            flat[f"{name}_message"] = result["message"]
        writer.writerow({key: safe_csv_cell(str(value)) if value is not None else "" for key, value in flat.items()})
    return stream.getvalue()


def write_output(path: Path, rows: list[dict], *, format_name: str, force: bool) -> None:
    document = _csv_document(rows) if format_name == "csv" else json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
    check_output_path(path, force=force)
    if force:
        # Replacing a directory entry also avoids writing through a link swapped in after validation.
        staged = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ioc-report-", suffix=".tmp", delete=False)
        temporary = Path(staged.name)
        try:
            with staged:
                staged.write(document.encode("utf-8"))
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    created = None
    try:
        with os.fdopen(os.open(path, flags, 0o600), "w", encoding="utf-8", newline="") as stream:
            created = os.fstat(stream.fileno())
            stream.write(document)
    except FileExistsError:
        raise InputError("Output file exists. Use --force to replace it.") from None
    except (OSError, ValueError, KeyboardInterrupt):
        # Preserve a report another process may have installed after this file was opened.
        try:
            if created is not None and os.path.samestat(created, path.lstat()):
                path.unlink()
        except FileNotFoundError:
            pass
        raise
