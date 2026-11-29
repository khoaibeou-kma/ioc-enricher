import csv
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import pytest
import requests

from ioc_enricher.cli import main
from ioc_enricher.demo_data import EICAR_MD5
from ioc_enricher.providers.abuseipdb import CHECK_URL
from ioc_enricher.providers.virustotal import BASE_URL
from ioc_enricher.security import KEY_PLACEHOLDERS, MAX_INPUT_BYTES, MAX_IOCS, MAX_LINE_LENGTH, mask_key, safe_csv_cell
from scripts import check_secrets

IP_URL = f"{BASE_URL}/ip_addresses/8.8.8.8"
DOMAIN_URL = f"{BASE_URL}/domains/example.com"


@pytest.fixture(autouse=True)
def no_live_http(requests_mock, monkeypatch):
    for name in KEY_PLACEHOLDERS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def synthetic_key(monkeypatch):
    key = "mock-only-" + uuid4().hex
    monkeypatch.setenv("VT_API_KEY", key)
    return key


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", " \t=", "\n@", "\ufeff+"])
def test_csv_injection_prefixes(prefix):
    assert safe_csv_cell(f"{prefix}1") == f"'{prefix}1"
    assert safe_csv_cell("Example") == "Example"


def test_masking_and_error_output(synthetic_key, requests_mock, capsys):
    requests_mock.get(IP_URL, exc=requests.exceptions.ConnectionError(f"Echo {synthetic_key} at {IP_URL}"))
    assert main(["8.8.8.8"]) == 0
    output = capsys.readouterr()
    assert mask_key(synthetic_key) == "[REDACTED]"
    assert synthetic_key not in output.out + output.err
    assert IP_URL not in output.out + output.err
    assert "Network" in output.out


def test_argparse_never_echoes_bad_arguments(synthetic_key, capsys):
    assert main(["--" + synthetic_key]) == 2
    assert synthetic_key not in capsys.readouterr().err


def test_configured_hash_is_never_sent(tmp_path, requests_mock, monkeypatch, capsys):
    secret = uuid4().hex + uuid4().hex
    monkeypatch.setenv("VT_API_KEY", secret)
    report = tmp_path / "report.json"
    assert main([secret.upper(), "--json", str(report)]) == 1
    document = report.read_text(encoding="utf-8")
    assert secret.casefold() not in (document + capsys.readouterr().err).casefold()
    assert json.loads(document)[0]["ioc"] is None
    assert requests_mock.call_count == 0


@pytest.mark.parametrize("format_name", ["csv", "json", "table"])
def test_echoed_provider_credentials_are_removed(format_name, synthetic_key, tmp_path, requests_mock, capsys):
    requests_mock.get(IP_URL, json={"data": {"attributes": {"as_owner": f"={synthetic_key.upper()}"}}})
    report = tmp_path / f"report.{format_name}"
    args = ["8.8.8.8"] if format_name == "table" else ["8.8.8.8", f"--{format_name}", str(report)]
    assert main(args) == 0
    capture = capsys.readouterr()
    document = report.read_text(encoding="utf-8") if report.exists() else ""
    assert synthetic_key.casefold() not in (document + capture.out + capture.err).casefold()
    if format_name == "csv":
        assert next(csv.DictReader(document.splitlines()))["virustotal_as_owner"] == "'=[REDACTED]"
    elif format_name == "json":
        assert json.loads(document)[0]["virustotal"]["data"]["as_owner"] == "=[REDACTED]"
    else:
        assert "[REDACTED]" in capture.out


def test_demo_does_not_create_session_or_load_dotenv(tmp_path, monkeypatch, requests_mock, capsys):
    def forbidden():
        pytest.fail("Demo attempted to create an HTTP session")

    monkeypatch.setattr("ioc_enricher.cli.provider_session", forbidden)
    monkeypatch.chdir(tmp_path)
    report = tmp_path / "demo.json"
    assert main(["--demo", "--json", str(report)]) == 0
    rows = json.loads(report.read_text(encoding="utf-8"))
    assert {row["verdict"] for row in rows} == {"CLEAN", "SUSPICIOUS", "MALICIOUS"}
    assert {row["mode"] for row in rows} == {"demo"}
    assert requests_mock.call_count == 0
    assert "simulated" in capsys.readouterr().err


def test_table_keeps_the_whole_hash_in_a_standard_terminal(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "80")
    assert main(["--demo"]) == 0
    table = capsys.readouterr().out
    first_cells = [line.split("│")[1].strip() for line in table.splitlines() if line.startswith("│")]
    assert EICAR_MD5 in "".join(first_cells)


def test_ascii_terminal_can_display_missing_provider_messages(monkeypatch, requests_mock):
    raw_stdout, raw_stderr = io.BytesIO(), io.BytesIO()
    with io.TextIOWrapper(raw_stdout, encoding="ascii") as stdout, io.TextIOWrapper(
        raw_stderr, encoding="ascii"
    ) as stderr:
        monkeypatch.setattr(sys, "stdout", stdout)
        monkeypatch.setattr(sys, "stderr", stderr)
        assert main(["example.com"]) == 0
        stdout.flush()
        stderr.flush()
        assert b"UNKNOWN" in raw_stdout.getvalue()
        assert b"AbuseIPDB" in raw_stderr.getvalue()
    assert requests_mock.call_count == 0


def test_batch_continues_after_errors_and_caches_lookups(tmp_path, synthetic_key, requests_mock, capsys):
    batch = tmp_path / "iocs.txt"
    report = tmp_path / "report.json"
    batch.write_text("# header\r\n\r\n8[.]8[.]8[.]8\r\nBAD\r\n8.8.8.8\r\n10.0.0.1\r\nexample.com\n",
                     encoding="utf-8-sig", newline="")
    requests_mock.get(IP_URL, status_code=401)
    requests_mock.get(DOMAIN_URL, json={"data": {"attributes": {"last_analysis_stats": {"suspicious": 1}}}})
    assert main(["-f", str(batch), "--json", str(report), "--vt-interval", "0"]) == 1
    rows = json.loads(report.read_text(encoding="utf-8"))
    assert [row["line"] for row in rows] == [3, 4, 5, 6, 7]
    assert [row["virustotal"]["status"] for row in rows] == ["auth_error", "skipped", "auth_error", "skipped", "ok"]
    assert rows[0]["abuseipdb"]["message"] == "chưa cấu hình"
    assert rows[1]["ioc"] is None
    assert "private" in rows[3]["note"]
    assert rows[-1]["verdict"] == "SUSPICIOUS"
    assert requests_mock.call_count == 2
    assert "AbuseIPDB: chưa cấu hình" in capsys.readouterr().err


def test_abuse_only_runs_when_virustotal_is_missing(tmp_path, monkeypatch, requests_mock, capsys):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "mock-only-" + uuid4().hex)
    monkeypatch.setenv("VT_API_KEY", KEY_PLACEHOLDERS["VT_API_KEY"])
    requests_mock.get(CHECK_URL, json={"data": {"abuseConfidenceScore": 100}})
    report = tmp_path / "report.json"
    assert main(["8.8.8.8", "--json", str(report)]) == 0
    row = json.loads(report.read_text(encoding="utf-8"))[0]
    assert row["verdict"] == "MALICIOUS"
    assert row["virustotal"]["status"] == "skipped"
    assert requests_mock.call_count == 1
    assert "VirusTotal: chưa cấu hình" in capsys.readouterr().err


@pytest.mark.parametrize("limit", ["bytes", "count", "line"])
def test_batch_input_limits(limit, tmp_path, synthetic_key, requests_mock, capsys):
    batch = tmp_path / "large.txt"
    inputs = {"bytes": " " * (MAX_INPUT_BYTES + 1), "count": "8.8.8.8\n" * (MAX_IOCS + 1),
              "line": "#" * (MAX_LINE_LENGTH + 1)}
    batch.write_text(inputs[limit], encoding="utf-8")
    assert main(["-f", str(batch)]) == (1 if limit == "line" else 2)
    output = capsys.readouterr()
    assert "exceeds" in output.out + output.err
    assert requests_mock.call_count == 0


def test_output_protection(tmp_path, requests_mock):
    path = tmp_path / "report.csv"
    path.write_text("existing", encoding="utf-8")
    args = ["--demo", "--csv", str(path)]
    assert main(args) == 2
    assert path.read_text(encoding="utf-8") == "existing"
    assert main([*args, "--force"]) == 0
    assert len(list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))) == 3
    assert requests_mock.call_count == 0


@pytest.mark.parametrize("format_name", ["table", "csv", "json"])
def test_private_iocs_stay_out_of_requests_and_reports(format_name, tmp_path, synthetic_key, requests_mock, capsys):
    batch = tmp_path / "iocs.txt"
    protected = ["10.4.5.6", "fd00::6", "printer.local", "6.5.4.10.in-addr.arpa"]
    batch.write_text("\n".join(protected), encoding="utf-8")
    args = ["-f", str(batch)]
    export = tmp_path / f"report.{format_name}"
    if format_name != "table":
        args.extend(["--" + format_name, str(export)])
    assert main(args) == 0
    capture = capsys.readouterr()
    text = capture.out + capture.err
    if export.exists():
        text += export.read_text(encoding="utf-8")
    assert "Skipped" in text and all(ioc not in text for ioc in protected)
    assert requests_mock.call_count == 0


def test_hard_link_input_and_output_are_refused(tmp_path, requests_mock):
    template = tmp_path / ".env.example"
    template.write_text("example.com", encoding="utf-8")
    alias = tmp_path / "alias.txt"
    try:
        os.link(template, alias)
    except OSError:
        pytest.skip("Filesystem does not support hard links")
    assert main(["--demo", "-f", str(alias)]) == 2
    assert main(["--demo", "--json", str(alias), "--force"]) == 2
    assert template.read_text(encoding="utf-8") == "example.com"
    assert requests_mock.call_count == 0


def test_failed_force_replacement_preserves_previous_report(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_bytes(b"previous report")

    def fail_replace(_source, _target):
        raise PermissionError()

    monkeypatch.setattr("ioc_enricher.output.os.replace", fail_replace)
    assert main(["--demo", "--json", str(report), "--force"]) == 2
    assert report.read_bytes() == b"previous report"
    assert not list(tmp_path.glob(".ioc-report-*.tmp"))


@pytest.mark.parametrize("concurrent_replacement", [False, True])
def test_failed_new_export_removes_only_its_partial_file(tmp_path, monkeypatch, concurrent_replacement):
    report = tmp_path / "report.json"
    original_fdopen = os.fdopen

    class FailedWriter:
        def __init__(self, descriptor, *args, **kwargs):
            self.stream = original_fdopen(descriptor, *args, **kwargs)

        def __enter__(self):
            return self

        def fileno(self):
            return self.stream.fileno()

        def write(self, _text):
            self.stream.write("partial")
            self.stream.flush()
            self.stream.close()
            if concurrent_replacement:
                replacement = tmp_path / "replacement.json"
                replacement.write_text("other process", encoding="utf-8")
                os.replace(replacement, report)
            raise OSError("Simulated output failure")

        def __exit__(self, *_args):
            self.stream.close()

    monkeypatch.setattr("ioc_enricher.output.os.fdopen", FailedWriter)
    assert main(["--demo", "--json", str(report)]) == 2
    if concurrent_replacement:
        assert report.read_text(encoding="utf-8") == "other process"
    else:
        assert not report.exists()


def test_runtime_never_opens_dotenv_paths(tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("A dotenv path reached Path.open")

    monkeypatch.setattr(Path, "open", forbidden)
    assert main(["--demo", "-f", str(tmp_path / ".env")]) == 2
    assert main(["--demo", "--csv", str(tmp_path / ".env.local"), "--force"]) == 2


def test_secret_scanner_fails_closed_and_never_echoes_match(monkeypatch, capsys):
    secret = uuid4().hex
    token = "mock-only-" + uuid4().hex[:12]
    entries = b"100644 oid 0\ttracked.txt\0"
    blob = f"{secret}\nx-apikey: {token}\n".encode()
    monkeypatch.setattr(check_secrets, "git", lambda *args: entries if args[0] == "ls-files" else blob)
    assert check_secrets.main() == 1
    error = capsys.readouterr().err
    assert "line(s) 1, 2" in error and secret not in error and token not in error

    def unavailable(*_args):
        raise subprocess.CalledProcessError(128, ["git"], stderr=secret.encode())

    monkeypatch.setattr(check_secrets, "git", unavailable)
    assert check_secrets.main() == 2
    assert secret not in capsys.readouterr().err


def test_scanner_allowlist_is_exact_and_dotenv_content_is_never_read(monkeypatch, capsys):
    placeholders = "\n".join(sorted(check_secrets.PLACEHOLDER_LINES)).encode()
    digest = check_secrets.EICAR_MD5.encode()
    assert check_secrets.scan_text(".env.example", placeholders) == []
    assert check_secrets.scan_text("elsewhere.txt", placeholders) == [1, 2]
    assert check_secrets.scan_text("examples/sample_iocs.txt", digest) == []
    assert check_secrets.scan_text("examples/other.txt", digest) == [1]

    def fake_git(*args):
        assert args[0] == "ls-files"
        return b"100644 oid 0\t.env\0"

    monkeypatch.setattr(check_secrets, "git", fake_git)
    assert check_secrets.main() == 1
    assert "dotenv file" in capsys.readouterr().err
