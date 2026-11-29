from uuid import uuid4

import pytest

from scripts import check_secrets


@pytest.mark.parametrize("template", [
    "curl -H 'x-apikey: {}'",
    'curl --header "x-apikey: {}"',
    "curl -H 'Key: {}'",
    'curl --header "Key: {}"',
    '{"Key": "%s"}',
    "VT_API_KEY={}",
])
def test_nonhex_credentials_in_common_header_and_assignment_forms(template):
    credential = "mock-" + uuid4().hex[:12]
    line = template % credential if "%s" in template else template.format(credential)
    assert check_secrets.suspects(line)


@pytest.mark.parametrize("length", [32, 40, 64, 80])
def test_full_hex_credentials_are_detected(length):
    synthetic = (uuid4().hex * 3)[:length]
    assert check_secrets.suspects("Key: " + synthetic)


@pytest.mark.parametrize("encoding", [
    "utf-8-sig", "utf-16", "utf-32", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be",
])
def test_scans_encoded_files(encoding):
    line = "Key: " + ".".join(["sample", uuid4().hex[:12]])
    assert check_secrets.scan_text("example.txt", line.encode(encoding)) == [1]


@pytest.mark.parametrize("value", ["$VT_API_KEY", "$env:ABUSEIPDB_API_KEY", "%VT_API_KEY%"])
def test_environment_references_are_not_literal_credentials(value):
    assert not check_secrets.suspects('{"Key": "%s"}' % value)
    assert not check_secrets.suspects("curl -H 'x-apikey: %s'" % value)
    assert not check_secrets.suspects("VT_API_KEY=" + value)


@pytest.mark.parametrize("prefix", ["ghp_", "gho_", "ghu_", "ghr_", "ghs_", "github_pat_"])
def test_detects_github_tokens_outside_assignments(prefix):
    synthetic = prefix + ("Z" + uuid4().hex[:7]) * 4
    assert check_secrets.suspects("copied token " + synthetic)


@pytest.mark.parametrize("kind", ["", "ENCRYPTED ", "OPENSSH ", "EC ", "RSA ", "PGP "])
def test_detects_armored_private_keys(kind):
    suffix = " BLOCK" if kind == "PGP " else ""
    header = "-----BEGIN " + kind + "PRIVATE KEY" + suffix + "-----"
    assert check_secrets.suspects(header)


def test_unquoted_credentials_with_token_punctuation():
    synthetic = "mock." + uuid4().hex[:10] + "~" + uuid4().hex[:10]
    assert check_secrets.suspects("export ABUSEIPDB_API_KEY=" + synthetic)
    assert check_secrets.suspects(f"example.invalid/?api_key={synthetic}&v=1")


def test_only_expected_values_can_be_assigned_in_dotenv_example():
    altered = "VT_API_KEY=" + "short"
    assert check_secrets.scan_text(".env.example", altered.encode()) == [1]


def test_symbolic_dotenv_template_is_rejected_without_opening_its_blob(monkeypatch, capsys):
    def index_only(*args):
        assert args[0] == "ls-files"
        return b"120000 oid 0\t.env.example\0"

    monkeypatch.setattr(check_secrets, "git", index_only)
    assert check_secrets.main() == 1
    assert "regular dotenv template" in capsys.readouterr().err
