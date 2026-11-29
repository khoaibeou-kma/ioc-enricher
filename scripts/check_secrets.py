"""Scan Git index blobs without displaying matched values or reading dotenv files."""

import codecs
import os
import re
import subprocess
import sys
from pathlib import PurePosixPath

# Long runs also cover credentials longer than a SHA-256 digest.
HEX_SECRET = re.compile(r"[0-9a-f]{32,}", re.I | re.ASCII)
GITHUB_TOKEN = re.compile(r"(?:github_pat_|gh[pousr]_)[a-zA-Z0-9_.-]{16,}")
PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY(?: BLOCK)?-----")
KEY_ASSIGNMENT = re.compile(
    r'''\b(?:(?:[a-z0-9_]+[_-])?(?:api[_-]?key|x-apikey)["']?\s*[:=]'''
    r'''|key["']?\s*:)\s*'''
    r'''(?:"([^"\r\n]{6,})"|'([^'\r\n]{6,})'|([a-z0-9_/+\-=]{8,})(?=$|[\s,;#}"'\]]))''',
    re.I | re.ASCII,
)
ENV_REFERENCE = re.compile(r"\$(?:[A-Z_]\w*|\{[A-Z_]\w*\}|env:[A-Z_]\w*)|%[A-Z_]\w*%", re.I | re.ASCII)
UNQUOTED_VALUE = re.compile(
    r'''(?:\b(?:[a-z0-9_-]+[_-])?api[_-]?key\s*=|(?:^|["'])\s*(?:key|x-apikey)\s*:)'''
    r'''\s*([a-z0-9_./~+%=\-]{8,})(?=$|[\s,;#&}"'\]])''',
    re.I | re.ASCII,
)
PLACEHOLDER_LINES = {
    f"{name}={placeholder}"
    for name, placeholder in (
        ("VT_API_KEY", "your_virustotal_api_key_here"),
        ("ABUSEIPDB_API_KEY", "your_abuseipdb_api_key_here"),
    )
}
# Public EICAR MD5. Allow only this exact value on its own line in the sample.
EICAR_MD5 = "44d88612fea8a8f3" "6de82e1278abb02f"


def git(*args: str) -> bytes:
    return subprocess.run(
        ["git", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True
    ).stdout


def suspects(line: str) -> bool:
    if HEX_SECRET.search(line) or GITHUB_TOKEN.search(line) or PRIVATE_KEY_HEADER.search(line):
        return True
    for match in UNQUOTED_VALUE.finditer(line):
        if not ENV_REFERENCE.fullmatch(match[1]):
            return True
    for match in KEY_ASSIGNMENT.finditer(line):
        value = next(group for group in match.groups() if group is not None)
        if not ENV_REFERENCE.fullmatch(value):
            return True
    return False


def scan_text(path: str, blob: bytes) -> list[int]:
    encoding = "utf-8-sig"
    if blob.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif blob.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif b"\x00" in blob:
        # ASCII credential markers can be interleaved with NULs in wide text
        # without a byte-order mark, including strings inside binary files.
        blob = blob.replace(b"\x00", b"")
    findings = []
    for number, line in enumerate(blob.decode(encoding, errors="replace").splitlines(), 1):
        if path == ".env.example":
            if not line.strip() or line in PLACEHOLDER_LINES:
                continue
            if not line.lstrip().startswith("#"):
                findings.append(number)
                continue
        if path == "examples/sample_iocs.txt" and line == EICAR_MD5:
            continue
        if suspects(line):
            findings.append(number)
    return findings


def main() -> int:
    try:
        entries = git("ls-files", "--stage", "--full-name", "-z", "--", ":/")
        findings = 0
        for number, entry in enumerate(entries.rstrip(b"\0").split(b"\0"), 1):
            if not entry:
                continue
            metadata, raw_path = entry.split(b"\t", 1)
            mode, oid, stage = metadata.decode("ascii").split()
            if stage != "0":
                print("Secret scan stopped because the Git index has unresolved entries.", file=sys.stderr)
                return 2
            path = os.fsdecode(raw_path)
            name = PurePosixPath(path).name.casefold().rstrip(" .")
            if name == ".env" or (name.startswith(".env.") and path != ".env.example"):
                print(f"Tracked entry {number} is a dotenv file.", file=sys.stderr)
                findings += 1
                continue
            if path == ".env.example" and mode not in {"100644", "100755"}:
                print(f"Tracked entry {number} must be a regular dotenv template.", file=sys.stderr)
                findings += 1
                continue
            if mode == "160000":  # Gitlink. No file content is stored in this index.
                continue
            lines = scan_text(path, git("cat-file", "blob", oid))
            if suspects(path) or lines:
                location = f"Tracked entry {number}"
                if lines:
                    location += f", line(s) {', '.join(map(str, lines))}"
                print(f"{location}: possible credential or private key.", file=sys.stderr)
                findings += 1
    except (OSError, ValueError, subprocess.CalledProcessError):
        print("Secret scan could not read the Git index. Run it from an initialized repository.", file=sys.stderr)
        return 2
    if findings:
        return 1
    print("Secret scan passed for the staged Git snapshot.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
