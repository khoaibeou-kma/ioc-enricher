# ioc-enricher

`ioc-enricher` is a Python CLI for SOC analysts who need a quick reputation check during alert triage. It looks up IPv4 and IPv6 addresses, DNS domains, and MD5, SHA-1 and SHA-256 file hashes using read-only VirusTotal v3 and AbuseIPDB v2 reports.

- Normalize defanged indicators such as `8[.]8[.]8[.]8` and `hxxps[:]//example[.]com/`.
- Enrich a single IOC or a UTF-8 batch. Duplicate indicators share one lookup per applicable provider, with a report row for each input occurrence.
- Review a Rich terminal table or export to CSV or JSON. Try simulated results with an offline demo.

## Install and try the offline demo

Install Python 3.11 or newer with pip and venv. Clone the repository using its GitHub **Code** URL or extract its source ZIP. Open a terminal in the directory containing `pyproject.toml`. The first installation normally downloads Python packages. After installation, the demo runs offline.

Choose a local directory where your account can write. Create a fresh virtual environment on each machine and after moving the checkout. Python environments contain paths to their original installation. [Python virtual environments](https://docs.python.org/3/library/venv.html#how-venvs-work)

**Windows (PowerShell)**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\ioc-enricher.exe --demo
```

Use `python -m venv .venv` if your installation provides the `python` command instead of `py`. The commands above also work when PowerShell script activation is restricted.

**macOS or Linux**

```sh
python3 -m venv .venv
./.venv/bin/python -m pip install .
./.venv/bin/ioc-enricher --demo
```

A successful demo displays three simulated verdicts. The installed `ioc-enricher` command and `python -m ioc_enricher` work from any directory when you use the virtual environment's executable. Examples below use `python` for that interpreter. You can activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in bash or zsh. When running outside the source directory, pass the full path to any input file.

### Install on a machine with no package-index access

On an internet-connected machine with the same operating system, CPU architecture and Python minor version as the target, run this from the source directory using the virtual environment's Python.

```sh
python -m pip wheel --wheel-dir dist/wheels .
```

Copy the `wheels` directory to the target. Create a fresh virtual environment there and run the following commands from the parent of `wheels`.

```sh
python -m pip install --no-index --find-links wheels ioc-enricher
python -m ioc_enricher --demo
```

Live lookups require outbound HTTPS to the providers. The wheel directory supplies the application and its runtime dependencies for offline installation.

## API credentials

1. Create a free VirusTotal Community account. Open the API Key page in the account menu and configure `VT_API_KEY` in your environment. [VirusTotal registration](https://www.virustotal.com/gui/join-us) · [VirusTotal API Key page](https://www.virustotal.com/gui/my-apikey)
2. Create a free AbuseIPDB account. Generate a v2 key in your account's API settings and configure `ABUSEIPDB_API_KEY` in your environment. [AbuseIPDB registration](https://www.abuseipdb.com/register) · [AbuseIPDB account API settings](https://www.abuseipdb.com/account/api)

For deployment, configure either or both variables in your secret manager and inject them into the process environment. For an interactive run, the commands below prompt for the VirusTotal credential without displaying it or putting it in the command history. Substitute `ABUSEIPDB_API_KEY` to configure AbuseIPDB. Examples use the activated environment.

**Windows (PowerShell)**

```powershell
& {
    $credential = Read-Host 'VirusTotal credential' -AsSecureString
    $previousValue = $env:VT_API_KEY
    try {
        $env:VT_API_KEY = [System.Net.NetworkCredential]::new('', $credential).Password
        python -m ioc_enricher 8.8.8.8
    } finally {
        $env:VT_API_KEY = $previousValue
        $credential.Dispose()
    }
}
```

**Bash**

```bash
(
    read -r -s -p 'VirusTotal credential ' VT_API_KEY || exit 1
    printf '\n'
    export VT_API_KEY
    python -m ioc_enricher 8.8.8.8
)
```

To use dotenv, copy the repository's `.env.example` to a private directory as `.env` and replace the placeholders in your editor. Choose a directory outside OneDrive or other shared locations and limit access to your account. Switch to that private directory and run the following opt-in command with the installed environment's Python. Existing environment variables take precedence.

```bash
python -c "from dotenv import load_dotenv; from ioc_enricher.cli import main; load_dotenv(dotenv_path='.env', override=False, interpolate=False); raise SystemExit(main())" 8.8.8.8
```

Each missing credential produces a `chưa cấu hình` warning and skips that provider. Demo mode needs no credentials.

## Usage

```bash
python -m ioc_enricher --demo
python -m ioc_enricher --demo -f examples/sample_iocs.txt
python -m ioc_enricher 8.8.8.8
python -m ioc_enricher 'hxxps[:]//example[.]com/'
python -m ioc_enricher -f examples/sample_iocs.txt --vt-interval 20
python -m ioc_enricher --demo --csv preview.csv
python -m ioc_enricher --demo --json preview.json
```

Place one IOC per line in a batch file. Blank lines and lines beginning with `#` after optional whitespace are skipped. Host-only HTTP or HTTPS indicators can use an optional trailing slash. Use ASCII domains or IDNA A-labels for internationalized names. Host strings with credentials, ports, paths, queries, fragments or scoped IPv6 addresses are rejected.

VirusTotal returns malicious, suspicious and harmless engine counts and community reputation. IP responses can also include country and AS owner. AbuseIPDB checks IPs over the previous 90 days and can return confidence score, report count, country code, ISP, usage type and the last report timestamp.

The default output is a terminal table. `--csv PATH` and `--json PATH` each write one report to an existing directory. CSV flattens provider fields by name, while JSON groups each provider's `status`, `message` and `data` separately. Exports identify `demo` or `live` mode. Exit status `0` means the batch was processed, `1` means it included an invalid IOC and still produced a report, and `2` indicates an argument, input file or output file error. Provider failures and skipped lookups are recorded per IOC.

### Simulated output

The following is an abbreviated view of `--demo`. Provider values are fabricated. `M`, `S`, `H` and `Rep` are the VirusTotal malicious, suspicious and harmless engine counts and community reputation.

| IOC | Type | Verdict | VirusTotal | AbuseIPDB |
| --- | --- | --- | --- | --- |
| `8.8.8.8` | IPv4 | CLEAN | M 0 · S 0 · H 71 · Rep 12 | Score 0 · Reports 0 |
| `example.com` | domain | SUSPICIOUS | M 0 · S 1 · H 65 · Rep 0 | Not applicable |
| EICAR test-file digest | MD5 | MALICIOUS | M 52 · S 1 · H 0 · Rep −6 | Not applicable |

An eligible IOC without a bundled fixture receives `UNKNOWN` in demo mode. Demo mode makes no network requests.

## Verdicts

Rules are evaluated from top to bottom using successful provider results. Thresholds are defined at the top of `ioc_enricher/verdict.py`.

| Verdict | Rule |
| --- | --- |
| `MALICIOUS` | At least 5 VirusTotal malicious detections or an AbuseIPDB confidence score of at least 90. |
| `SUSPICIOUS` | At least 1 VirusTotal malicious or suspicious detection, VirusTotal reputation below zero, or an AbuseIPDB confidence score of at least 25. |
| `CLEAN` | VirusTotal explicitly reports zero malicious and suspicious detections and at least 1 harmless detection, or AbuseIPDB explicitly reports a zero confidence score and zero reports. |
| `UNKNOWN` | No rule above matches. This includes missing evidence, unavailable sources and skipped IOCs. |

One applicable provider can determine the verdict. Review provider status and evidence before acting on the result.

## Free API limits

- VirusTotal Public API allows 4 requests per minute and 500 per day. Its terms prohibit use in commercial products or services and in business workflows without new file contributions. For a business SOC deployment, confirm your plan covers read-only lookups. The CLI spaces attempts by 15 seconds by default and stops after 500 attempts per run, including retries. `--vt-interval SECONDS` controls spacing. Keep it at 15 seconds or longer for the free tier. Daily usage across processes or runs is tracked by VirusTotal. [VirusTotal Public API terms and limits](https://docs.virustotal.com/reference/public-vs-premium-api)
- AbuseIPDB's free Standard tier allows 1,000 checks per day. [AbuseIPDB API limits](https://docs.abuseipdb.com/#api-daily-rate-limits)

Both clients retry HTTP 429 up to three times. They honor `Retry-After` in seconds or as an HTTP date and otherwise use a 1, 2 and 4 second backoff. A requested delay over 24 hours defers that provider for the rest of the run. Timeouts, connection failures and HTTP errors are reported without aborting the batch.

## Security considerations

- **External exposure.** A live request reveals your public egress IP (the address of your machine or network gateway) and the submitted indicator to the receiving provider. VirusTotal receives eligible IPs, domains and hashes. AbuseIPDB receives eligible IPs. Providers may retain or share query information according to their policies. Use live mode only for indicators approved for external disclosure. A syntactically valid domain can still identify an internal service or customer.
- **Local filtering.** The CLI checks the IOC text before contacting a provider. It skips non-public and special-use IPs, names under local-use suffixes such as `.local` and `.internal`, and recognized hostnames that encode a non-public IP. For `nip.io` and `sslip.io`, only a hostname encoding a single unambiguous public address is eligible. Other aliases under those zones are skipped. The table and exports omit those indicator values and give the type, batch line number when available, and reason. Domain checks run locally without resolving the submitted domain.
- **Network boundaries.** Live requests use HTTPS on `www.virustotal.com` and `api.abuseipdb.com`, with certificate verification, redirects disabled, and connect and read timeouts of 5 and 15 seconds. The CLI uses direct connections and sends no telemetry.
- **Credentials and local files.** Keys come from environment variables and travel in request headers only. The CLI omits raw HTTP exceptions, response error bodies and configured credential values from reports. It rejects dotenv files as input or output. OneDrive and similar services can sync credentials, IOC lists or reports independently of Git. Keep those files in an access-controlled, unsynced location.
- **Input and reports.** A positional IOC can appear in shell history or process listings. Use a private batch file to keep an indicator out of the command line. UTF-8 batches are limited to 1,000,000 bytes, 1,000 IOC rows and 512 characters per line. Input files and existing output files must be regular files without symbolic or hard links. CSV cells that could be interpreted as formulas are prefixed with an apostrophe. Replacing a report requires `--force` and uses an atomic file replacement. If writing a new report fails, the CLI removes its incomplete file. Git ignores common report paths and extensions, with exceptions for fixtures under `examples/` and `demo/`.
- **Commit checks.** The staged-content scanner flags potential API credentials without printing matches. Its allowlist covers the template placeholders and the exact public EICAR digest on its own line in the example file. A separate pre-commit hook detects private keys. See [SECURITY.md](SECURITY.md) for disclosure and credential rotation.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `No module named ioc_enricher` or command not found | Run the executable from the virtual environment used for installation. Reinstall with that interpreter's `-m pip install .` from the source directory after updating the checkout. |
| Python cannot create the virtual environment | Verify the Python version and install the venv component for that interpreter. Some Linux distributions package it separately. |
| A provider shows `chưa cấu hình` or `auth_error` | The warning means “not configured”. Set the variable for the affected provider in the process that starts the CLI. For HTTP 401 or 403, check the key and the account's API access in the provider dashboard. |
| `request_error` or `rate_limited` | Confirm the machine permits direct HTTPS to the API hosts. For HTTP 429, allow time for quota reset and account for usage from other processes. |
| `UNKNOWN` or `not_found` | Inspect each provider's status and the row's note. HTTP 404 means the provider has no record for the submitted IOC. |
| The output path is rejected | Use a regular file in an existing writable directory. Choose a new filename, or pass `--force` to replace a previous report. Close the report in Excel before replacing it on Windows. Use a local path in place of a UNC share or an alternate data stream. |
| The table shows escaped characters | Use a UTF-8 terminal or a CSV or JSON export. Both export formats use UTF-8. |

## Tests and commit hooks

From the source directory, use the same environment to install the pinned development dependencies and run the mock-only suite. CI can use this same sequence without provider credentials.

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python -m ioc_enricher --demo
```

After initializing Git, install `pre-commit` with `pipx` as a separate developer tool. Stage files, run the scanner on the staged snapshot, and enable the hooks.

```bash
pipx install pre-commit
python scripts/check_secrets.py
pre-commit install
pre-commit run --all-files
```

`check_secrets.py` exits with status `1` on a finding and `2` if it cannot scan the index. It reports the numbered index entry and matching line numbers. The index ordering is available through `git ls-files --stage`. Update and stage any corrected file before rerunning the scanner.

## Roadmap

- Add optional Shodan and AlienVault OTX enrichment.
- Add URL IOC support with URL-specific validation and privacy controls.

## Disclaimer

Use this project for authorized defensive investigation and follow both providers' terms. Treat automated verdicts as triage signals and independently verify evidence before taking action.

Licensed under the [MIT License](LICENSE).
