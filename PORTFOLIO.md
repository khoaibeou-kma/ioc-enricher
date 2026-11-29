# IOC Enricher

IOC Enricher is a Python command-line tool for security operations teams triaging indicators of compromise. It takes IP addresses, domains, or file hashes, looks up relevant reputation data, and presents the results in a single report so analysts can decide what to investigate next.

## How it works

The CLI normalizes common defanged indicators and queries VirusTotal for IP addresses, domains, and file hashes. For IP addresses, it can also retrieve AbuseIPDB reports. Analysts can submit one indicator or a batch and export the results as CSV or JSON. The tool skips duplicate lookups within a run and continues processing a batch when an individual lookup fails.

## Security and privacy

The CLI filters non-public IP addresses and recognized internal domains before querying external services. It reads API keys from environment variables, sanitizes error messages, and includes a pre-commit check for common secret patterns. CSV export also guards against spreadsheet formula injection.

Live lookups share submitted indicators and the public egress IP of the connection with the relevant provider. The offline demo uses sample data and requires neither credentials nor network access. For a business SOC, verify that the provider plan permits the intended workflow. [Free API limits and terms](README.md#free-api-limits)

## Verification

The automated suite passed 194 tests on each of four configurations covering Python 3.12 and 3.14 on Windows, and Python 3.11 and 3.12 on Linux. The packaged wheel was installed and the offline demo was run successfully in all four environments.

Follow the setup for your operating system and run the offline demo from the installed environment. [Installation and offline demo](README.md#install-and-try-the-offline-demo)

```sh
ioc-enricher --demo
```
