# DNS Audit Toolkit

**DNS Audit** is a Python-based, DNS-focused security assessment toolkit. It collects DNS records, reviews selected DNS and email-security configurations, identifies heuristic indicators, builds structured findings, and generates reports.

> **Version represented by this documentation:** 2.2  
> **Project status:** Development project. Automated tests are included, but passing tests do not establish that every detection is correct or that the tool is production-ready.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Reports and scan history](#reports-and-scan-history)
- [Tests](#tests)
- [Project structure](#project-structure)
- [Safety and authorization](#safety-and-authorization)
- [Limitations](#limitations)
- [Documentation](#documentation)

## Features

The standard scan pipeline currently includes:

- **Core DNS record collection:** queries supported record types at the target domain's apex, including common address, mail, name-server, text, CAA, and DNSSEC-related types.
- **Specialized DNS records:** queries selected service, authentication, DNSSEC, and miscellaneous record types, plus a list of common SRV service names.
- **Email-security review:** checks SPF, DMARC, a configured list of common DKIM selectors, BIMI, MTA-STS, and TLS-RPT DNS records.
- **DNSSEC assessment:** inspects DNSKEY, DS, RRSIG, and selected denial-of-existence records, and performs local cryptographic checks. The parent-to-root chain of trust is not fully validated.
- **Dangling CNAME assessment:** follows a CNAME chain and checks whether the final target resolves.
- **DNS anomaly indicators:** looks for unusual TXT record size or entropy, long/high-entropy labels in selected records, and wildcard-DNS responses. These are indicators, not proof of tunneling.
- **Deceptive-domain indicators:** identifies selected Punycode, mixed-script, confusable-character, suspicious-TLD, and user-supplied lookalike-domain signals.
- **Infrastructure mapping:** summarizes discovered nameservers, mail servers, selected IP resolutions, and apex CNAME information.
- **Optional subdomain enumeration:** probes a configured/default wordlist and checks for wildcard DNS. Enable it explicitly.
- **Optional AXFR testing:** tests zone transfers against discovered nameservers. Enable it explicitly and only where authorized.
- **Risk findings:** converts selected scan results into structured findings with severity, confidence, evidence, detection method, reproduction guidance, remediation, and limitations.
- **Reports:** generates HTML, JSON, CSV, and PDF output.
- **Historical comparison:** stores the latest scan for a domain locally and compares selected changes with the previous stored scan.

The standard scan uses DNS queries. The separate `modules/redirect_checks.py` and `modules/web_security.py` modules are present in the repository, but the current `main.py` scan pipeline does **not** invoke the redirect assessment.

## How it works

At a high level:

1. The CLI accepts and normalizes a domain.
2. A shared resolver is created and the per-scan DNS query budget and DNS cache are reset.
3. The standard assessment modules run concurrently.
4. Optional subdomain and AXFR modules are added only when their CLI flags are supplied.
5. The risk engine builds findings, a score, and remediation items.
6. The scan is compared with the latest locally stored scan for that domain.
7. Reports are written to the selected output directory.

See [`docs/architecture.md`](docs/architecture.md) for the module responsibilities and data flow.

## Requirements

- Python **3.10 or newer** is recommended.
- Network access to DNS resolvers.
- The packages listed in `requirements.txt`.

The project uses `dnspython`, `requests`, `jinja2`, `idna`, `urllib3`, and `reportlab`.

## Installation

Clone the repository and enter the project directory:

```bash
git clone <YOUR_REPOSITORY_URL>
cd DNS-audit
```

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install runtime dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Install the test runner:

```bash
python -m pip install pytest
```

## Usage

### Interactive mode

```bash
python main.py
```

The program prompts for a target domain.

### Standard scan

```bash
python main.py --target example.com
```

The standard scan does not enable subdomain enumeration or AXFR by default.

### Choose DNS resolvers

```bash
python main.py --target example.com --resolver 1.1.1.1,8.8.8.8
```

If `--resolver` is omitted, the system-configured resolver is used.

### Enable subdomain enumeration

```bash
python main.py --target example.com --subdomains
```

Subdomain enumeration sends additional DNS queries. Use it only when it is within the approved scope.

### Enable AXFR testing

```bash
python main.py --target example.com --axfr
```

AXFR testing is an active check against authoritative nameservers. Only run it when you are authorized to test the target.

### Select report formats

The default formats are HTML, JSON, CSV, and PDF. You can select formats explicitly:

```bash
python main.py --target example.com --format html,json
```

Available formats:

- `html`
- `json`
- `csv`
- `pdf`

### Choose an output directory

```bash
python main.py --target example.com --output ./my-reports
```

### Compare against known related domains

```bash
python main.py --target example.com --compare example.net,example.org
```

The comparison list is used by the deceptive-domain heuristic module; it is not a general scan baseline.

### Quiet mode

```bash
python main.py --target example.com --quiet
```

### Combined example

```bash
python main.py \
  --target example.com \
  --resolver 1.1.1.1,8.8.8.8 \
  --subdomains \
  --axfr \
  --format html,json,csv,pdf \
  --output ./reports
```

On Windows PowerShell, enter the combined command on one line or use PowerShell's backtick for line continuation.

## Reports and scan history

The default report directory is `reports/` under the project directory. Each report filename includes the target and a UTC timestamp.

- **HTML:** human-readable report rendered from `templates/report.html`.
- **JSON:** structured scan results, module outputs, coverage information, findings, score, remediation, and history comparison.
- **CSV:** tabular report output.
- **PDF:** report generated with ReportLab.

The history module stores the latest scan per domain under `.dns-audit-history/` and compares selected fields such as subdomains, A records, NS records, MX records, DNSSEC status, and score changes. This local history is not a central database or a full passive-DNS history service.

Generated reports and local history can contain target infrastructure information. Treat them as sensitive assessment artifacts.

## Tests

The repository's pytest configuration points to the `test/` directory.

Run the test suite from the project root:

```bash
python -m pytest
```

Run with more detail:

```bash
python -m pytest -v
```

Run one test module:

```bash
python -m pytest test/test_cli.py -v
```

Tests use fixtures to reset the shared DNS query budget and cache between tests. A passing test suite validates only the cases covered by those tests; it does not replace controlled integration testing against authorized domains.

## Project structure

```text
DNS-audit/
├── main.py
├── config.py
├── requirements.txt
├── pytest.ini
├── README.md
├── docs/
│   └── architecture.md
├── modules/
│   ├── covert_channel.py
│   ├── deceptive_domains.py
│   ├── dnssec.py
│   ├── dns_records.py
│   ├── email_security.py
│   ├── history.py
│   ├── infrastructure.py
│   ├── redirect_checks.py
│   ├── report_csv.py
│   ├── report_pdf.py
│   ├── risk_scoring.py
│   ├── specialized_dns.py
│   ├── subdomain_enum.py
│   ├── web_security.py
│   └── zone_transfer.py
├── templates/
│   └── report.html
├── test/
│   ├── conftest.py
│   └── test_*.py
└── utils/
    ├── helpers.py
    ├── logger.py
    └── validators.py
```

Runtime-created directories such as `reports/` and `.dns-audit-history/` may appear after running scans. Do not commit virtual environments, Python caches, or generated assessment output unless you have a specific reason.

## Safety and authorization

Use DNS Audit only for domains you own or have explicit permission to assess.

- Confirm the target and scope before scanning.
- Keep optional active checks disabled unless approved.
- Subdomain enumeration and AXFR can generate additional traffic.
- Respect the configured query limits and resolver policies.
- Do not use findings as proof of compromise without independent verification.
- Review generated reports before sharing them; they may disclose DNS records, hostnames, mail infrastructure, and security configuration.
- The HTTP helper includes safety checks, but the redirect assessment is not part of the current standard scan pipeline.

## Limitations

DNS Audit is not an exhaustive DNS discovery platform and cannot guarantee that it finds every record, hostname, service, or security issue.

Important current limitations include:

1. **Record discovery scope:** many record types are queried at the apex. Specialized SRV discovery probes a finite list of common service names. Unknown owner names and arbitrary service labels cannot be discovered exhaustively from ordinary DNS queries.
2. **Subdomain discovery:** wordlist-based enumeration can miss names that are not in the wordlist. Results depend on DNS visibility, resolver behavior, wildcard handling, and query limits.
3. **AXFR:** a refused transfer is not proof that every possible zone-transfer path is secure. Results are limited to the nameservers and addresses actually tested.
4. **DNSSEC:** local DS/DNSKEY/RRSIG checks are partial. The complete parent-to-root chain of trust is not validated, so the tool must not claim full DNSSEC validation.
5. **Email security:** DKIM selectors are not generally enumerable from DNS. The tool checks a configured set of common selectors; no result is inconclusive rather than proof that DKIM is absent.
6. **Covert-channel detection:** DNS record shape and entropy are heuristic indicators. Confirming tunneling generally requires traffic telemetry and baselining.
7. **Deceptive-domain detection:** confusable-character, TLD, and edit-distance signals are heuristics and do not prove malicious intent.
8. **HTTP checks:** redirect and HTTP assessment modules are present but are not integrated into the current `main.py` scan flow.
9. **Live validation:** behavior can vary by authoritative server, recursive resolver, network path, and time. Validate important findings independently.

## Documentation

- [Architecture and scan flow](docs/architecture.md)

## Disclaimer

This project is provided for educational and authorized defensive security assessment. The maintainers are not responsible for misuse. Always obtain permission and follow applicable laws, policies, and rules of engagement.
