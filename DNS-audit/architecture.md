# DNS Audit Toolkit — Architecture

**Document scope:** Describes the architecture visible in the uploaded DNS Audit v2.2 source tree. It documents the current implementation, not a future design.

## 1. Architectural overview

DNS Audit is a modular Python command-line application. `main.py` orchestrates the scan, `utils/` provides shared DNS and validation services, `modules/` contains assessment and reporting logic, and `templates/` contains the HTML report template.

```mermaid
flowchart TD
    CLI["CLI / main.py"]
    VALIDATE["Target normalization and validation"]
    CORE["Shared DNS services<br/>utils/helpers.py"]
    TASKS["Concurrent assessment tasks"]
    RECORDS["DNS records"]
    EMAIL["Email security"]
    DNSSEC["DNSSEC assessment"]
    SPECIAL["Specialized DNS"]
    CNAME["Dangling CNAME"]
    COVERT["Covert-channel indicators"]
    DECEPTIVE["Deceptive-domain indicators"]
    INFRA["Infrastructure mapping"]
    SUB["Optional subdomain enumeration"]
    AXFR["Optional AXFR test"]
    RISK["Risk scoring and findings"]
    HISTORY["Historical comparison"]
    REPORTS["HTML / JSON / CSV / PDF"]
    OUT["Output directory"]

    CLI --> VALIDATE --> CORE --> TASKS
    TASKS --> RECORDS
    TASKS --> EMAIL
    TASKS --> DNSSEC
    TASKS --> SPECIAL
    TASKS --> CNAME
    TASKS --> COVERT
    TASKS --> DECEPTIVE
    TASKS --> INFRA
    TASKS --> SUB
    TASKS --> AXFR
    RECORDS --> RISK
    EMAIL --> RISK
    DNSSEC --> RISK
    CNAME --> RISK
    COVERT --> RISK
    DECEPTIVE --> RISK
    SPECIAL --> RISK
    INFRA --> RISK
    SUB --> RISK
    AXFR --> RISK
    RISK --> HISTORY --> REPORTS --> OUT
```

The optional modules are included in the scan task set only when their corresponding command-line flags are enabled. The diagram shows the overall data flow; it does not imply every module contributes findings to the risk engine.

## 2. Entry point and orchestration

### `main.py`

Responsibilities:

- Defines the CLI arguments and interactive mode.
- Normalizes and validates the target using `utils.validators.normalize_target`.
- Creates a resolver using `utils.helpers.make_resolver`.
- Resets the global DNS query budget and DNS cache for each scan.
- Builds the standard task set.
- Adds subdomain enumeration only when `--subdomains` is supplied.
- Adds AXFR testing only when `--axfr` is supplied.
- Executes assessment tasks with `ThreadPoolExecutor`.
- Captures per-module exceptions in the result object rather than aborting the entire task collection.
- Passes scan results to the risk engine.
- Loads and saves local scan history.
- Generates selected report formats.

The standard task set contains:

| Result key | Module / function | Purpose |
|---|---|---|
| `dns_core` | `dns_records.enumerate_core` | Apex DNS record queries and parsed record metadata |
| `email` | `email_security.assess` | SPF, DMARC, selected DKIM selectors, BIMI, MTA-STS, TLS-RPT |
| `dnssec` | `dnssec.assess` | DNSKEY, DS, RRSIG and partial cryptographic checks |
| `specialized` | `specialized_dns.assess` | Specialized record types and common SRV probes |
| `dangling_cname` | `dns_records.detect_dangling_cname` | CNAME chain and final-target resolution checks |
| `covert` | `covert_channel.assess` | Passive record-based anomaly indicators |
| `deceptive` | `deceptive_domains.assess` | Punycode, script, confusable and comparison heuristics |
| `infrastructure` | `infrastructure.assess` | Selected NS, MX, IP and CNAME relationships |
| `subdomains` | `subdomain_enum.enumerate_subdomains` | Optional wordlist-based subdomain probes |
| `zone_transfer` | `zone_transfer.test_axfr` | Optional AXFR testing |

The `infrastructure` task receives the domain and shared resolver. The current orchestration does not pass the already collected `dns_core` result into that module, so it may repeat some NS/MX/CNAME queries.

## 3. Shared DNS services

### `utils/helpers.py`

This module is the shared DNS query layer.

Key responsibilities:

- Creates configured `dnspython` resolvers.
- Applies configured DNS timeout, lifetime, retry, and EDNS settings.
- Performs DNS queries through `query_ex`.
- Returns a structured `DnsResult`.
- Tracks a global, thread-safe per-scan DNS query budget.
- Caches selected successful/negative DNS outcomes for a configured TTL.
- Records query status and elapsed time.
- Provides helper functions for TXT string extraction, entropy, timestamps, and string distance.

`DnsResult.status` distinguishes:

- `ok` — records were returned.
- `empty` — NOERROR with no matching RRset (NODATA).
- `nxdomain` — queried name does not exist.
- `timeout` — query timed out after retry handling.
- `servfail` — resolver returned a nameserver failure.
- `refused` — documented status value, although the current resolver exception handling may represent some resolver failures through other statuses.
- `error` — another DNS or runtime error.
- `budget` — the per-scan query budget was exceeded.

The query budget is shared across concurrent tasks. Cache hits return without issuing a new resolver query. Actual query accounting occurs when `_do_query` charges the budget for a resolver attempt, so retries are also counted.

### Resolver and concurrency

`main.py` creates one resolver and shares it across module tasks. The number of concurrent top-level tasks is controlled by `MAX_PARALLEL_WORKERS` in `config.py`.

Subdomain enumeration has its own worker setting. DNS budget enforcement remains centralized in the shared helper layer.

## 4. Assessment modules

### `modules/dns_records.py`

- Queries the configured record-type list at the target apex.
- Stores raw record text and status metadata.
- Parses selected record types into structured fields.
- Attempts PTR lookups for the first discovered A and AAAA records.
- Provides NS consistency and dangling-CNAME helper logic.

The record-type list is defined in `config.py`. This is not exhaustive discovery of all possible owner names or all records in a zone.

### `modules/specialized_dns.py`

- Queries selected service, DNSSEC, authentication, and miscellaneous record types at the apex.
- Probes a finite list of common SRV service prefixes.
- Reports which queried types returned records and which did not.

A missing answer for a queried type does not establish that the record type is unsupported by the authoritative DNS service.

### `modules/email_security.py`

Performs DNS-based checks for:

- SPF at the domain apex, including recursive include/redirect analysis and lookup accounting.
- DMARC at `_dmarc.<domain>`.
- DKIM at a configured list of common selectors under `._domainkey`.
- BIMI at the configured default selector.
- MTA-STS at `_mta_sts.<domain>`.
- TLS reporting at `_smtp._tls.<domain>`.

DKIM selector discovery is not exhaustive. The module's result notes that selectors are not generally discoverable through DNS unless known.

### `modules/dnssec.py`

Queries DNSKEY, DS, DNSKEY RRSIG information, and an apex A RRset signature. It checks selected key-tag/digest relationships and performs local cryptographic validation where the required records are available.

**Important:** the module explicitly describes its chain validation as partial. It does not validate the complete parent-to-root chain of trust. `chain_of_trust_valid` therefore remains unknown where local checks pass but the complete chain has not been established.

### `modules/covert_channel.py`

Looks for DNS-record indicators such as:

- Large TXT values.
- High-entropy or encoded-looking TXT values.
- Long or high-entropy labels in selected NS, MX, and CNAME data.
- Wildcard-DNS responses to random probes.
- Unusually deep nameserver hostnames.

These are heuristic indicators. The module itself notes that confirming DNS tunneling requires DNS traffic logs and volume baselining.

### `modules/deceptive_domains.py`

Checks selected domain-name characteristics:

- Punycode labels.
- Mixed writing systems.
- Selected confusable characters.
- Selected TLD indicators.
- Edit-distance comparisons against user-supplied known domains.

These checks identify lookalike indicators, not malicious intent or confirmed impersonation.

### `modules/infrastructure.py`

Builds a limited relationship summary from nameserver, mail-server, and apex CNAME data. It resolves A records for discovered nameservers and mail hosts. Its current implementation does not constitute a complete DNS graph or full infrastructure inventory.

### `modules/subdomain_enum.py` (optional)

Performs wordlist-based DNS probing and wildcard checks. It is enabled only with `--subdomains`.

Discovery depends on the wordlist, DNS responses, wildcard behavior, resolver visibility, and configured query limits. It cannot guarantee discovery of all subdomains.

### `modules/zone_transfer.py` (optional)

Performs AXFR checks against nameservers discovered from the domain's NS records. It resolves an A record for each nameserver and attempts a transfer with configured timeout and transfer limits.

Top-level outcomes include `no_ns`, `vulnerable`, `secure`, and `inconclusive`. A successful transfer is strong evidence that the tested server allowed the transfer. A refusal is evidence about that specific attempt; it does not prove that every possible server or path is secure.

## 5. Findings and risk scoring

### `modules/risk_scoring.py`

Consumes selected module outputs and builds a normalized list of findings.

The finding structure includes:

- Schema version and stable finding ID.
- Title and description.
- Severity and confidence.
- Affected domain.
- Evidence and detection method.
- Timestamp.
- Reproduction guidance.
- Remediation.
- Limitations.
- Applicability and status metadata.

The module defines finding statuses including `confirmed`, `potential`, `informational`, and `inconclusive`.

The scoring logic applies configured severity weights and confidence weights. Treat the resulting score as a prioritization aid, not a formal certification or proof that a domain is secure. Findings still require analyst review and context.

## 6. Historical comparison

### `modules/history.py`

Stores the latest scan result for each domain under `.dns-audit-history/`.

The comparison checks selected changes, including:

- Added or removed discovered subdomains.
- A record changes.
- NS record changes.
- MX record changes.
- DNSSEC status changes.
- Security score changes.

The current implementation overwrites the previous stored scan for the domain. It is a local latest-scan comparison feature, not a long-term event database.

## 7. Reporting

| Module | Responsibility |
|---|---|
| `render_html_report` in `main.py` | Renders `templates/report.html` with Jinja2 |
| `render_json_report` in `main.py` | Writes JSON-safe scan results |
| `modules/report_csv.py` | Generates CSV reports |
| `modules/report_pdf.py` | Generates PDF report output |

Report formats are selected with `--format`. The default list is configured by `DEFAULT_REPORT_FORMATS` in `config.py`.

Reports may contain sensitive domain and infrastructure information and should be stored and shared accordingly.

## 8. Validation and safe HTTP support

### `utils/validators.py`

- Normalizes target domain input.
- Rejects direct IP targets.
- Validates domain syntax.
- Supports an optional domain allowlist through `set_allowlist`.
- Provides IP safety checks and URL-fetch validation helpers.

### `modules/web_security.py` and `modules/redirect_checks.py`

`web_security.safe_get` provides a constrained HTTP GET helper with URL/IP checks, timeouts, TLS verification, disabled automatic redirects by default, and a response-body size limit.

`redirect_checks.py` uses this helper for redirect-chain and related HTTP observations.

**Integration status:** `main.py` does not import or schedule `redirect_checks.assess` in the current scan pipeline. These modules are present but are not part of the normal CLI scan at this version.

## 9. Configuration

`config.py` centralizes:

- DNS timeout, lifetime, retry, EDNS, cache, and query-budget settings.
- Parallel worker limits.
- Record-type lists and record query cap.
- SPF lookup and recursion limits.
- CNAME depth.
- Subdomain wordlist and worker/query settings.
- AXFR timeout and transfer limits.
- HTTP helper limits.
- Report paths, report formats, and scoring weights.

Change configuration deliberately and add or update tests when changing safety-related limits.

## 10. Test architecture

The repository uses pytest with `pytest.ini` configured to discover tests in `test/`.

`test/conftest.py` provides an autouse fixture that resets the global DNS query budget and DNS cache between tests, plus a `dns_result` factory fixture.

Test modules cover areas including CLI behavior, DNS records, DNSSEC, email security, AXFR, helpers, history, redirect safety, reports, risk scoring, scan integration, subdomain behavior, and validators.

Run tests from the project root:

```bash
python -m pytest
```

A passing test suite means the covered test cases passed. It does not establish complete protocol conformance, comprehensive discovery, or production readiness.

## 11. Known architectural boundaries

- Standard scan is DNS-focused; redirect/HTTP assessment is not wired into the CLI pipeline.
- DNS record enumeration is bounded by configured types and known owner names.
- SRV discovery checks a finite list of common service names.
- Subdomain discovery is wordlist-based and cannot be exhaustive.
- DNSSEC validation is partial and does not prove the full chain of trust.
- DKIM checks only configured selectors.
- Covert-channel and deceptive-domain checks are heuristic.
- AXFR testing only covers the nameservers and addresses actually reached.
- Historical comparison retains the latest scan per domain rather than a full history series.

These boundaries should be stated in reports and documentation. Do not present absence of a finding as proof that the domain is secure.
