# Report Formats Guide

The toolkit produces four report formats from the same set of findings. Choose the format based on what you need to do with the results.

---

## Quick reference

| Format | Best for | Command |
|--------|----------|---------|
| Text | Terminal triage, quick review | `soc-detect --format text` |
| Markdown | Tickets, wikis, IR documentation | `soc-detect --format json` then export |
| HTML | Sharing with stakeholders, email | Evidence bundle |
| JSON | SIEM ingestion, pipeline, automation | `soc-detect --format json` |
| ZIP bundle | IR tickets, evidence archiving | Python bundle script |

---

## Text output

Color-coded terminal output. Designed for fast triage - everything you need to make a decision is visible without opening a file.

```bash
soc-detect --input /var/log/auth.log --format text
```

What you see for each finding:

```
[1] High-risk sudo command executed
    Severity:   CRITICAL | Confidence: HIGH
    Time:       2024-04-09 08:05:00 -> 2024-04-09 08:05:10
    Events:     2
    Users:      deploy

    User(s) deploy executed high-risk sudo command(s): /bin/bash; /usr/bin/cat /etc/shadow.

    -> Review these commands immediately. Shell spawns via sudo are a strong
       indicator of privilege escalation.
```

Filter by severity to reduce noise:

```bash
soc-detect --input /var/log/auth.log --format text --severity HIGH
```

---

## Markdown report

A structured incident report ready to paste into a ticket, Confluence page, or IR document. Contains an executive summary, attack timeline, per-finding detail with evidence, and a deduplicated action list.

Generate it via the Python bundle script or by redirecting text output and converting. The full Markdown report is always included in the ZIP bundle.

**Structure**

```
# SOC Investigation Report

## Executive Summary
Total findings, severity breakdown, source IPs, targeted accounts

## Attack Timeline
Chronological list of all events and findings

## Findings
One section per finding with full detail and collapsible evidence

## Recommended Actions
Deduplicated action list sorted by severity

## Evidence Summary
Total events, log sources, report metadata
```

---

## HTML report

The same content as the Markdown report rendered as a self-contained HTML file with inline CSS. No external dependencies - it works offline and can be emailed directly or attached to a ticket.

The HTML report is always included in the ZIP bundle.

**When to use it**

- Sharing with stakeholders who are not comfortable with Markdown
- Attaching to email communications
- Cases where you want a polished-looking document without setting up a doc editor

---

## JSON output

Full structured output suitable for SIEM ingestion, pipeline consumption, or programmatic analysis.

```bash
soc-detect --input /var/log/auth.log --format json --output findings.json
```

**Structure**

```json
{
  "generated_at": "2024-04-09T08:30:00",
  "summary": {
    "total_findings": 5,
    "critical": 1,
    "high": 3,
    "medium": 1,
    "low": 0,
    "source_ips": ["45.33.32.156", "185.220.101.42"],
    "users": ["deploy", "root", "backdoor"]
  },
  "findings": [...],
  "timeline": [...]
}
```

**Importing into Splunk**

```bash
# Index the findings JSON
splunk add oneshot findings.json -index security -sourcetype soc_toolkit
```

**Importing into Elastic**

```bash
# Post to Elasticsearch
curl -X POST "localhost:9200/soc-findings/_doc" \
  -H "Content-Type: application/json" \
  -d @findings.json
```

---

## Evidence bundle (ZIP)

The most complete output format. A single ZIP file containing everything needed to document, share, and archive an investigation.

```python
from pathlib import Path
from soc_toolkit.parsers.router     import get_parser
from soc_toolkit.config.loader      import Config
from soc_toolkit.detectors          import (BruteForceDetector, PasswordSprayDetector,
                                            EnumerationDetector, PrivEscDetector,
                                            DetectionPipeline)
from soc_toolkit.correlators.engine import CorrelationEngine
from soc_toolkit.correlators.rules  import ALL_RULES
from soc_toolkit.exporters.bundle   import create_bundle

sample   = Path('/var/log/auth.log')
config   = Config()
events   = list(get_parser(sample).parse(sample))

pipeline = DetectionPipeline(config)
for det in [BruteForceDetector(config), PasswordSprayDetector(config),
            EnumerationDetector(config), PrivEscDetector(config)]:
    pipeline.add_detector(det)

findings   = list(pipeline.run(iter(events)))
engine     = CorrelationEngine(ALL_RULES)
all_output = list(engine.correlate(iter(findings)))

create_bundle(iter(all_output), Path('report.zip'))
```

**Bundle contents**

```
report.zip
  report.md        Markdown incident report
  report.html      Self-contained HTML report
  findings.json    Full structured JSON output
  evidence.log     Raw log lines from all evidence events
  manifest.txt     Bundle metadata and summary
```

**manifest.txt example**

```
SOC Toolkit - Evidence Bundle
Generated:      2024-04-09 08:30:00 UTC

Summary:
  Total findings:  5
  Critical:        1
  Source IPs:      45.33.32.156, 185.220.101.42
  Accounts:        deploy, root, backdoor
  Evidence events: 27

Files:
  report.md        Markdown incident report
  report.html      Self-contained HTML report
  findings.json    Structured JSON findings
  evidence.log     Raw evidence log lines
  manifest.txt     This file
```

**evidence.log**

Contains the raw unmodified log lines from every evidence event across all findings. Useful for attaching the actual log evidence to a ticket or passing to a forensics team without giving them the entire log file.

---

## Naming bundles for IR tickets

Use a consistent naming convention when saving bundles:

```bash
# Format: YYYY-MM-DD_hostname_incident
report_2024-04-09_webserver_brute_force.zip
report_2024-04-09_webserver_priv_esc.zip
```

This makes it easy to find reports later when reviewing historical incidents.