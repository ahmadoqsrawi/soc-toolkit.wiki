# SOC Toolkit

A modular, SOC-grade log analysis and threat detection toolkit built in Python 3.10+.

Parses Linux auth logs, JSON, and CSV formats. Detects brute force attacks, password spray, account enumeration, and privilege escalation. Correlates findings into attack chains and generates analyst-ready reports.

**Current status: Phases 1-3 complete - 70 tests passing on Linux, macOS, and Windows**

---

## Pages

| Page | Description |
|------|-------------|
| [SOC Analyst Guide](SOC-Analyst-Guide) | How to use the toolkit in daily SOC work |
| [Detection Rules Reference](Detection-Rules-Reference) | Every detector explained with examples |
| [Correlation Rules Reference](Correlation-Rules-Reference) | Attack chain rules and what they mean |
| [Configuration Guide](Configuration-Guide) | Full YAML reference and tuning guide |
| [Report Formats Guide](Report-Formats-Guide) | When to use each format and how to share results |
| [Contributing and Roadmap](Contributing-and-Roadmap) | How to add detectors, rules, and what is coming next |

---

## Architecture

```
Log File
    |
    v
parsers/          Parse syslog, JSON, CSV into normalized Event objects
    |
    v
detectors/        Analyze events, produce Finding objects with evidence
    |
    v
correlators/      Link findings into attack chains using time windows
    |
    v
exporters/        Generate Markdown, HTML, JSON reports and evidence ZIP
```

---

## Quick numbers

| Metric | Value |
|--------|-------|
| Phases complete | 3 of 6 |
| Tests passing | 70 |
| Detectors | 5 |
| Correlation rules | 5 |
| Report formats | 4 |
| Supported log formats | syslog, JSON, JSON-lines, CSV, TSV |
| Compressed file support | .gz, .bz2, .xz |

---

## Phase status

| Phase | Status |
|-------|--------|
| Phase 1 - Core architecture | Complete |
| Phase 2 - Detection engine | Complete |
| Phase 3 - Correlation and reporting | Complete |
| Phase 4 - Source expansion | Planned |
| Phase 5 - Analyst experience | Planned |
| Phase 6 - Ecosystem integration | Planned |

---

## Author

Ahmad Ismail - Security Architect, Akamai SOC Team