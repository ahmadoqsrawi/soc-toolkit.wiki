# Contributing and Roadmap

This page covers how to add new detectors, correlation rules, and parsers, plus the full roadmap for Phases 4 through 6.

---

## Project structure

```
soc_toolkit/
  models/        Event and Finding dataclasses - the shared contract
  parsers/       One file per log format
  detectors/     One file per detection rule
  correlators/   Correlation engine and rule definitions
  exporters/     One file per output format
  cli/           Entry points for soc-parse and soc-detect
  config/        Config loader and default YAML
  tests/         Mirror of the source structure
```

The architecture follows a strict pipeline: parsers produce Events, detectors consume Events and produce Findings, correlators consume Findings and produce correlated Findings, exporters consume Findings and produce output. Nothing skips a layer.

---

## Adding a new detector

**Step 1 - Create the file**

```bash
touch detectors/my_detector.py
touch tests/detectors/test_my_detector.py
```

**Step 2 - Implement BaseDetector**

```python
from __future__ import annotations
from typing import Iterator
from .base import BaseDetector
from soc_toolkit.models.event   import Event, EventType
from soc_toolkit.models.finding import Finding, Confidence
from soc_toolkit.config.loader  import Config
from soc_toolkit.models.event   import Severity


class MyDetector(BaseDetector):

    def __init__(self, config: Config = None):
        self.cfg = config or Config()

    @property
    def rule_id(self) -> str:
        return "my_rule"  # snake_case, unique across all detectors

    def analyze(self, events: Iterator[Event]) -> Iterator[Finding]:
        # Collect relevant events
        relevant = [e for e in events if e.event_type == EventType.AUTH_FAILURE]

        if len(relevant) < 3:
            return  # below threshold, nothing to report

        yield Finding(
            rule_id        = self.rule_id,
            title          = "My detection fired",
            severity       = Severity.HIGH,
            confidence     = Confidence.HIGH,
            description    = "Describe what happened and why it matters.",
            recommendation = "Tell the analyst what to do next.",
            events         = relevant,
        )
```

**Step 3 - Export from the package**

Add to `detectors/__init__.py`:

```python
from .my_detector import MyDetector
```

**Step 4 - Register in the CLI**

Add to `cli/detector.py` in the `all_detectors` list:

```python
all_detectors = [
    BruteForceDetector(config),
    PasswordSprayDetector(config),
    EnumerationDetector(config),
    PrivEscDetector(config),
    MyDetector(config),       # add here
]
```

**Step 5 - Write tests**

Every detector must have at least one true-positive test and one true-negative test:

```python
def test_my_detector_fires():
    events   = [...]  # events that should trigger the detector
    findings = list(MyDetector(Config()).analyze(iter(events)))
    assert len(findings) == 1
    assert findings[0].rule_id == 'my_rule'

def test_my_detector_does_not_fire_below_threshold():
    events   = [...]  # events that should NOT trigger
    findings = list(MyDetector(Config()).analyze(iter(events)))
    assert findings == []
```

**Step 6 - Run tests**

```bash
python -m pytest tests/detectors/test_my_detector.py -v
python -m pytest tests/ -v  # full suite must still pass
```

---

## Adding a new correlation rule

**Step 1 - Open correlators/rules.py**

Add your rule following the existing pattern:

```python
from .base import CorrelationRule
from soc_toolkit.models.event   import Severity
from soc_toolkit.models.finding import Confidence

MY_RULE = CorrelationRule(
    rule_id     = "my_correlation_rule",
    name        = "My correlation rule name",
    description = (
        "Describe what attack chain this rule detects "
        "and why it is significant."
    ),
    window_sec  = 600,   # time window in seconds
    conditions  = [
        lambda f: f.rule_id == "first_finding_rule_id",
        lambda f: f.rule_id == "second_finding_rule_id",
    ],
    severity    = Severity.CRITICAL,
    confidence  = Confidence.HIGH,
    recommendation = (
        "Tell the analyst what to do when this rule fires."
    ),
)
```

**Step 2 - Add to ALL_RULES**

Order matters - most specific rules should come first:

```python
ALL_RULES: list[CorrelationRule] = [
    FULL_ATTACK_CHAIN,
    MY_RULE,              # add here in the right position
    BRUTE_THEN_SUCCESS,
    SUCCESS_THEN_PRIV_ESC,
    ENUM_THEN_BRUTE,
    PERSISTENT_RECON,
]
```

**Step 3 - Write a test**

Add to `tests/correlators/test_rules.py`:

```python
def test_my_rule_fires():
    findings = [
        _f('first_finding_rule_id', minutes=0),
        _f('second_finding_rule_id', minutes=5),
    ]
    results = _run([MY_RULE], findings)
    assert any(r.rule_id == 'my_correlation_rule' for r in results)

def test_my_rule_does_not_fire_without_second_condition():
    findings = [_f('first_finding_rule_id')]
    results  = _run([MY_RULE], findings)
    assert not any(r.rule_id == 'my_correlation_rule' for r in results)
```

---

## Adding a new parser

**Step 1 - Create the file**

```python
# parsers/my_format.py
from .base import BaseParser
from pathlib import Path
from typing  import Iterator
from soc_toolkit.models.event import Event, EventType, Severity

class MyFormatParser(BaseParser):

    def can_parse(self, path: Path) -> bool:
        return path.suffix.lower() == '.myext'

    def parse(self, path: Path) -> Iterator[Event]:
        with self.open(path) as f:   # self.open() handles .gz/.bz2/.xz automatically
            for line in f:
                # parse each line into an Event
                yield Event(
                    event_type = EventType.GENERIC,
                    severity   = Severity.UNKNOWN,
                    timestamp  = None,
                    source     = str(path),
                    host       = '',
                    process    = '',
                    pid        = None,
                    user       = None,
                    ip         = None,
                    message    = line.strip(),
                    raw        = line.strip(),
                )
```

**Step 2 - Register in the router**

Add to `parsers/router.py`:

```python
from .my_format import MyFormatParser

_REGISTRY = [
    JsonParser(),
    CsvParser(),
    MyFormatParser(),   # add before SyslogParser
    SyslogParser(),
]
```

**Step 3 - Add a sample file and tests**

Add a sample log file to `samples/` and write tests in `tests/parsers/test_my_format.py`.

---

## Roadmap

### Phase 4 - Source expansion (Weeks 9-11)

| Task | Description |
|------|-------------|
| AuthSuccessDetector | Detect successful logins as findings so correlation rules fire on real logs |
| Windows Event Log parser | Parse EVTX files, Event IDs 4624/4625/4688 |
| CEF / LEEF parser | Common Event Format and Log Event Extended Format |
| GeoIP enrichment | Add country and ASN to events using MaxMind GeoLite2 |
| Directory input | Process all log files in a folder in one pass |
| Compressed log wiring | CLI support for .gz/.bz2 input already works at parser level |

### Phase 5 - Analyst experience (Weeks 12-14)

| Task | Description |
|------|-------------|
| Live tail mode | Watch a log file in real time and alert as new events arrive |
| Minimal web UI | Upload a log file, view findings, search, see the timeline in a browser |
| Saved investigations | Persist a session with analyst notes attached to findings |
| Searchable results | Filter findings by severity, confidence, IP, user, time range |

### Phase 6 - Ecosystem integration (Weeks 15+)

| Task | Description |
|------|-------------|
| REST API | FastAPI wrapper around the detection pipeline |
| Docker packaging | Dockerfile and docker-compose for easy deployment |
| SIEM integration | Splunk and Elastic output formats |
| MITRE ATT&CK mapping | Tag each finding with the relevant tactic and technique |
| Threat intel feeds | Enrich source IPs with AbuseIPDB and AlienVault OTX reputation data |
| SOAR hooks | Webhook triggers for automated playbook execution |

---

## Design principles

These principles guide every decision in the codebase. New contributions should follow them.

**Streaming first** - parsers yield one Event at a time. Detectors consume iterators. Nothing loads a full log file into memory. This makes the toolkit usable on files of any size.

**Contracts before implementations** - every layer has an abstract base class that defines the contract. New parsers implement BaseParser. New detectors implement BaseDetector. This makes the plugin architecture possible.

**Evidence always** - every Finding must include the list of Events that produced it. An analyst should never have to go back to the raw log to understand why a finding fired.

**Confidence and severity are required** - a Finding without both is not actionable. Every detector must set both fields explicitly.

**Tests for every detector** - at minimum one true-positive test and one true-negative test per detector. The test corpus in `samples/` should cover the new scenario.