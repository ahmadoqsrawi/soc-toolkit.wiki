# SOC Analyst Guide

This page covers how to use the toolkit in a real SOC workflow - from morning triage to generating evidence bundles for incident tickets.

---

## Setup

Install once and activate before each session:

```bash
# Linux / macOS
cd soc-toolkit
source venv/bin/activate

# Windows
cd soc-toolkit
venv\Scripts\activate
```

After activation, two commands are available:

```
soc-parse     parse and filter log files
soc-detect    run all detectors and produce findings
```

---

## Morning triage routine

This is the recommended daily workflow for triaging overnight auth logs on a Linux server.

**Step 1 - Run the detector**

```bash
soc-detect --input /var/log/auth.log --severity HIGH
```

This runs all five detectors and shows only HIGH and CRITICAL findings. On a clean night you see nothing. On a bad night you see a table of findings sorted by severity.

**Step 2 - If findings appear, get the full picture**

```bash
soc-detect --input /var/log/auth.log --format json --output findings.json
```

Open `findings.json` to see every finding with its evidence events, source IPs, targeted accounts, and recommendations.

**Step 3 - Generate a report for the ticket**

```bash
python3 - << 'PYEOF'
from pathlib import Path
from soc_toolkit.parsers.router     import get_parser
from soc_toolkit.config.loader      import Config
from soc_toolkit.detectors          import (BruteForceDetector, PasswordSprayDetector,
                                            EnumerationDetector, PrivEscDetector,
                                            DetectionPipeline)
from soc_toolkit.correlators.engine import CorrelationEngine
from soc_toolkit.correlators.rules  import ALL_RULES
from soc_toolkit.exporters.bundle   import create_bundle

log    = Path('/var/log/auth.log')
config = Config()
events = list(get_parser(log).parse(log))

pipeline = DetectionPipeline(config)
for det in [BruteForceDetector(config), PasswordSprayDetector(config),
            EnumerationDetector(config), PrivEscDetector(config)]:
    pipeline.add_detector(det)

findings   = list(pipeline.run(iter(events)))
engine     = CorrelationEngine(ALL_RULES)
all_output = list(engine.correlate(iter(findings)))

create_bundle(iter(all_output), Path('report.zip'))
print(f"Done - {len(all_output)} findings")
PYEOF
```

Attach `report.zip` to your IR ticket. It contains the Markdown report, HTML report, JSON findings, raw evidence log, and a manifest.

---

## Investigating a suspicious IP

When your SIEM or firewall flags an IP, use the parser to extract all events from that IP quickly:

```bash
soc-parse --input /var/log/auth.log --keyword "45.33.32.156" --format text
```

Then run the detector filtered to that IP's activity:

```bash
soc-detect --input /var/log/auth.log --format json | python3 -c "
import json, sys
findings = json.load(sys.stdin)
for f in findings:
    if '45.33.32.156' in f.get('source_ips', []):
        print(f['severity'], f['title'])
        print(f['description'])
        print()
"
```

---

## Interpreting severity levels

| Severity | What it means | What to do |
|----------|--------------|------------|
| CRITICAL | Active attack with high confidence - brute force succeeded, privilege escalated, or full chain detected | Treat as active incident. Isolate host, block IP, preserve evidence immediately |
| HIGH | Strong indicator of malicious activity - brute force, new user created, sudo abuse | Investigate within the hour. Block IP, audit the affected accounts |
| MEDIUM | Suspicious activity that may be benign - password spray attempt, normal sudo commands | Review during triage. Correlate with other findings from the same source |
| LOW | Informational - session events, expected activity | Log and move on unless correlated with higher findings |

---

## Interpreting confidence levels

| Confidence | Meaning |
|------------|---------|
| HIGH | Multiple strong signals. Low false positive rate. Act on this. |
| MEDIUM | Pattern matches but could have a benign explanation. Investigate before acting. |
| LOW | Weak signal. Use as supporting context, not primary evidence. |

---

## Common scenarios

### Brute force from a single IP

You see a HIGH brute_force finding from an external IP targeting root.

1. Check whether any of the targeted accounts had a successful login after the failures - look for an auth_success event from the same IP
2. If yes - treat as compromise. The correlation engine will have fired a `brute_then_success` CRITICAL finding
3. Block the IP at the firewall
4. Audit the compromised account for any commands run after login

### Password spray across many accounts

A MEDIUM password_spray finding shows one IP hitting 12 different usernames.

1. Review the list of targeted usernames in the finding metadata
2. Check whether any are real service accounts or admin accounts
3. If yes - tighten the spray threshold in your config and check for subsequent logins
4. Password spray is often a precursor to a targeted attack - watch for follow-up brute force from the same IP

### Privilege escalation after login

A CRITICAL priv_esc finding shows a user running `/bin/bash` via sudo.

1. This is a shell spawn via sudo - the user effectively has root
2. Check what commands were run in that shell session
3. Look for the `success_then_priv_esc` correlated finding which links the login to the escalation
4. If the account was previously targeted by brute force - treat as full compromise

### Backdoor account created

A HIGH priv_esc finding shows a new user created via `useradd`.

1. Check the username - random or unusual names are a strong indicator of persistence
2. Check whether the account has been added to the sudo or wheel group
3. Disable the account immediately if unauthorized
4. Check `/home/username/.ssh/authorized_keys` for any added SSH keys

---

## Working with compressed logs

The toolkit handles compressed logs transparently:

```bash
soc-detect --input /var/log/auth.log.1.gz --format text
soc-detect --input /var/log/auth.log.2.bz2 --format text
```

No decompression needed.

---

## Using a custom config for your environment

Copy the default config and tune it for your environment:

```bash
cp config/default.yaml config/production.yaml
```

Edit `config/production.yaml` to add your monitoring IPs to the allowlist and adjust thresholds, then pass it to every command:

```bash
soc-detect --input /var/log/auth.log --config config/production.yaml
```

See the [Configuration Guide](Configuration-Guide) for all available options.