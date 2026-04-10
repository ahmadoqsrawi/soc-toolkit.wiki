# Configuration Guide

The toolkit uses a YAML configuration file to control detection thresholds, allowlists, and performance limits. All settings have sensible defaults - the config file is optional but recommended for production use.

---

## Creating your config

Copy the default template:

```bash
cp config/default.yaml config/production.yaml
```

Pass it to any command with `--config`:

```bash
soc-detect --input /var/log/auth.log --config config/production.yaml
soc-parse  --input /var/log/auth.log --config config/production.yaml
```

---

## Full reference

```yaml
# ── Detection thresholds ────────────────────────────────────────────────────

# Brute force: alert when one IP makes this many failed login attempts
brute_force_threshold:  5

# Brute force: within this many seconds (default: 1800 = 30 minutes)
brute_force_window_sec: 1800

# Password spray: alert when one IP targets this many distinct usernames
spray_threshold:  10

# Password spray: within this many seconds (default: 300 = 5 minutes)
spray_window_sec: 300


# ── Allowlist ────────────────────────────────────────────────────────────────

# IPs that will never be flagged regardless of activity.
# Add monitoring agents, bastion hosts, and known scanners here.
allowed_ips:
  - 10.0.0.1        # internal monitoring agent
  - 192.168.1.100   # bastion host
  # - 172.16.0.50   # vulnerability scanner

# Users that will never be flagged regardless of activity.
# Add service accounts and monitoring users here.
allowed_users:
  - nagios
  - prometheus
  - zabbix
  # - jenkins


# ── Output ───────────────────────────────────────────────────────────────────

# Maximum number of evidence events to include per finding.
# Higher values give more context but increase report size.
max_events_per_finding: 100


# ── Performance ──────────────────────────────────────────────────────────────

# Maximum number of findings held in the correlation sliding window.
# Increase this for very high-volume environments.
# Decrease it to reduce memory usage on resource-constrained systems.
stream_buffer_size: 10000
```

---

## Tuning for different environments

### Internet-facing SSH server (high noise)

Background SSH scanning is constant on internet-facing servers. Raise the brute force threshold significantly to avoid alert fatigue:

```yaml
brute_force_threshold:  20
brute_force_window_sec: 600   # 10 minutes
spray_threshold:        20
```

### Internal corporate network (low noise)

Any brute force activity on an internal network is suspicious. Lower the threshold to catch even small attempts:

```yaml
brute_force_threshold:  3
brute_force_window_sec: 3600  # 1 hour - wider window catches slow attacks
spray_threshold:        5
```

### High-security environment (zero tolerance)

```yaml
brute_force_threshold:  1     # alert on any single failure
brute_force_window_sec: 7200
spray_threshold:        3
```

Note: a threshold of 1 will generate significant noise from typos and users misremembering passwords. Pair with a well-maintained allowlist.

---

## Building an effective allowlist

The allowlist suppresses findings where all source IPs or all targeted users are in the list.

**Important:** if a finding involves two IPs - one allowlisted and one not - the finding still passes through. The allowlist only suppresses when ALL actors in a finding are allowlisted.

**What to add to allowed_ips**

- Internal monitoring agents (Nagios, Zabbix, Prometheus node exporters)
- Bastion hosts and jump servers
- Authorized vulnerability scanners (Nessus, Qualys)
- CI/CD pipeline IPs that run integration tests involving SSH

**What to add to allowed_users**

- Service accounts that authenticate frequently (nagios, prometheus, backup agents)
- Accounts used by automated systems
- Do NOT add admin or privileged accounts - escalation activity from those accounts is always worth reviewing

**What not to add**

- External IPs - if an external IP is generating brute force traffic, you want to know about it even if it is a known scanner
- User accounts that belong to real people - humans make mistakes and their accounts can be compromised

---

## Environment-specific config files

Maintain separate config files for different environments:

```
config/
  default.yaml        template with all options documented
  production.yaml     live system settings
  dev.yaml            lower thresholds for testing
  high_security.yaml  aggressive detection for sensitive systems
```

Keep these files out of version control if they contain sensitive IP addresses:

```bash
# Add to .gitignore
echo "config/production.yaml" >> .gitignore
echo "config/high_security.yaml" >> .gitignore
```

Keep `default.yaml` in version control as the documented template.