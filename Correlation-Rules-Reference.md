# Correlation Rules Reference

The correlation engine links individual findings into higher-level attack narratives. It maintains a sliding time window of recent findings and fires a correlated finding when a sequence of conditions is satisfied within the window.

Correlated findings are marked with `is_correlated: true` in JSON output and labelled with `>>` in the timeline.

---

## How the engine works

1. Each finding produced by a detector is added to a bounded sliding window (max 10,000 findings)
2. When a new finding arrives, the engine checks every correlation rule against the window
3. If all conditions in a rule match in order, a new correlated finding is emitted
4. Each rule deduplicates by IP and user combination - it fires once per incident, not once per event
5. Correlated findings are also added to the window so rules can chain

---

## Rules ordered by specificity

### full_attack_chain

**The highest-confidence indicator of a successful intrusion.**

| Field | Value |
|-------|-------|
| Rule ID | full_attack_chain |
| Severity | CRITICAL |
| Confidence | HIGH |
| Window | 1 hour |

**Conditions (in order)**

1. A `brute_force` or `password_spray` finding exists in the window
2. A `brute_then_success` or `auth_success` finding exists in the window
3. A `priv_esc` finding exists in the window

**What it means in the real world**

An attacker scanned or brute-forced the target, gained entry using valid credentials, and then escalated privileges. This is a confirmed intrusion sequence. The three stages may span up to one hour.

**What to do when it fires**

Treat as confirmed intrusion. Immediately isolate the affected host. Preserve forensic evidence - memory dump and disk image - before any remediation. Escalate to incident response. Notify relevant stakeholders per your IR plan.

---

### brute_then_success

**A brute force or spray attack was followed by a successful login.**

| Field | Value |
|-------|-------|
| Rule ID | brute_then_success |
| Severity | CRITICAL |
| Confidence | HIGH |
| Window | 10 minutes |

**Conditions (in order)**

1. A `brute_force` or `password_spray` finding exists in the window
2. An `auth_success` finding exists in the window

**What it means in the real world**

The attacker tried many passwords and one worked. Within 10 minutes of the attack starting, someone logged in successfully. This is a high-confidence indicator of account compromise.

**What to do when it fires**

Treat as active compromise. Immediately disable the affected account. Block the source IP at the firewall. Review all actions taken in the authenticated session. Rotate credentials for the affected account and any accounts sharing the same password.

---

### success_then_priv_esc

**A successful login was followed by privilege escalation.**

| Field | Value |
|-------|-------|
| Rule ID | success_then_priv_esc |
| Severity | CRITICAL |
| Confidence | HIGH |
| Window | 30 minutes |

**Conditions (in order)**

1. An `auth_success` finding exists in the window
2. A `priv_esc` finding exists in the window

**What it means in the real world**

Someone logged in and then escalated their privileges - either via sudo, su, or by creating a new account. This chain is concerning even for legitimate users, because it may indicate credential misuse or a compromised account.

**What to do when it fires**

Investigate the authenticated session immediately. Review all commands executed, files accessed, and network connections made after login. If sudo or user creation is confirmed, assume full system compromise and begin incident response.

---

### enum_then_brute

**Account enumeration was followed by a targeted brute force attack.**

| Field | Value |
|-------|-------|
| Rule ID | enum_then_brute |
| Severity | HIGH |
| Confidence | HIGH |
| Window | 30 minutes |

**Conditions (in order)**

1. An `enumeration` finding exists in the window
2. A `brute_force` or `password_spray` finding exists in the window

**What it means in the real world**

The attacker first mapped which accounts exist, then launched a targeted attack using that information. This two-stage pattern indicates a methodical, targeted attacker rather than opportunistic background scanning.

**What to do when it fires**

Block the source IP immediately. The enumeration phase means the attacker now has a list of valid usernames - the subsequent attack is targeted. Review all accounts identified during enumeration for unauthorized access attempts.

---

### persistent_recon

**Repeated enumeration from the same source.**

| Field | Value |
|-------|-------|
| Rule ID | persistent_recon |
| Severity | HIGH |
| Confidence | MEDIUM |
| Window | 1 hour |

**Conditions (in order)**

1. An `enumeration` finding exists in the window
2. Another `enumeration` finding from the same source exists in the window

**What it means in the real world**

The attacker is repeatedly probing for valid usernames over an extended period. This suggests ongoing, systematic reconnaissance rather than a one-off scan.

**What to do when it fires**

Block the source IP. Investigate whether any of the probed usernames correspond to real accounts. Consider deploying honeypot accounts with unusual names - any login attempt against them is an immediate high-confidence indicator.

---

## Reading correlated findings in JSON output

```json
{
  "rule_id": "brute_then_success",
  "title": "Brute force succeeded",
  "severity": "CRITICAL",
  "confidence": "HIGH",
  "is_correlated": true,
  "correlated_rules": ["brute_force", "auth_success"],
  "source_ips": ["45.33.32.156"],
  "users": ["deploy"],
  "description": "A brute force attack from the same source was followed by a successful authentication...",
  "first_seen": "2024-04-09 08:03:44",
  "last_seen": "2024-04-09 08:04:10"
}
```

The `correlated_rules` field shows which individual findings were linked to produce this correlated result.

---

## Adding a custom correlation rule

See the [Contributing and Roadmap](Contributing-and-Roadmap) page for step-by-step instructions.