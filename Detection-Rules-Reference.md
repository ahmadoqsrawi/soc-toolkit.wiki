# Detection Rules Reference

Each detector produces one or more `Finding` objects. Every finding includes a rule ID, severity, confidence level, description, recommendation, and a list of evidence events.

---

## brute_force

**What it detects**

A single IP address generating N or more failed authentication attempts within a sliding time window. This covers SSH password brute force, automated credential stuffing, and manual repeated login attempts.

**What it does NOT detect**

- Multiple IPs coordinating an attack (that is password spray)
- Successful logins - see the correlation rules for brute-then-success chains
- Failures without an IP address in the log line

**Severity scale**

| Severity | Condition |
|----------|-----------|
| CRITICAL | Peak burst count >= 3x threshold within window |
| HIGH | Peak burst count >= threshold within window |
| MEDIUM | Total failures >= threshold but no tight burst detected |

**Default thresholds**

```yaml
brute_force_threshold:  5     # alert when 5+ failures from one IP
brute_force_window_sec: 1800  # within 30 minutes
```

**Example log lines that trigger it**

```
Apr  9 08:03:44 webserver sshd[1234]: Failed password for root from 45.33.32.156 port 41200 ssh2
Apr  9 08:03:46 webserver sshd[1234]: Failed password for root from 45.33.32.156 port 41201 ssh2
Apr  9 08:03:48 webserver sshd[1234]: authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.33.32.156
```

**Example finding output**

```
[HIGH] Brute force attack from 45.33.32.156
Confidence: HIGH
Time: 2024-04-09 08:03:44 -> 2024-04-09 08:04:02
Events: 9
Source IPs: 45.33.32.156
Users: root, admin, ubuntu, oracle, postgres

45.33.32.156 made 9 failed login attempts with a peak burst of 9
within 30 minutes. Targeted accounts: admin, oracle, postgres, root, ubuntu.
```

**Tuning advice**

In high-noise environments (internet-facing SSH servers), raise the threshold to 10-20 to reduce false positives from background scanning. In internal environments where any brute force is suspicious, lower it to 3.

---

## password_spray

**What it detects**

A single IP targeting many distinct usernames with a small number of attempts per account. This is the attacker's way of avoiding lockout - instead of hammering one account, they try one or two common passwords against every account they know about.

**How it differs from brute_force**

| Pattern | IP | Usernames | Attempts per user |
|---------|----|-----------|--------------------|
| Brute force | One | Few | Many |
| Password spray | One | Many | Few |

**Severity scale**

| Severity | Condition |
|----------|-----------|
| HIGH | Distinct username count >= spray_threshold |
| MEDIUM | Distinct username count >= spray_threshold / 2 |

**Default thresholds**

```yaml
spray_threshold:  10    # alert when one IP hits 10+ distinct usernames
spray_window_sec: 300   # within 5 minutes
```

**Example log lines that trigger it**

```
Apr  9 08:03:44 webserver sshd[1234]: Failed password for root from 45.33.32.156
Apr  9 08:03:46 webserver sshd[1234]: Failed password for admin from 45.33.32.156
Apr  9 08:03:48 webserver sshd[1234]: Failed password for ubuntu from 45.33.32.156
Apr  9 08:03:50 webserver sshd[1234]: Failed password for oracle from 45.33.32.156
...
```

**Tuning advice**

Lower the threshold to 5 if your environment has a small, well-known set of valid accounts. The spray detector naturally generates fewer false positives than brute force because targeting 10+ distinct usernames from one IP is rarely legitimate behavior.

---

## enumeration

**What it detects**

An IP systematically probing for valid usernames by triggering "Invalid user" responses. This is reconnaissance - the attacker is building a list of valid accounts before launching a targeted attack.

**The key distinction**

A normal brute force attempt against a real account generates `Failed password for root`. An enumeration attempt against a non-existent account generates `Invalid user fakeuser`. The enumeration detector specifically targets the second pattern.

**Threshold**

5 distinct invalid usernames from one IP within the brute_force_window_sec window.

**Example log lines that trigger it**

```
Apr  9 08:04:00 webserver sshd[1234]: Invalid user ftpuser from 45.33.32.156 port 41210
Apr  9 08:04:02 webserver sshd[1234]: Invalid user testuser from 45.33.32.156 port 41211
Apr  9 08:04:04 webserver sshd[1234]: Invalid user deploy from 45.33.32.156 port 41212
Apr  9 08:04:06 webserver sshd[1234]: Invalid user webadmin from 45.33.32.156 port 41213
Apr  9 08:04:08 webserver sshd[1234]: Invalid user git from 45.33.32.156 port 41214
```

**Why it matters**

Enumeration by itself is LOW-MEDIUM risk. Combined with a subsequent brute force from the same IP, it becomes HIGH risk - the attacker now has a targeted list. Watch for the `enum_then_brute` correlation rule to fire.

---

## priv_esc

**What it detects**

Privilege escalation patterns after a user has authenticated. The detector produces separate findings for each sub-pattern so analysts can triage them independently.

### Sub-pattern 1: High-risk sudo command

Fires when a user runs a sudo command that indicates privilege abuse or post-compromise activity.

**High-risk commands**

```
/bin/bash  /bin/sh  /bin/zsh
/usr/bin/passwd  /usr/bin/chsh
/usr/sbin/useradd  /usr/sbin/usermod  /usr/sbin/userdel
/usr/sbin/visudo  /etc/sudoers  /etc/shadow  /etc/passwd
chmod  chown  nc  netcat  curl  wget
python  perl  ruby  php
```

**Severity: CRITICAL**

A shell spawn via sudo (`/bin/bash`) is the most common post-compromise escalation pattern. The attacker drops into a root shell where their commands are much harder to track.

**Example log line**

```
Apr  9 08:05:00 webserver sudo[5678]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
```

### Sub-pattern 2: Normal sudo command

**Severity: MEDIUM**

Sudo usage that does not match the high-risk list. Still worth reviewing in context - especially if it follows an unusual login.

### Sub-pattern 3: Failed sudo authentication

**Severity: HIGH** - fires after 3 repeated failures

An account repeatedly failing sudo authentication may indicate a low-privilege compromised account attempting to escalate by guessing the sudo password.

### Sub-pattern 4: su switching

**Severity: HIGH** for root, **MEDIUM** for other accounts

Switching to root via `su` is high risk. Switching to another non-root user may indicate lateral movement within the system.

### Sub-pattern 5: New user creation

**Severity: HIGH**

Creating a new user account is a classic attacker persistence technique. The attacker creates a backdoor account they can use to re-enter the system after their initial access vector is closed.

**Example log line**

```
Apr  9 08:05:30 webserver useradd[5700]: new user: name=backdoor, UID=1337, GID=1337
```

### Sub-pattern 6: Group membership change

**Severity: HIGH**

Adding a user to the wheel, sudo, or admin group grants persistent elevated privileges.

---

## allowlist engine

The allowlist engine is not a detector - it is a filter that wraps all detectors. Any finding where all source IPs are in the `allowed_ips` list, or all targeted users are in the `allowed_users` list, is suppressed before output.

Configure it in your YAML config file:

```yaml
allowed_ips:
  - 10.0.0.1        # internal monitoring agent
  - 192.168.1.100   # bastion host

allowed_users:
  - nagios
  - prometheus
  - zabbix
```

See the [Configuration Guide](Configuration-Guide) for details.