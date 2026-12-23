# Investigation: SSH Brute Force Against Metasploitable 2 (Wazuh Home Lab)

**Source:** Home lab - Metasploitable 2 VM (192.168.56.101) on a VirtualBox host-only network, attacked from Kali Linux (192.168.56.1). Authentication logs forwarded to Wazuh Manager through Syslog (UDP 514).

**Verdict:** True Positive - authorised attack simulation against my own lab VM.

**Severity:** Highest observed Wazuh alert level: 12 (Rule 40112). In production, this would require high-priority investigation pending confirmation of whether the successful login was authorised.

**Date:** 18 December 2026

## Summary

I conducted an SSH brute-force simulation against my Metasploitable 2 virtual machine using Medusa and the `unix_passwords.txt` wordlist, targeting the `msfadmin` account.

The attack successfully authenticated using the correct password. Unlike my earlier localhost brute-force test, this investigation involved communication between two separate virtual machines over a VirtualBox host-only network.

Metasploitable 2 forwarded its authentication logs to the Wazuh Manager through Syslog rather than through an installed Wazuh agent. This allowed Wazuh to identify the actual source IP (192.168.56.1) and target host (192.168.56.101) from the received log data.

Wazuh generated multiple alerts for authentication failures and subsequently detected a successful authentication following repeated failures. The highest-severity correlated alert was Rule 40112 (Level 12).

## Lab Environment

| Component | Details |
|---|---|
| Attacker | Kali Linux |
| Attacker IP | 192.168.56.1 |
| Target | Metasploitable 2 |
| Target IP | 192.168.56.101 |
| Network | VirtualBox Host-only |
| Target service | SSH |
| Target port | TCP 22 |
| Attack tool | Medusa |
| Target account | msfadmin |
| Password wordlist | unix_passwords.txt |
| SIEM | Wazuh |
| Log transport | Syslog (UDP 514) |

## Attack Execution

Command executed from Kali Linux:

```bash
medusa -h 192.168.56.101 -u msfadmin \
-P /usr/share/wordlists/metasploit/unix_passwords.txt \
-M ssh -t 4 -v 4
```

### Command breakdown

- `-h`: Specifies the target host.
- `-u`: Specifies the username.
- `-P`: Specifies the password wordlist.
- `-M ssh`: Selects the SSH authentication module.
- `-t 4`: Uses four parallel tasks.
- `-v 4`: Enables verbose output.

### Attack result

Medusa displayed:

```text
ACCOUNT FOUND: [ssh]
Host: 192.168.56.101
User: msfadmin
Password: msfadmin
[SUCCESS]
```

This confirms that the target SSH service accepted the supplied credentials.

## Evidence

| Wazuh alert time | Rule description | Level | Rule ID | Fired times |
|---|---|---:|---:|---:|
| 19:01:34.292 | syslog: User missed the password more than one time | 10 | 2502 | 251 |
| 19:01:36.618 | Multiple authentication failures | 10 | 40111 | 23 |
| 19:01:36.456 | Multiple authentication failures followed by a success | 12 | 40112 | 1 |

**Note:** `rule.firedtimes` is a rule firing counter and should not automatically be interpreted as the exact number of unique password attempts.

### Key alert fields - Rule 40112

- `rule.id`: 40112
- `rule.level`: 12
- `rule.description`: Multiple authentication failures followed by a success.
- `data.srcip`: 192.168.56.1
- `data.dstuser`: msfadmin
- `data.srcport`: 48308

Original log:

```text
Dec 18 08:31:32 metasploitable sshd[5501]:
Accepted password for msfadmin from 192.168.56.1
port 48308 ssh2
```

The original SSH message records successful password authentication for `msfadmin` from the Kali machine.

MITRE ATT&CK mapping:

- T1110 - Brute Force
- T1078 - Valid Accounts

These are the classifications attached to the Wazuh detection.

### Key alert fields - Rule 40111

- `rule.id`: 40111
- `rule.level`: 10
- `rule.description`: Multiple authentication failures.
- `rule.firedtimes`: 23
- `rule.mitre.id`: T1110

Original log:

```text
Dec 18 08:31:30 metasploitable sshd[5495]:
PAM 3 more authentication failures;
logname= uid=0 euid=0 tty=ssh
ruser= rhost=192.168.56.1 user=msfadmin
```

Field interpretation:

- `sshd[5495]`: SSH daemon process with PID 5495.
- `PAM`: Pluggable Authentication Modules.
- `tty=ssh`: SSH authentication context.
- `rhost`: Remote host address.
- `user`: Account being targeted.
- `uid` and `euid`: User and effective user identifiers in the Linux authentication context.

The source IP and username match the controlled lab test.

### Key alert fields - Rule 2502

- `rule.id`: 2502
- `rule.level`: 10
- `rule.description`: syslog: User missed the password more than one time.
- `rule.firedtimes`: 251
- `rule.mitre.id`: T1110

Original log:

```text
Dec 18 08:31:33 metasploitable sshd[5499]:
Failed password for msfadmin from 192.168.56.1
port 48294 ssh2
```

This records an unsuccessful SSH password authentication attempt from Kali against the `msfadmin` account.

## Analysis

### 1. Network-based authentication testing

The attack crossed the VirtualBox host-only network between Kali and Metasploitable 2.

This differs from the earlier localhost test because the authentication requests originated from another virtual machine and the target logs contained the actual source IP.

### 2. Syslog-based log collection

Metasploitable 2 was not enrolled as a Wazuh agent.

Its logs arrived through Syslog and were processed by the Wazuh Manager.

Consequently, the Wazuh alert contains:

```text
agent.id: 000
agent.name: wazuh.manager
```

These fields identify the Wazuh processing context, not the attacking machine.

The target is identifiable through:

```text
predecoder.hostname: metasploitable
location: 192.168.56.101
```

This is an important distinction when investigating Syslog-forwarded devices.

### 3. Alert correlation

The observed detection sequence includes:

- Rule 2502: Repeated password failures.
- Rule 40111: Multiple authentication failures.
- Rule 40112: Multiple authentication failures followed by a successful authentication.

Rule 40112 is particularly significant because it correlates a failure burst with a subsequent successful login.

The Medusa success output and Wazuh alert timestamp both occur around 19:01:36, strongly supporting the connection between the controlled test and the detection.

### 4. Timestamp discrepancy

A discrepancy exists between the Wazuh indexed timestamp and the timestamp embedded in the original SSH log.

| Evidence | Time |
|---|---|
| Medusa success | 19:01:36 |
| Wazuh Rule 40112 timestamp | 19:01:36.456 |
| Original SSH log inside `full_log` | 08:31:32 |

The original log time differs from the indexed Wazuh timestamp by approximately 10 hours and 30 minutes.

Possible explanations include timezone configuration differences, clock differences or timestamp parsing and normalisation behaviour.

The exact cause has not yet been confirmed.

Original alert data has been preserved without modifying its timestamps. This discrepancy is documented as an investigation limitation.

### 5. Evidence assessment

| Finding | Assessment |
|---|---|
| SSH authentication failures | Confirmed |
| Source IP 192.168.56.1 | Confirmed in original log |
| Target account msfadmin | Confirmed |
| Successful SSH authentication | Confirmed |
| Wazuh failure-to-success correlation | Confirmed |
| Successful post-login privilege escalation | Requires separate investigation |
| External compromise | Not applicable to this authorised isolated lab test |

## What Would Change the Verdict in a Production Environment?

- The source IP is external, unfamiliar or associated with suspicious infrastructure.
- The targeted account is privileged or should not be accessible through SSH.
- The successful login cannot be verified with the account owner.
- The login is followed by suspicious commands, new users, SSH keys or modified sudoers configuration.
- Similar authentication activity appears against multiple accounts or hosts.

## Recommended SOC Response

If this activity were detected in a production environment:

1. Verify the source IP, destination host and targeted account.
2. Contact the account owner or responsible administrator to validate the successful login.
3. Investigate the SSH session and commands executed after authentication.
4. Check for privilege escalation through `sudo` or `su`.
5. If unauthorised, follow the incident response process for account containment and credential rotation.
6. Search other endpoints for the same source IP and username.
7. Preserve relevant authentication, endpoint and network logs.

## Limitations

- Metasploitable 2 is an intentionally vulnerable, unmaintained legacy VM.
- The test used an isolated VirtualBox host-only network rather than an internet-facing production environment.
- Authentication logs were forwarded through Syslog rather than an installed Wazuh agent.
- The timestamp discrepancy between the indexed event and original SSH log has not yet been resolved.
- Rule firing counters are not treated as exact unique authentication attempt counts.
- The available evidence establishes successful authentication but does not independently establish the full post-login impact.

## What I Learned

This investigation helped me understand SSH authentication, Linux authentication logs, Syslog forwarding and Wazuh alert correlation.

I learned how to distinguish the original operating-system log from the SIEM-generated alert, identify the source and target of an authentication attempt, and connect attack-side evidence with target-side telemetry.

I also learned to investigate timestamp discrepancies and avoid treating alert counters as exact event counts.

## Evidence Files

Supporting evidence for this investigation:

- [Medusa successful authentication](evidence/ssh-bruteforce-metasploitable/medusa.png)
- [Wazuh Rule 2502 - Failed authentication](evidence/ssh-bruteforce-metasploitable/rule-2502.png)
- [Wazuh Rule 40111 - Multiple authentication failures](evidence/ssh-bruteforce-metasploitable/rule-40111.png)
- [Wazuh Rule 40112 - Failures followed by success](evidence/ssh-bruteforce-metasploitable/rule-40112.png)

**Conclusion:** Wazuh detected repeated SSH authentication failures followed by successful authentication during an authorised lab simulation. The investigation is classified as a true positive, with original evidence preserved for further analysis.
