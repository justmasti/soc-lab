# Investigation: SSH Brute Force Against Local Test Account (Wazuh Lab)

**Source:** Home lab (Wazuh 4.14.7 single-node in Docker, agent on Kali), Hydra 9.7
**Verdict:** True positive - deliberate authorised test against my own account
**Severity:** Up to level 12 in the lab (rule 40112). In production: high, pending confirmation the login was authorised.

## Summary
I attacked my own test account (`labtest`) over SSH using Hydra (`-t 4`), restricted to `127.0.0.1` so nothing left the host. The first run used a 6-password wordlist containing one correct password (`Summer2024`); Wazuh logged each attempt individually, with alerts ranging from level 3 to 5, and no brute-force-specific rule fired. I then reran the attack with a 31-password wordlist, the correct password last, same thread count. This time Wazuh escalated through several correlation rules: rule 5763 ("sshd: brute force trying to get access to the system", level 10) fired 6 seconds after the first failed attempt, followed by rule 5758 ("Maximum authentication attempts exceeded", level 8), rule 40111 ("Multiple authentication failures", level 10) and rule 5551 ("PAM: Multiple failed logins in a small period of time", level 10). 24 seconds after the attack began, rule 40112 ("Multiple authentication failures followed by a success", level 12) fired, correctly linking the burst of failures to the successful login. Lower-level failure alerts kept firing for a few seconds after the success was logged, since Hydra's other parallel threads were still working through the wordlist.

## Evidence

### Run 1 - small wordlist (6 passwords, correct one included)
| Time | Rule description | Level | Rule ID |
|---|---|---|---|
| 16:02:35.051 | PAM: User login failed. / unix_chkpwd: Password check failed. (x3 each) | 5 | 5503 / 5557 |
| 16:02:35.051 | sshd: authentication success. | 3 | 5715 |
| 16:02:35.051-053 | PAM: Login session opened. | 3 | 5501 |
| 16:02:39.115 | sshd: authentication failed. | 5 | 5760 |

No brute-force correlation rule fired in this run. Alerts stayed between level 3 and 5.

### Run 2 - large wordlist (31 passwords, correct one last)
| Time | Rule description | Level | Rule ID |
|---|---|---|---|
| 16:27:03.335 | PAM: User login failed. / unix_chkpwd: Password check failed. (4 parallel) | 5 | 5503 / 5557 |
| 16:27:05-19 | sshd: authentication failed. / unix_chkpwd failed (continuous, ~4 every 2s) | 5 | 5760 / 5557 |
| **16:27:09.302** | **sshd: brute force trying to get access to the system. Authentication failed.** | **10** | **5763** |
| 16:27:19.301-23.303 | syslog: User authentication failure. | 5 | 2501 |
| 16:27:21.306-23 | syslog: User missed the password more than one time. | 10 | 2502 |
| 16:27:21.310-23.302 | Maximum authentication attempts exceeded. (x3) | 8 | 5758 |
| 16:27:23.305 | Multiple authentication failures. | 10 | 40111 |
| 16:27:23.316 | PAM: Multiple failed logins in a small period of time. | 10 | 5551 |
| 16:27:27.319-334 | PAM: Login session opened. | 3 | 5501 |
| **16:27:27.316** | **Multiple authentication failures followed by a success.** | **12** | **40112** |
| 16:27:29-31 | sshd: authentication failed. / syslog: missed password (after the success) | 5 / 10 | 5760 / 2502 |

**Timeline:** first failure to brute-force detection (5763) = 6 seconds. First failure to full correlation and confirmed success (40112) = 24 seconds.

### MITRE mapping (from the alert JSON)
- Rule 5763: T1110 (Brute Force), tactic Credential Access
- Rule 5760 (individual failure): T1110.001 (Password Guessing) + T1021.004 (SSH), tactics Credential Access / Lateral Movement
- Rule 5715 (success): T1078 (Valid Accounts) + T1021 (Remote Services)

## Analysis
- Wazuh's brute-force detection is rate- and volume-based, not single-event. A handful of scattered failures (Run 1) produced no correlation alert; a dense burst (Run 2, 4 parallel threads) crossed the threshold in 6 seconds.
- The escalation is layered rather than a single alert: a protocol-specific rule (5763, sshd) fired alongside a generic syslog correlation rule (40111/5551), both pointing at the same event cluster from different detection logic. Seeing both agree increases confidence this is a real pattern, not a decoder quirk.
- Rule 40112 is the most actionable single alert here, since it explicitly ties the failure burst to a subsequent success, the exact pattern an analyst needs to catch a successful credential-stuffing or brute-force login.
- Lower-level alerts (5760, 2502) kept firing for a few seconds after 40112 had already confirmed success. This is expected with a multi-threaded attack tool: other parallel connections were still working through the wordlist and hadn't yet been killed. An analyst should not assume an attack has stopped just because the headline correlation alert has already fired.
- `data.srcip` was `127.0.0.1` throughout, since this was a local lab test. In production, the source IP is one of the first things to check, to see if the login came from an expected location (VPN, office IP) or somewhere unexpected.

## What would change the verdict in a real environment
- The source IP is external, unfamiliar, or associated with known scanning infrastructure
- The targeted account is a service account, admin account, or one that shouldn't be reachable over SSH at all
- The successful login is followed by new users, new SSH keys, changed sudoers, or outbound connections
- The same pattern appears against multiple accounts or multiple hosts (credential stuffing rather than a single targeted brute force)

## Recommended actions (if this were not a test)
1. Immediately verify with the account owner whether they logged in around the alert time.
2. If unconfirmed: disable the account, reset its credentials, and force a password change on next login.
3. Check for a new SSH session, new processes, or file changes starting from the success timestamp.
4. Review whether the account should have password authentication enabled at all; prefer key-based auth and rate-limiting (e.g. fail2ban or SSH's own `MaxAuthTries`/`PerSourcePenalties`) to shorten the attacker's window before lockout.
5. Check for the same source IP or username pattern against other hosts.

## Limitations
- Single host, single account, loopback traffic only - no real network path, no distributed/slow-rate brute force tested.
- Did not test whether Wazuh's active response (automatic IP blocking) was configured; this lab only observed detection, not automated response.
- Password list order and thread count were both chosen by me, so real-world timing against an actual attacker's tooling may differ.

## What I learned
I learned that Wazuh doesn't escalate on a single bad login or even a few scattered failures. It needs enough failed attempts within a short time window before its correlation rules fire. My small wordlist (6 passwords) never crossed that threshold, so every alert stayed at level 3-5. My large wordlist (31 passwords, run with 4 parallel threads) produced enough failures fast enough that Wazuh correlated them and escalated step by step, ending in a level-12 alert that explicitly linked the failures to the successful login.
