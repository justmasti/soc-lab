# Investigation: Repeated Failed sudo Attempts (Wazuh Lab)

**Source:** Home lab (Wazuh 4.14.7 single-node in Docker, agent on Kali)
**Verdict:** Benign true positive - deliberate test I ran on my own machine
**Severity:** Level 10 (rule 5404) in the lab. In production, treat as medium-high until the user is verified.

## Summary
Wazuh raised alerts for failed `sudo` password attempts by user `masti` on host `kali`. I generated them on purpose by entering wrong passwords, to confirm the agent forwards journal events and to practise reading and triaging the alerts.

## How each alert was triggered
| Action | What sudo logged | Rule (level) |
|---|---|---|
| `sudo root` or `sudo su`, three wrong passwords in one sudo call | "3 incorrect password attempts" | 5404 (10) |
| Test loop: `sudo -v` with one wrong password per call, repeated 3 times | "1 incorrect password attempt" per call | 5401 (5), plus PAM 5503 (5) |

In this test, repeated single failures across separate sudo calls stayed at level 5. Only three failures inside one sudo call raised level 10.

## Evidence
| Field | Alert 1 | Alert 2 |
|---|---|---|
| Rule | 5404 - Three failed attempts to run sudo | 5401 - Failed attempt to run sudo |
| Level | 10 | 5 |
| Log line | `sudo[25797]: masti : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/masti ; USER=root ; COMMAND=root` | `sudo[26978]: masti : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/home/masti ; USER=root ; COMMAND=validate` |
| Source user -> target | masti -> root | masti -> root |
| TTY / working dir | pts/0, /home/masti | pts/0, /home/masti |
| Log source | journald, decoder `sudo` | journald, decoder `sudo` |
| MITRE (Wazuh mapping) | T1548.003 Sudo and Sudo Caching (Privilege Escalation, Defense Evasion) | same |

Timestamps: the raw log shows 12:18 (UTC); Wazuh shows 17:48 (IST, UTC+5:30). Same events.

## Analysis
- Rule 5404 fires on sudo's own message that a single invocation failed password entry three times. It is the higher-severity alert; 5401 is the lower-level single-failure alert.
- `COMMAND=validate` in alert 2 comes from `sudo -v`, which checks credentials without running a command.
- The source user is a normal interactive user on a local terminal (`pts/0`), not a service account or a remote session.
- Wazuh maps this activity to T1548.003 because failed sudo can be part of privilege-escalation attempts. Here it is an authorised test.
- Each failed attempt produced two alerts (a sudo alert and a PAM alert), so I counted attempts, not alerts.

## What would change the verdict in a real environment
- A failed burst followed by a successful `sudo` to root from the same user
- Failures from a service account, an unexpected user, or a non-interactive session
- Failures at unusual hours, or the same pattern on many hosts
- Any of the above followed by new users, new SSH keys, or changed sudoers

## Recommended actions (if this were not a test)
1. Contact the user and confirm they were typing at the terminal.
2. Check for a successful sudo from the same user around the same time.
3. Review recent logins and commands for that account.
4. If unconfirmed: lock the account, reset credentials, and look for persistence.

## Limitations
- Single host, single user, lab environment only.
- I have not tuned rules or added account-lockout controls.

## What I learned
Typing three wrong passwords in one sudo call (`sudo root` and `sudo su`) raised a level 10 alert, rule 5404, while my test loop with one wrong password per call only raised level 5 alerts, rule 5401, even when repeated three times. I learned that the higher-severity rule depends on how many failures sudo reports in a single invocation, so an attacker who spaces out attempts could stay under it. I also learned to check the time zone, because Wazuh showed IST while the raw log used UTC.
