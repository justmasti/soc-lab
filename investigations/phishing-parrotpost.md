# Investigation: Credential-Harvesting Phishing (ParrotPost)

**Source:** TryHackMe ParrotPost room (training scenario)
**Verdict:** Malicious - credential-harvesting phishing (true positive)
**Severity:** High if the recipient submitted credentials; unknown from the evidence provided

## Summary
An email posing as "ParrotPost Webmail" told the recipient (Paul Feathers) that unusual activity was detected and asked him to log in through an attached HTML page. The attachment is a fake login form that sends the entered email and password to an attacker-controlled server.

## Evidence

### Email headers
| Indicator | Observation | Why it matters |
|---|---|---|
| Subject | "URGENT: ParrotPost Account Update Required" | Urgency pressure |
| Priority | `X-Priority: 1`, `Importance: High` | Pushes the user to act fast |
| From / Return-Path | `no-reply@postparrot[.]thm` | Lookalike of the real brand domain `parrotpost[.]thm` (letters swapped) |
| Reply-To | `no-reply@postparr0t[.]thm` | Uses a zero instead of "o"; differs from From, so replies go elsewhere |
| Sending server | Received from `emkei[.]lv` (109.205.120[.]0); Message-ID also `emkei[.]lv` | Not infrastructure belonging to the claimed sender |
| Authentication | SPF `none`, DKIM `none`, DMARC `none` | No sender validation passed; weak alone, strong combined with the rest |
| Greeting | "Dear PFeathers" | Generic, built from the username |

### Attachment (`ParrotPostACTIONREQUIRED.htm`)
- Legitimate services link to their own HTTPS page; they don't send an HTML file to log in through.
- The page content is hidden in base64 and decoded at runtime with JavaScript (`atob` / `document.write`), and text is HTML-entity encoded. This is obfuscation to dodge simple scanners.
- It renders a fake "ParrotPost Login" form.
- On submit, JavaScript reads the email and password, URL-encodes them, and sends them to `evilparrot[.]thm` in a GET request.
- It shows a fake "error, try again later" message, so the victim doesn't realise the data was sent.
- Seen in the browser's network tab: the request goes to the attacker's server, not to ParrotPost.

## Indicators of Compromise (defanged)
- Domains: `postparrot[.]thm`, `postparr0t[.]thm`, `evilparrot[.]thm`
- Sending host: `emkei[.]lv` (109.205.120[.]0)
- Attachment: `ParrotPostACTIONREQUIRED.htm`
- Subject: `URGENT: ParrotPost Account Update Required`

## Recommended actions
1. Block `postparrot[.]thm`, `postparr0t[.]thm` and `evilparrot[.]thm` at the mail gateway, DNS and proxy.
2. Search mail logs for the same sender, subject or attachment, and remove the email from all mailboxes.
3. Check proxy/DNS logs for any request to `evilparrot[.]thm` to see who opened the attachment and submitted credentials.
4. If Paul Feathers submitted credentials: reset his password, revoke active sessions, enforce MFA, and check his mailbox for new forwarding rules and unusual sign-ins.
5. Notify affected users and use this case in phishing awareness training.

## Unknowns
- Whether the recipient opened the attachment or submitted credentials is not shown in the evidence provided.

## What I learned
The email asked me to log in through an attached HTML file and pushed urgency, so I treated it as suspicious. In the headers, the real sending server (emkei.lv) did not match the claimed sender, the Reply-To used a zero in place of an "o" to imitate the sender domain, and SPF, DKIM and DMARC all returned none. Each is weak alone, but together they pointed to phishing. In the attachment, the JavaScript reads the entered email and password, URL-encodes them, and sends them in a GET request to an attacker-controlled server while showing a fake error message.
