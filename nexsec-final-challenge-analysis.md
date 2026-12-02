# NexSec Final — Challenge Type and Relevant 2026 CVEs

Covers the two linked scenarios handed out together: **Astragas** (Linux web server)
and **Apocarry** (Windows AD domain controller). Lab / CTF use only.

---

## What type of challenge is this

This is **not** a jeopardy CTF. Both scenarios are **Incident Response + blue-team
hardening**, run in an attack-defense / "Patch and Defend" format where a live checker
engine scores the actual state of the host after you bind a token.

### Astragas Sdn Bhd (Linux, Ubuntu)

A production web server that was defaced by a group called NIGHTMARKET. Stack: WordPress
storefront, a custom Astragas Order Portal, nginx, MySQL, OpenSSH. The work is three
phases:

1. **Forensics** — work out how the box was compromised, from a supplied malware sample
   and host evidence.
2. **Attack** — regain a trustworthy foothold (get a shell, prove access).
3. **Defend** — restore and harden the server, then bind to the scoring engine
   (`nm-bind -token`). Remediation is graded by the engine, not by any file you write.

### Apocarry Incident (Windows, AD DC `carry-dc.apocarry.nexsec`)

A domain controller audit. Critical services: AD DS, DNS, DHCP. Two scores that do not
mix: forensic typed answers (20 pts) and live remediation after bind (80 pts, via
`apocarry.exe -token`). The forensics we already solved showed RDP + NTLM logons, an
LSASS dump (`comsvcs.dll` MiniDump = T1003.001), and event-log clearing (T1070.001).

**In one line:** King-of-the-Hill style blue-team defense with a forensic chapter and a
limited red-team initial-access chapter. Keep critical services up, remove attacker
persistence, harden to a production baseline, hold it against the checker.

---

## Relevant recent CVEs by stack

These are current 2026 CVEs for the technologies on these boxes. They are the **class of
bug** to patch and harden against during the defend phase. They are not guaranteed to be
the exact planted vulnerability, so always confirm the installed version on the box
before claiming a specific CVE.

### WordPress (Astragas storefront)

| CVE | Component | Issue | Severity |
|-----|-----------|-------|----------|
| CVE-2026-1357 | WPvivid Backup & Migration (~1M installs) | unauth arbitrary file upload -> RCE | 9.8 critical |
| CVE-2026-23800 | popular plugin chain | auth bypass + auto admin login chain | 10 critical |
| CVE-2026-15748 | form plugin | unauth arbitrary file upload (executable) | critical |
| CVE-2026-1560 | Custom Block Builder / Lazy Blocks (<= 4.2.0) | remote code execution | critical |

Hardening: update WordPress core and every plugin, remove unused/unauthorized plugins,
put a WAF in front, disable the in-dashboard file editor (`DISALLOW_FILE_EDIT`), give the
DB user least privilege, and rotate any secrets left by the attacker.

### Windows Active Directory / NTLM (Apocarry DC)

| CVE | Area | Issue | Severity |
|-----|------|-------|----------|
| CVE-2026-25177 | AD DS | SPN name-restriction flaw, authorized user -> SYSTEM | 8.8 high |
| CVE-2026-118148 | AD DS | incorrect authorization race, low-priv -> SYSTEM | 7.5 important |
| CVE-2026-32202 | NTLM | in CISA KEV, actively exploited | high |
| CVE-2026-26119 | Windows Admin Center | NTLM reflection -> domain compromise | 9.0 critical |
| CVE-2026-21249 | NTLM | `searchConnector-ms` hash leak (detect via Event 4624/4648) | medium |

Hardening: install the latest cumulative update, enforce SMB signing and LDAP channel
binding, restrict or disable NTLM where possible, apply a least-privilege delegation
model instead of native AD rights, and stop Authenticated Users from creating arbitrary
DNS records in AD-integrated zones.

### OpenSSH (both Linux boxes, and any SSH service)

| CVE | Issue | Note |
|-----|-------|------|
| CVE-2026-35414 | authorized_keys principals mishandling -> auth bypass / root | before 10.3, CISA / MS-ISAC advisory |
| CVE-2026-35386 | arbitrary command execution via shell metacharacters in username | non-default `%` configs |
| CVE-2026-55653 / CVE-2026-60002 | client-side double-free / use-after-free when a malicious server rekeys or changes host key | client path |
| CVE-2026-106583 / CVE-2026-106585 | username injection, and no max-packet check during decompression | before 10.6 |

Hardening: update to OpenSSH 10.3 or later (10.6+ closes the newer set), prefer key-based
auth, disable GSSAPI if the host does not need it, and restrict SSH to authorized admins.

---

## How this maps back to the boxes

- **Astragas:** the planted initial access is a vulnerable WordPress or portal component.
  The CVEs above are the real-world version of that bug class. During defend, patch the
  stack, remove the web shell / defacement, and close the entry point.
- **Apocarry:** the forensic evidence (RDP + NTLM, LSASS dump, log clearing) points at an
  NTLM/credential-theft chain. The AD and NTLM CVEs above are exactly what a hardened
  baseline should neutralize, so folding SMB signing, NTLM restriction, and least-privilege
  delegation into remediation banks defense points and closes the attacker's path.

> References: NVD, Microsoft MSRC, Ubuntu USN / Debian security tracker, Wordfence and
> Patchstack advisories. Verify each CVE against the version actually on the box.
