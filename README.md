# Active Directory Attack & Detection Lab
 
An Active Directory lab built from scratch to practise the full detection-engineering cycle:
**build a realistic domain, attack it, understand the telemetry, and detect the attack in a SIEM —
then prove the detection works and document it.**
 
Each technique follows the same method:
 
1. **Baseline** — capture what normal looks like (Wireshark + Windows events).
2. **Attack** — reproduce the technique from Kali with a low-privileged account.
3. **Detect** — write the rule in KQL for Microsoft Sentinel (Wazuh as secondary SIEM).
4. **Test** — positive test (the attack alerts) *and* negative test (normal traffic stays silent).
5. **Document** — a report with evidence, tuning, false positives, blind spots, remediation and MITRE ATT&CK mapping.
 
Everything runs in an **isolated, offline lab** (VirtualBox host-only network). The weak passwords
in the scripts and reports exist only to make the lab reproducible — never reuse them.
 
## Detection coverage
 
| Stage | Technique | MITRE ATT&CK | Detection | Report | Status |
|---|---|---|---|---|---|
| Foundations | Kerberos & NTLM baseline | – | – | [#7](./report7.md) | ✅ |
| Discovery | BloodHound attack-path mapping | T1087.002, T1069.002 | DC events | [#4](./report4.md) | ✅ |
| Credential access | Kerberoasting (RC4) | T1558.003 | 4769, Sentinel rule | [#3](./report3.md), [#5](./report5.md) | ✅ |
| Credential access | Password spraying | T1110.003 | 4771, Sentinel rule | [#4](./report4.md), [#5](./report5.md) | ✅ |
| Credential access | NTLMv1 downgrade | T1187, T1557.001, T1110.002 | 4624 `NTLM V1`, Sentinel rule | [#7](./report7.md) | ✅ |
| Discovery | BloodHound collection (detection) | T1087.002 | | | → |
| Credential access | AS-REP roasting | T1558.004 | | | → |
| Lateral movement | Pass-the-Hash | T1550.002 | Sentinel (4624 NTLM) | [#8](./report8.md) | ✅ |
| Privilege escalation | RBCD | T1098, T1550.003 | | | → |
| Domain dominance | DCSync | T1003.006 | Sentinel (4662) | [#8](./report8.md) | ✅ |
| AD CS | ESC1 | T1649 | | | → |
| Hybrid | Entra Connect sync abuse | T1556.007, T1078.004 | | | → |
 
✅ done · → planned (one technique per week)
 
## Reports
 
| # | Report | Focus |
|---|---|---|
| 3 | [Kerberoasting](./report3.md) | Attack + detection on the DC (RC4 filtering of 4769) |
| 4 | [BloodHound attack path & password spraying](./report4.md) | Attack path to Domain Admins, 4771 spray signature |
| 5 | [Detection in Microsoft Sentinel](./report5.md) | Log pipeline to Sentinel, KQL rules, entity mapping, alert grouping |
| 6 | [Detection-as-code with Terraform + CI/CD](./report6.md) | Sentinel stack in Terraform, GitHub Actions with OIDC |
| 7 | [NTLMv1 downgrade authentication](./report7.md) | Protocol-level baseline, positive/negative tests, tuning, log-source health |
| 8 | [Pass-the-Hash & DCSync](./report8.md) | Hash reuse to directory replication, 4624 NTLM context + 4662 replication signature |
 
Reports #1–#2 are in my [SOC home lab](https://github.com/thyranystrom/home-lab) (Wazuh), which this lab extends.
 
## Environment
 
| Role | Host | IP | OS |
|---|---|---|---|
| Domain controller | DC01.lab.local | 192.168.56.10 | Windows Server 2022 (Eval) |
| Domain client | DESKTOP-S3QQCUD | 192.168.56.11 | Windows 11 Enterprise (Eval) |
| Attacker | kali | 192.168.56.12 | Kali Linux |
| SIEM (primary) | Microsoft Sentinel | – | DC01 via Azure Arc + Azure Monitor Agent |
| SIEM (secondary) | wazuh-server | 192.168.56.109 | Wazuh |
 
The domain `lab.local` — users, groups and seeded weaknesses — is built by one idempotent
PowerShell script, so the lab can be torn down and rebuilt in minutes:
[`build-lab-ad.ps1`](./build-lab-ad.ps1) (~24 users, a Kerberoastable service account, a password in an
account description, a nested group path to Domain Admins, and shared weak passwords).
 
## Detection-as-code
 
The Sentinel workspace and analytics rules are defined in [Terraform](./Terraform/) and deployed through
a GitHub Actions pipeline (plan on PR, apply on merge) with secretless OIDC authentication. See [report #6](./report6.md).
 
## Key takeaways
 
- **You cannot detect what you do not log.** Kerberos auditing was off by default, and a single
  advanced-audit setting in the wrong GPO silently turned off every other subcategory.
- **A silent rule can mean "no data".** Always confirm an event exists on the source, then in the SIEM,
  before trusting a rule — and alert on missing log sources.
- **Detection is about separating signal from noise**, such as RC4 service tickets among normal 4769
  events, or NTLMv1 among NTLMv2 logons.
- **Test that the rule stays silent**, not only that it fires.
- One low-privileged domain account is enough to recover service-account credentials and find a path
  to Domain Admins.
 
## Roadmap
 
- Weekly: one new technique with a rule, tests and a report (see the coverage table).
- Older reports (#3–#5) updated to the same format as #7: negative tests, false positives and blind spots.
- All rules converted to **Sigma**.
