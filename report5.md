# INCIDENT REPORT #5 — Phase 3: Detection in Microsoft Sentinel

## Summary
This report covers **phase 3** of the AD lab: taking the attacks from reports #3
and #4 (Kerberoasting and password spraying) and **detecting them in a cloud
SIEM**. The domain controller's security logs were forwarded to **Microsoft
Sentinel**, the attacks were re-run from Kali, and the resulting events (4769 and
4771) were confirmed to arrive in Sentinel — the basis for the detection rules.

- **Goal:** build a working log pipeline (DC → Sentinel) and detect the earlier
  attacks as SIEM events.
- **Outcome:** Kerberoasting (event 4769) and password spraying (event 4771)
  confirmed in Sentinel, end to end.

## Architecture
```
Kali (attacker, host-only 192.168.56.12)
        │  attacks
        ▼
Windows DC01 (lab.local, 192.168.56.10)
        │  Security event log
        │  Azure Monitor Agent  (installed via Azure Arc)
        ▼
Log Analytics workspace  (law-adlab)
        ▼
Microsoft Sentinel  — KQL detection rules
```
The DC was given a second NIC (NAT) for outbound access to Azure; the host-only
network is kept for the lab, so attack traffic never leaves the lab — only the
log agent reaches the cloud.

## Build steps
1. **Azure subscription.** A personal Azure account was used. (The university
   tenant blocked resource creation via an Azure Policy — `RequestDisallowedByPolicy`
   on a "Decomissioned" management group — so a personal subscription in a clean
   directory was required.) A $10 budget alert was set as a cost guardrail.
2. **Workspace + Sentinel.** Created resource group `rg-adlab`, Log Analytics
   workspace `law-adlab`, and enabled Microsoft Sentinel on it.
3. **DC internet.** Added a NAT adapter to the DC in VirtualBox so the agent can
   reach Azure; verified with `Test-NetConnection www.microsoft.com -Port 443`.
4. **Azure Arc.** Onboarded DC01 to Azure with the Azure Connected Machine agent
   (Arc), so a non-Azure VM can send data in.
5. **Data connector.** Installed the **Windows Security Events** solution from the
   Content hub, then created a **Data Collection Rule** (`dcr-adlab`) using
   *Windows Security Events via AMA*, targeting DC01, collecting **All Security
   Events**. This auto-installs the Azure Monitor Agent on the DC.

## Audit prerequisite
As in report #4, the Kerberos authentication subcategory is **not audited by
default**. It was enabled on the DC so that 4768/4771 are generated:
```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
```

## Verification
After ~15–20 minutes the agent began streaming logs. Baseline logon events
(4624, 4634, 4672) confirmed the pipeline was live:
```kql
SecurityEvent
| summarize count() by EventID
| sort by count_ desc
```
The attacks were then re-run from Kali (with the Kali clock synced to the DC to
satisfy Kerberos), and the attack events appeared in Sentinel within ~1–2 minutes:
```kql
SecurityEvent
| where EventID in (4769, 4771)
| sort by TimeGenerated desc
```

### Evidence — Kerberoasting (event 4769) in Sentinel
![Kerberoasting event 4769 in Microsoft Sentinel](images/sentinel-4769-kerberoasting.png)

A Kerberos **service ticket** request (4769) from DC01.lab.local — the server-side
trace of the Kerberoasting in report #3.

### Evidence — Password spraying (event 4771) in Sentinel
![Password spraying event 4771 in Microsoft Sentinel](images/sentinel-4771-spray.png)

A Kerberos **pre-authentication failure** (4771) from DC01.lab.local — the
server-side trace of the password spray in report #4.

## Detection rules (KQL)
The PowerShell filters from reports #3 and #4 translate directly into KQL. One
lesson while building these: the ticket encryption type is **not** a parsed
column in the `SecurityEvent` table — it lives in the raw `EventData` XML
(`<Data Name="TicketEncryptionType">0x17</Data>`), so it is pulled out with
`extract()`. These are the final, verified rules, saved as scheduled Analytics
rules.

**Kerberoasting (4769 + RC4), T1558.003:**
```kql
SecurityEvent
| where EventID == 4769
| extend TicketEncryptionType = extract("<Data Name=\"TicketEncryptionType\">([^<]+)</Data>", 1, EventData)
| where TicketEncryptionType == "0x17"        // RC4 = Kerberoasting (normal tickets are 0x12 AES)
| where ServiceName !endswith "$"
| where ServiceName != "krbtgt"
| project TimeGenerated, Account, ServiceName, TicketEncryptionType, IpAddress, Computer
```

![Kerberoasting rule returning the RC4 (0x17) ticket for svc_sql](images/kql-kerberoasting-rule.png)

**Password spraying (many 4771 from one source), T1110.003:**
```kql
SecurityEvent
| where EventID == 4771
| extend Status = extract("<Data Name=\"Status\">([^<]+)</Data>", 1, EventData)
| where Status == "0x18"                       // bad password
| summarize FailedAccounts = dcount(TargetAccount), Accounts = make_set(TargetAccount)
    by IpAddress, bin(TimeGenerated, 10m)
| where FailedAccounts >= 5
```

![Spray rule returning 5 failed accounts from one source](images/kql-spray-rule.png)

The spray query returns the signature exactly: 5 distinct accounts
(anna, erik, sara, karl, emma) failing from a single source in one 10-minute
window — while the two valid accounts (johan, lisa) are absent because they
succeeded.

## Automated incidents
Both queries were saved as scheduled **Analytics rules** (run every 5 minutes,
look back 1 hour) with incident creation enabled. Re-running the attacks caused
the rules to fire alerts and raise incidents automatically.

Alerts generated by the rules (`SecurityAlert` table):

![SecurityAlert table showing Kerberoasting and password spraying alerts](images/sentinel-alerts.png)

## Tuning note (alert fatigue) — before / after

The resulting incidents in Microsoft Sentinel / the Defender portal:

![Active incidents showing Kerberoasting and Password spraying cases](images/sentinel-incidents.png)

The first run produced a flood of near-duplicate incidents: the spray fires one alert per 10-minute window, and across repeated test runs this built up to 18 active cases for what is really two attacks (see the incidents screenshot above). In production that is noise that buries the signal.

The fix is alert grouping (rule → Incident settings → group alerts triggered by the rule into a single incident, within a time window). After enabling it and re-running the attacks, the same two attacks collapse to 2 incidents — one Kerberoasting, one Password spraying:

![Incidents after alert grouping: 2 cases instead of 18](images/Sk%C3%A4rmbild%202026-11-29%20142350.png)

Before: 18 cases. After: 2. Reducing noise without missing the attack is the core of good detection — the same principle as triaging false positives in the SAST scanner (report earlier in this portfolio). Both rules also have entity mapping (account, source IP), so an analyst can pivot from an incident to everything else involving that account or address.

## MITRE ATT&CK (detection coverage)
| Attack | Event | Technique |
|---|---|---|
| Kerberoasting | 4769 (RC4) | T1558.003 |
| Password spraying | 4771 (0x18) | T1110.003 |

## Result
End-to-end detection works: **attack (Kali) → log (DC) → SIEM (Sentinel) → KQL
analytics rule → automatic incident.** Both attacks from reports #3 and #4 are
now detected and raised as incidents without any manual step.

## Next steps
- Enable **alert grouping** on both rules to collapse duplicate spray incidents.
- Phase 4: manage the Sentinel workspace and analytics rules as **Terraform**
  (detection-as-code), so the whole detection stack is reproducible from code.

## Notes
- Lab only, isolated network. Passwords shown are deliberately weak lab values.
- The DC's clock was corrected (timezone set to *W. Europe Standard Time*) so
  event timestamps line up with Sentinel's UTC timeline.
