# Detection REPORT #8 — Pass-the-Hash and DCSync
 
## Alert summary
 
- **Attack type:** credential reuse (Pass-the-Hash) leading to directory replication (DCSync)
- **Affected objects:** `DC01.lab.local`, accounts `testuser` and `Administrator`, ultimately the `krbtgt` account
- **Source:** `192.168.56.12` (Kali)
- **Privilege required:** a stolen NT hash; no plaintext password at any step
- **Result:** krbtgt hash extracted via directory replication — enough to forge Golden Tickets
- **MITRE ATT&CK techniques:** T1550.002, T1003.006
 
## Lab environment
 
| Role | Host | IP | OS |
|---|---|---|---|
| Domain controller | DC01.lab.local | 192.168.56.10 | Windows Server 2022 (Build 20348) |
| Workstation | DESKTOP-S3QQCUD | 192.168.56.11 | Windows 11 Enterprise |
| Attacker | kali | 192.168.56.12 | Kali Linux |
| SIEM | Microsoft Sentinel | – | DC01 via Azure Arc + Azure Monitor Agent |
 
## Initial access: how a real attacker reaches this point
 
This report starts from a stolen hash, not a password.
 
1. The attacker has a foothold on a host and local admin on it (phishing + local privilege escalation — out of scope here).
2. From that host they dump credentials from memory (LSASS) or the SAM, obtaining NT hashes.
3. They reuse a hash to authenticate elsewhere, with no need to crack it (Pass-the-Hash).
4. If a reused hash belongs to a privileged account, they can request directory replication and pull every secret in the domain, including `krbtgt` (DCSync).
 
**Defensive relevance:** the hash is as good as the password. Pass-the-Hash looks almost identical to a normal NTLM logon, so it is detected by context. DCSync, by contrast, has a sharp signature: a non-DC account exercising the directory-replication right.
 
> **Lab note:** the NT hashes used below were seeded once from the DC to simulate credential theft. In the chain itself no plaintext password is used — every step authenticates with `-hashes :`.
 
## Attack walkthrough (reproducible)
 
```bash
# 1. Pass-the-Hash: authenticate to SMB with the NT hash only, no password
impacket-smbclient -hashes :<TESTUSER_NT_HASH> lab.local/testuser@192.168.56.10
 
# 2. DCSync: pull the krbtgt hash using the Administrator hash (Pass-the-Hash), no password
impacket-secretsdump -hashes :<ADMIN_NT_HASH> 'lab.local/Administrator@192.168.56.10' -just-dc-user krbtgt
```
 
The DCSync step uses the DRSUAPI replication method — the DC is asked to replicate secrets as if to another domain controller:
 
![DCSync via DRSUAPI](images/report8-dcsync-attack.png)
 
Both attacks confirmed first in DC01's local Security log — 4624 (Pass-the-Hash) and 4662 (DCSync):
 
![Local verification on DC01](images/report8-local-verification.png)
 
## Operational notes
 
- **Pass-the-Hash needs no password and no admin on the target** to authenticate — any valid hash works for the logon itself.
- **DCSync requires replication rights** (normally Domain Admin). Here the Administrator hash was used; a real attacker reaches this after escalating.
- **`WorkstationName` was empty (`-`)** in the Pass-the-Hash logon — `impacket-smbclient` sends no workstation name. A blank workstation name on an NTLM network logon is itself a weak indicator of a tool rather than a real client.
- **4662 stores the replication right in the `Properties` field, not `EventData`** — filter on `Properties`, not on the raw event XML.
 
## Severity
 
**Critical.** DCSync against `krbtgt` yields the key that signs every TGT in the domain. With it an attacker can forge Golden Tickets and impersonate any user indefinitely. Pass-the-Hash on its own is High when the account is privileged.
 
## Detection
 
### Audit prerequisite
 
- **Logon/Logoff → Logon:** Success (4624) — for Pass-the-Hash
- **DS Access → Directory Service Access:** Success (4662) — for DCSync
- A SACL auditing *Replicating Directory Changes* must exist on the domain object (default on domain controllers).
 
### Pass-the-Hash
 
```kusto
SecurityEvent
| where EventID == 4624                           // Successful logon
| where AuthenticationPackageName == "NTLM"       // NTLM, not Kerberos
| where LogonTypeName == "3 - Network"            // Remote network logon
| where Account !endswith "$"                     // A user, not a computer account
| project TimeGenerated, Account, WorkstationName, IpAddress
// NTLM network logon from an unusual source, or by an account that normally uses Kerberos,
// is a Pass-the-Hash indicator (T1550.002). Correlate with IpAddress — WorkstationName is attacker-controlled.
```
Pass-the-Hash cannot be confirmed from a single event; it is detected by deviation from a baseline (unusual source IP, NTLM where Kerberos is normal, blank workstation name). This is where UEBA and watchlists of known service accounts reduce false positives.
 
![Pass-the-Hash in Sentinel](images/report8-pth-sentinel.png)
 
### DCSync
 
```kusto
SecurityEvent
| where EventID == 4662                           // An operation was performed on an AD object
| where Properties has "1131f6aa"                 // DS-Replication-Get-Changes — the DCSync replication right
| where Account !endswith "$"                      // Exclude computer accounts; real DCs ($) replicate legitimately
| project TimeGenerated, Account, ObjectName, AccessMask
// A non-DC account exercising the directory-replication right = DCSync (credential dumping, T1003.006)
```
 
![DCSync in Sentinel](images/report8-dcsync-sentinel.png)
 
| Test | Expected | Result |
|---|---|---|
| Pass-the-Hash from Kali | 4624 NTLM type 3, non-DC account | ✅ testuser, 192.168.56.12 |
| DCSync from Kali | 4662 with replication right, non-DC account | ✅ 6 events, Administrator |
| Normal DC replication | no match (computer account excluded) | ✅ rule silent |
 
**Blind spots:** Pass-the-Hash is hard to distinguish from legitimate NTLM without a behavioural baseline. DCSync detection depends on the SACL being present and DS Access auditing enabled.
 
## Remediation
 
- **Contain the krbtgt exposure:** reset the `krbtgt` password twice (with time between) to invalidate forged Golden Tickets.
- **Limit replication rights:** audit who holds *Replicating Directory Changes* / *…All* on the domain; it should be domain controllers only.
- **Reduce hash exposure:** enable Credential Guard, restrict local admin, and use LAPS so a dumped hash does not unlock other hosts.
- **Require SMB signing and disable NTLM where possible** to cut off Pass-the-Hash paths.
- **Alert on DCSync by non-DC principals** as a high-severity rule — there is no benign reason for it.
 
## MITRE ATT&CK
 
| Technique | ID | Stage |
|---|---|---|
| Use Alternate Authentication Material: Pass the Hash | T1550.002 | Lateral Movement |
| OS Credential Dumping: DCSync | T1003.006 | Credential Access |
 
## Tools used
 
`impacket-smbclient` `impacket-secretsdump` `auditpol` `Microsoft Sentinel`
