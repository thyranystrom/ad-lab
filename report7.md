# Detection report #7 — NTLMv1 downgrade authentication

## Alert summary

- **Attack type:** NTLMv1 authentication (protocol downgrade) against a domain controller
- **Affected objects:** `DC01.lab.local`, user `testuser`
- **Source:** `192.168.56.12` (Kali), reported workstation name `KALI`
- **Privilege required:** any valid domain account; no admin rights
- **Result:** DC01 accepted NTLMv1 with default settings (`STATUS_SUCCESS`)
- **MITRE ATT&CK techniques:** T1187, T1557.001, T1110.002, T1550.002

## Lab environment

| Role | Host | IP | OS |
|---|---|---|---|
| Domain controller | DC01.lab.local | 192.168.56.10 | Windows Server 2022 (Build 20348) |
| Workstation | DESKTOP-S3QQCUD | 192.168.56.11 | Windows 11 Enterprise |
| Attacker | kali | 192.168.56.12 | Kali Linux |
| SIEM (primary) | Microsoft Sentinel | – | DC01 via Azure Arc + Azure Monitor Agent |
| SIEM (secondary) | wazuh-server | 192.168.56.109 | Wazuh 4.14.5 |

## Initial access: how a real attacker reaches this point

An attacker does not need to break anything to obtain an NTLMv1 response. They need:

1. A position on the internal network — a phished workstation, a compromised server, or a rogue device.
2. A way to make a victim authenticate to them — LLMNR/NBT-NS poisoning, or coercing a server to connect back.
3. A victim that answers with NTLMv1 — a legacy device, a misconfigured client, or a server that still accepts it.
4. A chosen server challenge and no Extended Session Security, which lets the NTLMv1 response be turned back into the victim's NT hash.

**Full chain:** network foothold → poison or coerce → capture NTLMv1 → recover NT hash → Pass-the-Hash as the victim. If the victim is a computer account such as a domain controller, this can end in full domain compromise.

**Defensive relevance:** NTLMv1 should not exist in a modern domain. Every NTLMv1 logon is either a legacy system that needs replacing or an attempted downgrade. The detection is what finds those sources before NTLMv1 can safely be switched off.

## Timeline

- Captured Kerberos (AS-REQ/AS-REP/TGS-REQ/TGS-REP) and NTLM between Kali and DC01 in Wireshark.
- Established the baseline: Kerberos with AES256, and NTLMv2 with a 278-byte NT response.
- Forced NTLMv1 from Kali. DC01 accepted it and logged 4624 with `LmPackageName = NTLM V1`.
- Built, saved and tested the Sentinel analytics rule. Incident raised (ID 86).

## Attack walkthrough (reproducible)

All traffic captured in Wireshark on Kali (`eth0`, promiscuous mode allowed on the host-only adapter).

Note on credentials: testuser is a lab account, so I already knew its password. A real attacker starts from valid credentials obtained another way — password spraying or brute force (T1110), phishing (T1566), credentials dumped from a compromised host (T1003), or responses captured and cracked offline from an earlier NTLM/Kerberos interaction. Any domain user is enough; no privileges are required for the steps below.

### Part A — Kerberos baseline

```bash
sudo ntpdate -u 192.168.56.10
impacket-getTGT lab.local/testuser -dc-ip 192.168.56.10
export KRB5CCNAME=testuser.ccache
impacket-getST -k -no-pass -spn cifs/DC01.lab.local lab.local/testuser -dc-ip 192.168.56.10
impacket-describeTicket 'testuser@cifs_DC01.lab.local@LAB.LOCAL.ccache'
```

The TGT is encrypted with the krbtgt key (`kvno 2`) and the service ticket with the DC01$ key (`kvno 3`); neither can be read without that account's key. This is the basis for Golden Tickets (krbtgt) and Silver Tickets (service account — no 4769 on the DC).

### Part B — NTLMv2 baseline

```bash
smbclient //192.168.56.10/SYSVOL -U 'LAB\testuser' --use-kerberos=off -c 'ls'
```

```
NEGOTIATE  Kali -> DC01  only NTLM offered; client reports "Version 6.1 (Build 0)", no workstation name
CHALLENGE  DC01 -> Kali  server challenge fd8aa9c901171189
                         Target Info: LAB / DC01 / lab.local, Version 10.0 (Build 20348)
AUTH       Kali -> DC01  User: testuser  Domain: LAB  Host: KALI
                         NT response length: 278 bytes (NTLMv2)
```

### Part C — NTLMv1 downgrade

```bash
smbclient //192.168.56.10/SYSVOL -U 'LAB\testuser' --use-kerberos=off --option='client ntlmv2 auth=no' -c 'ls'
```

AUTH message: NT response **24 bytes**, LM response = 8-byte client challenge followed by zeros, *Extended Session Security* flag set — NTLMv1-ESS. Session setup response from DC01: `STATUS_SUCCESS`.

Both logons on DC01, side by side — only `LmPackageName` differs:

![NTLM V1 and V2 on DC01](images/week1-dc01-ntlm-v1-v2.png)

**Note on NTLMv1-ESS:** the test produced NTLMv1 *with* Extended Session Security (ESS). With ESS, the client challenge is mixed into the response, so the chosen-server-challenge attack — where an NTLMv1 response can be converted back into the NT hash — does not apply directly. Attackers therefore also try to make clients drop ESS (for example with Responder). The finding stands either way: DC01 accepts NTLMv1, and any client that can be made to send NTLMv1 without ESS exposes a response that can be turned into the user's NT hash.

## Operational notes

- **A silent rule can mean "no data".** Sentinel had received nothing from DC01 for 2.5 weeks. Always confirm the event exists on the source, then in the SIEM, before trusting a rule.
- **Do not use *Save state* on a DC running AMA.** The agent processes kept running after resume but never reconnected to Azure. Only a full reboot fixed it, and data took ~30 minutes to arrive afterwards. A scheduled task now restarts AMA 5 minutes after boot.
- **One GPO setting can turn off all auditing.** Configuring a single advanced audit subcategory in the Default Domain Policy replaced the DC's local audit policy, so every subcategory not in that GPO (including Kerberos) became *No Auditing*.
- **`WorkstationName` is set by the client** in the AUTH message and can be spoofed; correlate with `IpAddress`.

## Severity

**Medium. High if the account is privileged or the source is unknown.**
A single NTLMv1 logon is not a compromise, but it shows that the domain accepts a protocol whose responses can be turned into NT hashes. Combined with poisoning or coercion it is a direct path to Pass-the-Hash. That DC01 accepts NTLMv1 with default settings is itself a finding.

## Detection

### Audit prerequisite

Enabled on the domain controllers, in one GPO (Default Domain Controllers Policy):
- **Logon/Logoff → Logon:** Success, Failure (4624, 4625)
- **Account Logon → Credential Validation:** Success, Failure (4776)
- **Account Logon → Kerberos Authentication Service / Service Ticket Operations:** Success, Failure (4768, 4769)

### Detection logic

```kusto
SecurityEvent
| where EventID == 4624
| where AuthenticationPackageName == "NTLM" and LmPackageName == "NTLM V1"
| where TargetUserName != "ANONYMOUS LOGON"
| project TimeGenerated, Computer, TargetUserName, WorkstationName, IpAddress
```

Scheduled analytics rule: run every 5 minutes, 30-minute lookback, alert on more than 0 results. Entities: Account (Name → `TargetUserName`), Host (HostName → `Computer`), IP (Address → `IpAddress`). Alert grouping is enabled per Account + Host within 30 minutes, so overlapping runs update the same incident instead of creating duplicates.

The NTLMv1 event in Sentinel, and the incident the rule raised:

![NTLMv1 event in Sentinel](images/week1-sentinel-ntlmv1.png)
![NTLMv1 incident](images/week1-ntlmv1-incident.png)

| Test | Expected | Result |
|---|---|---|
| NTLMv1 from Kali | 4624 NTLM V1, alert | ✅ incident ID 86 |
| NTLMv2 from Kali | 4624 NTLM V2, no match | ✅ rule silent |
| Kerberos logon | no match | ✅ |

**Known false positives:** `ANONYMOUS LOGON` null sessions (excluded), legacy printers, NAS devices, old applications.
**Blind spots:** `WorkstationName` can be spoofed — correlate with `IpAddress`. NTLM logons to member servers are only visible if those servers' logs are collected. No data at all if the agent or auditing fails, which is why a log-source health rule is needed.

## Remediation

- **Find every NTLMv1 source first:** run the detection for a period and review each hit; treat unknown sources as hostile.
- **Then block NTLMv1 on the DCs:** set *Network security: LAN Manager authentication level* to *Send NTLMv2 response only. Refuse LM & NTLM* (`LmCompatibilityLevel = 5`) via GPO.
- **Remove the capture paths:** disable LLMNR and NBT-NS, and require SMB signing on member servers.
- **Keep audit policy in one GPO per scope:** never mix advanced audit settings in the Default Domain Policy with DC-specific settings.
- **Monitor log source health:** alert on missing heartbeats from every DC.
- **Shut down lab DCs properly:** no *Save state* on machines running the Azure Monitor Agent.

## MITRE ATT&CK

| Technique | ID | Stage |
|---|---|---|
| Forced Authentication | T1187 | Credential Access |
| LLMNR/NBT-NS Poisoning and SMB Relay | T1557.001 | Credential Access |
| Password Cracking | T1110.002 | Credential Access |
| Pass the Hash | T1550.002 | Lateral Movement |

## Tools used

`Wireshark` `impacket-getTGT` `impacket-getST` `impacket-describeTicket` `smbclient` `auditpol` `Microsoft Sentinel` `Azure Monitor Agent`
