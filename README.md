git# Log Analysis: Unauthorized Account Creation and Persistence

## Project Overview

This hands-on SOC investigation analyzes Windows Security and Sysmon telemetry in Microsoft Sentinel to identify suspicious authentication, discovery, execution, persistence, privilege escalation, and defense-evasion activity.

The investigation began with a Microsoft Defender for Endpoint incident and was validated through KQL threat hunting across Windows event logs.

## Incident Verdict

| Field | Assessment |
|---|---|
| **Verdict** | **True Positive** |
| **Affected host** | `PC-Win10.iesegbue.com` |
| **Compromised account** | `iesegbue.com\ewilliams` |
| **Source address** | `10.10.10.50` |
| **Primary techniques** | Valid account access, remote execution, local account creation, privilege escalation, and hidden-account configuration |
| **Overall risk** | High |

## Executive Summary

The investigation identified a confirmed unauthorized compromise of the Windows workstation `PC-Win10.iesegbue.com`. The account `iesegbue.com\ewilliams` successfully logged in through a network logon from `10.10.10.50`, while surrounding Windows Event IDs showed repeated failed authentication attempts followed by successful access.

After gaining access, the threat actor used remote PowerShell through WinRM and executed discovery commands to enumerate the current user and host configuration. The actor then used `net.exe` to create two rogue local accounts, `Helpdesk_Admin` and `Helpdesk_Admin1`, and added both accounts to the local Administrators group. Registry changes were also made under `SpecialAccounts\UserList` to hide the accounts from the normal login screen.

These actions represent a complete intrusion chain involving initial access, discovery, remote execution, persistence, privilege escalation, and defense evasion. The activity should be treated as a confirmed compromise requiring endpoint isolation and credential remediation.

## Investigation Workflow

1. **Triage the incident**
   - Review the Microsoft Defender case details and related entities.
   - Identify the host, affected account, alert severity, and related MITRE ATT&CK techniques.

2. **Search authentication telemetry**
   - Correlate Windows Security Events 4624, 4625, and 4648.
   - Distinguish failed logons from the successful network logon.

3. **Validate discovery activity**
   - Investigate `whoami.exe` and `systeminfo.exe` process activity.
   - Confirm the source account and process identifiers.

4. **Trace execution and account changes**
   - Correlate WinRM, PowerShell, `net.exe`, and `net1.exe` activity.
   - Identify account creation and local-group membership changes.

5. **Confirm defense evasion**
   - Review command lines and Registry activity related to `SpecialAccounts\UserList`.
   - Determine whether attacker-created accounts were hidden from the login screen.

## Key Evidence

| Investigation Stage | Evidence | Analyst Interpretation |
|---|---|---|
| Case triage | Microsoft Defender case `ID 48: New User Creation - Persistence` | Confirms a high-signal security incident involving account creation and persistence |
| Initial access | Multiple 4625 failed logons followed by a 4624 successful network logon from `10.10.10.50` | Indicates attempted password guessing and a later successful account compromise |
| Discovery | `whoami.exe` and `systeminfo.exe` execution | The actor enumerated user context, privileges, and host configuration |
| Execution | `Wsmprovhost.exe` spawning PowerShell-related tooling and `net.exe` | Confirms remote interactive execution through WinRM |
| Persistence | Creation of `Helpdesk_Admin` and `Helpdesk_Admin1` | Creates durable local-account access on the endpoint |
| Privilege escalation | Both accounts added to the local Administrators group | Grants administrative privileges to attacker-created accounts |
| Defense evasion | Registry values added under `SpecialAccounts\UserList` | Attempts to conceal rogue accounts from the login screen |

## Attack Timeline & MITRE ATT&CK Mapping

| Time (UTC) | Stage | Activity | MITRE ATT&CK |
|---|---|---|---|
| `2026-12-06T14:08:39.422Z` | Credential Access & Initial Access | User iesegbue.com\ewilliams was compromised via brute-force password guessing and accessed remotely (Logon Type 3) from 10.10.10.50. | T1110.001 (Brute Force: Password Guessing)<br>T1078.002 (Valid Accounts: Domain Accounts) |
| `2026-12-06T14:13:40.000Z` | Discovery | Executed whoami.exe (0x16b63aa) to enumerate current user context and privileges. | T1033 (System Owner/User Discovery) |
| `2026-12-06T14:27:25.000Z` | Discovery | Executed systeminfo.exe (0x16e7e13) to gather host OS and configuration details. | T1082 (System Information Discovery) |
| `2026-12-06T17:11:12.000Z` | Lateral Movement & Execution | Remote WinRM PowerShell host (Wsmprovhost.exe, 0x18ac45a) spawned net.exe -> net1.exe. | T1021.006 (Remote Services: Windows Remote Management)<br>T1059.001 (Command and Scripting Interpreter: PowerShell) |
| `2026-12-06T17:12:12.260Z` | Persistence | Created rogue local user account Helpdesk_Admin. | T1136.001 (Create Account: Local Account) |
| `2026-12-06T17:12:36.359Z` | Privilege Escalation & Persistence | Added Helpdesk_Admin to the local Administrators group. | T1098.007 (Account Manipulation: Additional Local or Domain Groups) |
| `2026-12-06T17:12:53.901Z` | Defense Evasion | Modified Windows Registry keys to hide the newly created account from the login screen. | T1564.002 (Hide Artifacts: Hidden Users) |
| `2026-12-06T21:23:26.890Z` | Persistence | Created a second rogue local user account Helpdesk_Admin1. | T1136.001 (Create Account: Local Account) |
| `2026-12-06T21:23:57.789Z` | Privilege Escalation & Persistence | Added Helpdesk_Admin1 to the local Administrators group. | T1098.007 (Account Manipulation: Additional Local or Domain Groups) |
| `2026-12-06T21:24:16.156Z` | Defense Evasion | Added SpecialAccounts Registry keys to hide Helpdesk_Admin1. | T1564.002 (Hide Artifacts: Hidden Users) |

## Investigation Screenshots

### 1 - Case Management

<img src="images/1.Case%20management.png" alt="Microsoft Defender case management" width="100%">

**Case management and triage**

The incident is marked true positive and assigned to a case owner. Related events show local-user creation and use of `net.exe` to add the rogue account to the Administrators group.

### 2 - Valid Account and Initial Access

<img src="images/2.%20valid%20account%20and%20initial%20access.png" alt="Valid account and initial access" width="100%">

**Valid-account access**

The authentication timeline shows repeated Event ID 4625 failures from `10.10.10.50`, followed by successful Event ID 4624 network-logon activity for `iesegbue.com\ewilliams`.

### 3 - All Active Sessions

<img src="images/3.%20All%20Active%20Sessions%20on%20device.png" alt="Active sessions" width="100%">

**Active-session and logon-time discovery**

The KQL query and results confirm the relevant network-logon activity and user sessions associated with the compromised account.

### 4A - Discovery: System Information

<img src="images/4.%20Discovery%20Sysinfo.png" alt="System information discovery" width="100%">

**Host discovery**

The `systeminfo.exe` command was executed during the investigation window, showing that the threat actor collected host and operating-system configuration information.

### 4B - Discovery: Current User

<img src="images/4.%20Discovery%20whoami.png" alt="Current-user discovery" width="100%">

**User discovery**

The `whoami.exe` process and associated network source were identified. This validates system-owner and privilege-context discovery from the compromised endpoint.

### 5 - Execution and Persistence

<img src="images/5.%20Execution%20and%20Persistence,%20Priveledge%20Escalation,%20Defense%20Evasion.png" alt="Execution, persistence, escalation, and defense evasion" width="100%">

**Execution and persistence chain**

The evidence shows remote WinRM/PowerShell execution, `net.exe` account creation, Administrators-group membership changes, and `SpecialAccounts` Registry modifications to hide the accounts.

## Recommendations

### Immediate Containment

- Isolate `PC-Win10.iesegbue.com` from the network.
- Disable `Helpdesk_Admin` and `Helpdesk_Admin1`.
- Remove unauthorized accounts from the local Administrators group.
- Reset and revoke sessions for `iesegbue.com\ewilliams`.
- Block or investigate the source address `10.10.10.50`.

### Eradication and Recovery

- Remove unauthorized account entries and hidden-account Registry values.
- Confirm that no additional rogue accounts or persistence mechanisms exist.
- Review WinRM, Remote Management Users, and PowerShell activity across the environment.
- Perform a full malware and persistence scan before reconnecting the host.

### Preventive Controls

- Require multifactor authentication for privileged and remote access.
- Restrict WinRM and PowerShell remoting to approved administrative systems.
- Apply least privilege to domain and local accounts.
- Create detections for rapid account creation followed by Administrators-group changes.
- Alert on `SpecialAccounts\UserList` Registry modifications.
