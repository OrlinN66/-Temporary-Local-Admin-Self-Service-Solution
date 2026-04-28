# Temporary Local Admin — Self-Service Solution

Provides time-limited local administrator access to end users through a corporate Power App portal, managed entirely via Microsoft Intune on Entra ID joined devices. No approval workflow — the user clicks a button, provides a reason, and access is automatically revoked after the configured duration.

---

## Architecture overview

```
User clicks button in Power App
          │
          ▼
Power Automate flow
  ├─ 1. Receives user UPN + reason from Power App
  ├─ 2. Looks up device ID via Graph API
  ├─ 3. Runs Stage-TempAdminRequest.ps1 on device  ──► writes pending_request.json
  ├─ 4. Waits ~30 seconds
  ├─ 5. Triggers Grant-TempLocalAdmin remediation   ──► reads reason, grants access
  └─ 6. (Optional) Logs to SharePoint audit list
          │
          ▼
Device (runs as SYSTEM)
  Grant-TempLocalAdmin.ps1
  ├─ Reads reason from pending_request.json
  ├─ Detects logged-in user automatically
  ├─ Adds user to local Administrators
  ├─ Creates Scheduled Task: RemoveTempAdmin_<user>
  └─ Logs to file + Windows Event Log
          │
          ▼ (after $Hours)
  Scheduled Task fires
  └─ Auto-generated removal script runs
     ├─ Removes user from local Administrators
     ├─ Deletes the Scheduled Task
     └─ Deletes itself
```

---

## Files

| File | Purpose |
|---|---|
| `Grant-TempLocalAdmin.ps1` | Grants temporary admin access and schedules automatic revocation |
| `Revoke-TempLocalAdmin.ps1` | Revokes access immediately — single user or all non-built-in accounts |
| `Stage-TempAdminRequest.ps1` | Writes the user's reason to disk before the grant script runs |

---

## Script 1 — Grant-TempLocalAdmin.ps1

### What it does

1. **Reads the justification reason** from `pending_request.json` (written by `Stage-TempAdminRequest.ps1` via Power Automate). Falls back to the `-Reason` parameter, then to `"No reason provided"`.
2. **Detects the logged-in user** automatically — no hardcoded username. Uses WMI to query the owner of `explorer.exe`. Falls back to `quser` if WMI returns nothing.
3. **Resolves the account format** to the correct WinNT path used by the local Administrators group:
   - Entra ID joined → `AzureAD\username`
   - On-prem / hybrid domain → `DOMAIN\username`
4. **Checks for existing membership** — exits cleanly with code 0 if the user is already an admin.
5. **Adds the user** to the local Administrators group via ADSI.
6. **Generates a removal script** at `C:\ProgramData\TempLocalAdmin\Scripts\RemoveTempAdmin_<user>.ps1`. This script is self-contained: it removes the user, deletes the Scheduled Task, and deletes itself after running.
7. **Creates a Scheduled Task** (`RemoveTempAdmin_<user>`) that:
   - Runs as SYSTEM with highest privileges
   - Fires once at `now + $Hours`
   - Has `StartWhenAvailable = true` — fires even if the device was off at the scheduled time
   - Runs on battery (not blocked by power state)
8. **Rollback on failure** — if the Scheduled Task cannot be created, the user is immediately removed from Administrators before the script exits with code 1.
9. **Logs** the grant (with reason and expiry time) to the log file and Windows Event Log.

### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Hours` | int | `4` | Duration of admin access. Min: 1, Max: 24 |
| `-Reason` | string | `''` | Justification text. Usually injected via staging file instead |

### Usage

```powershell
# Triggered by Intune Remediation (no parameters needed — defaults apply)
.\Grant-TempLocalAdmin.ps1

# Override duration
.\Grant-TempLocalAdmin.ps1 -Hours 2

# Pass reason directly (bypasses staging file)
.\Grant-TempLocalAdmin.ps1 -Hours 4 -Reason "Software installation for project X"
```

---

## Script 2 — Revoke-TempLocalAdmin.ps1

### What it does

Removes a user (or all non-built-in users) from the local Administrators group and cleans up all associated artefacts.

**Single-user mode** (`-UserPrincipalName`):
1. Resolves the UPN or `DOMAIN\username` to the internal account identifier.
2. Checks membership — exits cleanly with code 0 if the user is not an admin.
3. Removes the user from local Administrators via ADSI.
4. Deletes the associated Scheduled Task (`RemoveTempAdmin_<user>`).
5. Deletes the associated auto-generated removal script from `Scripts\`.
6. Logs the revocation to the log file and Windows Event Log.

**Remove-all mode** (`-RemoveAll`):
1. Enumerates all members of the local Administrators group.
2. Skips group entries (e.g. `Domain Admins`) — only processes user objects.
3. Skips built-in accounts using two protection layers:
   - Name pattern matching (`Administrator`, `SYSTEM`, `NT AUTHORITY\*`, `BUILTIN\*`, `Domain Admins`)
   - SID matching against well-known SIDs (`S-1-5-18`, `S-1-5-19`, `S-1-5-20`, `S-1-5-32-544`)
4. Removes all remaining user accounts.
5. Deletes **all** `RemoveTempAdmin_*` Scheduled Tasks.
6. Deletes all auto-generated removal scripts from `Scripts\`.

### Parameters

| Parameter | Type | Description |
|---|---|---|
| `-UserPrincipalName` | string | UPN (`user@domain.com`) or `DOMAIN\username` to remove |
| `-RemoveAll` | switch | Remove all non-built-in accounts from local Administrators |

The two parameters are mutually exclusive. Running the script with neither parameter prints usage instructions and exits with code 1.

### Usage

```powershell
# Remove a specific Entra ID user
.\Revoke-TempLocalAdmin.ps1 -UserPrincipalName "john.doe@company.com"

# Remove a specific on-prem domain user
.\Revoke-TempLocalAdmin.ps1 -UserPrincipalName "CORP\jdoe"

# Remove all non-built-in accounts (emergency / end-of-day cleanup)
.\Revoke-TempLocalAdmin.ps1 -RemoveAll
```

---

## Script 3 — Stage-TempAdminRequest.ps1

### What it does

A lightweight helper script that Power Automate runs on the device **before** triggering the grant remediation. Its only job is to write the user's reason (and requester UPN) to a JSON file so the grant script can log it.

Power Automate performs a string replacement on the script content before uploading:
- `REASON_PLACEHOLDER` → the text the user typed in the Power App
- `REQUESTEDBY_PLACEHOLDER` → the UPN of the portal user making the request

The file written is `C:\ProgramData\TempLocalAdmin\pending_request.json`:
```json
{
  "Reason": "Need to install driver for printer",
  "RequestedBy": "john.doe@company.com",
  "Timestamp": "2026-04-28 09:15:00"
}
```

The grant script reads this file, logs the reason, and deletes the file immediately so stale data cannot affect a subsequent request.

---

## Shared infrastructure

### File system paths

| Path | Created by | Purpose |
|---|---|---|
| `C:\ProgramData\TempLocalAdmin\` | All scripts | Root directory |
| `C:\ProgramData\TempLocalAdmin\TempLocalAdmin.log` | All scripts | Unified log file |
| `C:\ProgramData\TempLocalAdmin\pending_request.json` | Stage script | Passes reason to grant script |
| `C:\ProgramData\TempLocalAdmin\Scripts\RemoveTempAdmin_<user>.ps1` | Grant script | Auto-generated per-user removal script |

### Windows Event Log

| Event ID | Script | Meaning |
|---|---|---|
| `1000` | Grant | Access granted — includes user, duration, expiry time, reason |
| `1001` | Revoke / removal script | Access revoked |

- **Log:** Application
- **Source:** TempLocalAdmin

View in Event Viewer: `eventvwr.msc` → Windows Logs → Application → filter by Source `TempLocalAdmin`.

Or via PowerShell:
```powershell
Get-EventLog -LogName Application -Source TempLocalAdmin -Newest 50
```

### Log file format

All log entries use the format:
```
[yyyy-MM-dd HH:mm:ss] [LEVEL] Message
```

Example:
```
[2026-04-28 09:15:04] [INFO] === Grant-TempLocalAdmin started (Hours=4) ===
[2026-04-28 09:15:04] [INFO] Read reason from staging file: Need to install printer driver
[2026-04-28 09:15:04] [INFO] Justification: Need to install printer driver
[2026-04-28 09:15:04] [INFO] Detected user: AzureAD\johndoe
[2026-04-28 09:15:05] [INFO] Added AzureAD\johndoe to local Administrators group.
[2026-04-28 09:15:05] [INFO] Scheduling revocation at: 2026-04-28 13:15:05
[2026-04-28 09:15:05] [INFO] Scheduled Task 'RemoveTempAdmin_AzureAD_johndoe' created successfully.
[2026-04-28 09:15:05] [INFO] Temporary local admin access granted to AzureAD\johndoe for 4 hour(s). Expires at 2026-04-28 13:15:05. Reason: Need to install printer driver
[2026-04-28 09:15:05] [INFO] === Grant-TempLocalAdmin completed successfully ===
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Failure (see log for details) |

---

## Intune deployment

### Grant-TempLocalAdmin — Proactive Remediation

| Setting | Value |
|---|---|
| Run this script using the logged-on credentials | No |
| Enforce script signature check | Optional |
| Run script in 64-bit PowerShell | Yes |
| Detection script | Not required — grant is triggered on-demand |
| Remediation script | `Grant-TempLocalAdmin.ps1` |

Trigger on-demand via Graph API:
```http
POST https://graph.microsoft.com/beta/deviceManagement/managedDevices/{deviceId}/initiateOnDemandProactiveRemediation
Content-Type: application/json

{
  "scriptPolicyId": "<remediation-policy-id>"
}
```

### Revoke-TempLocalAdmin — PowerShell Script (device management scripts)

Deploy as a standard Intune PowerShell script when IT needs to force-revoke. For scheduled or emergency revocation, call it from a Power Automate flow using the same Graph API pattern as the staging script.

---

## Required Graph API permissions (Power Automate service principal)

| Permission | Type | Why |
|---|---|---|
| `DeviceManagementManagedDevices.ReadWrite.All` | Application | Look up device ID, trigger remediations |
| `DeviceManagementConfiguration.ReadWrite.All` | Application | Upload and run the staging script |

---

## Security considerations

- All scripts run as **SYSTEM** — never as the user.
- The local Administrators group is modified via ADSI, not `net localgroup`, to avoid shell injection.
- The staging file is deleted immediately after it is read — it cannot persist sensitive context between runs.
- The auto-generated removal script is deleted by itself after execution, leaving no artefacts.
- `StartWhenAvailable` on the Scheduled Task ensures revocation cannot be bypassed by shutting down the machine before the timer fires.
- `-RemoveAll` uses both name patterns and SID checks to guarantee built-in accounts are never removed.
