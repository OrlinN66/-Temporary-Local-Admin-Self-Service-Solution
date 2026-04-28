#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Grants temporary local administrator access to the currently logged-in user.

.DESCRIPTION
    Runs as SYSTEM via Intune Remediation. Detects the logged-in user, adds them to the
    local Administrators group, and creates a Scheduled Task to automatically revoke
    access after the specified duration. If the Scheduled Task cannot be created, the
    grant is rolled back immediately.

.PARAMETER Hours
    Number of hours to grant admin access. Default: 4. Maximum: 24.

.PARAMETER Reason
    Optional justification string. If not provided, the script attempts to read it from
    C:\ProgramData\TempLocalAdmin\pending_request.json (written by Power Automate before
    triggering this remediation).

.NOTES
    Logs to: C:\ProgramData\TempLocalAdmin\TempLocalAdmin.log
    Event Log: Application, Source: TempLocalAdmin, EventId 1000 (grant), 1001 (revoke)
    Request file: C:\ProgramData\TempLocalAdmin\pending_request.json
#>

param(
    [ValidateRange(1, 24)]
    [int]$Hours = 4,

    [string]$Reason = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Constants ---
$LogDir        = 'C:\ProgramData\TempLocalAdmin'
$LogFile       = Join-Path $LogDir 'TempLocalAdmin.log'
$RevokeScripts = Join-Path $LogDir 'Scripts'
$EventSource   = 'TempLocalAdmin'
$EventLog      = 'Application'
$EventIdGrant  = 1000
$EventIdRevoke = 1001   # used by the removal script; defined here for reference
#endregion

#region --- Logging helpers ---
function Initialize-Logging {
    if (-not (Test-Path $LogDir)) {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    }
    if (-not (Test-Path $RevokeScripts)) {
        New-Item -ItemType Directory -Path $RevokeScripts -Force | Out-Null
    }

    if (-not ([System.Diagnostics.EventLog]::SourceExists($EventSource))) {
        try {
            New-EventLog -LogName $EventLog -Source $EventSource
        } catch {
            # Source may already exist in another log — non-fatal
        }
    }
}

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )
    $ts   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[$ts] [$Level] $Message"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    Write-Output $line
}

function Write-EventEntry {
    param(
        [string]$Message,
        [int]$EventId,
        [System.Diagnostics.EventLogEntryType]$EntryType = 'Information'
    )
    try {
        Write-EventLog -LogName $EventLog -Source $EventSource `
                       -EventId $EventId -EntryType $EntryType -Message $Message
    } catch {
        Write-Log "Failed to write to Event Log: $_" -Level WARN
    }
}
#endregion

#region --- User detection ---
function Get-LoggedInUser {
    # Primary: query explorer.exe owner — works for interactive desktop sessions
    $explorerProcs = Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue

    foreach ($proc in $explorerProcs) {
        $owner = $proc | Invoke-CimMethod -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($owner -and $owner.ReturnValue -eq 0 -and $owner.User) {
            return [PSCustomObject]@{
                UserName = $owner.User
                Domain   = $owner.Domain
            }
        }
    }

    # Fallback: quser / query user
    try {
        $quserOutput = & quser 2>$null
        if ($quserOutput) {
            # Parse the Active or logged-in session line
            $activeLine = $quserOutput | Where-Object { $_ -match 'Active|Disc' } | Select-Object -First 1
            if ($activeLine -and $activeLine -match '^\s*>?\s*(\S+)') {
                $rawUser = $Matches[1].TrimStart('>')
                # quser returns just the username; domain comes from $env:USERDOMAIN if available
                return [PSCustomObject]@{
                    UserName = $rawUser
                    Domain   = $null
                }
            }
        }
    } catch { }

    return $null
}

function Resolve-AccountIdentifier {
    <#
        Returns the string used to identify the account in the Administrators group.
        - Entra ID (AzureAD): returns "AzureAD\username" or the UPN portion before @
        - On-prem domain:     returns "DOMAIN\username"
        - Local account:      returns ".\username" or just "username"
    #>
    param(
        [string]$UserName,
        [string]$Domain
    )

    if ([string]::IsNullOrEmpty($Domain)) {
        # Could be a UPN like user@domain.com stored in UserName
        if ($UserName -match '@') {
            $localPart = $UserName.Split('@')[0]
            return "AzureAD\$localPart"
        }
        return $UserName
    }

    # Entra ID joined devices report domain as "AzureAD"
    if ($Domain -eq 'AzureAD') {
        return "AzureAD\$UserName"
    }

    # On-prem or hybrid
    return "$Domain\$UserName"
}
#endregion

#region --- Group membership helpers ---
function Test-IsLocalAdmin {
    param([string]$AccountId)

    $group = [ADSI]"WinNT://./Administrators,group"
    foreach ($member in $group.psbase.Invoke('Members')) {
        $memberPath = $member.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $member, $null)
        # ADsPath looks like "WinNT://DOMAIN/username" or "WinNT://MACHINENAME/username"
        if ($memberPath -match [regex]::Escape($AccountId.Replace('\', '/'))) {
            return $true
        }
        # Also check by last segment (plain username match)
        $lastSegment = $memberPath.Split('/')[-1]
        $checkName   = $AccountId.Split('\')[-1]
        if ($lastSegment -ieq $checkName) {
            return $true
        }
    }
    return $false
}

function Add-UserToAdministrators {
    param([string]$AccountId)

    $group = [ADSI]"WinNT://./Administrators,group"

    # Build the WinNT path for Add()
    if ($AccountId -match '^AzureAD\\(.+)$') {
        $winNTPath = "WinNT://AzureAD/$($Matches[1]),user"
    } elseif ($AccountId -match '^(.+)\\(.+)$') {
        $winNTPath = "WinNT://$($Matches[1])/$($Matches[2]),user"
    } else {
        $winNTPath = "WinNT://$env:COMPUTERNAME/$AccountId,user"
    }

    $group.psbase.Invoke('Add', $winNTPath)
}

function Remove-UserFromAdministrators {
    param([string]$AccountId)

    $group = [ADSI]"WinNT://./Administrators,group"

    if ($AccountId -match '^AzureAD\\(.+)$') {
        $winNTPath = "WinNT://AzureAD/$($Matches[1]),user"
    } elseif ($AccountId -match '^(.+)\\(.+)$') {
        $winNTPath = "WinNT://$($Matches[1])/$($Matches[2]),user"
    } else {
        $winNTPath = "WinNT://$env:COMPUTERNAME/$AccountId,user"
    }

    $group.psbase.Invoke('Remove', $winNTPath)
}
#endregion

#region --- Scheduled Task creation ---
function New-RemovalScript {
    param(
        [string]$AccountId,
        [string]$TaskName
    )

    $scriptPath = Join-Path $RevokeScripts "$TaskName.ps1"

    $scriptContent = @"
# Auto-generated by Grant-TempLocalAdmin.ps1 — do not edit manually
`$ErrorActionPreference = 'Stop'
`$LogFile   = '$LogFile'
`$EventLog  = '$EventLog'
`$EventSource = '$EventSource'
`$AccountId = '$AccountId'
`$TaskName  = '$TaskName'

function Write-Log {
    param([string]`$Message, [string]`$Level = 'INFO')
    `$ts   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    `$line = "[`$ts] [`$Level] `$Message"
    Add-Content -Path `$LogFile -Value `$line -Encoding UTF8
}

function Write-EventEntry {
    param([string]`$Message, [int]`$EventId)
    try {
        Write-EventLog -LogName `$EventLog -Source `$EventSource ``
                       -EventId `$EventId -EntryType Information -Message `$Message
    } catch { }
}

try {
    Write-Log "Scheduled revocation starting for: `$AccountId"

    `$group = [ADSI]"WinNT://./Administrators,group"
    if ('$AccountId' -match '^AzureAD\\\\(.+)$') {
        `$winNTPath = "WinNT://AzureAD/`$(`$Matches[1]),user"
    } elseif ('$AccountId' -match '^(.+)\\\\(.+)$') {
        `$winNTPath = "WinNT://`$(`$Matches[1])/`$(`$Matches[2]),user"
    } else {
        `$winNTPath = "WinNT://$env:COMPUTERNAME/`$AccountId,user"
    }

    `$group.psbase.Invoke('Remove', `$winNTPath)
    Write-Log "Successfully removed `$AccountId from local Administrators."
    Write-EventEntry -Message "Temporary local admin access revoked for: `$AccountId" -EventId $EventIdRevoke

    # Clean up the scheduled task and this script
    Unregister-ScheduledTask -TaskName `$TaskName -Confirm:`$false -ErrorAction SilentlyContinue
    Remove-Item -Path "`$PSCommandPath" -Force -ErrorAction SilentlyContinue
} catch {
    Write-Log "ERROR during scheduled revocation for `$AccountId : `$_" -Level ERROR
    exit 1
}
exit 0
"@

    Set-Content -Path $scriptPath -Value $scriptContent -Encoding UTF8
    return $scriptPath
}

function Register-RevocationTask {
    param(
        [string]$AccountId,
        [DateTime]$TriggerTime
    )

    # Task name is unique per-user to allow multiple users concurrently
    $safeName = $AccountId -replace '[\\@\s]', '_'
    $taskName = "RemoveTempAdmin_$safeName"

    $scriptPath = New-RemovalScript -AccountId $AccountId -TaskName $taskName

    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
                   -Argument "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`""

    $trigger = New-ScheduledTaskTrigger -Once -At $TriggerTime

    $settings = New-ScheduledTaskSettingsSet `
                    -RunOnlyIfNetworkAvailable:$false `
                    -StartWhenAvailable `
                    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
                    -Priority 4

    # Ensure the task runs on battery and is not stopped when switching to battery
    $settings.StopIfGoingOnBatteries     = $false
    $settings.DisallowStartIfOnBatteries = $false

    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest -LogonType ServiceAccount

    $task = New-ScheduledTask -Action $action -Trigger $trigger `
                              -Settings $settings -Principal $principal `
                              -Description "Auto-remove temporary local admin for $AccountId"

    Register-ScheduledTask -TaskName $taskName -InputObject $task -Force | Out-Null

    return $taskName
}
#endregion

#region --- Main ---
Initialize-Logging
Write-Log "=== Grant-TempLocalAdmin started (Hours=$Hours) ==="

# Read justification reason — from parameter or from staging file written by Power Automate
$RequestFile = Join-Path $LogDir 'pending_request.json'
if ([string]::IsNullOrWhiteSpace($Reason) -and (Test-Path $RequestFile)) {
    try {
        $requestData = Get-Content -Path $RequestFile -Raw -Encoding UTF8 | ConvertFrom-Json
        $Reason      = $requestData.Reason
        Write-Log "Read reason from staging file: $Reason"
        # Clean up after reading so stale data doesn't affect the next run
        Remove-Item -Path $RequestFile -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Log "Could not parse staging file '$RequestFile': $_" -Level WARN
    }
}
if ([string]::IsNullOrWhiteSpace($Reason)) { $Reason = 'No reason provided' }
Write-Log "Justification: $Reason"

# Detect logged-in user
$userInfo = Get-LoggedInUser
if (-not $userInfo) {
    Write-Log 'No interactive user session detected. Exiting.' -Level ERROR
    exit 1
}

$accountId = Resolve-AccountIdentifier -UserName $userInfo.UserName -Domain $userInfo.Domain
Write-Log "Detected user: $accountId"

# Check if already an admin
if (Test-IsLocalAdmin -AccountId $accountId) {
    Write-Log "$accountId is already a member of local Administrators. Nothing to do."
    exit 0
}

# Grant admin
try {
    Add-UserToAdministrators -AccountId $accountId
    Write-Log "Added $accountId to local Administrators group."
} catch {
    Write-Log "Failed to add $accountId to local Administrators: $_" -Level ERROR
    exit 1
}

# Create the revocation scheduled task
$expiryTime = (Get-Date).AddHours($Hours)
Write-Log "Scheduling revocation at: $($expiryTime.ToString('yyyy-MM-dd HH:mm:ss'))"

try {
    $taskName = Register-RevocationTask -AccountId $accountId -TriggerTime $expiryTime
    Write-Log "Scheduled Task '$taskName' created successfully."
} catch {
    Write-Log "Failed to create Scheduled Task: $_. Rolling back admin grant." -Level ERROR
    try {
        Remove-UserFromAdministrators -AccountId $accountId
        Write-Log "Rollback successful — $accountId removed from local Administrators."
    } catch {
        Write-Log "CRITICAL: Rollback failed — $accountId may still be in local Administrators: $_" -Level ERROR
    }
    exit 1
}

$msg = "Temporary local admin access granted to $accountId for $Hours hour(s). Expires at $($expiryTime.ToString('yyyy-MM-dd HH:mm:ss')). Reason: $Reason"
Write-Log $msg
Write-EventEntry -Message $msg -EventId $EventIdGrant

Write-Log '=== Grant-TempLocalAdmin completed successfully ==='
exit 0
#endregion
