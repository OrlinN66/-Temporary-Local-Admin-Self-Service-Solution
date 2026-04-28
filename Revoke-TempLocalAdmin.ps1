#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Revokes temporary local administrator access.

.DESCRIPTION
    Runs as SYSTEM via Intune or manually by IT. Supports two modes:
      - Single user:  -UserPrincipalName "user@domain.com"
      - Remove all:   -RemoveAll (preserves built-in accounts and groups)

    Cleans up associated Scheduled Tasks and generated removal scripts.

.PARAMETER UserPrincipalName
    UPN or DOMAIN\username of the user to remove from local Administrators.

.PARAMETER RemoveAll
    Remove ALL non-built-in accounts from local Administrators and clean up
    all RemoveTempAdmin_* scheduled tasks.

.NOTES
    Logs to: C:\ProgramData\TempLocalAdmin\TempLocalAdmin.log
    Event Log: Application, Source: TempLocalAdmin, EventId 1001 (revoke)
#>

param(
    [Parameter(ParameterSetName = 'Single', Mandatory = $true)]
    [string]$UserPrincipalName,

    [Parameter(ParameterSetName = 'All', Mandatory = $true)]
    [switch]$RemoveAll
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region --- Constants ---
$LogDir        = 'C:\ProgramData\TempLocalAdmin'
$LogFile       = Join-Path $LogDir 'TempLocalAdmin.log'
$RevokeScripts = Join-Path $LogDir 'Scripts'
$EventSource   = 'TempLocalAdmin'
$EventLog      = 'Application'
$EventIdRevoke = 1001

# Built-in SIDs / well-known names to never remove
$BuiltinExclusions = @(
    'S-1-5-32-544',   # BUILTIN\Administrators (the group itself — never a member target but guard anyway)
    'S-1-5-18',       # NT AUTHORITY\SYSTEM
    'S-1-5-19',       # NT AUTHORITY\LOCAL SERVICE
    'S-1-5-20',       # NT AUTHORITY\NETWORK SERVICE
    'S-1-5-32-544'    # BUILTIN\Administrators
)

# Display-name fragments that indicate built-in / OS accounts to preserve
$BuiltinNamePatterns = @(
    '^Administrator$',
    '^SYSTEM$',
    '^NT AUTHORITY\\',
    '^BUILTIN\\',
    '^Domain Admins$'
)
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
        } catch { }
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

#region --- Account helpers ---
function Resolve-AccountIdentifier {
    <#
        Normalises the input into the WinNT-compatible "DOMAIN\user" or "AzureAD\user" form
        used by the Administrators group ADSI interface.
    #>
    param([string]$Input)

    if ($Input -match '^(.+)\\(.+)$') {
        # Already in DOMAIN\user form
        return $Input
    }

    if ($Input -match '^(.+)@(.+)$') {
        # UPN: user@tenant.onmicrosoft.com  →  AzureAD\user
        return "AzureAD\$($Matches[1])"
    }

    # Plain username — assume local
    return $Input
}

function Get-AdministratorsGroupMembers {
    <#
        Returns a list of objects with Name and ADsPath for every current member of
        the local Administrators group.
    #>
    $group   = [ADSI]"WinNT://./Administrators,group"
    $members = @()

    foreach ($member in $group.psbase.Invoke('Members')) {
        try {
            $adspath = $member.GetType().InvokeMember('ADsPath',   'GetProperty', $null, $member, $null)
            $name    = $member.GetType().InvokeMember('Name',      'GetProperty', $null, $member, $null)
            $class   = $member.GetType().InvokeMember('Class',     'GetProperty', $null, $member, $null)

            $members += [PSCustomObject]@{
                Name     = $name
                ADsPath  = $adspath
                Class    = $class
            }
        } catch {
            Write-Log "Could not read a group member entry: $_" -Level WARN
        }
    }

    return $members
}

function Test-IsBuiltin {
    param([PSCustomObject]$Member)

    foreach ($pattern in $BuiltinNamePatterns) {
        if ($Member.Name -match $pattern) { return $true }
    }

    # Check by SID — resolve if possible
    try {
        # ADsPath: WinNT://DOMAIN/name  — we can derive SID via WMI for local accounts
        if ($Member.ADsPath -match 'WinNT://[^/]+/([^/]+)') {
            $accountName = $Matches[1]
            $objUser     = New-Object System.Security.Principal.NTAccount($accountName)
            $sid         = $objUser.Translate([System.Security.Principal.SecurityIdentifier]).Value
            if ($BuiltinExclusions -contains $sid) { return $true }
        }
    } catch { }

    return $false
}

function Remove-MemberFromGroup {
    param([string]$ADsPath)

    $group = [ADSI]"WinNT://./Administrators,group"
    $group.psbase.Invoke('Remove', $ADsPath)
}

function Build-WinNTPath {
    param([string]$AccountId)

    if ($AccountId -match '^AzureAD\\(.+)$') {
        return "WinNT://AzureAD/$($Matches[1]),user"
    }
    if ($AccountId -match '^(.+)\\(.+)$') {
        return "WinNT://$($Matches[1])/$($Matches[2]),user"
    }
    return "WinNT://$env:COMPUTERNAME/$AccountId,user"
}

function Test-IsMemberOfAdministrators {
    param([string]$AccountId)

    $checkName = $AccountId.Split('\')[-1]
    $members   = Get-AdministratorsGroupMembers

    foreach ($m in $members) {
        if ($m.Name -ieq $checkName) { return $true }
        # Also match AzureAD path segments
        if ($m.ADsPath -match [regex]::Escape($AccountId.Replace('\', '/'))) { return $true }
    }
    return $false
}
#endregion

#region --- Task / script cleanup ---
function Remove-AssociatedTask {
    param([string]$AccountId)

    $safeName = $AccountId -replace '[\\@\s]', '_'
    $taskName = "RemoveTempAdmin_$safeName"

    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($task) {
        try {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
            Write-Log "Removed Scheduled Task: $taskName"
        } catch {
            Write-Log "Failed to remove Scheduled Task '$taskName': $_" -Level WARN
        }
    }

    # Remove the generated revocation script
    $scriptPath = Join-Path $RevokeScripts "$taskName.ps1"
    if (Test-Path $scriptPath) {
        try {
            Remove-Item -Path $scriptPath -Force
            Write-Log "Removed revocation script: $scriptPath"
        } catch {
            Write-Log "Failed to remove revocation script '$scriptPath': $_" -Level WARN
        }
    }
}

function Remove-AllTempAdminTasks {
    $tasks = Get-ScheduledTask -TaskName 'RemoveTempAdmin_*' -ErrorAction SilentlyContinue
    if (-not $tasks) {
        Write-Log 'No RemoveTempAdmin_* scheduled tasks found.'
        return
    }

    foreach ($task in $tasks) {
        try {
            Unregister-ScheduledTask -TaskName $task.TaskName -Confirm:$false
            Write-Log "Removed Scheduled Task: $($task.TaskName)"
        } catch {
            Write-Log "Failed to remove Scheduled Task '$($task.TaskName)': $_" -Level WARN
        }
    }

    # Remove all generated scripts
    $scripts = Get-ChildItem -Path $RevokeScripts -Filter 'RemoveTempAdmin_*.ps1' -ErrorAction SilentlyContinue
    foreach ($script in $scripts) {
        try {
            Remove-Item -Path $script.FullName -Force
            Write-Log "Removed revocation script: $($script.Name)"
        } catch {
            Write-Log "Failed to remove script '$($script.Name)': $_" -Level WARN
        }
    }
}
#endregion

#region --- Single-user revocation ---
function Invoke-RevokeSingle {
    param([string]$UPN)

    $accountId = Resolve-AccountIdentifier -Input $UPN
    Write-Log "Resolved account identifier: $accountId"

    if (-not (Test-IsMemberOfAdministrators -AccountId $accountId)) {
        Write-Log "$accountId is not a member of local Administrators. Nothing to do."
        exit 0
    }

    $winNTPath = Build-WinNTPath -AccountId $accountId

    try {
        Remove-MemberFromGroup -ADsPath $winNTPath
        Write-Log "Removed $accountId from local Administrators."
    } catch {
        Write-Log "Failed to remove $accountId from local Administrators: $_" -Level ERROR
        exit 1
    }

    Remove-AssociatedTask -AccountId $accountId

    $msg = "Temporary local admin access revoked for: $accountId"
    Write-Log $msg
    Write-EventEntry -Message $msg -EventId $EventIdRevoke
}
#endregion

#region --- Remove-all revocation ---
function Invoke-RevokeAll {
    Write-Log 'RemoveAll mode: scanning local Administrators group...'

    $members = Get-AdministratorsGroupMembers
    if (-not $members) {
        Write-Log 'No members found in local Administrators group.'
    }

    $removed = 0
    foreach ($member in $members) {
        # Skip groups — only remove user accounts
        if ($member.Class -ieq 'Group') {
            Write-Log "Skipping group entry: $($member.Name)"
            continue
        }

        if (Test-IsBuiltin -Member $member) {
            Write-Log "Preserving built-in account: $($member.Name)"
            continue
        }

        try {
            Remove-MemberFromGroup -ADsPath $member.ADsPath
            Write-Log "Removed account: $($member.Name) ($($member.ADsPath))"

            $msg = "Temporary local admin access revoked (RemoveAll) for: $($member.Name)"
            Write-EventEntry -Message $msg -EventId $EventIdRevoke
            $removed++
        } catch {
            Write-Log "Failed to remove $($member.Name): $_" -Level WARN
        }
    }

    Write-Log "RemoveAll complete. Accounts removed: $removed"
    Remove-AllTempAdminTasks
}
#endregion

#region --- Main ---
Initialize-Logging

if (-not $UserPrincipalName -and -not $RemoveAll) {
    Write-Output @"
Usage:
  Revoke-TempLocalAdmin.ps1 -UserPrincipalName "user@domain.com"
  Revoke-TempLocalAdmin.ps1 -UserPrincipalName "DOMAIN\username"
  Revoke-TempLocalAdmin.ps1 -RemoveAll

  -UserPrincipalName   Remove a specific user from local Administrators.
  -RemoveAll           Remove ALL non-built-in accounts from local Administrators.
"@
    exit 1
}

Write-Log '=== Revoke-TempLocalAdmin started ==='

try {
    if ($RemoveAll) {
        Write-Log 'Mode: RemoveAll'
        Invoke-RevokeAll
    } else {
        Write-Log "Mode: Single user ($UserPrincipalName)"
        Invoke-RevokeSingle -UPN $UserPrincipalName
    }
} catch {
    Write-Log "Unhandled error: $_" -Level ERROR
    exit 1
}

Write-Log '=== Revoke-TempLocalAdmin completed successfully ==='
exit 0
#endregion
