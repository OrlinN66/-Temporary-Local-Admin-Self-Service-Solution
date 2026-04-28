#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Writes a pending admin request to disk so Grant-TempLocalAdmin.ps1 can read the reason.

.DESCRIPTION
    Called by Power Automate (via Intune on-demand PowerShell script) immediately before
    triggering the Grant-TempLocalAdmin remediation. Power Automate injects the reason by
    replacing the REASON_PLACEHOLDER token before uploading the script content.

.NOTES
    Output file: C:\ProgramData\TempLocalAdmin\pending_request.json
#>

$LogDir      = 'C:\ProgramData\TempLocalAdmin'
$RequestFile = Join-Path $LogDir 'pending_request.json'

# -----------------------------------------------------------------------
# Power Automate replaces REASON_PLACEHOLDER with the actual user input
# before base64-encoding and uploading this script via Graph API.
# -----------------------------------------------------------------------
$Reason      = 'REASON_PLACEHOLDER'
$RequestedBy = 'REQUESTEDBY_PLACEHOLDER'   # UPN of the portal user — optional context

if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
}

$payload = [PSCustomObject]@{
    Reason      = $Reason
    RequestedBy = $RequestedBy
    Timestamp   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
}

$payload | ConvertTo-Json | Set-Content -Path $RequestFile -Encoding UTF8 -Force
exit 0
