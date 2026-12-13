# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Paths, per-user file protection and saved state.

function Test-IsWindows {
    if (Get-Variable -Name IsWindows -Scope Global -ErrorAction SilentlyContinue) { return [bool]$global:IsWindows }
    return [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}

function Get-ProxyCaptureDataDir {
    [CmdletBinding()]
    param([string]$Child)
    if ($env:PROXYCAPTURE_DATA_DIR) { $base = $env:PROXYCAPTURE_DATA_DIR }
    elseif (Test-IsWindows) { $base = Join-Path $env:LOCALAPPDATA 'ProxyCapture' }
    else {
        $root = if ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $HOME '.local/share' }
        $base = Join-Path $root 'ProxyCapture'
    }
    $dir = if ($Child) { Join-Path $base $Child } else { $base }
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Protect-PathForCurrentUser -Path $dir
    }
    return $dir
}

function Protect-PathForCurrentUser {
    <# Restricts a file or directory to the current user (Windows ACL without inheritance; chmod 600/700 elsewhere). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (Test-IsWindows) {
            # Read and write the DACL only. Get-Acl/Set-Acl round-trip the whole security descriptor including the
            # SACL, which needs SeSecurityPrivilege that normal users don't have.
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            $sections = [System.Security.AccessControl.AccessControlSections]::Access
            $hasInstanceApi = [bool]($item.GetType().GetMethod('GetAccessControl', [type[]]@([System.Security.AccessControl.AccessControlSections])))
            if ($hasInstanceApi) { $acl = $item.GetAccessControl($sections) }                                   # .NET Framework
            else { $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl($item, $sections) }          # .NET Core
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) { [void]$acl.RemoveAccessRule($rule) }
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $inherit = if ($item.PSIsContainer) { 'ContainerInherit, ObjectInherit' } else { 'None' }
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inherit, 'None', 'Allow')
            $acl.AddAccessRule($rule)
            if ($hasInstanceApi) { $item.SetAccessControl($acl) }
            else { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $acl) }
        }
        else {
            $isDir = (Get-Item -LiteralPath $Path -Force).PSIsContainer
            $mode = if ($isDir) { '700' } else { '600' }
            & chmod $mode -- $Path 2>$null
        }
    }
    catch {
        Write-Warning "Could not restrict access to '$Path' to the current user: $($_.Exception.Message)"
    }
}

function New-ProtectedFile {
    <# Creates (or truncates) a file readable only by the current user. #>
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllBytes($full, [byte[]]@())
    Protect-PathForCurrentUser -Path $full
    return $full
}

function Get-StatePath {
    param([ValidateSet('ca', 'proxy')][string]$Kind)
    $name = if ($Kind -eq 'ca') { 'ca-state.json' } else { 'proxy-state.json' }
    return Join-Path (Get-ProxyCaptureDataDir) $name
}

function Read-StateFile {
    param([string]$Kind)
    $p = Get-StatePath -Kind $Kind
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    try { return (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json) }
    catch { Write-Warning "State file '$p' is unreadable: $($_.Exception.Message)"; return $null }
}

function Write-StateFile {
    param([string]$Kind, [Parameter(Mandatory)]$Data)
    $p = Get-StatePath -Kind $Kind
    $json = $Data | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($p, $json, (New-Object System.Text.UTF8Encoding($false)))
    Protect-PathForCurrentUser -Path $p
}

function Remove-StateFile {
    param([string]$Kind)
    $p = Get-StatePath -Kind $Kind
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
}
