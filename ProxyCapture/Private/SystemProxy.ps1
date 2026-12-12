# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# WinINET per-user proxy: thin wrappers (mockable in tests), save/apply/restore.

function Get-WinInetProxySettings {
    [CmdletBinding()]
    param()
    return [ProxyCapture.WinInet]::Query()
}

function Set-WinInetProxySettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ProxyCapture.WinInetProxySettings]$Settings)
    [ProxyCapture.WinInet]::Apply($Settings)
}

function ConvertTo-ProxyStateObject {
    param([ProxyCapture.WinInetProxySettings]$Settings, [int]$Port)
    [pscustomobject]@{
        SavedAt            = (Get-Date).ToString('o')
        ProcessId          = $PID
        CapturePort        = $Port
        Flags              = $Settings.Flags
        ProxyServer        = $Settings.ProxyServer
        ProxyBypass        = $Settings.ProxyBypass
        AutoConfigUrl      = $Settings.AutoConfigUrl
        AutoDiscoveryFlags = $Settings.AutoDiscoveryFlags
    }
}

function ConvertFrom-ProxyStateObject {
    param($State)
    $s = New-Object ProxyCapture.WinInetProxySettings
    $s.Flags = [int]$State.Flags
    $s.ProxyServer = $State.ProxyServer
    $s.ProxyBypass = $State.ProxyBypass
    $s.AutoConfigUrl = $State.AutoConfigUrl
    $s.AutoDiscoveryFlags = [int]$State.AutoDiscoveryFlags
    return $s
}

function Set-SystemProxy {
    <# Saves the current WinINET settings to the state file, then points WinINET at the capture proxy. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][int]$Port, [string]$Bypass = '<local>')
    if (-not (Test-IsWindows)) { throw '-SetSystemProxy is only supported on Windows.' }
    $current = Get-WinInetProxySettings
    if (-not $current) { throw 'Could not read the current WinINET proxy settings.' }
    if ($current.ProxyServer -and $current.ProxyServer -match "(^|[=;])(127\.0\.0\.1|localhost):$Port(;|$)") {
        throw "WinINET already points at 127.0.0.1:$Port - a previous capture was not cleaned up. Run Restore-SystemProxy first."
    }
    if (-not $PSCmdlet.ShouldProcess('WinINET per-user proxy settings', "Set proxy to 127.0.0.1:$Port (bypass $Bypass)")) { return $false }
    Write-StateFile -Kind proxy -Data (ConvertTo-ProxyStateObject -Settings $current -Port $Port)
    [ProxyCapture.SystemProxyGuard]::Arm($current)
    $new = New-Object ProxyCapture.WinInetProxySettings
    $new.Flags = [ProxyCapture.WinInetProxySettings]::PROXY_TYPE_DIRECT -bor [ProxyCapture.WinInetProxySettings]::PROXY_TYPE_PROXY
    $new.ProxyServer = "127.0.0.1:$Port"
    $new.ProxyBypass = $Bypass
    $new.AutoConfigUrl = $null
    Set-WinInetProxySettings -Settings $new
    return $true
}
