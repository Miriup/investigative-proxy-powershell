# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Restore-SystemProxy {
    <#
    .SYNOPSIS
        Restores the WinINET per-user proxy settings saved by Start-CaptureProxy -SetSystemProxy.
    .DESCRIPTION
        Uses %LOCALAPPDATA%\ProxyCapture\proxy-state.json, so it also works after a crashed or killed capture.
        Does nothing (and returns $false) when there is no saved state.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    $state = Read-StateFile -Kind proxy
    if (-not $state) {
        Write-Verbose 'No saved proxy state; nothing to restore.'
        return $false
    }
    if (-not (Test-IsWindows)) { Write-Warning 'Saved proxy state found but this is not Windows; removing it.'; Remove-StateFile -Kind proxy; return $false }
    $settings = ConvertFrom-ProxyStateObject -State $state
    if ($PSCmdlet.ShouldProcess('WinINET per-user proxy settings', "Restore ($($settings.ToString()))")) {
        Set-WinInetProxySettings -Settings $settings
        [ProxyCapture.SystemProxyGuard]::Disarm()
        Remove-StateFile -Kind proxy
        Write-Host "Restored system proxy settings: $($settings.ToString())" -ForegroundColor Yellow
        return $true
    }
    return $false
}
