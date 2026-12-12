# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Get-CaptureSession {
    <#
    .SYNOPSIS
        Returns captured sessions from the current/last capture, or from a HAR / journal file.
    .EXAMPLE
        Get-CaptureSession -UrlPattern 'oauth2/token'
    #>
    [CmdletBinding()]
    [OutputType([ProxyCapture.Session])]
    param(
        [Parameter(Position = 0)][long[]]$Id,
        [string]$UrlPattern,
        [string]$Method,
        [int]$Status,
        [string]$ConnectionId,
        [string]$HarPath
    )
    if ($HarPath) {
        $sessions = [ProxyCapture.Har]::Load((Resolve-Path -LiteralPath $HarPath).ProviderPath).Sessions
    }
    elseif ($script:LastCapture -and $script:LastCapture.Engine) {
        $sessions = $script:LastCapture.Engine.GetSessions()
    }
    else {
        throw 'No capture in this session. Start one with Start-CaptureProxy, or use -HarPath.'
    }
    foreach ($s in $sessions) {
        if ($Id -and $Id -notcontains $s.Id) { continue }
        if ($UrlPattern -and $s.Url -notmatch $UrlPattern) { continue }
        if ($Method -and $s.Method -ne $Method) { continue }
        if ($PSBoundParameters.ContainsKey('Status') -and $s.Status -ne $Status) { continue }
        if ($ConnectionId -and $s.ConnectionId -ne $ConnectionId) { continue }
        $s
    }
}
