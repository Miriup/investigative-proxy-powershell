# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Console output: one line per session, coloured by status. Secrets are masked by the engine's console redactor.

function Format-ByteSize {
    param([long]$Bytes)
    if ($Bytes -lt 1024) { return "$Bytes B" }
    if ($Bytes -lt 1MB) { return ('{0:0.0} KB' -f ($Bytes / 1KB)) }
    return ('{0:0.0} MB' -f ($Bytes / 1MB))
}

function Get-SessionColor {
    param([ProxyCapture.Session]$Session)
    if ($Session.Error) { return 'Red' }
    $s = $Session.Status
    if ($s -eq 401 -or $s -eq 407) { return 'Magenta' }
    if ($s -ge 500) { return 'Red' }
    if ($s -ge 400) { return 'Yellow' }
    if ($s -ge 300) { return 'Cyan' }
    if ($s -ge 200) { return 'Green' }
    return 'Gray'
}

function Format-SessionLine {
    param([ProxyCapture.Session]$Session, [ProxyCapture.Redactor]$Redactor)
    $time = $Session.StartedUtc.ToLocalTime().ToString('HH:mm:ss.fff')
    $status = if ($Session.Error -and $Session.Status -eq 0) { 'ERR' } else { [string]$Session.Status }
    $flags = ''
    if ($Session.Rule) { $flags += 'R' }
    if ($Session.Breakpoint) { $flags += 'B' }
    if ($Session.AuthStep) { $flags += 'A' }
    if ($Session.Anomalies.Count -gt 0) { $flags += '!' }
    $url = if ($Redactor) { $Redactor.RedactUrl($Session.Url) } else { $Session.Url }
    $line = '#{0,-4} {1} {2,-4} {3,-7} {4,3} {5,9} {6,7} {7,-3} {8}' -f $Session.Id, $time, $Session.ConnectionId, $Session.Method, $status, (Format-ByteSize $Session.ResponseBodySize), ('{0:0} ms' -f $Session.TotalMs), $flags, $url
    if ($Session.Error) { $line += "  [$($Session.Error)]" }
    if ($Session.AuthStep) { $line += "  {$($Session.AuthStep)}" }
    return $line
}

function Write-EngineEvent {
    param([ProxyCapture.EngineEvent]$Event, [ProxyCapture.Redactor]$Redactor, [switch]$ShowTunnels)
    switch ($Event.Kind) {
        'SessionCompleted' {
            Write-Host (Format-SessionLine -Session $Event.Session -Redactor $Redactor) -ForegroundColor (Get-SessionColor $Event.Session)
        }
        'RuleFired' {
            Write-Host ("     rule  #{0}: {1}" -f $Event.Session.Id, $Event.Message) -ForegroundColor DarkCyan
        }
        'Log' {
            $color = switch ($Event.Level) { 'Error' { 'Red' } 'Warning' { 'Yellow' } 'Debug' { 'DarkGray' } default { 'Gray' } }
            Write-Host ("     {0}: {1}" -f $Event.Level.ToLowerInvariant(), $Event.Message) -ForegroundColor $color
        }
        'ConnectionClosed' {
            $c = $Event.Connection
            if ($c.Mode -eq 'tunnel' -and $ShowTunnels) {
                Write-Host ("     {0} tunnel {1}:{2} (not decrypted) up {3} / down {4}" -f $c.Id, $c.Host, $c.Port, (Format-ByteSize $c.BytesFromClient), (Format-ByteSize $c.BytesToClient)) -ForegroundColor DarkGray
            }
            if ($c.Error -and $c.Recorded) {
                Write-Host ("     {0} {1}:{2} {3}" -f $c.Id, $c.Host, $c.Port, $c.Error) -ForegroundColor DarkYellow
            }
        }
    }
}
