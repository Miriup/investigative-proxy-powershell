# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Start-CaptureProxy {
    <#
    .SYNOPSIS
        Runs the capture proxy on 127.0.0.1 until Ctrl+C / Q (or -Duration), then writes the HAR files.

    .DESCRIPTION
        Each client connection is handled on its own thread and paired 1:1 with its own upstream connection
        (required for NTLM/Kerberos). CONNECT requests for hosts matching -HostFilter are decrypted when -Decrypt is
        set; all other hosts are tunnelled untouched. On exit it writes:
          <OutputHar>             redacted (shareable)
          <name>.replay.har       unredacted, for the replay script (unless -NoReplayHar)
        and restores the system proxy if -SetSystemProxy was used (also after errors).

        Keys while running: Q or Ctrl+C = stop, S = status, C = clear console.

    .EXAMPLE
        Start-CaptureProxy -HostFilter '^app\.example\.com$' -Decrypt -SetSystemProxy -OutputHar .\app-signin.har
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(0, 65535)][int]$Port = 8888,
        [string]$HostFilter,
        [switch]$Decrypt,
        [switch]$SetSystemProxy,
        [string]$OutputHar,
        [string]$RulesFile,
        [string]$Breakpoint,
        [ValidateSet('Prompt', 'Edit', 'Continue', 'Abort')][string]$BreakpointAction = 'Prompt',
        [ValidateRange(0, [long]::MaxValue)][long]$MaxBodyBytes = 50MB,
        [string]$UpstreamProxy,
        [ValidateSet('Auto', 'None', 'Negotiate', 'NTLM', 'Basic')][string]$UpstreamProxyAuth = 'Auto',
        [pscredential]$UpstreamProxyCredential,
        [string[]]$UpstreamBypass,
        [switch]$SkipOriginCertValidation,
        [string]$CertificateThumbprint,
        [string[]]$RedactValue,
        [switch]$KeepHexIds,
        [switch]$NoReplayHar,
        [switch]$KeepJournal,
        [switch]$ShowTunnels,
        [ValidateRange(1, 86400)][int]$ResponseTimeoutSec = 300,
        [timespan]$Duration,
        [switch]$PassThru
    )

    if ($SetSystemProxy -and -not (Test-IsWindows)) { throw '-SetSystemProxy is only supported on Windows.' }
    if ($HostFilter) { try { [void][regex]::new($HostFilter) } catch { throw "-HostFilter is not a valid regex: $($_.Exception.Message)" } }
    if ($Breakpoint) { try { [void][regex]::new($Breakpoint) } catch { throw "-Breakpoint is not a valid regex: $($_.Exception.Message)" } }

    if ($SetSystemProxy -and (Read-StateFile -Kind proxy)) {
        Write-Warning 'Found saved proxy settings from a previous capture that did not finish cleanly; restoring them first.'
        [void](Restore-SystemProxy)
    }
    if ($script:LastCapture -and $script:LastCapture.Engine -and $script:LastCapture.Engine.IsRunning) {
        throw 'A capture is already running in this PowerShell session.'
    }

    if (-not $OutputHar) { $OutputHar = Join-Path (Get-Location).ProviderPath ("capture-{0:yyyyMMdd-HHmmss}.har" -f (Get-Date)) }
    $OutputHar = [System.IO.Path]::GetFullPath($(if ([System.IO.Path]::IsPathRooted($OutputHar)) { $OutputHar } else { Join-Path (Get-Location).ProviderPath $OutputHar }))
    $replayHar = Get-ReplayHarPath -Path $OutputHar
    $journal = "$OutputHar.journal.jsonl"

    # Upstream detection happens before the system proxy is changed.
    $upstream = New-UpstreamConfig -UpstreamProxy $UpstreamProxy -Auth $UpstreamProxyAuth -Credential $UpstreamProxyCredential -Bypass $UpstreamBypass
    $rules = if ($RulesFile) { Import-CaptureRules -Path $RulesFile } else { $null }
    $root = if ($Decrypt) { Get-ProxyRootForSigning -Thumbprint $CertificateThumbprint } else { $null }
    if ($Decrypt -and -not $HostFilter) { Write-Warning 'No -HostFilter given: TLS to ALL hosts will be intercepted. Prefer e.g. -HostFilter ''^app\.example\.com$''.' }
    if ($Decrypt) {
        $trusted = @(Find-ProxyRootCertificate -StoreName Root -Thumbprint $root.Thumbprint)
        if ($trusted.Count -eq 0) { Write-Warning 'The ProxyCapture root CA is not trusted in CurrentUser\Root; clients will reject the intercepted TLS connections. Run New-ProxyRootCertificate -TrustInCurrentUserRoot.' }
    }

    New-ProtectedFile -Path $journal | Out-Null
    $engine = New-CaptureEngine -Port $Port -HostFilter $HostFilter -Decrypt:$Decrypt -RootCertificate $root -MaxBodyBytes $MaxBodyBytes `
        -SkipOriginCertValidation:$SkipOriginCertValidation -Upstream $upstream -Rules $rules -Breakpoint $Breakpoint `
        -JournalPath $journal -ResponseTimeoutSec $ResponseTimeoutSec
    $consoleRedactor = $engine.ConsoleRedactor
    $capture = [pscustomobject]@{
        Engine     = $engine
        OutputHar  = $OutputHar
        ReplayHar  = if ($NoReplayHar) { $null } else { $replayHar }
        Journal    = $journal
        StartedAt  = Get-Date
        SystemProxy = [bool]$SetSystemProxy
    }
    $script:LastCapture = $capture

    $proxySet = $false
    $treatCtrlC = $null
    $stopReason = 'stopped'
    try {
        $engine.Start()
        if ($SetSystemProxy) { $proxySet = Set-SystemProxy -Port $engine.Port }

        Write-Host ''
        Write-Host "ProxyCapture listening on 127.0.0.1:$($engine.Port)" -ForegroundColor Green
        Write-Host ("  Recording : {0}" -f $(if ($HostFilter) { "hosts matching '$HostFilter'" } else { 'all hosts' }))
        Write-Host ("  TLS       : {0}" -f $(if ($Decrypt) { "decrypting matching hosts with CA $($root.Thumbprint); others tunnelled blind" } else { 'not decrypted (CONNECT tunnels only)' }))
        Write-Host ("  ALPN      : {0}" -f $(if ([ProxyCapture.TlsHelper]::AlpnSupported) { 'http/1.1 only' } else { 'not sent (.NET Framework) - HTTP/1.1 only' }))
        Write-Host ("  Upstream  : {0}" -f $(if ($upstream) { $upstream.Describe() } else { 'direct (no upstream proxy)' }))
        if ($SkipOriginCertValidation) { Write-Host '  Origin certificate validation failures are logged but ignored (-SkipOriginCertValidation)' -ForegroundColor Yellow }
        if ($rules) { Write-Host ("  Rules     : {0} loaded from {1}" -f $rules.Rules.Count, $RulesFile) }
        if ($Breakpoint) { Write-Host "  Breakpoint: URLs matching '$Breakpoint' ($BreakpointAction)" }
        Write-Host "  Output    : $OutputHar (redacted)$(if (-not $NoReplayHar) { " + $replayHar (unredacted)" })"
        if ($proxySet) {
            Write-Host "  System    : WinINET proxy set to 127.0.0.1:$($engine.Port) (bypass <local>); restored on exit" -ForegroundColor Yellow
            Write-Host "  WinHTTP   : not changed. For WinHTTP-based apps run (elevated) and undo afterwards:" -ForegroundColor DarkGray
            Write-Host "              netsh winhttp set proxy proxy-server=`"127.0.0.1:$($engine.Port)`" bypass-list=`"<local>`"" -ForegroundColor DarkGray
            Write-Host "              netsh winhttp reset proxy   (or: netsh winhttp import proxy source=ie)" -ForegroundColor DarkGray
        }
        Write-Host '  Keys      : Q / Ctrl+C = stop and write HAR, S = status' -ForegroundColor DarkGray
        Write-Host ''

        $interactive = $false
        try { if (-not [Console]::IsInputRedirected) { $treatCtrlC = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true; $interactive = $true } } catch { }
        $deadline = if ($Duration) { (Get-Date) + $Duration } else { $null }

        $stop = $false
        while (-not $stop) {
            $evt = $null
            $n = 0
            while ($n -lt 500 -and $engine.Events.TryDequeue([ref]$evt)) { Write-EngineEvent -Event $evt -Redactor $consoleRedactor -ShowTunnels:$ShowTunnels; $n++ }
            $bp = $null
            if ($engine.Breakpoints.TryDequeue([ref]$bp)) {
                Invoke-CaptureBreakpoint -Request $bp -Action $BreakpointAction -Redactor $consoleRedactor
                continue
            }
            if ($interactive) {
                try {
                    while ([Console]::KeyAvailable) {
                        $k = [Console]::ReadKey($true)
                        if (($k.Modifiers -band [ConsoleModifiers]::Control) -and $k.Key -eq 'C') { $stop = $true; $stopReason = 'Ctrl+C' }
                        elseif ($k.Key -eq 'Q') { $stop = $true; $stopReason = 'Q pressed' }
                        elseif ($k.Key -eq 'S') {
                            Write-Host ("     status: {0} sessions, {1} connections open, uptime {2:hh\:mm\:ss}" -f $engine.Sessions.Count, $engine.ActiveConnectionCount, ((Get-Date) - $capture.StartedAt)) -ForegroundColor DarkGray
                        }
                    }
                }
                catch { $interactive = $false }
            }
            if ($deadline -and (Get-Date) -ge $deadline) { $stop = $true; $stopReason = 'duration elapsed' }
            if (-not $stop) { Start-Sleep -Milliseconds 50 }
        }
    }
    finally {
        Write-Host "Stopping ($stopReason)..." -ForegroundColor Yellow
        try { $engine.Stop(5000) } catch { Write-Warning "Error while stopping: $($_.Exception.Message)" }
        if ($null -ne $treatCtrlC) { try { [Console]::TreatControlCAsInput = $treatCtrlC } catch { } }
        $evt = $null
        while ($engine.Events.TryDequeue([ref]$evt)) { Write-EngineEvent -Event $evt -Redactor $consoleRedactor -ShowTunnels:$ShowTunnels }

        $ok = $true
        try {
            $sessions = $engine.GetSessions()
            $conns = $engine.GetConnections()
            $opt = New-Object ProxyCapture.HarWriteOptions
            $opt.Redactor = New-CaptureRedactor -RedactValue $RedactValue -KeepHexIds:$KeepHexIds
            $opt.Comment = 'Redacted by ProxyCapture'
            [ProxyCapture.Har]::Write($OutputHar, $sessions, $conns, $opt)
            Write-Host "Wrote $($sessions.Count) sessions to $OutputHar (redacted)" -ForegroundColor Green
            if (-not $NoReplayHar) {
                New-ProtectedFile -Path $replayHar | Out-Null
                $opt2 = New-Object ProxyCapture.HarWriteOptions
                $opt2.Comment = 'UNREDACTED capture - contains secrets'
                [ProxyCapture.Har]::Write($replayHar, $sessions, $conns, $opt2)
                Write-Warning "Wrote UNREDACTED replay HAR to $replayHar - it contains live tokens/cookies. Keep it private; delete after use."
            }
        }
        catch {
            $ok = $false
            Write-Warning "Writing the HAR failed: $($_.Exception.Message). The journal $journal is kept; recover with Export-CaptureHar -InputPath."
        }
        if ($ok -and -not $KeepJournal -and (Test-Path -LiteralPath $journal)) { Remove-Item -LiteralPath $journal -Force }
        elseif ($KeepJournal) { Write-Host "Journal kept: $journal" }

        if ($proxySet) {
            try { [void](Restore-SystemProxy) }
            catch { Write-Warning "Restoring the system proxy failed: $($_.Exception.Message). Run Restore-SystemProxy." }
        }
        if ($engine.Options.Ca) { $engine.Options.Ca.Dispose() }
    }
    if ($PassThru) { return $capture }
}
