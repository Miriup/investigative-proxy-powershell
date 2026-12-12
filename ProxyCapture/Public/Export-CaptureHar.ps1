# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Export-CaptureHar {
    <#
    .SYNOPSIS
        Writes captured sessions to a HAR 1.2 file. Redacted by default; -NoRedact writes the full request for replay.

    .DESCRIPTION
        Source (first that applies): sessions piped in / -Session, -InputPath (a HAR file or a capture journal
        *.journal.jsonl left by a crashed run), or the current/last capture of Start-CaptureProxy.

        Redaction (default) masks: token/access_token/refresh_token/client_secret/code/password values in query
        strings, form and JSON bodies; Authorization, Proxy-Authorization, X-*-Authorization, Cookie, Set-Cookie
        values and auth challenge tokens; UUIDs in Referer; user names in URLs (/users/<name>, username= ...);
        32-hex identifiers in URLs. Masks look like REDACTED(sha256:1a2b3c4d) and are consistent within one file.

    .EXAMPLE
        Export-CaptureHar -Path .\app-signin.har
    .EXAMPLE
        Export-CaptureHar -Path .\app-signin.replay.har -NoRedact
    .EXAMPLE
        Export-CaptureHar -InputPath .\app-signin.har.journal.jsonl -Path .\recovered.har
    #>
    [CmdletBinding(DefaultParameterSetName = 'Redact')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [Parameter(ValueFromPipeline)][ProxyCapture.Session[]]$Session,
        [Alias('InputHar', 'JournalPath')][string]$InputPath,
        [Parameter(ParameterSetName = 'Redact')][switch]$Redact,
        [Parameter(ParameterSetName = 'NoRedact', Mandatory)][switch]$NoRedact,
        [Parameter(ParameterSetName = 'Redact')][string[]]$RedactValue,
        [Parameter(ParameterSetName = 'Redact')][string[]]$RedactName,
        [Parameter(ParameterSetName = 'Redact')][string[]]$RedactHeader,
        [Parameter(ParameterSetName = 'Redact')][switch]$KeepHexIds,
        [Parameter(ParameterSetName = 'Redact')][switch]$NoDefaultRedactions,
        [switch]$Compact,
        [switch]$Quiet
    )
    begin { $piped = New-Object System.Collections.Generic.List[ProxyCapture.Session] }
    process { foreach ($s in @($Session)) { if ($s) { $piped.Add($s) } } }
    end {
        $connections = @()
        $sourceRedacted = $false
        if ($piped.Count -gt 0) {
            $sessions = $piped
            if ($script:LastCapture -and $script:LastCapture.Engine) { $connections = $script:LastCapture.Engine.GetConnections() }
        }
        elseif ($InputPath) {
            $doc = [ProxyCapture.Har]::Load((Resolve-Path -LiteralPath $InputPath).ProviderPath)
            $sessions = $doc.Sessions
            $connections = $doc.Connections
            $sourceRedacted = $doc.WasRedacted
        }
        elseif ($script:LastCapture -and $script:LastCapture.Engine) {
            $sessions = $script:LastCapture.Engine.GetSessions()
            $connections = $script:LastCapture.Engine.GetConnections()
        }
        else { throw 'Nothing to export: no capture in this PowerShell session. Pipe sessions in or use -InputPath.' }

        $opt = New-Object ProxyCapture.HarWriteOptions
        $opt.Pretty = -not $Compact
        $ver = (Get-Module ProxyCapture).Version
        if ($ver) { $opt.CreatorVersion = $ver.ToString() }
        if ($NoRedact) {
            if ($sourceRedacted) { Write-Warning 'The input HAR is already redacted; -NoRedact cannot restore the original values.' }
            if (-not $Quiet) {
                Write-Warning "Writing an UNREDACTED HAR to '$Path'. It contains live tokens, cookies and credentials (e.g. NTLM/Kerberos exchanges, OAuth tokens). Keep it private and delete it after replaying."
            }
            $opt.Comment = 'UNREDACTED capture - contains secrets'
        }
        else {
            $opt.Redactor = New-CaptureRedactor -RedactValue $RedactValue -RedactName $RedactName -RedactHeader $RedactHeader -KeepHexIds:$KeepHexIds -NoDefaultRedactions:$NoDefaultRedactions
            $opt.Comment = 'Redacted by ProxyCapture'
        }
        $full = [System.IO.Path]::GetFullPath($(if ([System.IO.Path]::IsPathRooted($Path)) { $Path } else { Join-Path (Get-Location).ProviderPath $Path }))
        if ($NoRedact) { New-ProtectedFile -Path $full | Out-Null }
        [ProxyCapture.Har]::Write($full, [ProxyCapture.Session[]]@($sessions), [ProxyCapture.ConnectionRecord[]]@($connections), $opt)
        if ($NoRedact) { Protect-PathForCurrentUser -Path $full }
        Get-Item -LiteralPath $full
    }
}
