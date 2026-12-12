# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Invoke-CaptureResend {
    <#
    .SYNOPSIS
        Composer: resends one captured request (optionally edited) on a fresh connection and shows the response.

    .DESCRIPTION
        The request is rebuilt from the captured headers in their original order and sent with a raw HTTP/1.1
        client, so what goes out is exactly what you see. Captured NTLM/Negotiate Authorization headers cannot be
        replayed (they were bound to the original connection): use -UseDefaultCredentials (or -Credential) to run a
        fresh handshake as the current user instead.

    .EXAMPLE
        Get-CaptureSession -UrlPattern 'api/account' | Select-Object -First 1 | Invoke-CaptureResend
    .EXAMPLE
        Invoke-CaptureResend -HarPath .\app-signin.replay.har -SessionId 12 -Token $newToken -SetHeader @{ 'X-Debug' = '1' }
    #>
    [CmdletBinding(DefaultParameterSetName = 'Session')]
    param(
        [Parameter(ParameterSetName = 'Session', Mandatory, ValueFromPipeline, Position = 0)][object]$Session,
        [Parameter(ParameterSetName = 'Har', Mandatory)][string]$HarPath,
        [Parameter(ParameterSetName = 'Har')][long]$SessionId,
        [Parameter(ParameterSetName = 'Har')][int]$EntryIndex = -1,
        [string]$Method,
        [string]$Url,
        [hashtable]$SetHeader,
        [string[]]$RemoveHeader,
        [string]$Body,
        [string]$Token,
        [switch]$Edit,
        [switch]$UseDefaultCredentials,
        [pscredential]$Credential,
        [switch]$SkipOriginCertValidation,
        [string]$UpstreamProxy,
        [ValidateSet('Auto', 'None', 'Negotiate', 'NTLM', 'Basic')][string]$UpstreamProxyAuth = 'Auto',
        [pscredential]$UpstreamProxyCredential,
        [ValidateRange(1, 3600)][int]$TimeoutSec = 100,
        [switch]$Record,
        [switch]$Quiet
    )
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Har') {
            $doc = [ProxyCapture.Har]::Load((Resolve-Path -LiteralPath $HarPath).ProviderPath)
            if ($doc.WasRedacted) { Write-Warning 'This HAR is redacted; masked values (tokens, cookies, ids) will be sent as REDACTED(...). Use the .replay.har file.' }
            if ($PSBoundParameters.ContainsKey('SessionId')) { $src = $doc.Sessions | Where-Object { $_.Id -eq $SessionId } | Select-Object -First 1 }
            elseif ($EntryIndex -ge 0) { $src = $doc.Sessions[$EntryIndex] }
            else { throw 'Specify -SessionId or -EntryIndex.' }
        }
        elseif ($Session -is [ProxyCapture.Session]) { $src = $Session }
        else {
            $sid = [long]$Session
            $src = Get-CaptureSession -Id $sid | Select-Object -First 1
        }
        if (-not $src) { throw 'Session not found.' }

        $m = if ($Method) { $Method } else { $src.Method }
        $u = if ($Url) { $Url } else { $src.Url }
        $headers = [ProxyCapture.Headers]::CloneList($src.RequestHeaders)
        $bodyBytes = if ($PSBoundParameters.ContainsKey('Body')) { (New-Object System.Text.UTF8Encoding($false)).GetBytes($Body) } elseif ($src.RequestBody) { [byte[]]$src.RequestBody.Clone() } else { [byte[]]@() }
        if ($src.RequestTruncated -and -not $PSBoundParameters.ContainsKey('Body')) { Write-Warning 'The captured request body was truncated (-MaxBodyBytes); the resent body is incomplete.' }

        foreach ($name in @($RemoveHeader)) { if ($name) { [void][ProxyCapture.Headers]::Remove($headers, $name) } }
        if ($SetHeader) { foreach ($k in $SetHeader.Keys) { [ProxyCapture.Headers]::Set($headers, [string]$k, [string]$SetHeader[$k]) } }
        # the original Host stays unless the URL host changed
        if ($Url) {
            $uri = [uri]$Url
            [ProxyCapture.Headers]::Set($headers, 'Host', $uri.Authority)
        }

        if ($Token) {
            $replaced = $false
            $enc = [uri]::EscapeDataString($Token)
            if ($u -match '([?&])token=[^&#]*') { $u = [regex]::Replace($u, '([?&])token=[^&#]*', { param($mm) $mm.Groups[1].Value + 'token=' + $enc }); $replaced = $true }
            $ct = [ProxyCapture.Headers]::Get($headers, 'Content-Type')
            if ($ct -and $ct -match 'x-www-form-urlencoded' -and $bodyBytes.Length -gt 0) {
                $text = [System.Text.Encoding]::UTF8.GetString($bodyBytes)
                if ($text -match '(^|&)token=') {
                    $text = [regex]::Replace($text, '(^|&)token=[^&]*', { param($mm) $mm.Groups[1].Value + 'token=' + $enc })
                    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($text)
                    $replaced = $true
                }
            }
            $authNames = @($headers | Where-Object { $_.Name -eq 'Authorization' -or ($_.Name -like '*-Authorization' -and $_.Name -ne 'Proxy-Authorization') } | ForEach-Object Name | Select-Object -Unique)
            foreach ($hn in $authNames) {
                $hv = [ProxyCapture.Headers]::Get($headers, $hn)
                if ($hv -and $hv -match '^\s*Bearer\s') { [ProxyCapture.Headers]::Set($headers, $hn, "Bearer $Token"); $replaced = $true }
            }
            if (-not $replaced) { Write-Warning 'No token query parameter, form field or Bearer header found; -Token was not applied.' }
        }

        $auth = [ProxyCapture.Headers]::Get($headers, 'Authorization')
        if ($auth -and [ProxyCapture.AuthInspector]::IsConnectionBound([ProxyCapture.AuthInspector]::Scheme($auth))) {
            [void][ProxyCapture.Headers]::Remove($headers, 'Authorization')
            if ($UseDefaultCredentials -or $Credential) { Write-Verbose 'Removed the captured connection-bound Authorization header; a fresh handshake will be performed.' }
            else { Write-Warning 'Removed the captured NTLM/Negotiate Authorization header (it only worked on the original connection). Use -UseDefaultCredentials to authenticate.' }
        }

        if ($Edit) {
            $head = New-Object ProxyCapture.HttpRequestHead
            $head.Method = $m; $head.Version = 'HTTP/1.1'; $head.Headers = $headers; $head.Modified = $true
            $head.Target = $u
            $raw = [ProxyCapture.Latin1]::Enc.GetBytes($head.HeaderText())
            $all = New-Object byte[] ($raw.Length + $bodyBytes.Length)
            [Array]::Copy($raw, $all, $raw.Length); [Array]::Copy($bodyBytes, 0, $all, $raw.Length, $bodyBytes.Length)
            $tmp = Join-Path (Get-ProxyCaptureDataDir -Child 'breakpoints') ("resend-{0}.http" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
            try {
                New-ProtectedFile -Path $tmp | Out-Null
                [System.IO.File]::WriteAllBytes($tmp, $all)
                Write-Host 'Edit the request (absolute URL in the request line), save and close the editor...' -ForegroundColor Yellow
                [void](Invoke-Editor -Path $tmp)
                $bytes = [System.IO.File]::ReadAllBytes($tmp)
            }
            finally { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force } }
            $newBody = $null
            $edited = [ProxyCapture.RequestEditing]::Parse($bytes, $bodyBytes, [ref]$newBody)
            $m = $edited.Method
            if ($edited.Target.StartsWith('/')) { $uri0 = [uri]$u; $u = $uri0.GetLeftPart('Authority') + $edited.Target } else { $u = $edited.Target }
            $headers = $edited.Headers
            $bodyBytes = $newBody
        }

        $o = New-Object ProxyCapture.ResendOptions
        $o.SkipOriginCertValidation = [bool]$SkipOriginCertValidation
        $o.UseDefaultCredentials = [bool]$UseDefaultCredentials
        if ($Credential) { $o.Credential = $Credential.GetNetworkCredential() }
        $o.TimeoutMs = $TimeoutSec * 1000
        $o.Upstream = New-UpstreamConfig -UpstreamProxy $UpstreamProxy -Auth $UpstreamProxyAuth -Credential $UpstreamProxyCredential

        $log = $null
        $results = [ProxyCapture.RawHttpClient]::Send($m, $u, $headers, $bodyBytes, $o, [ref]$log)
        $redactor = [ProxyCapture.Redactor]::ForConsole()
        if (-not $Quiet) {
            foreach ($l in $log) { Write-Host "  $l" -ForegroundColor DarkGray }
            foreach ($r in $results) {
                Write-Host ''
                Write-Host ("{0} {1}" -f $r.Method, $redactor.RedactUrl($r.Url)) -ForegroundColor Cyan
                Write-Host ("{0} {1} {2}   ({3:0} ms)" -f $r.ResponseHttpVersion, $r.Status, $r.StatusText, $r.TotalMs) -ForegroundColor (Get-SessionColor $r)
                foreach ($h in $r.ResponseHeaders) { Write-Host ("  {0}: {1}" -f $h.Name, $redactor.RedactHeader($h.Name, $h.Value)) -ForegroundColor Gray }
                $text = $r.GetResponseText()
                if ($text) {
                    $shown = if ($text.Length -gt 4000) { $text.Substring(0, 4000) + "`n... ($($text.Length) chars)" } else { $text }
                    if ($r.ContentType -match 'json') { $shown = $redactor.RedactJson($shown) }
                    Write-Host ''
                    Write-Host $shown
                }
            }
        }
        if ($Record -and $script:LastCapture -and $script:LastCapture.Engine) {
            foreach ($r in $results) {
                $r.Id = [long]($script:LastCapture.Engine.Sessions.Count + 100000 + $r.Id)
                $r.Comment = "Resent from session $($src.Id)"
                $script:LastCapture.Engine.Sessions[$r.Id] = $r
            }
        }
        $results
    }
}
