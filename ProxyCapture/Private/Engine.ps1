# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Building engine options, upstream configuration, redactors; locating the root CA.

$script:CaSubjectMarker = 'O=ProxyCapture (local debugging CA)'

function Find-ProxyRootCertificate {
    <# Returns ProxyCapture root CA certificates in the given store (default CurrentUser\My). #>
    [CmdletBinding()]
    param([string]$StoreName = 'My', [string]$Thumbprint)
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, 'CurrentUser')
    try {
        $store.Open('ReadOnly')
        $found = @()
        foreach ($c in $store.Certificates) {
            if ($Thumbprint) { if ($c.Thumbprint -eq $Thumbprint) { $found += $c } continue }
            if ($c.Subject -like "*$script:CaSubjectMarker*") { $found += $c }
        }
        return $found
    }
    catch { return @() }
    finally { $store.Close() }
}

function Get-ProxyRootForSigning {
    param([string]$Thumbprint)
    if (-not $Thumbprint) {
        $state = Read-StateFile -Kind ca
        if ($state) { $Thumbprint = $state.Thumbprint }
    }
    $certs = @(Find-ProxyRootCertificate -StoreName My -Thumbprint $Thumbprint | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } | Sort-Object NotAfter -Descending)
    if ($certs.Count -eq 0) {
        throw 'No usable ProxyCapture root CA with a private key was found in Cert:\CurrentUser\My. Run New-ProxyRootCertificate first.'
    }
    return $certs[0]
}

function New-UpstreamConfig {
    [CmdletBinding()]
    param(
        [string]$UpstreamProxy,
        [string]$Auth = 'Auto',
        [pscredential]$Credential,
        [string[]]$Bypass,
        [ProxyCapture.WinInetProxySettings]$SystemSettings
    )
    if (-not $UpstreamProxy) { return $null }
    $cfg = New-Object ProxyCapture.UpstreamProxyConfig
    if ($UpstreamProxy -eq 'System') {
        if (Test-IsWindows) {
            $cfg.Mode = 'System'
            $cfg.System = if ($SystemSettings) { $SystemSettings } else { Get-WinInetProxySettings }
        }
        else {
            $envProxy = @($env:HTTPS_PROXY, $env:https_proxy, $env:HTTP_PROXY, $env:http_proxy) | Where-Object { $_ } | Select-Object -First 1
            if (-not $envProxy) { throw '-UpstreamProxy System: no system proxy found (HTTPS_PROXY/HTTP_PROXY not set).' }
            $cfg.Mode = 'Fixed'
            $cfg.FixedProxy = [uri]$envProxy
            $noProxy = @($env:NO_PROXY, $env:no_proxy) | Where-Object { $_ } | Select-Object -First 1
            if ($noProxy) {
                foreach ($n in ($noProxy -split ',')) {
                    $n = $n.Trim().TrimStart('*').TrimStart('.')
                    if ($n) { $cfg.Bypass.Add((New-Object System.Text.RegularExpressions.Regex(('(^|\.)' + [regex]::Escape($n) + '$'), 'IgnoreCase'))) }
                }
            }
        }
    }
    else {
        $u = $UpstreamProxy
        if ($u -notmatch '^[a-z]+://') { $u = "http://$u" }
        $uri = [uri]$u
        if ($uri.Scheme -ne 'http') { throw "Upstream proxy must be an http:// proxy (got '$UpstreamProxy')" }
        $cfg.Mode = 'Fixed'
        $cfg.FixedProxy = $uri
        if ($uri.UserInfo -and -not $Credential) {
            $parts = $uri.UserInfo.Split(':', 2)
            $cfg.Credential = New-Object System.Net.NetworkCredential([uri]::UnescapeDataString($parts[0]), $(if ($parts.Count -gt 1) { [uri]::UnescapeDataString($parts[1]) } else { '' }))
        }
    }
    $cfg.Auth = [ProxyCapture.AuthMode]$Auth
    if ($Credential) { $cfg.Credential = $Credential.GetNetworkCredential() }
    foreach ($b in @($Bypass)) { if ($b) { $cfg.Bypass.Add((New-Object System.Text.RegularExpressions.Regex($b, 'IgnoreCase'))) } }
    return $cfg
}

function New-CaptureRedactor {
    [CmdletBinding()]
    param(
        [string[]]$RedactValue,
        [string[]]$RedactName,
        [string[]]$RedactHeader,
        [switch]$KeepHexIds,
        [switch]$NoDefaultRedactions
    )
    $r = New-Object ProxyCapture.Redactor((-not $NoDefaultRedactions))
    if ($NoDefaultRedactions) { $r.MaskUserPaths = $false; $r.MaskHexIds = $false; $r.MaskRefererUuids = $false }
    if ($KeepHexIds) { $r.MaskHexIds = $false }
    foreach ($v in @($RedactValue)) { if ($v) { [void]$r.ExtraValues.Add($v) } }
    foreach ($n in @($RedactName)) { if ($n) { [void]$r.SecretNames.Add($n) } }
    foreach ($h in @($RedactHeader)) { if ($h) { [void]$r.MaskedHeaders.Add($h) } }
    return $r
}

function New-CaptureEngine {
    <# Creates (but does not start) the engine. Used by Start-CaptureProxy and by the tests. #>
    [CmdletBinding()]
    param(
        [int]$Port = 8888,
        [string]$HostFilter,
        [switch]$Decrypt,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$RootCertificate,
        [long]$MaxBodyBytes = 50MB,
        [switch]$SkipOriginCertValidation,
        [ProxyCapture.UpstreamProxyConfig]$Upstream,
        [ProxyCapture.RuleSet]$Rules,
        [string]$Breakpoint,
        [string]$JournalPath,
        [int]$ResponseTimeoutSec = 300
    )
    $o = New-Object ProxyCapture.ProxyOptions
    $o.Port = $Port
    if ($HostFilter) { $o.HostFilter = New-Object System.Text.RegularExpressions.Regex($HostFilter, 'IgnoreCase, CultureInvariant') }
    $o.Decrypt = [bool]$Decrypt
    if ($Decrypt) {
        if (-not $RootCertificate) { throw 'Decryption requires the ProxyCapture root CA.' }
        $o.Ca = New-Object ProxyCapture.CertificateAuthority($RootCertificate)
    }
    $o.MaxBodyBytes = $MaxBodyBytes
    $o.SkipOriginCertValidation = [bool]$SkipOriginCertValidation
    $o.Upstream = $Upstream
    $o.Rules = $Rules
    if ($Breakpoint) { $o.Breakpoint = New-Object System.Text.RegularExpressions.Regex($Breakpoint, 'IgnoreCase, CultureInvariant') }
    if ($JournalPath) { $o.JournalPath = $JournalPath }
    $o.ResponseTimeoutMs = $ResponseTimeoutSec * 1000
    return New-Object ProxyCapture.ProxyServer($o)
}

function Get-ReplayHarPath {
    param([string]$Path)
    $dir = Split-Path -Parent $Path
    $name = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    $ext = [System.IO.Path]::GetExtension($Path)
    if (-not $ext) { $ext = '.har' }
    return Join-Path $dir ($name + '.replay' + $ext)
}
