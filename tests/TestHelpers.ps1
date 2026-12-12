# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Shared setup for ProxyCapture Pester tests. Dot-source from BeforeAll.
$ErrorActionPreference = 'Stop'
$script:RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $env:PROXYCAPTURE_DATA_DIR) {
    $env:PROXYCAPTURE_DATA_DIR = Join-Path ([System.IO.Path]::GetTempPath()) ("ProxyCaptureTests-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
Import-Module (Join-Path $script:RepoRoot 'ProxyCapture/ProxyCapture.psd1') -Force
$script:TestDataDir = Join-Path $PSScriptRoot 'testdata'
$script:IsWin = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT

function Import-TestServerType {
    if ('ProxyCaptureTests.TestServer' -as [type]) { return }
    $asm = [ProxyCapture.ProxyServer].Assembly.Location
    $src = Join-Path $PSScriptRoot 'Integration/TestServer.cs'
    $refs = @($asm)
    if ($PSVersionTable.PSEdition -ne 'Core') { $refs += 'System', 'System.Core', 'System.Security', 'System.Numerics' }
    else {
        # on pwsh 7 an explicit reference list replaces the defaults: add pwsh's reference assemblies ($PSHOME/ref)
        $refs += Get-ChildItem -Path (Join-Path $PSHOME 'ref') -Filter '*.dll' | ForEach-Object FullName
    }
    Add-Type -Path $src -ReferencedAssemblies $refs -IgnoreWarnings
}

function New-TestSession {
    param(
        [long]$Id = 1,
        [string]$Method = 'GET',
        [string]$Url = 'https://app.example.com/api/account/self?f=json',
        [int]$Status = 200,
        [hashtable[]]$RequestHeaders = @(),
        [hashtable[]]$ResponseHeaders = @(@{ Name = 'Content-Type'; Value = 'application/json' }),
        [byte[]]$RequestBody,
        [byte[]]$ResponseBody,
        [datetime]$Start = [datetime]::new(2026, 12, 12, 10, 0, 0, [System.DateTimeKind]::Utc),
        [double]$DurationMs = 100
    )
    $s = New-Object ProxyCapture.Session
    $s.Id = $Id
    $s.ConnectionId = 'C1'
    $s.Method = $Method
    $s.Url = $Url
    $s.HttpVersion = 'HTTP/1.1'
    $s.StartedUtc = $Start
    $s.EndUtc = $Start.AddMilliseconds($DurationMs)
    $s.Send = 1; $s.Wait = $DurationMs - 2; $s.Receive = 1
    $s.Status = $Status
    $s.StatusText = 'OK'
    $s.ResponseHttpVersion = 'HTTP/1.1'
    foreach ($h in $RequestHeaders) { $s.RequestHeaders.Add((New-Object ProxyCapture.HttpHeader($h.Name, $h.Value))) }
    foreach ($h in $ResponseHeaders) { $s.ResponseHeaders.Add((New-Object ProxyCapture.HttpHeader($h.Name, $h.Value))) }
    if ($RequestBody) { $s.RequestBody = $RequestBody; $s.RequestBodySize = $RequestBody.Length }
    if ($ResponseBody) { $s.ResponseBody = $ResponseBody; $s.ResponseBodySize = $ResponseBody.Length; $s.ResponseWireSize = $ResponseBody.Length }
    $s.ResponseHeadersSize = 100
    $s.RequestHeadersSize = 100
    $s.ServerIp = '10.0.0.5'
    return $s
}

function ConvertTo-Utf8Bytes([string]$Text) { return (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text) }
function ConvertTo-Latin1Bytes([string]$Text) { return [ProxyCapture.Latin1]::Enc.GetBytes($Text) }

function Get-HarObject {
    param([ProxyCapture.Session[]]$Sessions, [ProxyCapture.Redactor]$Redactor)
    $o = New-Object ProxyCapture.HarWriteOptions
    $o.Redactor = $Redactor
    $json = [ProxyCapture.Har]::ToJson($Sessions, [ProxyCapture.ConnectionRecord[]]@(), $o)
    return @{ Json = $json; Har = ($json | ConvertFrom-Json) }
}
