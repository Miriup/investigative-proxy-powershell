<#
.SYNOPSIS
    Runs the ProxyCapture Pester suite (Pester 5).

.EXAMPLE
    ./tests/Invoke-Tests.ps1                     # unit + integration, skips internet tests
    ./tests/Invoke-Tests.ps1 -IncludeNetwork     # also the public HTTPS test (needs internet, uses -UpstreamProxy System)
    ./tests/Invoke-Tests.ps1 -Path Unit
#>
# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
[CmdletBinding()]
param(
    [ValidateSet('All', 'Unit', 'Integration')][string]$Path = 'All',
    [switch]$IncludeNetwork,
    [switch]$CI
)
$ErrorActionPreference = 'Stop'
$pester = Get-Module -ListAvailable Pester | Where-Object { $_.Version -ge [version]'5.3' } | Sort-Object Version -Descending | Select-Object -First 1
if (-not $pester) { throw 'Pester 5.3+ is required: Install-Module Pester -MinimumVersion 5.3 -Scope CurrentUser -SkipPublisherCheck' }
Import-Module $pester

# isolated data dir (compiled engine cache, state files) so tests never touch a real capture setup
if (-not $env:PROXYCAPTURE_DATA_DIR) {
    $env:PROXYCAPTURE_DATA_DIR = Join-Path ([System.IO.Path]::GetTempPath()) ('ProxyCaptureTests-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}

$c = New-PesterConfiguration
$c.Run.Path = switch ($Path) { 'All' { Join-Path $PSScriptRoot '.' } default { Join-Path $PSScriptRoot $Path } }
$c.Run.Exit = [bool]$CI
$c.Output.Verbosity = 'Detailed'
$exclude = @()
if (-not $IncludeNetwork) { $exclude += 'Network' }
$c.Filter.ExcludeTag = $exclude
if ($CI) { $c.TestResult.Enabled = $true; $c.TestResult.OutputPath = Join-Path $PSScriptRoot 'testResults.xml' }
Invoke-Pester -Configuration $c
