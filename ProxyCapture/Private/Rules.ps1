# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Loading AutoResponder-style rules from JSON.

function Get-JsonProperty {
    param($Object, [string[]]$Names)
    foreach ($n in $Names) {
        $p = $Object.PSObject.Properties[$n]
        if ($p) { return $p.Value }
    }
    return $null
}

function ConvertTo-CaptureRule {
    <# Converts one rule object (from JSON) to [ProxyCapture.Rule]. BaseDirectory resolves bodyFile. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Definition, [string]$BaseDirectory = (Get-Location).Path, [int]$Index = 0)

    $name = Get-JsonProperty $Definition 'name'
    if (-not $name) { $name = "rule$Index" }
    $action = [string](Get-JsonProperty $Definition 'action')
    $pattern = Get-JsonProperty $Definition 'urlPattern', 'url'
    if (-not $pattern) { throw "Rule '$name': 'urlPattern' is required" }
    $method = Get-JsonProperty $Definition 'method'
    $actionEnum = switch -Regex ($action) {
        '^respond$' { [ProxyCapture.RuleAction]::Respond }
        '^delay$' { [ProxyCapture.RuleAction]::Delay }
        '^drop$' { [ProxyCapture.RuleAction]::Drop }
        '^modifyHeader$' { [ProxyCapture.RuleAction]::ModifyHeader }
        default { throw "Rule '$name': unknown action '$action' (respond, delay, drop, modifyHeader)" }
    }
    try { $rule = New-Object ProxyCapture.Rule($name, [string]$method, [string]$pattern, $actionEnum) }
    catch { throw "Rule '$name': invalid urlPattern regex '$pattern': $($_.Exception.InnerException.Message)" }

    switch ($actionEnum) {
        'Respond' {
            $status = Get-JsonProperty $Definition 'status'
            if ($null -ne $status) { $rule.Status = [int]$status }
            $reason = Get-JsonProperty $Definition 'reason'
            if ($reason) { $rule.Reason = [string]$reason }
            $headers = Get-JsonProperty $Definition 'headers'
            if ($headers -is [System.Array]) {
                foreach ($h in $headers) { $rule.Headers.Add((New-Object ProxyCapture.HttpHeader([string]$h.name, [string]$h.value))) }
            }
            elseif ($headers) {
                foreach ($p in $headers.PSObject.Properties) { $rule.Headers.Add((New-Object ProxyCapture.HttpHeader($p.Name, [string]$p.Value))) }
            }
            $bodyFile = Get-JsonProperty $Definition 'bodyFile'
            $body = Get-JsonProperty $Definition 'body'
            if ($bodyFile) {
                $path = if ([System.IO.Path]::IsPathRooted($bodyFile)) { $bodyFile } else { Join-Path $BaseDirectory $bodyFile }
                if (-not (Test-Path -LiteralPath $path)) { throw "Rule '$name': bodyFile '$path' not found" }
                $rule.Body = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $path).ProviderPath)
            }
            elseif ($null -ne $body) {
                $rule.Body = (New-Object System.Text.UTF8Encoding($false)).GetBytes([string]$body)
            }
        }
        'Delay' {
            $ms = Get-JsonProperty $Definition 'delayMs'
            if ($null -eq $ms) { throw "Rule '$name': 'delayMs' is required for delay" }
            $rule.DelayMs = [int]$ms
        }
        'Drop' {
            $mode = Get-JsonProperty $Definition 'mode'
            if ($mode -eq 'reset') { $rule.DropMode = [ProxyCapture.DropMode]::Reset }
            elseif ($mode -and $mode -ne 'close') { throw "Rule '$name': drop mode must be 'close' or 'reset'" }
        }
        'ModifyHeader' {
            $target = Get-JsonProperty $Definition 'target'
            if ($target -eq 'response') { $rule.Target = [ProxyCapture.HeaderTarget]::Response }
            elseif ($target -and $target -ne 'request') { throw "Rule '$name': target must be 'request' or 'response'" }
            $hn = Get-JsonProperty $Definition 'headerName', 'header'
            if (-not $hn) { throw "Rule '$name': 'headerName' is required for modifyHeader" }
            $rule.HeaderName = [string]$hn
            $hv = Get-JsonProperty $Definition 'headerValue', 'value'
            # [NullString] because PowerShell turns $null into '' for .NET string properties; null means 'remove'.
            if ($null -eq $hv) { $rule.HeaderValue = [NullString]::Value } else { $rule.HeaderValue = [string]$hv }
        }
    }
    return $rule
}

function Import-CaptureRules {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $json = Get-Content -LiteralPath $full -Raw | ConvertFrom-Json
    $defs = if ($json.PSObject.Properties['rules']) { $json.rules } else { $json }
    $set = New-Object ProxyCapture.RuleSet
    $i = 0
    foreach ($d in @($defs)) {
        $i++
        $set.Add((ConvertTo-CaptureRule -Definition $d -BaseDirectory (Split-Path -Parent $full) -Index $i))
    }
    return , $set
}
