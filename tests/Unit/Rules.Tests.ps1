# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll {
    . (Join-Path $PSScriptRoot '../TestHelpers.ps1')
    $script:Mod = Get-Module ProxyCapture
    $script:RulesDir = Join-Path $env:PROXYCAPTURE_DATA_DIR 'rules-test'
    New-Item -ItemType Directory -Force -Path $script:RulesDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $script:RulesDir 'self.json'), '{"id":"fake-app"}')
    $script:RulesFile = Join-Path $script:RulesDir 'rules.json'
    @'
[
  { "name": "fake-self", "method": "GET", "urlPattern": "/api/account/self", "action": "respond",
    "status": 200, "headers": { "Content-Type": "application/json" }, "bodyFile": "self.json" },
  { "name": "slow-token", "method": "POST", "urlPattern": "/oauth2/token", "action": "delay", "delayMs": 1500 },
  { "name": "kill-entitlements", "urlPattern": "/entitlements", "action": "drop", "mode": "reset" },
  { "name": "strip-ua", "urlPattern": ".*", "action": "modifyHeader", "target": "request", "headerName": "User-Agent", "headerValue": null }
]
'@ | Set-Content -Path $script:RulesFile -Encoding UTF8
}

Describe 'Rule loading and matching' {
    BeforeAll { $script:Set = & $script:Mod { param($p) Import-CaptureRules -Path $p } $script:RulesFile }

    It 'loads all rules with their actions' {
        $script:Set.Rules.Count | Should -Be 4
        $script:Set.Rules.Action | Should -Be @('Respond', 'Delay', 'Drop', 'ModifyHeader')
        [System.Text.Encoding]::UTF8.GetString($script:Set.Rules[0].Body) | Should -Be '{"id":"fake-app"}'
        $script:Set.Rules[1].DelayMs | Should -Be 1500
        $script:Set.Rules[2].DropMode | Should -Be 'Reset'
        $script:Set.Rules[3].HeaderValue | Should -BeNullOrEmpty
    }

    It 'first match wins and honours the method' {
        $script:Set.Match('GET', 'https://app.example.com/api/account/self?f=json').Name | Should -Be 'fake-self'
        $script:Set.Match('POST', 'https://app.example.com/api/account/self').Name | Should -Be 'strip-ua'
        $script:Set.Match('post', 'https://app.example.com/api/oauth2/token').Name | Should -Be 'slow-token'
        $script:Set.Match('GET', 'https://x/a/entitlements?f=json').Name | Should -Be 'kill-entitlements'
    }

    It 'builds a synthetic response with Content-Length' {
        $bytes = $script:Set.Rules[0].BuildResponse('HTTP/1.1')
        $text = [ProxyCapture.Latin1]::Enc.GetString($bytes)
        $text | Should -Match '^HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n\{"id":"fake-app"\}$'
    }

    It 'applies header modifications (set and remove)' {
        $h = New-Object 'System.Collections.Generic.List[ProxyCapture.HttpHeader]'
        $h.Add((New-Object ProxyCapture.HttpHeader('User-Agent', 'ExampleClient/1.0')))
        $h.Add((New-Object ProxyCapture.HttpHeader('Accept', '*/*')))
        $script:Set.Rules[3].ApplyHeader($h)
        $h.Name | Should -Be @('Accept')
        $r = New-Object ProxyCapture.Rule('x', '*', '.', [ProxyCapture.RuleAction]::ModifyHeader)
        $r.HeaderName = 'accept'; $r.HeaderValue = 'application/json'
        $r.ApplyHeader($h)
        $h[0].Name | Should -Be 'Accept'
        $h[0].Value | Should -Be 'application/json'
    }

    It 'rejects invalid definitions with a clear message' {
        { & $script:Mod { ConvertTo-CaptureRule -Definition ([pscustomobject]@{ name = 'bad'; action = 'explode'; urlPattern = 'x' }) } } | Should -Throw '*unknown action*'
        { & $script:Mod { ConvertTo-CaptureRule -Definition ([pscustomobject]@{ name = 'bad'; action = 'respond'; urlPattern = '([' }) } } | Should -Throw '*invalid urlPattern*'
        { & $script:Mod { ConvertTo-CaptureRule -Definition ([pscustomobject]@{ name = 'bad'; action = 'delay'; urlPattern = 'x' }) } } | Should -Throw '*delayMs*'
    }
}
