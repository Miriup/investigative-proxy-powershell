# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll { . (Join-Path $PSScriptRoot '../TestHelpers.ps1') }

Describe 'System proxy save/restore (WinINET mocked)' {
    BeforeAll {
        $script:Applied = New-Object System.Collections.ArrayList
    }
    BeforeEach {
        $script:Applied.Clear()
        InModuleScope ProxyCapture { Remove-StateFile -Kind proxy }
        Mock -ModuleName ProxyCapture Test-IsWindows { $true }
        Mock -ModuleName ProxyCapture Protect-PathForCurrentUser { }
        Mock -ModuleName ProxyCapture Get-WinInetProxySettings {
            $s = New-Object ProxyCapture.WinInetProxySettings
            $s.Flags = 1 -bor 4      # DIRECT | AUTO_PROXY_URL
            $s.AutoConfigUrl = 'http://wpad.corp/proxy.pac'
            $s.ProxyServer = 'corp-proxy:8080'
            $s.ProxyBypass = '*.corp;<local>'
            return $s
        }
        Mock -ModuleName ProxyCapture Set-WinInetProxySettings { [void]$script:Applied.Add($Settings) }
    }
    AfterAll { [ProxyCapture.SystemProxyGuard]::Disarm() }

    It 'saves the previous settings before pointing WinINET at the proxy' {
        InModuleScope ProxyCapture { Set-SystemProxy -Port 8888 -Confirm:$false } | Should -BeTrue
        $script:Applied.Count | Should -Be 1
        $script:Applied[0].ProxyServer | Should -Be '127.0.0.1:8888'
        $script:Applied[0].ProxyBypass | Should -Be '<local>'
        $script:Applied[0].Flags | Should -Be 3          # DIRECT | PROXY; PAC/auto-detect disabled while capturing
        $state = InModuleScope ProxyCapture { Read-StateFile -Kind proxy }
        $state.AutoConfigUrl | Should -Be 'http://wpad.corp/proxy.pac'
        $state.Flags | Should -Be 5
        [ProxyCapture.SystemProxyGuard]::IsArmed | Should -BeTrue
    }

    It 'Restore-SystemProxy re-applies exactly the saved values and removes the state file' {
        InModuleScope ProxyCapture { [void](Set-SystemProxy -Port 8888 -Confirm:$false) }
        $script:Applied.Clear()
        Restore-SystemProxy | Should -BeTrue
        $script:Applied.Count | Should -Be 1
        $r = $script:Applied[0]
        $r.Flags | Should -Be 5
        $r.AutoConfigUrl | Should -Be 'http://wpad.corp/proxy.pac'
        $r.ProxyServer | Should -Be 'corp-proxy:8080'
        $r.ProxyBypass | Should -Be '*.corp;<local>'
        (InModuleScope ProxyCapture { Read-StateFile -Kind proxy }) | Should -BeNullOrEmpty
        [ProxyCapture.SystemProxyGuard]::IsArmed | Should -BeFalse
    }

    It 'Restore-SystemProxy is a no-op without saved state' {
        Restore-SystemProxy | Should -BeFalse
        $script:Applied.Count | Should -Be 0
    }

    It 'a crashed run can be undone from the state file alone (new PowerShell session)' {
        InModuleScope ProxyCapture { [void](Set-SystemProxy -Port 9999 -Confirm:$false) }
        [ProxyCapture.SystemProxyGuard]::Disarm()   # simulate: the process that armed the guard is gone
        $script:Applied.Clear()
        Import-Module (Join-Path $script:RepoRoot 'ProxyCapture/ProxyCapture.psd1') -Force
        Mock -ModuleName ProxyCapture Test-IsWindows { $true }
        Mock -ModuleName ProxyCapture Protect-PathForCurrentUser { }
        Mock -ModuleName ProxyCapture Set-WinInetProxySettings { [void]$script:Applied.Add($Settings) }
        Restore-SystemProxy | Should -BeTrue
        $script:Applied[0].ProxyServer | Should -Be 'corp-proxy:8080'
    }

    It 'refuses to chain when WinINET already points at this port' {
        Mock -ModuleName ProxyCapture Get-WinInetProxySettings {
            $s = New-Object ProxyCapture.WinInetProxySettings
            $s.Flags = 3; $s.ProxyServer = '127.0.0.1:8888'
            return $s
        }
        { InModuleScope ProxyCapture { Set-SystemProxy -Port 8888 -Confirm:$false } } | Should -Throw '*Restore-SystemProxy*'
        $script:Applied.Count | Should -Be 0
    }
}

Describe 'Upstream proxy configuration' {
    It 'is off unless requested' {
        InModuleScope ProxyCapture { New-UpstreamConfig -UpstreamProxy $null } | Should -BeNullOrEmpty
    }
    It 'parses a fixed upstream proxy with credentials in the URL' {
        $cfg = InModuleScope ProxyCapture { New-UpstreamConfig -UpstreamProxy 'http://user:p%40ss@proxy.corp:3128' -Auth Basic }
        $cfg.Mode | Should -Be 'Fixed'
        $cfg.ResolveFor('https', 'app.example.com', 443) | Should -Be 'proxy.corp:3128'
        $cfg.Credential.Password | Should -Be 'p@ss'
        $cfg.Auth | Should -Be 'Basic'
    }
    It 'honours bypass patterns and refuses to loop to itself' {
        $cfg = InModuleScope ProxyCapture { New-UpstreamConfig -UpstreamProxy '127.0.0.1:8888' -Bypass '^app\.example\.com$' }
        $cfg.LocalPort = 8888
        $cfg.ResolveFor('https', 'app.example.com', 443) | Should -BeNullOrEmpty
        { $cfg.ResolveFor('https', 'www.example.org', 443) } | Should -Throw '*loop*'
    }
    It 'uses System settings: per-scheme proxy list and the WinINET bypass list' {
        $sys = New-Object ProxyCapture.WinInetProxySettings
        $sys.Flags = 3; $sys.ProxyServer = 'http=p1:80;https=p2:443'; $sys.ProxyBypass = '*.corp.local;<local>'
        $cfg = New-Object ProxyCapture.UpstreamProxyConfig
        $cfg.Mode = 'System'; $cfg.System = $sys
        $cfg.ResolveFor('https', 'www.example.org', 443) | Should -Be 'p2:443'
        $cfg.ResolveFor('http', 'www.example.org', 80) | Should -Be 'p1:80'
        $cfg.ResolveFor('https', 'app.corp.local', 443) | Should -BeNullOrEmpty
        $cfg.ResolveFor('https', 'intranethost', 443) | Should -BeNullOrEmpty
    }
}
