# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll { . (Join-Path $PSScriptRoot '../TestHelpers.ps1') }

Describe 'Per-user file protection' {
    BeforeAll {
        $script:Dir = Join-Path $env:PROXYCAPTURE_DATA_DIR ('protect-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Path $script:Dir | Out-Null
    }

    It 'restricts a new file to the current user without warnings or errors (no SeSecurityPrivilege needed)' -Tag 'Windows' {
        if (-not $script:IsWin) { Set-ItResult -Skipped -Because 'Windows ACLs'; return }
        $f = Join-Path $script:Dir 'secret.txt'
        $warn = $null
        InModuleScope ProxyCapture -Parameters @{ F = $f } { param($F) New-ProtectedFile -Path $F -WarningVariable w -ErrorAction Stop | Out-Null; $w } | Should -BeNullOrEmpty
        $acl = Get-Acl -LiteralPath $f
        $acl.AreAccessRulesProtected | Should -BeTrue
        $rules = @($acl.Access)
        $rules.Count | Should -Be 1
        $rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) | Should -Be ([System.Security.Principal.WindowsIdentity]::GetCurrent().User)
        $rules[0].FileSystemRights | Should -Be 'FullControl'
    }

    It 'restricts a new data directory the same way, inherited by its files' -Tag 'Windows' {
        if (-not $script:IsWin) { Set-ItResult -Skipped -Because 'Windows ACLs'; return }
        $child = 'sub-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $d = InModuleScope ProxyCapture -Parameters @{ C = $child } { param($C) Get-ProxyCaptureDataDir -Child $C -WarningAction Stop -ErrorAction Stop }
        $acl = Get-Acl -LiteralPath $d
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.Access).Count | Should -Be 1
        @($acl.Access)[0].InheritanceFlags | Should -Be 'ContainerInherit, ObjectInherit'
    }

    It 'uses mode 600 for files elsewhere' {
        if ($script:IsWin) { Set-ItResult -Skipped -Because 'POSIX permissions'; return }
        $f = Join-Path $script:Dir 'secret-posix.txt'
        InModuleScope ProxyCapture -Parameters @{ F = $f } { param($F) New-ProtectedFile -Path $F | Out-Null }
        (& stat -c '%a' $f) | Should -Be '600'
    }
}
