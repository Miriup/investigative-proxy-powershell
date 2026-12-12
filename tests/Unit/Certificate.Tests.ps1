# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll { . (Join-Path $PSScriptRoot '../TestHelpers.ps1') }

Describe 'Certificate authority' {
    BeforeAll {
        $script:Root = [ProxyCapture.CertificateAuthority]::CreateRoot('ProxyCapture Root CA (unit test)', 365, $false)
        $script:Ca = New-Object ProxyCapture.CertificateAuthority($script:Root)
    }
    AfterAll {
        $script:Ca.Dispose()
        [void][ProxyCapture.CertificateAuthority]::DeletePersistedKey($script:Root)
    }

    It 'creates an RSA-2048 SHA-256 CA valid for about a year' {
        [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($script:Root).ExportParameters($false).Modulus.Length * 8 | Should -Be 2048
        $script:Root.SignatureAlgorithm.FriendlyName | Should -Match 'sha256'
        ($script:Root.NotAfter - (Get-Date)).TotalDays | Should -BeGreaterThan 360
        $bc = $script:Root.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
        $bc.CertificateAuthority | Should -BeTrue
        $script:Root.Subject | Should -Match 'O=ProxyCapture \(local debugging CA\)'
    }

    It 'issues a leaf for a DNS name with SAN, serverAuth EKU and a chain to the root' {
        $leaf = $script:Ca.GetLeaf('app.example.com')
        $leaf.HasPrivateKey | Should -BeTrue
        $san = $leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $san.Format($false) | Should -Match 'app\.example\.com'
        ($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }).EnhancedKeyUsages.Value | Should -Contain '1.3.6.1.5.5.7.3.1'
        $leaf.NotAfter | Should -BeLessOrEqual $script:Root.NotAfter
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
        [void]$chain.ChainPolicy.ExtraStore.Add($script:Root)
        $chain.Build($leaf) | Should -BeTrue
        $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint | Should -Be $script:Root.Thumbprint
    }

    It 'issues a leaf with an IP SAN for IP hosts' {
        $leaf = $script:Ca.GetLeaf('10.1.2.3')
        $san = $leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
        $san.Format($false) | Should -Match '10\.1\.2\.3'
        $san.Format($false) | Should -Not -Match 'DNS'
    }

    It 'caches leaves per host' {
        $a = $script:Ca.GetLeaf('cache.example.com')
        $b = $script:Ca.GetLeaf('CACHE.example.com')
        [object]::ReferenceEquals($a, $b) | Should -BeTrue
    }
}

Describe 'Root CA lifecycle commands' {
    It 'New-ProxyRootCertificate stores the CA in CurrentUser\My and Remove-ProxyRootCertificate removes it' {
        $cert = New-ProxyRootCertificate -Confirm:$false -Force
        $cert.HasPrivateKey | Should -BeTrue
        $state = InModuleScope ProxyCapture { Read-StateFile -Kind ca }
        $state.Thumbprint | Should -Be $cert.Thumbprint
        @(InModuleScope ProxyCapture { Find-ProxyRootCertificate -StoreName My }).Thumbprint | Should -Contain $cert.Thumbprint
        Remove-ProxyRootCertificate -Confirm:$false
        @(InModuleScope ProxyCapture { Find-ProxyRootCertificate -StoreName My }).Count | Should -Be 0
        (InModuleScope ProxyCapture { Read-StateFile -Kind ca }) | Should -BeNullOrEmpty
    }

    It 'trusts the CA in CurrentUser\Root only after confirmation and removes it again' -Tag 'Windows' {
        if (-not $script:IsWin) { Set-ItResult -Skipped -Because 'CurrentUser\Root is Windows-only'; return }
        $cert = New-ProxyRootCertificate -TrustInCurrentUserRoot -Confirm:$false -Force
        @(InModuleScope ProxyCapture { Find-ProxyRootCertificate -StoreName Root -Thumbprint $using:cert.Thumbprint }).Count | Should -Be 1
        Remove-ProxyRootCertificate -Confirm:$false
        @(InModuleScope ProxyCapture { Find-ProxyRootCertificate -StoreName Root }).Count | Should -Be 0
    }
}
