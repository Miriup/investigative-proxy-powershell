# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function Remove-ProxyRootCertificate {
    <#
    .SYNOPSIS
        Removes the ProxyCapture root CA from every CurrentUser store it was added to, deletes its private key and any
        cached leaf certificates, and clears the saved CA state.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string]$Thumbprint)

    $state = Read-StateFile -Kind ca
    $thumbs = New-Object System.Collections.Generic.HashSet[string]
    if ($Thumbprint) { [void]$thumbs.Add($Thumbprint.ToUpperInvariant()) }
    else {
        if ($state) { [void]$thumbs.Add(([string]$state.Thumbprint).ToUpperInvariant()) }
        foreach ($c in Find-ProxyRootCertificate -StoreName My) { [void]$thumbs.Add($c.Thumbprint) }
        foreach ($c in Find-ProxyRootCertificate -StoreName Root) { [void]$thumbs.Add($c.Thumbprint) }
    }

    # stop using cached leaves of a running/last capture
    if ($script:LastCapture -and $script:LastCapture.Engine -and $script:LastCapture.Engine.Options.Ca) {
        if (-not $script:LastCapture.Engine.IsRunning) { $script:LastCapture.Engine.Options.Ca.Dispose() }
        else { Write-Warning 'A capture is still running; stop it first so its leaf certificates are released.' }
    }

    $removed = 0
    foreach ($storeName in 'Root', 'My') {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'CurrentUser')
        try { $store.Open('ReadWrite') } catch { Write-Warning "Cannot open CurrentUser\$storeName : $($_.Exception.Message)"; continue }
        try {
            foreach ($c in @($store.Certificates)) {
                $isCa = $thumbs.Contains($c.Thumbprint)
                $isLeafOfCa = $false
                if (-not $isCa -and $c.Issuer -like "*$script:CaSubjectMarker*") { $isLeafOfCa = $true }
                if (-not ($isCa -or $isLeafOfCa)) { continue }
                $what = if ($isCa) { 'root CA' } else { 'leaf certificate issued by the root CA' }
                if (-not $PSCmdlet.ShouldProcess("Cert:\CurrentUser\$storeName\$($c.Thumbprint)", "Remove $what '$($c.Subject)'")) { continue }
                if ($storeName -eq 'My' -and $c.HasPrivateKey) { [void][ProxyCapture.CertificateAuthority]::DeletePersistedKey($c) }
                $store.Remove($c)
                $removed++
                Write-Verbose "Removed $what $($c.Thumbprint) from CurrentUser\$storeName"
            }
        }
        catch [System.Security.Cryptography.CryptographicException], [System.PlatformNotSupportedException] {
            Write-Warning "CurrentUser\$storeName : $($_.Exception.Message)"
        }
        finally { $store.Close() }
    }

    # anything left in machine stores (never added by this module, but report it)
    foreach ($storeName in 'Root', 'My') {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
        try {
            $store.Open('ReadOnly')
            foreach ($c in $store.Certificates) {
                if ($c.Subject -like "*$script:CaSubjectMarker*") { Write-Warning "A ProxyCapture CA is present in LocalMachine\$storeName ($($c.Thumbprint)); remove it manually from an elevated prompt." }
            }
        }
        catch { }
        finally { $store.Close() }
    }

    if ($PSCmdlet.ShouldProcess('ProxyCapture CA state', 'Delete')) { Remove-StateFile -Kind ca }
    Write-Host "Removed $removed certificate(s)." -ForegroundColor Yellow
}
