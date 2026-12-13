# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

function New-ProxyRootCertificate {
    <#
    .SYNOPSIS
        Creates the ProxyCapture root CA (RSA 2048, SHA-256, 1 year) in Cert:\CurrentUser\My and optionally trusts it.

    .DESCRIPTION
        The private key is created in the current user's key store (Windows CNG, DPAPI-protected) and is
        non-exportable unless -ExportPfxPath is given. It is never written to disk unprotected.
        With -TrustInCurrentUserRoot the public certificate is added to Cert:\CurrentUser\Root after confirmation
        (ConfirmImpact High; Windows also shows its own security warning). Nothing is added to LocalMachine stores.

    .EXAMPLE
        New-ProxyRootCertificate -TrustInCurrentUserRoot
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [ValidateRange(1, 3650)][int]$ValidDays = 365,
        [switch]$TrustInCurrentUserRoot,
        [string]$ExportPfxPath,
        [securestring]$PfxPassword,
        [string]$ExportCerPath,
        [switch]$Force
    )

    $existing = @(Find-ProxyRootCertificate -StoreName My | Where-Object { $_.NotAfter -gt (Get-Date) })
    if ($existing.Count -gt 0 -and -not $Force) {
        Write-Warning ("A ProxyCapture root CA already exists ({0}, expires {1:yyyy-MM-dd}). Use -Force to create a new one, or Remove-ProxyRootCertificate first." -f $existing[0].Thumbprint, $existing[0].NotAfter)
        $cert = $existing[0]
    }
    else {
        if ($ExportPfxPath -and -not $PfxPassword) { throw '-ExportPfxPath requires -PfxPassword.' }
        $user = [Environment]::UserName
        $machine = [Environment]::MachineName
        $subject = "ProxyCapture Root CA ($user@$machine $(Get-Date -Format yyyy-MM-dd))"
        if (-not $PSCmdlet.ShouldProcess('Cert:\CurrentUser\My', "Create root CA '$subject'")) { return }
        $created = [ProxyCapture.CertificateAuthority]::CreateRoot($subject, $ValidDays, [bool]$ExportPfxPath)

        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
        $store.Open('ReadWrite')
        try {
            if (Test-IsWindows) {
                # The certificate is linked to the persisted, named CNG key; the store keeps that link.
                $store.Add($created)
            }
            else {
                # Non-Windows (tests): ephemeral key, persist via an in-memory PFX round trip.
                $pw = [guid]::NewGuid().ToString('N')
                $pfx = $created.Export('Pfx', $pw)
                $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'PersistKeySet, Exportable, UserKeySet'
                $persisted = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($pfx, $pw, $flags)
                $store.Add($persisted)
            }
        }
        finally { $store.Close() }

        if ($ExportPfxPath) {
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
            try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
            finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            $bytes = $created.Export('Pfx', $plain)
            $full = New-ProtectedFile -Path $ExportPfxPath
            [System.IO.File]::WriteAllBytes($full, $bytes)
            Write-Warning "Exported the root CA with its private key (password-protected) to $full. Anyone with this file and password can intercept your TLS traffic; delete it when done."
        }
        $cert = @(Find-ProxyRootCertificate -StoreName My -Thumbprint $created.Thumbprint)[0]
        if (-not $cert) { $cert = $created }
        # The state file only helps cleanup; Remove-ProxyRootCertificate also finds the CA by its subject.
        try {
            Write-StateFile -Kind ca -Data ([pscustomobject]@{
                    Thumbprint = $created.Thumbprint
                    Subject    = $created.Subject
                    Created    = (Get-Date).ToString('o')
                    NotAfter   = $created.NotAfter.ToString('o')
                    Stores     = @('CurrentUser\My')
                })
        }
        catch { Write-Warning "Could not write the CA state file: $($_.Exception.Message). Cleanup still works (Remove-ProxyRootCertificate finds the CA by its subject)." }
        Write-Host "Root CA $($created.Thumbprint) created in Cert:\CurrentUser\My ($($created.Subject))." -ForegroundColor Yellow
    }

    if ($ExportCerPath) {
        $pem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks').Replace("`r`n", "`n") + "`n-----END CERTIFICATE-----`n"
        [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($ExportCerPath), $pem)
        Write-Verbose "Public certificate (PEM) written to $ExportCerPath"
    }

    if ($TrustInCurrentUserRoot) {
        $already = @(Find-ProxyRootCertificate -StoreName Root -Thumbprint $cert.Thumbprint)
        if ($already.Count -gt 0) { Write-Verbose 'Root CA is already trusted in CurrentUser\Root.' }
        elseif ($PSCmdlet.ShouldProcess('Cert:\CurrentUser\Root', "Trust root CA $($cert.Thumbprint) for TLS interception by this user's applications")) {
            $root = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'CurrentUser')
            try {
                $root.Open('ReadWrite')
                $root.Add((New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $cert.RawData)))
                try {
                    $state = Read-StateFile -Kind ca
                    if ($state) {
                        $stores = @($state.Stores) + 'CurrentUser\Root' | Select-Object -Unique
                        $state.Stores = $stores
                        Write-StateFile -Kind ca -Data $state
                    }
                }
                catch { Write-Warning "Could not update the CA state file: $($_.Exception.Message)" }
                Write-Host "Root CA $($cert.Thumbprint) is now trusted in CurrentUser\Root. Remove it with Remove-ProxyRootCertificate." -ForegroundColor Yellow
            }
            catch {
                $msg = "Could not add the CA to CurrentUser\Root: $($_.Exception.Message)"
                if (Test-IsWindows) {
                    $msg += "`nTrust it manually (public certificate only; Windows asks for confirmation):" +
                    "`n  `$ca = Get-Item Cert:\CurrentUser\My\$($cert.Thumbprint)" +
                    "`n  Export-Certificate -Cert `$ca -FilePath `"`$env:TEMP\ProxyCaptureRoot.cer`" | Out-Null" +
                    "`n  Import-Certificate -FilePath `"`$env:TEMP\ProxyCaptureRoot.cer`" -CertStoreLocation Cert:\CurrentUser\Root" +
                    "`n  Remove-Item `"`$env:TEMP\ProxyCaptureRoot.cer`""
                }
                else { $msg += '. Use -ExportCerPath and configure the client to trust it.' }
                Write-Warning $msg
            }
            finally { $root.Close() }
        }
    }
    return $cert
}
