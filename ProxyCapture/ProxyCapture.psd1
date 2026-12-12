# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
@{
    RootModule           = 'ProxyCapture.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '6f3c2a51-8a0e-4c39-9f0b-6b4f6a2e9d17'
    Author               = 'Dirk Tilger'
    Copyright            = '(c) 2026 Dirk Tilger. Licensed under the Apache License, Version 2.0. Provided AS IS, without warranty of any kind.'
    Description          = 'HTTP/HTTPS debugging proxy for capturing desktop client traffic to HAR 1.2.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FormatsToProcess     = @('ProxyCapture.Format.ps1xml')
    FunctionsToExport    = @(
        'New-ProxyRootCertificate'
        'Remove-ProxyRootCertificate'
        'Start-CaptureProxy'
        'Export-CaptureHar'
        'Invoke-CaptureResend'
        'Get-CaptureSession'
        'Restore-SystemProxy'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags = @('proxy', 'har', 'debugging', 'tls')
            LicenseUri = 'https://www.apache.org/licenses/LICENSE-2.0'
        }
    }
}
