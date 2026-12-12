@{
    RootModule           = 'ProxyCapture.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '6f3c2a51-8a0e-4c39-9f0b-6b4f6a2e9d17'
    Author               = 'ProxyCapture contributors'
    Description          = 'Fiddler-like HTTP/HTTPS debugging proxy for capturing desktop client traffic to HAR 1.2.'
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
            Tags = @('proxy', 'har', 'fiddler', 'debugging', 'tls')
        }
    }
}
