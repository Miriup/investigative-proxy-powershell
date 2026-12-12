# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

#Requires -Version 5.1
Set-StrictMode -Version 2.0

$script:ModuleRoot = $PSScriptRoot
$script:LastCapture = $null

. (Join-Path $PSScriptRoot 'Private/State.ps1')

function Import-ProxyCaptureTypes {
    <#
        Compiles src/*.cs once per source version and PowerShell edition into the per-user data directory
        (%LOCALAPPDATA%\ProxyCapture\bin) and loads it. Nothing pre-compiled is shipped with the module.
    #>
    if ('ProxyCapture.ProxyServer' -as [type]) { return }
    $files = @(Get-ChildItem -Path (Join-Path $script:ModuleRoot 'src') -Filter '*.cs' -Recurse | Sort-Object FullName)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $ms = New-Object System.IO.MemoryStream
    foreach ($f in $files) {
        $b = [System.IO.File]::ReadAllBytes($f.FullName)
        $ms.Write($b, 0, $b.Length)
    }
    $hash = -join ($sha.ComputeHash($ms.ToArray()) | Select-Object -First 8 | ForEach-Object { $_.ToString('x2') })
    $edition = if ($PSVersionTable.ContainsKey('PSEdition')) { $PSVersionTable.PSEdition } else { 'Desktop' }
    $dir = Get-ProxyCaptureDataDir -Child 'bin'
    $dll = Join-Path $dir ("ProxyCapture.{0}.{1}.dll" -f $edition, $hash)
    if (-not (Test-Path -LiteralPath $dll)) {
        $refs = @()
        if ($edition -eq 'Desktop') { $refs = @('System', 'System.Core', 'System.Security', 'System.Numerics') }
        $tmp = "$dll.$PID.tmp"
        Write-Verbose "Compiling ProxyCapture engine ($($files.Count) files) to $dll"
        if ($refs.Count -gt 0) {
            Add-Type -Path $files.FullName -ReferencedAssemblies $refs -OutputAssembly $tmp -OutputType Library -IgnoreWarnings -ErrorAction Stop
        }
        else {
            Add-Type -Path $files.FullName -OutputAssembly $tmp -OutputType Library -IgnoreWarnings -ErrorAction Stop
        }
        if ('ProxyCapture.ProxyServer' -as [type]) {
            # some hosts load the assembly when compiling; keep the file for next time
            try { Move-Item -LiteralPath $tmp -Destination $dll -Force -ErrorAction Stop } catch { }
            return
        }
        Move-Item -LiteralPath $tmp -Destination $dll -Force
    }
    Add-Type -LiteralPath $dll
}

Import-ProxyCaptureTypes

foreach ($folder in 'Private', 'Public') {
    foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot $folder) -Filter '*.ps1' | Sort-Object Name) {
        if ($file.Name -eq 'State.ps1') { continue }
        . $file.FullName
    }
}

$MyInvocation.MyCommand.ScriptBlock.Module.OnRemove = {
    if ($script:LastCapture -and $script:LastCapture.Engine -and $script:LastCapture.Engine.IsRunning) {
        $script:LastCapture.Engine.Stop(0)
    }
}
