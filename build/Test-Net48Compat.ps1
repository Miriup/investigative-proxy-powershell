<#
.SYNOPSIS
    Compiles ProxyCapture/src/*.cs as C# 5 against the .NET Framework 4.8 reference assemblies,
    i.e. what Windows PowerShell 5.1's Add-Type (CodeDom, csc for C# 5) will accept.

.DESCRIPTION
    On Windows with .NET Framework installed this simply runs Add-Type in a Windows PowerShell 5.1 child process
    (the real thing). Elsewhere it uses the Roslyn compiler from a .NET SDK with -langversion:5 and the
    Microsoft.NETFramework.ReferenceAssemblies.net48 package (downloaded from nuget.org if -ReferenceDir is not given).

.EXAMPLE
    ./build/Test-Net48Compat.ps1
#>
# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
[CmdletBinding()]
param(
    [string]$ReferenceDir,
    [string]$Csc
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src = Get-ChildItem -Path (Join-Path $root 'ProxyCapture/src') -Filter '*.cs' -Recurse | ForEach-Object FullName

$isWin = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
$winPs = if ($isWin) { Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
if ($isWin -and (Test-Path $winPs) -and -not $Csc) {
    $out = Join-Path ([System.IO.Path]::GetTempPath()) ("pc-net48-" + [guid]::NewGuid().ToString('N') + '.dll')
    $list = ($src | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
    $cmd = "Add-Type -Path $list -ReferencedAssemblies System,System.Core,System.Security,System.Numerics -OutputAssembly '$out' -OutputType Library -IgnoreWarnings -ErrorAction Stop; 'OK'"
    $r = & $winPs -NoProfile -NonInteractive -Command $cmd 2>&1
    Remove-Item $out -ErrorAction SilentlyContinue
    $r
    if (($r | Select-Object -Last 1) -ne 'OK') { throw 'Windows PowerShell 5.1 Add-Type failed.' }
    return
}

if (-not $ReferenceDir) {
    $cache = Join-Path ([System.IO.Path]::GetTempPath()) 'pc-net48-refs'
    $ReferenceDir = Join-Path $cache 'build/.NETFramework/v4.8'
    if (-not (Test-Path (Join-Path $ReferenceDir 'mscorlib.dll'))) {
        New-Item -ItemType Directory -Force -Path $cache | Out-Null
        $nupkg = Join-Path $cache 'refs.zip'
        Invoke-WebRequest -Uri 'https://api.nuget.org/v3-flatcontainer/microsoft.netframework.referenceassemblies.net48/1.0.3/microsoft.netframework.referenceassemblies.net48.1.0.3.nupkg' -OutFile $nupkg -UseBasicParsing
        Expand-Archive -Path $nupkg -DestinationPath $cache -Force
    }
}
if (-not $Csc) {
    $sdk = & dotnet --list-sdks | Select-Object -Last 1
    if (-not $sdk) { throw 'No .NET SDK found (needed for the Roslyn compiler). Pass -Csc <path to csc.dll>.' }
    $sdkPath = Join-Path ($sdk -replace '^.*\[(.*)\]$', '$1') ($sdk -replace '^(\S+).*$', '$1')
    $Csc = Join-Path $sdkPath 'Roslyn/bincore/csc.dll'
}
$out = Join-Path ([System.IO.Path]::GetTempPath()) ("pc-net48-" + [guid]::NewGuid().ToString('N') + '.dll')
$refs = 'mscorlib.dll', 'System.dll', 'System.Core.dll', 'System.Security.dll', 'System.Numerics.dll', 'Facades/System.Runtime.dll' |
    ForEach-Object { '-r:' + (Join-Path $ReferenceDir $_) }
$args = @($Csc, '-nologo', '-langversion:5', '-target:library', '-nostdlib', '-noconfig', '-nowarn:1701,1702,0618', "-out:$out") + $refs + $src
& dotnet @args
$code = $LASTEXITCODE
Remove-Item $out -ErrorAction SilentlyContinue
if ($code -ne 0) { throw "C# 5 / .NET Framework 4.8 compile failed (exit $code)." }
'OK: ProxyCapture engine compiles as C# 5 against .NET Framework 4.8.'
