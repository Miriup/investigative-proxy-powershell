# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# Interactive breakpoint handling: view, edit in $env:EDITOR / notepad, continue or abort.

function Get-EditorCommand {
    if ($env:EDITOR) {
        $e = $env:EDITOR.Trim()
        if ($e.StartsWith('"')) {
            $end = $e.IndexOf('"', 1)
            return @{ File = $e.Substring(1, $end - 1); Args = $e.Substring($end + 1).Trim() }
        }
        $sp = $e.IndexOf(' ')
        if ($sp -lt 0) { return @{ File = $e; Args = '' } }
        return @{ File = $e.Substring(0, $sp); Args = $e.Substring($sp + 1).Trim() }
    }
    if (Test-IsWindows) { return @{ File = 'notepad.exe'; Args = '' } }
    return @{ File = 'vi'; Args = '' }
}

function Invoke-Editor {
    param([Parameter(Mandatory)][string]$Path)
    $cmd = Get-EditorCommand
    $argList = if ($cmd.Args) { "$($cmd.Args) `"$Path`"" } else { "`"$Path`"" }
    if ((Test-IsWindows) -or -not [Console]::IsInputRedirected) {
        $p = Start-Process -FilePath $cmd.File -ArgumentList $argList -Wait -PassThru
    }
    else {
        $p = Start-Process -FilePath $cmd.File -ArgumentList $argList -Wait -PassThru -NoNewWindow
    }
    return $p.ExitCode
}

function Invoke-CaptureBreakpoint {
    <#
        Handles one paused session. Action: Prompt (interactive), Edit (open editor, then continue with the edits),
        Continue (unchanged), Abort.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ProxyCapture.BreakpointRequest]$Request,
        [ValidateSet('Prompt', 'Edit', 'Continue', 'Abort')][string]$Action = 'Prompt',
        [ProxyCapture.Redactor]$Redactor
    )
    $s = $Request.Session
    $url = if ($Redactor) { $Redactor.RedactUrl($s.Url) } else { $s.Url }
    Write-Host ''
    Write-Host ("==== BREAKPOINT #{0} {1} {2}" -f $s.Id, $s.Method, $url) -ForegroundColor Black -BackgroundColor Yellow
    $text = [ProxyCapture.Latin1]::Enc.GetString($Request.RawRequest)
    $headEnd = $text.IndexOf("`r`n`r`n")
    $headText = if ($headEnd -ge 0) { $text.Substring(0, $headEnd) } else { $text }
    foreach ($line in ($headText -split "`r`n")) {
        $colon = $line.IndexOf(':')
        if ($Redactor -and $colon -gt 0) {
            $name = $line.Substring(0, $colon)
            Write-Host ("  {0}: {1}" -f $name, $Redactor.RedactHeader($name, $line.Substring($colon + 1).Trim()))
        }
        else { Write-Host "  $line" }
    }
    $bodyLen = if ($headEnd -ge 0) { $Request.RawRequest.Length - $headEnd - 4 } else { 0 }
    Write-Host ("  [{0} body bytes]" -f $bodyLen)

    $choice = $Action
    $edited = $null
    $tmpDir = Get-ProxyCaptureDataDir -Child 'breakpoints'
    $tmp = Join-Path $tmpDir ("session-{0}-{1}.http" -f $s.Id, [guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        while ($true) {
            if ($choice -eq 'Prompt') {
                $answer = Read-Host '[E]dit, [C]ontinue unchanged, [A]bort session'
                $choice = switch -Regex ($answer) { '^[eE]' { 'Edit' } '^[cC]' { 'Continue' } '^[aA]' { 'Abort' } default { 'Prompt' } }
                continue
            }
            if ($choice -eq 'Edit') {
                New-ProtectedFile -Path $tmp | Out-Null
                [System.IO.File]::WriteAllBytes($tmp, $Request.RawRequest)
                Write-Host "Opening editor for $tmp (save and close the editor to continue)..." -ForegroundColor Yellow
                [void](Invoke-Editor -Path $tmp)
                $edited = [System.IO.File]::ReadAllBytes($tmp)
                if ($Action -eq 'Prompt') {
                    $answer = Read-Host '[C]ontinue with edits, [U]nchanged, [A]bort'
                    if ($answer -match '^[aA]') { $choice = 'Abort' }
                    elseif ($answer -match '^[uU]') { $edited = $null; $choice = 'Continue' }
                    else { $choice = 'ContinueEdited' }
                }
                else { $choice = 'ContinueEdited' }
                continue
            }
            break
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
    switch ($choice) {
        'Abort' { $Request.Resolve([ProxyCapture.BreakpointDecision]::Abort, $null); Write-Host "  -> aborted" -ForegroundColor Yellow }
        'ContinueEdited' { $Request.Resolve([ProxyCapture.BreakpointDecision]::ContinueEdited, $edited); Write-Host "  -> continued with edits" -ForegroundColor Yellow }
        default { $Request.Resolve([ProxyCapture.BreakpointDecision]::Continue, $null); Write-Host "  -> continued" -ForegroundColor Yellow }
    }
}
