# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll {
    . (Join-Path $PSScriptRoot '../TestHelpers.ps1')
    $script:Br = Join-Path $script:TestDataDir 'brotli'
    function Get-Sha([byte[]]$b) { if ($null -eq $b) { return 'null' }; -join ([System.Security.Cryptography.SHA256]::Create().ComputeHash([byte[]]$b) | ForEach-Object { $_.ToString('x2') }) }
}

Describe 'ContentDecoder' {
    It 'decodes gzip' {
        $ms = New-Object System.IO.MemoryStream
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
        $d = ConvertTo-Utf8Bytes '{"a":1}'
        $gz.Write($d, 0, $d.Length); $gz.Dispose()
        $err = $null
        $out = [ProxyCapture.ContentDecoder]::Decode($ms.ToArray(), 'gzip', [ref]$err)
        $err | Should -BeNullOrEmpty
        [System.Text.Encoding]::UTF8.GetString($out) | Should -Be '{"a":1}'
    }

    It 'decodes zlib-wrapped and raw deflate' {
        $d = ConvertTo-Utf8Bytes ('deflate me ' * 20)
        $ms = New-Object System.IO.MemoryStream
        $ds = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
        $ds.Write($d, 0, $d.Length); $ds.Dispose()
        $raw = $ms.ToArray()
        # zlib: header 78 9C + raw deflate + adler32
        $a = 1; $b = 0
        foreach ($x in $d) { $a = ($a + $x) % 65521; $b = ($b + $a) % 65521 }
        $adler = [byte[]]@((($b -shr 8) -band 0xFF), ($b -band 0xFF), (($a -shr 8) -band 0xFF), ($a -band 0xFF))
        $zlib = [byte[]](@(0x78, 0x9C) + $raw + $adler)
        $err = $null
        [System.Text.Encoding]::UTF8.GetString([ProxyCapture.ContentDecoder]::Decode($zlib, 'deflate', [ref]$err)) | Should -Be ('deflate me ' * 20)
        [System.Text.Encoding]::UTF8.GetString([ProxyCapture.ContentDecoder]::Decode($raw, 'deflate', [ref]$err)) | Should -Be ('deflate me ' * 20)
    }

    It 'decodes Brotli test vector <Name> with the vendored managed decoder' -TestCases @(
        @{ Name = '10x10y' }, @{ Name = '64x' }, @{ Name = 'x' }, @{ Name = 'ukkonooa' }, @{ Name = 'alice29.txt' }
    ) {
        [ProxyCapture.ContentDecoder]::ForceManagedBrotli = $true
        try {
            $compressed = [System.IO.File]::ReadAllBytes((Join-Path $script:Br "$Name.compressed"))
            $expected = [System.IO.File]::ReadAllBytes((Join-Path $script:Br $Name))
            $err = $null
            $out = [ProxyCapture.ContentDecoder]::Decode($compressed, 'br', [ref]$err)
            $err | Should -BeNullOrEmpty
            Get-Sha $out | Should -Be (Get-Sha $expected)
        }
        finally { [ProxyCapture.ContentDecoder]::ForceManagedBrotli = $false }
    }

    It 'decodes a highly repetitive Brotli stream (quickfox_repeated) with the managed decoder' {
        [ProxyCapture.ContentDecoder]::ForceManagedBrotli = $true
        try {
            $err = $null
            $out = [ProxyCapture.ContentDecoder]::Decode([System.IO.File]::ReadAllBytes((Join-Path $script:Br 'quickfox_repeated.compressed')), 'br', [ref]$err)
            Get-Sha $out | Should -Be '254fdc641d1a65d0b1e427e4b0a1e16a96a5242adb98af71833782ba99c3dd82'
        }
        finally { [ProxyCapture.ContentDecoder]::ForceManagedBrotli = $false }
    }

    It 'uses the runtime BrotliStream when available and agrees with the managed decoder' {
        if (-not [ProxyCapture.ContentDecoder]::HasNativeBrotli) { Set-ItResult -Skipped -Because 'BrotliStream is not available on .NET Framework'; return }
        $compressed = [System.IO.File]::ReadAllBytes((Join-Path $script:Br 'alice29.txt.compressed'))
        $err = $null
        Get-Sha ([ProxyCapture.ContentDecoder]::Decode($compressed, 'br', [ref]$err)) | Should -Be (Get-Sha ([System.IO.File]::ReadAllBytes((Join-Path $script:Br 'alice29.txt'))))
    }

    It 'decodes stacked codings in reverse order' {
        $inner = ConvertTo-Utf8Bytes 'stacked'
        $ms1 = New-Object System.IO.MemoryStream
        $g1 = New-Object System.IO.Compression.GZipStream($ms1, [System.IO.Compression.CompressionMode]::Compress, $true); $g1.Write($inner, 0, $inner.Length); $g1.Dispose()
        $once = $ms1.ToArray()
        $ms2 = New-Object System.IO.MemoryStream
        $g2 = New-Object System.IO.Compression.GZipStream($ms2, [System.IO.Compression.CompressionMode]::Compress, $true); $g2.Write($once, 0, $once.Length); $g2.Dispose()
        $err = $null
        [System.Text.Encoding]::UTF8.GetString([ProxyCapture.ContentDecoder]::Decode($ms2.ToArray(), 'gzip, gzip', [ref]$err)) | Should -Be 'stacked'
    }

    It 'reports an error (and returns null) for corrupt or unknown encodings' {
        $err = $null
        [ProxyCapture.ContentDecoder]::Decode([byte[]](1, 2, 3), 'gzip', [ref]$err) | Should -BeNullOrEmpty
        $err | Should -Match 'gzip'
        [ProxyCapture.ContentDecoder]::Decode([byte[]](1, 2, 3), 'compress', [ref]$err) | Should -BeNullOrEmpty
        $err | Should -Match 'Unsupported'
    }

    It 'returns identity data unchanged' {
        $err = $null
        [ProxyCapture.ContentDecoder]::Decode([byte[]](1, 2, 3), $null, [ref]$err).Count | Should -Be 3
        [ProxyCapture.ContentDecoder]::Decode([byte[]](1, 2, 3), 'identity', [ref]$err).Count | Should -Be 3
    }
}
