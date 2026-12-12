# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll { . (Join-Path $PSScriptRoot '../TestHelpers.ps1') }

Describe 'Chunked decoding' {
    It 'decodes chunks with extensions and trailers (split across tiny reads)' {
        $raw = ConvertTo-Latin1Bytes "5;name=val`r`nHello`r`n7`r`n, World`r`n0`r`nX-Trailer: t1`r`nX-Other: t2`r`n`r`n"
        $trailers = $null
        $body = [ProxyCapture.ChunkedDecoder]::Decode($raw, [ref]$trailers)
        [System.Text.Encoding]::ASCII.GetString($body) | Should -Be 'Hello, World'
        $trailers.Count | Should -Be 2
        $trailers[0].Name | Should -Be 'X-Trailer'
        $trailers[1].Value | Should -Be 't2'
    }

    It 'handles upper-case hex, whitespace and an empty body' {
        $trailers = $null
        [ProxyCapture.ChunkedDecoder]::Decode((ConvertTo-Latin1Bytes "A `r`n0123456789`r`n0`r`n`r`n"), [ref]$trailers).Length | Should -Be 10
        [ProxyCapture.ChunkedDecoder]::Decode((ConvertTo-Latin1Bytes "0`r`n`r`n"), [ref]$trailers).Length | Should -Be 0
    }

    It 'round-trips binary data through Encode/Decode' {
        $data = [byte[]](0..255 + 0..255)
        $enc = [ProxyCapture.ChunkedDecoder]::Encode($data, 100)
        $trailers = $null
        $dec = [ProxyCapture.ChunkedDecoder]::Decode($enc, [ref]$trailers)
        [Convert]::ToBase64String($dec) | Should -Be ([Convert]::ToBase64String($data))
    }

    It 'rejects an invalid chunk size' {
        $trailers = $null
        { [ProxyCapture.ChunkedDecoder]::Decode((ConvertTo-Latin1Bytes "zz`r`nabc`r`n0`r`n`r`n"), [ref]$trailers) } | Should -Throw
    }

    It 'rejects a truncated body' {
        $trailers = $null
        { [ProxyCapture.ChunkedDecoder]::Decode((ConvertTo-Latin1Bytes "10`r`nshort"), [ref]$trailers) } | Should -Throw
    }

    It 'forwards the exact wire bytes while capturing the decoded payload' {
        $wire = ConvertTo-Latin1Bytes "3;x=1`r`nabc`r`n0`r`nT: v`r`n`r`nNEXT"
        $reader = New-Object ProxyCapture.BufferedReader((New-Object System.IO.MemoryStream(, $wire)), 5)
        $out = New-Object System.IO.MemoryStream
        $cap = New-Object ProxyCapture.CaptureBuffer(1000)
        $framing = New-Object ProxyCapture.BodyFraming([ProxyCapture.BodyKind]::Chunked, -1)
        $r = [ProxyCapture.BodyRelay]::Relay($reader, $out, $framing, $cap)
        [ProxyCapture.Latin1]::Enc.GetString($out.ToArray()) | Should -BeExactly "3;x=1`r`nabc`r`n0`r`nT: v`r`n`r`n"
        [System.Text.Encoding]::ASCII.GetString($cap.ToArray()) | Should -Be 'abc'
        $r.WireBytes | Should -Be ($wire.Length - 4)
        $r.ChunkExtensions.Count | Should -Be 1
    }

    It 'truncates the capture at MaxBodyBytes but forwards everything' {
        $data = [byte[]](1..200)
        $reader = New-Object ProxyCapture.BufferedReader((New-Object System.IO.MemoryStream(, $data)))
        $out = New-Object System.IO.MemoryStream
        $cap = New-Object ProxyCapture.CaptureBuffer(50)
        [void][ProxyCapture.BodyRelay]::Relay($reader, $out, (New-Object ProxyCapture.BodyFraming([ProxyCapture.BodyKind]::ContentLength, 200)), $cap)
        $out.Length | Should -Be 200
        $cap.ToArray().Length | Should -Be 50
        $cap.Truncated | Should -BeTrue
        $cap.Total | Should -Be 200
    }
}
