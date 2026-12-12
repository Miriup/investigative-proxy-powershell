# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll { . (Join-Path $PSScriptRoot '../TestHelpers.ps1') }

Describe 'HttpParser.ParseRequestHead' {
    It 'parses method, target, version and headers in original order and casing' {
        $raw = ConvertTo-Latin1Bytes "POST /api/oauth2/token HTTP/1.1`r`nHost: app.example.com`r`nX-Custom-CASE: a`r`ncontent-type: application/x-www-form-urlencoded`r`nContent-Length: 10`r`n`r`n"
        $h = [ProxyCapture.HttpParser]::ParseRequestHead($raw)
        $h.Method | Should -Be 'POST'
        $h.Target | Should -Be '/api/oauth2/token'
        $h.Version | Should -Be 'HTTP/1.1'
        $h.Headers.Name | Should -Be @('Host', 'X-Custom-CASE', 'content-type', 'Content-Length')
        $h.Anomalies.Count | Should -Be 0
    }

    It 'serializes the exact received bytes when unmodified' {
        $text = "GET / HTTP/1.1`r`nHost:   spaced`r`nA: b `r`n`r`n"
        $raw = ConvertTo-Latin1Bytes $text
        $h = [ProxyCapture.HttpParser]::ParseRequestHead($raw)
        [ProxyCapture.Latin1]::Enc.GetString($h.Serialize()) | Should -BeExactly $text
        $h.Headers[0].Value | Should -Be 'spaced'
    }

    It 'rebuilds the head when modified' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "GET http://a/x HTTP/1.1`r`nHost: a`r`nProxy-Connection: keep-alive`r`n`r`n"))
        [void][ProxyCapture.Headers]::Remove($h.Headers, 'proxy-connection')
        $h.Target = '/x'; $h.Modified = $true
        [ProxyCapture.Latin1]::Enc.GetString($h.Serialize()) | Should -BeExactly "GET /x HTTP/1.1`r`nHost: a`r`n`r`n"
    }

    It 'keeps duplicate headers' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "GET / HTTP/1.1`r`nCookie: a=1`r`nCookie: b=2`r`n`r`n"))
        [ProxyCapture.Headers]::GetAll($h.Headers, 'cookie') | Should -Be @('a=1', 'b=2')
    }

    It 'joins obs-fold continuation lines and flags them' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "GET / HTTP/1.1`r`nX-Long: part1`r`n  part2`r`n`r`n"))
        $h.Headers[0].Value | Should -Be 'part1 part2'
        $h.Anomalies | Should -Contain 'Obsolete line folding (obs-fold) in header'
    }

    It 'accepts bare LF line endings and flags them' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "GET / HTTP/1.1`nHost: a`n`n"))
        $h.Headers[0].Value | Should -Be 'a'
        $h.Anomalies | Should -Contain 'Bare LF line endings in message head'
    }

    It 'flags whitespace before the colon, conflicting Content-Length and TE+CL' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "POST / HTTP/1.1`r`nHost : a`r`nContent-Length: 5`r`nContent-Length: 6`r`nTransfer-Encoding: chunked`r`n`r`n"))
        ($h.Anomalies -join '|') | Should -Match 'Whitespace between header name and colon'
        ($h.Anomalies -join '|') | Should -Match 'Conflicting Content-Length'
        ($h.Anomalies -join '|') | Should -Match 'Both Transfer-Encoding and Content-Length'
    }

    It 'rejects a malformed request line' {
        { [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "GARBAGE`r`n`r`n")) } | Should -Throw
    }
}

Describe 'HttpParser.ParseResponseHead' {
    It 'parses status line with and without reason phrase' {
        $a = [ProxyCapture.HttpParser]::ParseResponseHead((ConvertTo-Latin1Bytes "HTTP/1.1 401 Unauthorized`r`nWWW-Authenticate: NTLM`r`nWWW-Authenticate: Negotiate`r`n`r`n"))
        $a.Status | Should -Be 401
        $a.Reason | Should -Be 'Unauthorized'
        [ProxyCapture.Headers]::GetAll($a.Headers, 'WWW-Authenticate').Count | Should -Be 2
        $b = [ProxyCapture.HttpParser]::ParseResponseHead((ConvertTo-Latin1Bytes "HTTP/1.1 204`r`n`r`n"))
        $b.Status | Should -Be 204
        $b.Reason | Should -BeNullOrEmpty
    }
    It 'rejects a bad status code' {
        { [ProxyCapture.HttpParser]::ParseResponseHead((ConvertTo-Latin1Bytes "HTTP/1.1 2x0 OK`r`n`r`n")) } | Should -Throw
    }
}

Describe 'BufferedReader.ReadHead' {
    It 'reads consecutive pipelined heads split across tiny reads' {
        $bytes = ConvertTo-Latin1Bytes "GET /a HTTP/1.1`r`nHost: x`r`n`r`nGET /b HTTP/1.1`r`nHost: x`r`n`r`n"
        $r = New-Object ProxyCapture.BufferedReader((New-Object System.IO.MemoryStream(, $bytes)), 3)
        $ts = 0L; $sk = $false
        $h1 = [ProxyCapture.HttpParser]::ParseRequestHead($r.ReadHead(1000, [ref]$ts, [ref]$sk))
        $h2 = [ProxyCapture.HttpParser]::ParseRequestHead($r.ReadHead(1000, [ref]$ts, [ref]$sk))
        $h1.Target | Should -Be '/a'
        $h2.Target | Should -Be '/b'
        $r.ReadHead(1000, [ref]$ts, [ref]$sk) | Should -BeNullOrEmpty
    }
    It 'throws when the connection closes mid-head' {
        $r = New-Object ProxyCapture.BufferedReader((New-Object System.IO.MemoryStream(, (ConvertTo-Latin1Bytes "GET / HTTP/1.1`r`nHost"))), 4)
        $ts = 0L; $sk = $false
        { $r.ReadHead(1000, [ref]$ts, [ref]$sk) } | Should -Throw
    }
}

Describe 'Framing' {
    It 'chooses <Expected> for <Name>' -TestCases @(
        @{ Name = 'HEAD'; Method = 'HEAD'; Head = "HTTP/1.1 200 OK`r`nContent-Length: 5`r`n`r`n"; Expected = 'None' }
        @{ Name = '204'; Method = 'GET'; Head = "HTTP/1.1 204 No Content`r`n`r`n"; Expected = 'None' }
        @{ Name = '304 with Content-Length'; Method = 'GET'; Head = "HTTP/1.1 304 Not Modified`r`nContent-Length: 99`r`n`r`n"; Expected = 'None' }
        @{ Name = 'chunked'; Method = 'GET'; Head = "HTTP/1.1 200 OK`r`nTransfer-Encoding: gzip, chunked`r`n`r`n"; Expected = 'Chunked' }
        @{ Name = 'TE wins over CL'; Method = 'GET'; Head = "HTTP/1.1 200 OK`r`nContent-Length: 3`r`nTransfer-Encoding: chunked`r`n`r`n"; Expected = 'Chunked' }
        @{ Name = 'content-length'; Method = 'GET'; Head = "HTTP/1.1 200 OK`r`nContent-Length: 3`r`n`r`n"; Expected = 'ContentLength' }
        @{ Name = 'neither'; Method = 'GET'; Head = "HTTP/1.1 200 OK`r`n`r`n"; Expected = 'UntilClose' }
    ) {
        $h = [ProxyCapture.HttpParser]::ParseResponseHead((ConvertTo-Latin1Bytes $Head))
        [ProxyCapture.Framing]::ForResponse($Method, $h, $null).Kind | Should -Be $Expected
    }
    It 'treats a request without length as bodiless' {
        $h = [ProxyCapture.HttpParser]::ParseRequestHead((ConvertTo-Latin1Bytes "POST / HTTP/1.1`r`nHost: a`r`n`r`n"))
        [ProxyCapture.Framing]::ForRequest($h, $null).Kind | Should -Be 'None'
    }
}

Describe 'AuthInspector' {
    It 'identifies NTLM message types inside NTLM and Negotiate headers' {
        $t1 = [Convert]::ToBase64String([byte[]](@([System.Text.Encoding]::ASCII.GetBytes("NTLMSSP`0")) + @(1, 0, 0, 0) + @(0) * 20))
        [ProxyCapture.AuthInspector]::Describe("NTLM $t1") | Should -Be 'NTLM type 1'
        [ProxyCapture.AuthInspector]::Describe("Negotiate $t1") | Should -Be 'Negotiate (NTLM type 1)'
        [ProxyCapture.AuthInspector]::Describe('Bearer abc.def') | Should -Be 'Bearer'
        [ProxyCapture.AuthInspector]::Describe('Negotiate') | Should -Be 'Negotiate'
    }
}
