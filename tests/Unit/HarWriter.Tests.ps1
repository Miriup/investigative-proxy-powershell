# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll {
    . (Join-Path $PSScriptRoot '../TestHelpers.ps1')
    $script:Schema = Get-Content (Join-Path $script:TestDataDir 'har-1.2.schema.json') -Raw
    $script:HasTestJsonSchema = [bool](Get-Command Test-Json -ErrorAction SilentlyContinue) -and (Get-Command Test-Json).Parameters.ContainsKey('Schema')
}

Describe 'HAR writer' {
    BeforeAll {
        $t0 = [datetime]::new(2026, 12, 12, 10, 0, 0, [System.DateTimeKind]::Utc)
        $s1 = New-TestSession -Id 2 -Start $t0.AddMilliseconds(50) -DurationMs 100 -Url 'https://app.example.com/api/account/self?f=json&culture=de' -ResponseBody (ConvertTo-Utf8Bytes '{"id":"abc","name":"Example ü"}')
        $s0 = New-TestSession -Id 1 -Start $t0 -DurationMs 80 -Method POST -Url 'https://app.example.com/api/oauth2/token' `
            -RequestHeaders @(@{ Name = 'Content-Type'; Value = 'application/x-www-form-urlencoded' }, @{ Name = 'Cookie'; Value = 'a=1; b=two' }) `
            -RequestBody (ConvertTo-Utf8Bytes 'grant_type=authorization_code&code=XYZ&client_id=desktopclient&redirect_uri=myapp%3A%2F%2Fauth')
        $s2 = New-TestSession -Id 3 -Start $t0.AddMilliseconds(500) -DurationMs 10 -Url 'https://app.example.com/web/img/x.png' `
            -ResponseHeaders @(@{ Name = 'Content-Type'; Value = 'image/png' }, @{ Name = 'Set-Cookie'; Value = 'sid=s3cr3t; Path=/web; Expires=Wed, 13 Jan 2027 22:23:01 GMT; HttpOnly; Secure' }) `
            -ResponseBody ([byte[]](0x89, 0x50, 0x4E, 0x47, 0, 1, 2, 255))
        # out of order on purpose
        $r = Get-HarObject -Sessions @($s1, $s2, $s0)
        $script:Json = $r.Json
        $script:Har = $r.Har
    }

    It 'produces HAR 1.2 with creator and entries' {
        $script:Har.log.version | Should -Be '1.2'
        $script:Har.log.creator.name | Should -Be 'ProxyCapture'
        $script:Har.log.entries.Count | Should -Be 3
    }

    It 'validates against the HAR 1.2 JSON schema' {
        if (-not $script:HasTestJsonSchema) { Set-ItResult -Skipped -Because 'Test-Json -Schema needs PowerShell 6.1+'; return }
        Test-Json -Json $script:Json -Schema $script:Schema -ErrorAction Stop | Should -BeTrue
    }

    It 'orders entries by start time' {
        $script:Har.log.entries._sessionId | Should -Be @(1, 2, 3)
        # compare the raw text: pwsh 7 ConvertFrom-Json turns ISO dates into DateTime
        $script:Json | Should -Match '"startedDateTime": ?"2026-12-12T10:00:00\.000Z"'
    }

    It 'writes postData with mimeType, exact text and params for form bodies' {
        $pd = $script:Har.log.entries[0].request.postData
        $pd.mimeType | Should -Be 'application/x-www-form-urlencoded'
        $pd.text | Should -BeExactly 'grant_type=authorization_code&code=XYZ&client_id=desktopclient&redirect_uri=myapp%3A%2F%2Fauth'
        ($pd.params | Where-Object name -eq 'redirect_uri').value | Should -Be 'myapp://auth'
    }

    It 'parses queryString and request cookies' {
        $e = $script:Har.log.entries[1]
        $e.request.queryString.name | Should -Be @('f', 'culture')
        $script:Har.log.entries[0].request.cookies.name | Should -Be @('a', 'b')
    }

    It 'keeps UTF-8 text and base64-encodes binary content' {
        $script:Har.log.entries[1].response.content.text | Should -BeExactly '{"id":"abc","name":"Example ü"}'
        $script:Har.log.entries[1].response.content.encoding | Should -BeNullOrEmpty
        $c = $script:Har.log.entries[2].response.content
        $c.encoding | Should -Be 'base64'
        [Convert]::FromBase64String($c.text) | Should -Be @(0x89, 0x50, 0x4E, 0x47, 0, 1, 2, 255)
        $c.size | Should -Be 8
    }

    It 'parses Set-Cookie attributes into response cookies' {
        $ck = $script:Har.log.entries[2].response.cookies[0]
        $ck.name | Should -Be 'sid'
        $ck.path | Should -Be '/web'
        $ck.httpOnly | Should -BeTrue
        $ck.secure | Should -BeTrue
        $script:Json | Should -Match '"expires": ?"2027-01-13T22:23:01\.000Z"'
    }

    It 'records overlapping sessions' {
        $script:Har.log.entries[0]._overlapsWith | Should -Be @(2)
        $script:Har.log.entries[1]._overlapsWith | Should -Be @(1)
        @($script:Har.log.entries[2]._overlapsWith).Count | Should -Be 0
    }

    It 'writes timings with -1 for not-applicable phases and a consistent total' {
        $t = $script:Har.log.entries[0].timings
        $t.dns | Should -Be -1
        $t.send | Should -BeGreaterOrEqual 0
        $script:Har.log.entries[0].time | Should -Be ($t.send + $t.wait + $t.receive)
    }

    It 'keeps the original content encoding and decodes gzip for display' {
        $ms = New-Object System.IO.MemoryStream
        $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
        $d = ConvertTo-Utf8Bytes '{"compressed":true}'
        $gz.Write($d, 0, $d.Length); $gz.Dispose()
        $s = New-TestSession -ResponseHeaders @(@{ Name = 'Content-Type'; Value = 'application/json' }, @{ Name = 'Content-Encoding'; Value = 'gzip' }) -ResponseBody $ms.ToArray()
        $c = (Get-HarObject -Sessions @($s)).Har.log.entries[0].response.content
        $c.text | Should -Be '{"compressed":true}'
        $c._contentEncoding | Should -Be 'gzip'
        $c.size | Should -Be 19
        $c.compression | Should -Be (19 - $ms.Length)
    }

    It 'keeps undecodable content as base64 with an error note' {
        $s = New-TestSession -ResponseHeaders @(@{ Name = 'Content-Type'; Value = 'text/plain' }, @{ Name = 'Content-Encoding'; Value = 'gzip' }) -ResponseBody ([byte[]](1, 2, 3))
        $c = (Get-HarObject -Sessions @($s)).Har.log.entries[0].response.content
        $c.encoding | Should -Be 'base64'
        $c._decodeError | Should -Match 'gzip'
    }

    It 'writes failed sessions with status 0 and the error' {
        $s = New-TestSession -Status 0
        $s.Error = 'connection reset (RST)'
        $s.ResponseHeaders.Clear()
        $e = (Get-HarObject -Sessions @($s)).Har.log.entries[0]
        $e.response.status | Should -Be 0
        $e._error | Should -Be 'connection reset (RST)'
        $e.response.bodySize | Should -Be -1
    }

    It 'escapes control characters and JSON-special characters' {
        $ls = [string][char]0x2028   # `u{} escapes need PowerShell 6+
        $s = New-TestSession -ResponseHeaders @(@{ Name = 'X-Weird'; Value = "a`"b\c`t" }) -ResponseBody (ConvertTo-Utf8Bytes "line1`nline2$ls")
        $r = Get-HarObject -Sessions @($s)
        $r.Har.log.entries[0].response.headers[0].value | Should -BeExactly "a`"b\c`t"
        $r.Har.log.entries[0].response.content.text | Should -BeExactly "line1`nline2$ls"
    }

    It 'round-trips through Har.Load (HAR and journal)' {
        $dir = Join-Path $env:PROXYCAPTURE_DATA_DIR 'har-roundtrip'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $p = Join-Path $dir 'rt.har'
        [System.IO.File]::WriteAllText($p, $script:Json)
        $doc = [ProxyCapture.Har]::Load($p)
        $doc.Sessions.Count | Should -Be 3
        $doc.Sessions[0].Method | Should -Be 'POST'
        [System.Text.Encoding]::UTF8.GetString($doc.Sessions[0].RequestBody) | Should -Match '^grant_type='
        $doc.Sessions[2].GetDecodedResponseBody() | Should -Be @(0x89, 0x50, 0x4E, 0x47, 0, 1, 2, 255)

        $j = Join-Path $dir 'rt.journal.jsonl'
        $lines = @($doc.Sessions | ForEach-Object { [ProxyCapture.Har]::JournalLine($_) }) + '{"kind":"entry","entry":{"startedDate'   # torn last line
        [System.IO.File]::WriteAllLines($j, [string[]]$lines)
        $doc2 = [ProxyCapture.Har]::Load($j)
        $doc2.Sessions.Count | Should -Be 3
        $doc2.Sessions[1].Url | Should -Be $doc.Sessions[1].Url
    }
}
