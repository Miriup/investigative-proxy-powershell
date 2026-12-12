# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

# End-to-end tests: local origin servers (plain + TLS), the proxy engine in-process, raw clients, curl and Invoke-WebRequest.
# Tag 'Network' = needs internet access (public HTTPS site); tag 'Windows' = needs WinINET/Schannel/SSPI.

BeforeAll {
    . (Join-Path $PSScriptRoot '../TestHelpers.ps1')
    Import-TestServerType
    $script:Mod = Get-Module ProxyCapture

    $script:Http = New-Object ProxyCaptureTests.TestServer($false)
    $script:Https = New-Object ProxyCaptureTests.TestServer($true)
    $br = [System.IO.File]::ReadAllBytes((Join-Path $script:TestDataDir 'brotli/alice29.txt.compressed'))
    $script:Http.BrotliSample = $br
    $script:Https.BrotliSample = $br
    $script:AliceText = [System.IO.File]::ReadAllText((Join-Path $script:TestDataDir 'brotli/alice29.txt'))

    # ephemeral root CA (not stored anywhere)
    $script:Root = [ProxyCapture.CertificateAuthority]::CreateRoot('ProxyCapture Root CA (integration test)', 30, $false)
    $script:RootPem = Join-Path $env:PROXYCAPTURE_DATA_DIR 'it-root.pem'
    [System.IO.File]::WriteAllText($script:RootPem, "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($script:Root.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n")

    $script:Engines = New-Object System.Collections.ArrayList
    function Start-TestEngine {
        param([hashtable]$Params = @{})
        $e = & $script:Mod { param($p) New-CaptureEngine -Port 0 @p } $Params
        $e.QueueEvents = $false
        $e.Start()
        [void]$script:Engines.Add($e)
        return $e
    }
    function Wait-Sessions {
        # Waits until at least $Count completed sessions match $Where (default: any), returns them as an array.
        param($Engine, [int]$Count = 1, [scriptblock]$Where = { $true }, [int]$TimeoutMs = 10000)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        do {
            $m = @($Engine.GetSessions() | Where-Object $Where)
            if ($m.Count -ge $Count) { return $m }
            Start-Sleep -Milliseconds 25
        } while ($sw.ElapsedMilliseconds -lt $TimeoutMs)
        return $m
    }
    function New-Client([int]$Port) { New-Object ProxyCaptureTests.ProxyTestClient($Port) }
    function Get-AbsReq([string]$Method, [string]$Path, [string]$Extra = '', [int]$Port = $script:Http.Port) {
        "$Method http://127.0.0.1:$Port$Path HTTP/1.1`r`nHost: 127.0.0.1:$Port`r`n$Extra`r`n"
    }
    function Get-OriginReq([string]$Method, [string]$Path, [string]$Extra = '', [string]$HostName = 'localhost', [int]$Port = $script:Https.Port) {
        "$Method $Path HTTP/1.1`r`nHost: ${HostName}:$Port`r`n$Extra`r`n"
    }
    function New-NtlmMessage([int]$Type) {
        $b = New-Object byte[] 40
        [Text.Encoding]::ASCII.GetBytes("NTLMSSP`0").CopyTo($b, 0)
        [BitConverter]::GetBytes($Type).CopyTo($b, 8)
        return [Convert]::ToBase64String($b)
    }
}

AfterAll {
    foreach ($e in $script:Engines) { try { $e.Stop(0) } catch { } }
    $script:Http.Dispose(); $script:Https.Dispose()
}

Describe 'Plain HTTP' {
    BeforeAll { $script:E = Start-TestEngine }

    It 'listens on loopback only' {
        $l = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object Port -eq $script:E.Port
        $l | Should -Not -BeNullOrEmpty
        @($l | Where-Object { -not [System.Net.IPAddress]::IsLoopback($_.Address) }).Count | Should -Be 0
    }

    It 'forwards a GET and records the session with timings and server IP' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/hello?a=1'))
            $r = $c.ReadResponse('GET')
            $r.Status | Should -Be 200
            $r.Text | Should -Be 'hello'
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*/hello?a=1' })
        $s.Url | Should -Be "http://127.0.0.1:$($script:Http.Port)/hello?a=1"
        $s.Status | Should -Be 200
        $s.ServerIp | Should -Be '127.0.0.1'
        $s.Connect | Should -BeGreaterOrEqual 0
        $s.ResponseBodySize | Should -Be 5
        ($script:Http.Requests.ToArray() | Where-Object Target -eq '/hello?a=1').Headers.Name | Should -Not -Contain 'Proxy-Connection'
    }

    It 'keeps one client connection mapped to one upstream connection across 3 keep-alive requests' {
        $c = New-Client $script:E.Port
        try {
            $conns = foreach ($p in '/hello?ka=1', '/chunked?ka=2', '/gzip?ka=3') {
                $c.SendRaw((Get-AbsReq GET $p))
                $r = $c.ReadResponse('GET')
                $r.Status | Should -Be 200
                $r.Header('X-Conn')
            }
            @($conns | Select-Object -Unique).Count | Should -Be 1
        }
        finally { $c.Dispose() }
        $ss = @((Wait-Sessions $script:E -Count 3 -Where { $_.Url -match 'ka=\d' }))
        $ss.Count | Should -Be 3
        @($ss.ConnectionId | Select-Object -Unique).Count | Should -Be 1
        # DNS/connect only on the first request of the connection
        ($ss | Sort-Object Id)[1].Connect | Should -Be -1
        Start-Sleep -Milliseconds 200
        $rec = $script:E.GetConnections() | Where-Object Id -eq $ss[0].ConnectionId
        $rec.UpstreamConnects | Should -Be 1
        $rec.RequestCount | Should -Be 3
    }

    It 'relays chunked responses unchanged and decodes them (with trailers) for the log' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/chunked?t=1'))
            $r = $c.ReadResponse('GET')
            $r.Header('Transfer-Encoding') | Should -Be 'chunked'
            $r.Text | Should -Be 'Hello, World!'
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*chunked?t=1' })
        [Text.Encoding]::ASCII.GetString($s.ResponseBody) | Should -Be 'Hello, World!'
        $s.ResponseWireSize | Should -BeGreaterThan $s.ResponseBodySize
        $s.ResponseTrailers.Name | Should -Contain 'X-Checksum'
        $s.ResponseFraming | Should -Match 'chunked'
    }

    It 'handles HEAD, 204 and 304 without waiting for a body, then keeps the connection usable' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq HEAD '/hello')); $r = $c.ReadResponse('HEAD'); $r.Status | Should -Be 200; $r.Body.Length | Should -Be 0
            $c.SendRaw((Get-AbsReq GET '/204')); $c.ReadResponse('GET').Status | Should -Be 204
            $c.SendRaw((Get-AbsReq GET '/304')); $c.ReadResponse('GET').Status | Should -Be 304
            $c.SendRaw((Get-AbsReq GET '/hello?after=1')); $c.ReadResponse('GET').Text | Should -Be 'hello'
        }
        finally { $c.Dispose() }
    }

    It 'supports Expect: 100-continue (interim response forwarded, body sent after it)' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/echo?exp=1' "Content-Type: text/plain`r`nContent-Length: 7`r`nExpect: 100-continue`r`n"))
            Start-Sleep -Milliseconds 300
            $c.SendRaw('payload')
            $r = $c.ReadResponse('POST')
            $r.Interim | Should -Contain 100
            $r.Text | Should -Be 'payload'
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*exp=1' })
        $s.InterimStatuses | Should -Contain 100
        [Text.Encoding]::ASCII.GetString($s.RequestBody) | Should -Be 'payload'
    }

    It 'passes a final response that arrives before the body (Expect rejected)' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/expect-reject' "Content-Length: 5`r`nExpect: 100-continue`r`n"))
            $r = $c.ReadResponse('POST')
            $r.Status | Should -Be 401
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*expect-reject' })
        $s.Status | Should -Be 401
    }

    It 'forwards chunked request bodies faithfully and records the decoded payload' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/echo?chunkedreq=1' "Transfer-Encoding: chunked`r`n") + "3`r`nabc`r`n4`r`ndefg`r`n0`r`n`r`n")
            $c.ReadResponse('POST').Text | Should -Be 'abcdefg'
        }
        finally { $c.Dispose() }
        $srv = $script:Http.Requests.ToArray() | Where-Object Target -eq '/echo?chunkedreq=1'
        [Text.Encoding]::ASCII.GetString($srv.Body) | Should -Be 'abcdefg'
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*chunkedreq=1' })
        [Text.Encoding]::ASCII.GetString($s.RequestBody) | Should -Be 'abcdefg'
    }

    It 'records a connection-bound NTLM handshake on a single upstream socket' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/ntlm')); $r0 = $c.ReadResponse('GET'); $r0.Status | Should -Be 401
            $c.SendRaw((Get-AbsReq GET '/ntlm' "Authorization: NTLM $(New-NtlmMessage 1)`r`n")); $r1 = $c.ReadResponse('GET'); $r1.Status | Should -Be 401
            $r1.Header('WWW-Authenticate') | Should -Match '^NTLM \S+'
            $c.SendRaw((Get-AbsReq GET '/ntlm' "Authorization: NTLM $(New-NtlmMessage 3)`r`n")); $r2 = $c.ReadResponse('GET')
            $r2.Status | Should -Be 200
            $r2.Text | Should -Be "authenticated on $($r0.Header('X-Conn'))"
            @($r0, $r1, $r2 | ForEach-Object { $_.Header('X-Conn') } | Select-Object -Unique).Count | Should -Be 1
        }
        finally { $c.Dispose() }
        $ss = @((Wait-Sessions $script:E -Count 3 -Where { $_.Url -like '*/ntlm' }) | Sort-Object Id)
        $ss.Count | Should -Be 3
        $ss.AuthScheme | Should -Contain 'NTLM'
        ($ss.AuthStep -join ' | ') | Should -Match 'type 1'
        ($ss.AuthStep -join ' | ') | Should -Match 'type 3'
    }

    It 'records parallel requests and their overlap' {
        $port = $script:E.Port; $origin = $script:Http.Port
        $jobs = foreach ($i in 1..10) {
            $ps = [powershell]::Create()
            [void]$ps.AddScript({
                    param($port, $origin, $i)
                    $c = New-Object ProxyCaptureTests.ProxyTestClient($port)
                    try {
                        $b = [ProxyCapture.Latin1]::Enc.GetBytes("GET http://127.0.0.1:$origin/slow?p=$i HTTP/1.1`r`nHost: 127.0.0.1:$origin`r`n`r`n")
                        $c.SendBytes($b)
                        $c.ReadResponse('GET').Status
                    }
                    finally { $c.Dispose() }
                }).AddArgument($port).AddArgument($origin).AddArgument($i)
            @{ PS = $ps; H = $ps.BeginInvoke() }
        }
        $statuses = foreach ($j in $jobs) { $j.PS.EndInvoke($j.H); $j.PS.Dispose() }
        @($statuses | Where-Object { $_ -eq 200 }).Count | Should -Be 10
        $ss = @((Wait-Sessions $script:E -Count 10 -Where { $_.Url -match 'slow\?p=\d+$' }))
        $ss.Count | Should -Be 10
        @($ss.ConnectionId | Select-Object -Unique).Count | Should -Be 10
        $har = (Get-HarObject -Sessions $ss).Har
        foreach ($e in $har.log.entries) { @($e._overlapsWith).Count | Should -BeGreaterThan 0 }
    }

    It 'mirrors an origin idle close to the client' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/idle-close'))
            $c.ReadResponse('GET').Text | Should -Be 'closing soon'
            $c.IsClosed(5000) | Should -BeTrue
        }
        finally { $c.Dispose() }
    }

    It 'reads close-delimited bodies to EOF' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/until-close'))
            $c.ReadResponse('GET').Text | Should -Be 'body until close'
            $c.IsClosed(5000) | Should -BeTrue
        }
        finally { $c.Dispose() }
    }

    It 'records an origin reset as an error and closes the client connection' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/reset'))
            $r = $null
            try { $r = $c.ReadResponse('GET') } catch { }
            if ($r) { $r.Status | Should -Be 502 }
            $c.IsClosed(5000) | Should -BeTrue
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -like '*/reset' })
        $s.Error | Should -Not -BeNullOrEmpty
    }

    It 'answers 502 for an unreachable origin and keeps running' {
        $c = New-Client $script:E.Port
        try {
            $c.SendRaw("GET http://127.0.0.1:1/x HTTP/1.1`r`nHost: 127.0.0.1:1`r`n`r`n")
            $c.ReadResponse('GET').Status | Should -Be 502
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:E -Where { $_.Url -eq 'http://127.0.0.1:1/x' })
        $s.Error | Should -Not -BeNullOrEmpty
    }

    It 'works with curl (keep-alive across two URLs)' {
        $out = & curl -s --noproxy '' -x "http://127.0.0.1:$($script:E.Port)" "http://127.0.0.1:$($script:Http.Port)/hello?curl=1" "http://127.0.0.1:$($script:Http.Port)/chunked?curl=2" 2>&1
        ($out -join '') | Should -Be 'helloHello, World!'
        $ss = @((Wait-Sessions $script:E -Count 2 -Where { $_.Url -match 'curl=\d' }))
        $ss.Count | Should -Be 2
        @($ss.ConnectionId | Select-Object -Unique).Count | Should -Be 1
    }

    It 'works with Invoke-WebRequest -Proxy' {
        # .NET's HttpClient never sends loopback destinations to a proxy, so use a non-loopback name answered by a rule
        $rules = New-Object ProxyCapture.RuleSet
        $rule = New-Object ProxyCapture.Rule('iwr', 'GET', '^http://iwr\.proxycapture\.test/', [ProxyCapture.RuleAction]::Respond)
        $rule.Status = 200
        $rule.Headers.Add((New-Object ProxyCapture.HttpHeader('Content-Type', 'text/plain')))
        $rule.Body = [Text.Encoding]::ASCII.GetBytes('from rule')
        $rules.Add($rule)
        $e = Start-TestEngine @{ Rules = $rules }
        $r = Invoke-WebRequest -Uri 'http://iwr.proxycapture.test/x?iwr=1' -Proxy "http://127.0.0.1:$($e.Port)" -UseBasicParsing
        $r.StatusCode | Should -Be 200
        [string]$r.Content | Should -Be 'from rule'
        (Wait-Sessions $e -Where { $_.Url -like '*iwr=1' }).Rule | Should -Match '^iwr'
    }
}

Describe 'HostFilter for plain HTTP' {
    It 'forwards but does not record hosts outside the filter' {
        $e = Start-TestEngine @{ HostFilter = '^app\.example\.com$' }
        $c = New-Client $e.Port
        try { $c.SendRaw((Get-AbsReq GET '/hello?filtered=1')); $c.ReadResponse('GET').Text | Should -Be 'hello' } finally { $c.Dispose() }
        Start-Sleep -Milliseconds 300
        $e.GetSessions().Count | Should -Be 0
    }
}

Describe 'CONNECT and TLS interception' {
    It 'tunnels non-matching hosts blind (origin certificate reaches the client)' {
        $e = Start-TestEngine @{ HostFilter = '^app\.example\.com$'; Decrypt = $true; RootCertificate = $script:Root }
        $c = New-Client $e.Port
        try {
            $c.Connect('localhost', $script:Https.Port, $script:Https.Certificate) | Should -Be 200
            $c.SendRaw((Get-OriginReq GET '/hello'))
            $c.ReadResponse('GET').Text | Should -Be 'hello'
        }
        finally { $c.Dispose() }
        Start-Sleep -Milliseconds 300
        $e.GetSessions().Count | Should -Be 0
        $rec = @($e.GetConnections())
        $rec[0].Mode | Should -Be 'tunnel'
        $rec[0].BytesToClient | Should -BeGreaterThan 0
    }

    It 'refuses with 502 and logs the TLS error when the origin certificate is not trusted' {
        $e = Start-TestEngine @{ HostFilter = '^localhost$'; Decrypt = $true; RootCertificate = $script:Root }
        $c = New-Client $e.Port
        try { $c.Connect('localhost', $script:Https.Port, $script:Root) | Should -Be 502 } finally { $c.Dispose() }
        Start-Sleep -Milliseconds 300
        $rec = @($e.GetConnections())[0]
        $rec.TlsError | Should -Match 'RemoteCertificateChainErrors|chain|untrusted'
    }

    Context 'decrypting with -SkipOriginCertValidation' {
        BeforeAll {
            $script:T = Start-TestEngine @{ HostFilter = '^localhost$'; Decrypt = $true; RootCertificate = $script:Root; SkipOriginCertValidation = $true }
        }

        It 'presents a leaf issued by the ProxyCapture root and records HTTPS sessions' {
            $c = New-Client $script:T.Port
            try {
                $c.Connect('localhost', $script:Https.Port, $script:Root) | Should -Be 200
                $c.TlsInfo | Should -Match 'Tls'
                foreach ($p in '/hello', '/gzip', '/br', '/token', '/binary') {
                    $c.SendRaw((Get-OriginReq GET $p))
                    $c.ReadResponse('GET').Status | Should -Be 200
                }
            }
            finally { $c.Dispose() }
            $ss = @(Wait-Sessions $script:T -Count 5)
            $ss.Count | Should -Be 5
            $ss[0].Url | Should -Be "https://localhost:$($script:Https.Port)/hello"
            $ss[0].TlsError | Should -Not -BeNullOrEmpty    # validation failure is still logged
            $ss[0].Ssl | Should -BeGreaterOrEqual 0
            @($ss.ConnectionId | Select-Object -Unique).Count | Should -Be 1
            $rec = @($script:T.GetConnections())[0]
            $rec.Mode | Should -Be 'decrypt'
        }

        It 'decodes gzip and Brotli for the HAR, keeps binary as base64' {
            $ss = $script:T.GetSessions()
            $har = (Get-HarObject -Sessions $ss).Har
            $gz = $har.log.entries | Where-Object { $_.request.url -like '*/gzip' }
            $gz.response.content.text | Should -Be '{"message":"compressed hello","n":42}'
            $gz.response.content._contentEncoding | Should -Be 'gzip'
            $brE = $har.log.entries | Where-Object { $_.request.url -like '*/br' }
            $brE.response.content.text | Should -BeExactly $script:AliceText
            $bin = $har.log.entries | Where-Object { $_.request.url -like '*/binary' }
            $bin.response.content.encoding | Should -Be 'base64'
            [Convert]::FromBase64String($bin.response.content.text).Length | Should -Be 256
        }

        It 'Export-CaptureHar redacts secrets by default and -NoRedact keeps them' {
            $ss = $script:T.GetSessions()
            $red = Join-Path $env:PROXYCAPTURE_DATA_DIR 'it-redacted.har'
            $plain = Join-Path $env:PROXYCAPTURE_DATA_DIR 'it-plain.har'
            $ss | Export-CaptureHar -Path $red -Quiet
            $ss | Export-CaptureHar -Path $plain -NoRedact -Quiet -WarningAction SilentlyContinue
            $rt = Get-Content $red -Raw
            foreach ($secret in 'secret-access-123', 'secret-refresh-456', 'secretcookie', '"jdoe"') { $rt | Should -Not -Match ([regex]::Escape($secret)) }
            $pt = Get-Content $plain -Raw
            foreach ($secret in 'secret-access-123', 'secretcookie') { $pt | Should -Match ([regex]::Escape($secret)) }
            ($rt | ConvertFrom-Json).log.entries.Count | Should -Be 5
        }

        It 'works with curl --cacert (exported root PEM)' {
            $out = & curl -s --noproxy '' --cacert $script:RootPem -x "http://127.0.0.1:$($script:T.Port)" "https://localhost:$($script:Https.Port)/hello?curl=tls" 2>&1
            ($out -join '') | Should -Be 'hello'
            (Wait-Sessions $script:T -Where { $_.Url -like '*curl=tls' }) | Should -Not -BeNullOrEmpty
        }

        # Invoke-WebRequest over HTTPS is covered by the public-site test (HttpClient bypasses proxies for loopback origins).
    }
}

Describe 'Rules' {
    BeforeAll {
        $dir = Join-Path $env:PROXYCAPTURE_DATA_DIR 'it-rules'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        @'
[
  { "name": "fake", "urlPattern": "/fake$", "action": "respond", "status": 503, "headers": { "Content-Type": "text/plain", "Retry-After": "5" }, "body": "rule body" },
  { "name": "slow", "urlPattern": "/hello\\?delay", "action": "delay", "delayMs": 600 },
  { "name": "drop", "urlPattern": "/hello\\?drop", "action": "drop", "mode": "reset" },
  { "name": "ua", "urlPattern": "/echo\\?hdr", "action": "modifyHeader", "target": "request", "headerName": "X-Injected", "headerValue": "yes" },
  { "name": "resp-hdr", "urlPattern": "/hello\\?resphdr", "action": "modifyHeader", "target": "response", "headerName": "X-Conn", "headerValue": null }
]
'@ | Set-Content (Join-Path $dir 'rules.json') -Encoding UTF8
        $rules = & $script:Mod { param($p) Import-CaptureRules -Path $p } (Join-Path $dir 'rules.json')
        $script:R = Start-TestEngine @{ Rules = $rules }
    }

    It 'responds from a rule without contacting the origin' {
        $before = $script:Http.Requests.Count
        $c = New-Client $script:R.Port
        try { $c.SendRaw((Get-AbsReq GET '/fake')); $r = $c.ReadResponse('GET') } finally { $c.Dispose() }
        $r.Status | Should -Be 503
        $r.Text | Should -Be 'rule body'
        $r.Header('Retry-After') | Should -Be '5'
        $script:Http.Requests.Count | Should -Be $before
        $s = (Wait-Sessions $script:R -Where { $_.Url -like '*/fake' })
        $s.Rule | Should -Match '^fake'
        $s.Synthetic | Should -BeTrue
    }

    It 'delays a request' {
        $c = New-Client $script:R.Port
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try { $c.SendRaw((Get-AbsReq GET '/hello?delay')); $c.ReadResponse('GET').Status | Should -Be 200 } finally { $c.Dispose() }
        $sw.ElapsedMilliseconds | Should -BeGreaterOrEqual 550
    }

    It 'drops a connection' {
        $c = New-Client $script:R.Port
        try {
            $c.SendRaw((Get-AbsReq GET '/hello?drop'))
            $r = $null
            try { $r = $c.ReadResponse('GET') } catch { }
            $r | Should -BeNullOrEmpty
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:R -Where { $_.Url -like '*drop' })
        $s.Rule | Should -Match '^drop'
    }

    It 'modifies request and response headers' {
        $c = New-Client $script:R.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/echo?hdr' "Content-Length: 0`r`n")); $c.ReadResponse('POST').Status | Should -Be 200
            $c.SendRaw((Get-AbsReq GET '/hello?resphdr')); $r = $c.ReadResponse('GET')
            $r.Header('X-Conn') | Should -BeNullOrEmpty
        }
        finally { $c.Dispose() }
        ($script:Http.Requests.ToArray() | Where-Object Target -eq '/echo?hdr').Headers | Where-Object Name -eq 'X-Injected' | ForEach-Object Value | Should -Be 'yes'
    }
}

Describe 'Breakpoints' {
    BeforeAll {
        $script:B = Start-TestEngine @{ Breakpoint = '/echo\?bp' }
        $stub = Join-Path $env:PROXYCAPTURE_DATA_DIR 'stub-editor.ps1'
        @'
param($Path)
$t = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::GetEncoding(28591))
$t = $t.Replace('original', 'edited by breakpoint')
[System.IO.File]::WriteAllText($Path, $t, [System.Text.Encoding]::GetEncoding(28591))
'@ | Set-Content $stub -Encoding UTF8
        $pwshExe = (Get-Process -Id $PID).Path
        $script:OldEditor = $env:EDITOR
        $env:EDITOR = "`"$pwshExe`" -NoProfile -File `"$stub`""
    }
    AfterAll { $env:EDITOR = $script:OldEditor }

    It 'pauses a matching session, lets the editor change it, and other sessions keep flowing' {
        $c = New-Client $script:B.Port
        $c2 = New-Client $script:B.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/echo?bp=1' "Content-Type: text/plain`r`nContent-Length: 8`r`n") + 'original')
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $bp = $null
            while (-not $script:B.Breakpoints.TryDequeue([ref]$bp) -and $sw.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 20 }
            $bp | Should -Not -BeNullOrEmpty
            # another connection is not blocked while the breakpoint is open
            $c2.SendRaw((Get-AbsReq GET '/hello?during-bp')); $c2.ReadResponse('GET').Text | Should -Be 'hello'
            & $script:Mod { param($r) Invoke-CaptureBreakpoint -Request $r -Action Edit 6>$null } $bp
            $r = $c.ReadResponse('POST')
            $r.Text | Should -Be 'edited by breakpoint'
        }
        finally { $c.Dispose(); $c2.Dispose() }
        $s = (Wait-Sessions $script:B -Where { $_.Url -like '*bp=1' })
        $s.Breakpoint | Should -Be 'edited'
        [Text.Encoding]::ASCII.GetString($s.RequestBody) | Should -Be 'edited by breakpoint'
        @(Get-ChildItem (Join-Path $env:PROXYCAPTURE_DATA_DIR 'breakpoints') -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'aborts a session' {
        $c = New-Client $script:B.Port
        try {
            $c.SendRaw((Get-AbsReq POST '/echo?bp=2' "Content-Length: 1`r`n") + 'x')
            $bp = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not $script:B.Breakpoints.TryDequeue([ref]$bp) -and $sw.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 20 }
            & $script:Mod { param($r) Invoke-CaptureBreakpoint -Request $r -Action Abort 6>$null } $bp
            $c.IsClosed(5000) | Should -BeTrue
        }
        finally { $c.Dispose() }
        $s = (Wait-Sessions $script:B -Where { $_.Url -like '*bp=2' })
        $s.Breakpoint | Should -Be 'aborted'
        ($script:Http.Requests.ToArray() | Where-Object Target -eq '/echo?bp=2') | Should -BeNullOrEmpty
    }
}

Describe 'Composer (Invoke-CaptureResend)' {
    BeforeAll {
        $script:C = Start-TestEngine
        $c = New-Client $script:C.Port
        try { $c.SendRaw((Get-AbsReq POST '/echo?resend=1' "Content-Type: application/x-www-form-urlencoded`r`nAuthorization: NTLM $(New-NtlmMessage 3)`r`nContent-Length: 16`r`n") + 'f=json&token=old'); [void]$c.ReadResponse('POST') } finally { $c.Dispose() }
        $script:Src = (Wait-Sessions $script:C 1)[0]
    }

    It 'resends a captured session on a fresh connection with edits' {
        $before = $script:Http.ConnectionCount
        $r = Invoke-CaptureResend -Session $script:Src -Token 'new-token' -SetHeader @{ 'X-Test' = '1' } -Quiet -WarningAction SilentlyContinue
        $r.Status | Should -Be 200
        $r.GetResponseText() | Should -Be 'f=json&token=new-token'
        $script:Http.ConnectionCount | Should -Be ($before + 1)
        $srv = @($script:Http.Requests.ToArray() | Where-Object Target -eq '/echo?resend=1')[-1]
        ($srv.Headers | Where-Object Name -eq 'X-Test').Value | Should -Be '1'
        $srv.Headers.Name | Should -Not -Contain 'Authorization'   # connection-bound NTLM header is not replayed
    }

    It 'resends from a HAR file with a different body' {
        $p = Join-Path $env:PROXYCAPTURE_DATA_DIR 'it-resend.har'
        $script:C.GetSessions() | Export-CaptureHar -Path $p -NoRedact -Quiet -WarningAction SilentlyContinue
        $r = Invoke-CaptureResend -HarPath $p -EntryIndex 0 -Body 'changed' -Quiet -WarningAction SilentlyContinue
        $r.GetResponseText() | Should -Be 'changed'
    }
}

Describe 'Upstream proxy chaining (opt-in)' {
    It 'never uses an upstream proxy unless asked, even when proxy environment variables are set' {
        $old = $env:HTTP_PROXY
        try {
            $env:HTTP_PROXY = 'http://127.0.0.1:1'
            $e = Start-TestEngine
            $c = New-Client $e.Port
            try { $c.SendRaw((Get-AbsReq GET '/hello?direct')); $c.ReadResponse('GET').Text | Should -Be 'hello' } finally { $c.Dispose() }
            Start-Sleep -Milliseconds 200
            @($e.GetConnections())[0].UpstreamProxy | Should -BeNullOrEmpty
        }
        finally { $env:HTTP_PROXY = $old }
    }

    It 'chains plain HTTP and CONNECT through a fixed upstream proxy' {
        $up = Start-TestEngine
        $cfg = & $script:Mod { param($u) New-UpstreamConfig -UpstreamProxy $u } "http://127.0.0.1:$($up.Port)"
        $e = Start-TestEngine @{ Upstream = $cfg; HostFilter = '^(localhost|127\.0\.0\.1)$'; Decrypt = $true; RootCertificate = $script:Root; SkipOriginCertValidation = $true }
        $c = New-Client $e.Port
        try { $c.SendRaw((Get-AbsReq GET '/hello?chained')); $c.ReadResponse('GET').Text | Should -Be 'hello' } finally { $c.Dispose() }
        $c = New-Client $e.Port
        try {
            $c.Connect('localhost', $script:Https.Port, $script:Root) | Should -Be 200
            $c.SendRaw((Get-OriginReq GET '/hello?chained-tls')); $c.ReadResponse('GET').Text | Should -Be 'hello'
        }
        finally { $c.Dispose() }
        @(Wait-Sessions $up -Where { $_.Url -like '*hello?chained' }).Count | Should -Be 1
        Start-Sleep -Milliseconds 300
        @($up.GetConnections() | Where-Object Mode -eq 'tunnel').Count | Should -Be 1
        @($e.GetConnections() | Where-Object { $_.UpstreamProxy -like "*$($up.Port)*" }).Count | Should -Be 2
    }

    It 'decrypts a public HTTPS site through the system egress proxy' -Tag 'Network' {
        if (-not ($env:HTTPS_PROXY -or $env:https_proxy -or $script:IsWin)) { Set-ItResult -Skipped -Because 'no system proxy'; return }
        $cfg = & $script:Mod { New-UpstreamConfig -UpstreamProxy 'System' }
        $e = Start-TestEngine @{ Upstream = $cfg; HostFilter = '^nodejs\.org$'; Decrypt = $true; RootCertificate = $script:Root }
        $out = & curl -s -o /dev/null -w '%{http_code}' --noproxy '' --cacert $script:RootPem -x "http://127.0.0.1:$($e.Port)" 'https://nodejs.org/robots.txt' 2>&1
        ($out -join '') | Should -Be '200'
        $expected = 1
        if ($PSVersionTable.PSEdition -eq 'Core') {
            # the leaf chains to a root that is in no store here; -SkipCertificateCheck needs PowerShell 6+
            $r = Invoke-WebRequest -Uri 'https://nodejs.org/robots.txt' -Proxy "http://127.0.0.1:$($e.Port)" -SkipCertificateCheck -UseBasicParsing
            $r.StatusCode | Should -Be 200
            $expected = 2
        }
        $ss = @(Wait-Sessions $e -Count $expected)
        $ss.Count | Should -Be $expected
        $ss[0].Url | Should -Be 'https://nodejs.org/robots.txt'
        $ss[0].TlsError | Should -BeNullOrEmpty
    }
}
