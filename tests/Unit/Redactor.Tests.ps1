# Copyright 2026 Dirk Tilger <dirk@systemication.com>
# SPDX-License-Identifier: Apache-2.0
# Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

BeforeAll {
    . (Join-Path $PSScriptRoot '../TestHelpers.ps1')
    function New-Red { New-Object ProxyCapture.Redactor }
}

Describe 'Redactor: secrets' {
    It 'masks token query parameters but keeps the URL valid' {
        $r = New-Red
        $u = $r.RedactUrl('https://app.example.com/api/account/self?f=json&token=abc.def-ghi')
        $u | Should -Match '^https://app\.example\.com/api/account/self\?f=json&token=REDACTED\(sha256:[0-9a-f]{8}\)$'
        $u | Should -Not -Match 'abc\.def'
        [uri]::IsWellFormedUriString($u, 'Absolute') | Should -BeTrue
    }

    It 'masks OAuth values in fragments (Location)' {
        $r = New-Red
        $v = $r.RedactHeader('Location', 'myapp://auth#access_token=AT123&expires_in=1800&username=jdoe')
        $v | Should -Not -Match 'AT123|jdoe'
        $v | Should -Match 'expires_in=1800'
    }

    It 'masks form fields token, password and code' {
        $r = New-Red
        $t = $r.RedactPairs('username=jdoe&password=P%40ss&token=t1&code=c1&f=json')
        $t | Should -Not -Match 'jdoe|P%40ss|=t1|=c1'
        $t | Should -Match '&f=json$'
    }

    It 'masks auth headers keeping the scheme' {
        $r = New-Red
        $r.RedactHeader('Authorization', 'Negotiate YIIGhgYGKwYBBQUCoIIGejCC') | Should -Match '^Negotiate REDACTED\(sha256:[0-9a-f]{8}\)$'
        $r.RedactHeader('X-Vendor-Authorization', 'Bearer xyz') | Should -Match '^Bearer REDACTED'
        $r.RedactHeader('WWW-Authenticate', 'NTLM TlRMTVNTUAACAAAA') | Should -Match '^NTLM REDACTED'
        $r.RedactHeader('WWW-Authenticate', 'Negotiate') | Should -Be 'Negotiate'
        $r.RedactHeader('WWW-Authenticate', 'Basic realm="App"') | Should -Be 'Basic realm="App"'
    }

    It 'masks cookie values, keeping names and Set-Cookie attributes' {
        $r = New-Red
        $c = $r.RedactHeader('Cookie', 'SESSIONID=abc; app_auth=%7B%22token%22%7D')
        $c | Should -Match '^SESSIONID=REDACTED\(sha256:[0-9a-f]{8}\); app_auth=REDACTED\(sha256:[0-9a-f]{8}\)$'
        $sc = $r.RedactHeader('Set-Cookie', 'SESSIONID=abc; Path=/web; HttpOnly; Secure')
        $sc | Should -Match '^SESSIONID=REDACTED\(sha256:[0-9a-f]{8}\); Path=/web; HttpOnly; Secure$'
    }

    It 'masks the same value to the same token within one redactor, differently across redactors (salted)' {
        $a = New-Red; $b = New-Red
        $a.Mask('secret') | Should -Be $a.Mask('secret')
        $a.Mask('secret') | Should -Not -Be $a.Mask('other')
        $a.Mask('secret') | Should -Not -Be $b.Mask('secret')
    }

    It 'masks secrets inside JSON bodies' {
        $r = New-Red
        $j = $r.RedactJson('{"access_token":"AT","refresh_token":"RT","token":"T","expires_in":1800,"ssl":true,"username":"jdoe","password":"x"}')
        $j | Should -Not -Match '"AT"|"RT"|"T"|jdoe|"x"'
        $j | Should -Match '"expires_in":1800'
    }
}

Describe 'Redactor: identifiers' {
    It 'masks UUIDs in Referer' {
        $r = New-Red
        $v = $r.RedactHeader('Referer', 'https://app.example.com/web/item.html?id=0F8FAD5B-D9CB-469F-A165-70867728950E&x={0f8fad5b-d9cb-469f-a165-70867728950e}')
        $v | Should -Not -Match '0f8fad5b'
        ([regex]::Matches($v, 'REDACTED\(sha256:([0-9a-f]{8})\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique).Count | Should -Be 1
    }

    It 'masks user names in /users/<name> paths and the same name elsewhere as a whole value' {
        $r = New-Red
        $sessions = @(
            (New-TestSession -Id 1 -Url 'https://app.example.com/api/users/jdoe?f=json'),
            (New-TestSession -Id 2 -Url 'https://app.example.com/api/content/users/jdoe/items?owner=jdoe&q=jdoe-project')
        )
        $r.Learn([ProxyCapture.Session[]]$sessions)
        $u1 = $r.RedactUrl($sessions[0].Url)
        $u2 = $r.RedactUrl($sessions[1].Url)
        $u1 | Should -Not -Match 'jdoe'
        $u2 | Should -Match '/content/users/REDACTED\(sha256:[0-9a-f]{8}\)/items\?owner=REDACTED'
        $u2 | Should -Match 'q=jdoe-project'   # substrings are not touched
        ($u1 -split 'users/')[1].Substring(0, 25) | Should -Be ($u2 -split 'users/')[1].Substring(0, 25)
    }

    It 'does not treat reserved segments (self, search) as user names and never touches host names' {
        $r = New-Red
        $r.LearnUserName('app')
        $r.RedactUrl('https://app.example.com/api/users/self?f=json') | Should -Be 'https://app.example.com/api/users/self?f=json'
        $r.RedactUrl('https://app.example.com/app/x') | Should -Match '^https://app\.example\.com/REDACTED'
    }

    It 'learns user names from username= parameters and JSON bodies' {
        $r = New-Red
        $s = New-TestSession -Url 'https://app.example.com/api/account/self?f=json' -ResponseBody (ConvertTo-Utf8Bytes '{"user":{"username":"alice","fullName":"A"}}')
        $r.Learn([ProxyCapture.Session[]]@($s))
        $r.RedactUrl('https://app.example.com/api/users/alice/notifications') | Should -Not -Match 'alice'
    }

    It 'masks standalone 32-hex identifiers but not longer hex strings' {
        $r = New-Red
        $id = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
        $sha1 = 'da39a3ee5e6b4b0d3255bfef95601890afd80709'
        $u = $r.RedactUrl("https://app.example.com/api/items/$id/details?ref=$($id.ToUpper())&sha=$sha1")
        $u | Should -Not -Match $id
        $u | Should -Match "sha=$sha1"
        ([regex]::Matches($u, 'REDACTED\(sha256:([0-9a-f]{8})\)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique).Count | Should -Be 1
    }

    It 'keeps 32-hex ids readable with MaskHexIds = false' {
        $r = New-Red
        $r.MaskHexIds = $false
        $r.RedactUrl('https://h/x/a1b2c3d4e5f60718293a4b5c6d7e8f90') | Should -Match 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
    }

    It 'masks extra values given with RedactValue' {
        $r = New-Red
        [void]$r.ExtraValues.Add('CONTOSO\jdoe')
        $r.RedactUrl('https://h/p?who=CONTOSO%5Cjdoe') | Should -Not -Match 'jdoe'
    }
}

Describe 'Redactor applied to a HAR export' {
    It 'redacts headers, URL, bodies and derived fields consistently; unredacted export keeps everything' {
        $s = New-TestSession -Method POST -Url 'https://app.example.com/api/oauth2/token?token=QT' `
            -RequestHeaders @(@{ Name = 'Content-Type'; Value = 'application/x-www-form-urlencoded' }, @{ Name = 'Cookie'; Value = 'SESSIONID=cookieval' }, @{ Name = 'Referer'; Value = 'https://app.example.com/web/item.html?id=0f8fad5b-d9cb-469f-a165-70867728950e' }) `
            -RequestBody (ConvertTo-Utf8Bytes 'username=jdoe&password=hunter2&f=json') `
            -ResponseHeaders @(@{ Name = 'Content-Type'; Value = 'application/json' }, @{ Name = 'Set-Cookie'; Value = 'SESSIONID=newval; Path=/' }) `
            -ResponseBody (ConvertTo-Utf8Bytes '{"access_token":"ATOKEN","username":"jdoe"}')
        $red = (Get-HarObject -Sessions @($s) -Redactor (New-Red)).Json
        foreach ($secret in 'QT', 'cookieval', 'hunter2', 'ATOKEN', 'newval', 'jdoe', '0f8fad5b') { $red | Should -Not -Match ([regex]::Escape($secret)) }
        $har = $red | ConvertFrom-Json
        $har.log._redacted | Should -BeTrue
        ($har.log.entries[0].request.postData.params | Where-Object name -eq 'password').value | Should -Match '^REDACTED'
        $har.log.entries[0].request.cookies[0].value | Should -Match '^REDACTED'
        $har.log.entries[0].request.queryString[0].value | Should -Match '^REDACTED'

        $plain = (Get-HarObject -Sessions @($s)).Json
        foreach ($secret in 'QT', 'cookieval', 'hunter2', 'ATOKEN', 'newval', 'jdoe') { $plain | Should -Match ([regex]::Escape($secret)) }
        # original session untouched by the redacted export
        $s.Url | Should -Match 'token=QT'
    }
}
