# ProxyCapture

An HTTP/HTTPS debugging proxy written in PowerShell. It runs on Windows PowerShell 5.1 and on PowerShell 7+.

It records exactly what a Windows desktop application sends to a web server (for example while it signs in to its own server), and turns that traffic into a HAR 1.2 file for troubleshooting server-side problems.
- The HAR opens in Chrome DevTools and in replay tooling such as a `-ReplayHar` script.
- Timing, parallel connections, the per-connection request sequence and the IWA (NTLM/Kerberos) handshake are preserved.

The networking engine is C# compiled in memory with `Add-Type`. No external binaries, services or drivers are needed. The compiled engine is cached under `%LOCALAPPDATA%\ProxyCapture\bin`.

| Command | Purpose |
|---|---|
| `New-ProxyRootCertificate` | Creates the local root CA (RSA 2048, SHA-256, 1 year) in `CurrentUser\My`. It trusts it in `CurrentUser\Root` only with `-TrustInCurrentUserRoot`, after confirmation. |
| `Remove-ProxyRootCertificate` | Removes the CA, and any certificate it issued, from `CurrentUser\Root` and `CurrentUser\My`, and deletes its key. |
| `Start-CaptureProxy` | Runs the proxy with a live console. On stop it writes `<name>.har` (redacted) and `<name>.replay.har` (unredacted). |
| `Export-CaptureHar` | Writes a HAR 1.2 from the last capture, a HAR file or a crash journal. Redacted by default; `-NoRedact` gives an unredacted copy. |
| `Invoke-CaptureResend` | The "Composer": resends a captured request on a fresh connection, optionally edited. |
| `Get-CaptureSession` | Lists or filters the sessions of the last capture or of a HAR. |
| `Restore-SystemProxy` | Puts back the WinINET proxy settings saved by `-SetSystemProxy`. Use it after a crashed run. |

## Safety properties

- **Loopback only.** The listener binds to `127.0.0.1`. There is no parameter to change that.
- **The root CA private key never touches disk unprotected.**
  - On Windows it is a non-exportable CNG key in the user's key store, protected by DPAPI.
  - `-ExportPfxPath` writes a password-protected PFX only when you ask for one.
  - Leaf certificates exist in memory only.
- **Cleanup restores the machine.**
  - `-SetSystemProxy` saves the previous WinINET settings to `%LOCALAPPDATA%\ProxyCapture\proxy-state.json` before changing anything.
  - They are restored when the capture stops: on Q, Ctrl+C, when the window is closed, or on an error.
  - If PowerShell is killed, `Restore-SystemProxy` restores them later from that file.
  - `Remove-ProxyRootCertificate` removes the CA from every store it was put in.
- **Secrets stay out of the console.**
  - Console lines and breakpoint views mask tokens, passwords, OAuth codes, `Authorization`, `Cookie` and `Set-Cookie` values.
  - The redacted HAR additionally masks user names, `Referer` UUIDs and 32-hex identifiers.
  - Only `*.replay.har`, or an export with `-NoRedact`, contains live secrets. It is created readable by the current user only, and a warning is printed.
- **Origin certificates are validated** by default. Failures are logged, and the client gets a 502. `-SkipOriginCertValidation` still logs them but continues.
- **WinHTTP is never changed.** The `netsh winhttp` commands are printed for you to run if you need them.

## Installation

Copy the `ProxyCapture` folder to a machine, for example next to your scripts or into `Documents\WindowsPowerShell\Modules`. Then:

```powershell
Import-Module .\ProxyCapture\ProxyCapture.psd1
```

The first import compiles the engine, which takes a few seconds. Later imports load the cached DLL.

If scripts are blocked: `Set-ExecutionPolicy -Scope Process RemoteSigned` (or `Unblock-File -Path .\ProxyCapture\* -Recurse` for downloaded copies).

---

## Step by step: capture a desktop application signing in to its server

In the commands below, replace `app.example.com` with your server's host name, exactly as the application uses it. The port doesn't matter: the host filter matches on the host name only.

Run everything in a **normal (non-elevated) PowerShell window** as the same user who runs the application.

### 1. Create and trust the root CA (once)

```powershell
Import-Module .\ProxyCapture\ProxyCapture.psd1
New-ProxyRootCertificate -TrustInCurrentUserRoot
```

You'll see two confirmations: PowerShell's `-Confirm` prompt, then the Windows security dialog "You are about to install a certificate from a certification authority…". Answer **Yes** to both.

The CA is trusted only for your user (`CurrentUser\Root`). Applications built on .NET, WinINET, Edge/Chromium or WebView2 use that store.

**Where the CA lives, and trusting it manually.** The CA is not a file: it is in your certificate store under *Current User → Personal* (`Cert:\CurrentUser\My`, subject contains `O=ProxyCapture (local debugging CA)`). The per-host leaf certificates exist in memory only. If trusting fails (for example because Windows refuses the change), trust it by hand. Only the public certificate is exported:

```powershell
$ca = Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -like '*O=ProxyCapture*' | Sort-Object NotAfter | Select-Object -Last 1
Export-Certificate -Cert $ca -FilePath "$env:TEMP\ProxyCaptureRoot.cer" | Out-Null
Import-Certificate -FilePath "$env:TEMP\ProxyCaptureRoot.cer" -CertStoreLocation Cert:\CurrentUser\Root
Remove-Item "$env:TEMP\ProxyCaptureRoot.cer"
```

In the GUI: `certmgr.msc` → *Personal → Certificates* → export the ProxyCapture certificate *without* its private key (DER), then import that file under *Trusted Root Certification Authorities → Certificates*. `Remove-ProxyRootCertificate` removes it again either way.

### 2. Start the capture, filtered to the server's host

Close the application first. Many applications read the proxy settings only at start-up.

```powershell
Start-CaptureProxy -HostFilter '^app\.example\.com$' -Decrypt -SetSystemProxy -OutputHar .\app-signin.har
```

- `-HostFilter` is a regular expression. Only matching hosts are decrypted and recorded. Everything else (other online services, Windows Update, and so on) is tunnelled through untouched and not recorded.
  - Several hosts: `'^(app\.example\.com|idp\.example\.com)$'`. Add your SAML IdP if you want the redirect dance too.
- `-SetSystemProxy` points the per-user WinINET proxy at `127.0.0.1:8888` with bypass `<local>`, and broadcasts the change.
- The banner shows the active settings: recording filter, TLS mode, upstream mode (`direct`) and output files.
- The banner also shows the `netsh winhttp` commands. You only need them if a component uses WinHTTP and doesn't show up in the capture. If you run them, run `netsh winhttp reset proxy` afterwards.

### 3. Reproduce the problem in the application

1. Start the application.
2. To capture a *complete* sign-in, make sure the application doesn't sign in silently from cached credentials: sign out first, or turn off automatic sign-in.
3. Sign in and do whatever triggers the problem you are investigating. Wait until the application has finished loading.

Each request appears as one line in the console, coloured by status: 2xx green, 3xx cyan, 401/407 magenta, other 4xx yellow, 5xx and errors red.
- `R`, `B`, `A` and `!` mark a rule, a breakpoint, an auth step and an anomaly.
- Press **S** for a status line (sessions, open connections).

### 4. Stop

Press **Q** or **Ctrl+C** in the proxy window. The proxy then:
1. stops accepting connections and gives in-flight requests 5 seconds to finish;
2. writes `app-signin.har` (redacted) and `app-signin.replay.har` (unredacted, current user only);
3. restores the WinINET proxy settings.

You can then close the application.

### 5. Export the HAR

The two files from step 4 are usually all you need:
- `app-signin.replay.har` for your replay script;
- `app-signin.har` to share or attach to a support case.

To re-export with extra redaction, for example your domain account or user name wherever it appears:

```powershell
Export-CaptureHar -InputPath .\app-signin.replay.har -Path .\app-signin.shareable.har -RedactValue 'CONTOSO\jdoe','jdoe@contoso.com'
```

Other useful variants:

```powershell
Get-CaptureSession                                    # sessions of the last capture
Get-CaptureSession -UrlPattern 'oauth2|api/account' | Format-Table
Export-CaptureHar -Path .\only-oauth.har -Session (Get-CaptureSession -UrlPattern 'oauth2')
Export-CaptureHar -InputPath .\app-signin.har.journal.jsonl -Path .\recovered.har   # after a crash
```

### 6. Clean up

```powershell
Remove-ProxyRootCertificate          # removes the CA (Root and My) and its key
Restore-SystemProxy                  # safety net; returns $false (nothing to restore) if step 4 already did it
Remove-Item .\app-signin.replay.har  # once you no longer need the live tokens
```

Check that nothing is left behind:

```powershell
Get-ChildItem Cert:\CurrentUser\Root, Cert:\CurrentUser\My | Where-Object Subject -like '*O=ProxyCapture*'   # expect nothing
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
    Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL                                   # your original values
netsh winhttp show proxy                                                                                  # unchanged ("Direct access")
Test-Path "$env:LOCALAPPDATA\ProxyCapture\proxy-state.json"                                               # False
```

`%LOCALAPPDATA%\ProxyCapture` then contains only the compiled engine cache (`bin\`). Delete the folder if you like.

---

## Start-CaptureProxy reference

| Parameter | Default | |
|---|---|---|
| `-Port` | 8888 | Listener port on 127.0.0.1. |
| `-HostFilter` | all hosts | Regex. Matching hosts are recorded (and decrypted with `-Decrypt`); others are tunnelled blind. |
| `-Decrypt` | off | TLS interception for matching hosts. It needs the root CA from `New-ProxyRootCertificate`. |
| `-SetSystemProxy` | off | Set, and later restore, the WinINET per-user proxy. |
| `-OutputHar` | `capture-<timestamp>.har` | Output file name. `.replay.har` is derived from it. |
| `-NoReplayHar` | | Don't write the unredacted replay HAR. |
| `-RulesFile` | | JSON rules (see below). |
| `-Breakpoint` | | URL regex. Matching requests pause for inspection or editing. |
| `-BreakpointAction` | `Prompt` | `Prompt`, `Edit` (editor then continue), `Continue` or `Abort`. |
| `-MaxBodyBytes` | 50 MB | Limit for bodies *recorded* per message (`_truncated` beyond it). Forwarding is never truncated. |
| `-UpstreamProxy` | off (direct) | `http://host:port`, or `System` for the WinINET settings, including PAC and WPAD. |
| `-UpstreamProxyAuth` | `Auto` | `None`, `Auto`, `Negotiate`, `NTLM` or `Basic`. SSPI uses the logged-on user unless `-UpstreamProxyCredential` is given. |
| `-UpstreamBypass` | | Regexes of hosts that go direct even with an upstream proxy. |
| `-SkipOriginCertValidation` | off | Continue when the origin's certificate doesn't validate. The failure is still logged. |
| `-RedactValue`, `-KeepHexIds` | | Redaction options for the HAR written on stop. |
| `-KeepJournal` | off | Keep `<OutputHar>.journal.jsonl` (the crash-safe journal) after a successful write. |
| `-ShowTunnels` | off | Also print a line for blind tunnels and other unrecorded connections. |
| `-Duration` | | Stop automatically after this time span, for example `'00:05:00'`. |
| `-PassThru` | | Return the sessions when the capture stops. |

**Upstream proxy is opt-in.** Without `-UpstreamProxy` the proxy always connects directly. It ignores system proxy settings and `HTTP(S)_PROXY` variables. That is the right mode when the application talks to its server directly. Use `-UpstreamProxy System` (or an explicit URL) to investigate problems that involve a corporate proxy: 407 handshakes, PAC decisions, CONNECT failures.

## HAR format

The output is standard HAR 1.2: entries in start-time order, with `postData` (mimeType, text, params), `queryString`, cookies, response `content` and timings. In `content`:
- `text` is decoded: chunked framing is removed, gzip, deflate and Brotli are decompressed;
- `size` is the decoded size and `compression` is the difference from the encoded size;
- binary content is base64 with `encoding: "base64"`.

Timings are measured at the proxy:
- `dns`, `connect` and `ssl` are -1 when the upstream connection was reused;
- `wait` is time to the first response byte;
- `connection` is the client connection id (`C1`, `C2`, …), which shows which requests shared a socket.

Additional fields, all prefixed `_` as the HAR spec allows:

| Field | Meaning |
|---|---|
| `_sessionId` | Session number as shown in the console. |
| `_overlapsWith` | Ids of sessions whose [start, end] overlaps this one (parallelism). |
| `_endedDateTime` | End time of the session. |
| `_error`, `_tlsError` | Network, TLS or validation errors (reset, timeout, refused, chain errors). |
| `_authScheme`, `_authStep` | IWA and Basic steps, for example `NTLM type 1 (negotiate)`, `challenge`, `Kerberos AP-REQ`. |
| `_rule`, `_synthetic` | The rule that fired; `_synthetic` means the response came from a rule, not the server. |
| `_breakpoint` | `continued`, `edited` or `aborted`. |
| `_anomalies` | Protocol oddities: bare LF, obs-fold, duplicate or conflicting Content-Length, TE+CL, header changes by rules. |
| `_framing`, `_transferSize`, `_trailers`, `_interimStatuses` | Body framing (content-length, chunked, close), bytes on the wire, chunked trailers, 1xx responses. |
| `content._contentEncoding`, `content._decodeError` | Original `Content-Encoding`, and why decoding failed (then the raw bytes are kept, base64). |
| `_truncated` | The body was larger than `-MaxBodyBytes`. |
| `log._connections` | One record per client connection, including blind tunnels: host, mode (`http`, `tunnel`, `decrypt`), TLS versions, server certificate, upstream proxy, byte counts, who closed it. |
| `log._redacted` | `true` in redacted exports. |

### Redaction (on by default)

Values are replaced with `REDACTED(sha256:xxxxxxxx)`. The hash is salted per export: within one file the same value always gives the same mask, so you can follow a token or id across requests, but short values can't be brute-forced.

- **Secrets:**
  - `token`, `access_token`, `refresh_token`, `client_secret`, `code` and `password` in query strings, form bodies, JSON bodies, and OAuth fragments in `Location`;
  - `Authorization`, `Proxy-Authorization`, vendor `X-…-Authorization` headers, `WWW-Authenticate` and `Proxy-Authenticate` tokens (the scheme name is kept);
  - `Cookie` and `Set-Cookie` values (the names and cookie attributes are kept).
- **User names:**
  - the segment after `/users/` in URLs, plus `username` and `user` parameters and JSON fields;
  - every learned name is also masked wherever it appears as a whole path segment or value.
- **UUIDs in `Referer`.**
- **Standalone 32-hex identifiers in URLs** (for example item or account ids). `-KeepHexIds` keeps them readable. Longer hex strings, such as a 40-character SHA-1, are not touched.
- `-RedactValue` adds literal values; `-RedactName` adds parameter names; `-RedactHeader` adds headers.

## Rules (`-RulesFile`)

A JSON array, or `{ "rules": [...] }`. The first matching rule wins, and the console and HAR show which rule fired. `urlPattern` is a .NET regex matched against the full URL. `method` is optional (`*` or missing means any).

| `action` | Fields |
|---|---|
| `respond` | `status`, `reason`, `headers` (an object or `[{name,value}]`), `body` or `bodyFile` (relative to the rules file). |
| `delay` | `delayMs`. The request is then forwarded normally. |
| `drop` | `mode`: `close` (FIN) or `reset` (RST). |
| `modifyHeader` | `target` (`request` or `response`), `headerName`, `headerValue` (`null` removes the header). |

See `examples/rules.sample.json`. Rules apply to recorded (plain or decrypted) traffic only; a blind tunnel has no URL to match.

## Breakpoints

`-Breakpoint 'oauth2/token'` pauses every matching request. The other connections keep flowing.
- The request is shown with its secrets masked, and you choose **E**dit, **C**ontinue or **A**bort.
- **Edit** writes the request (head and body) to a temporary file under `%LOCALAPPDATA%\ProxyCapture\breakpoints`, readable by the current user only. The file opens in `$env:EDITOR`, or notepad, and is deleted afterwards.
- `Content-Length` is corrected automatically when you change the body.

## Composer: `Invoke-CaptureResend`

```powershell
$s = Get-CaptureSession -UrlPattern 'api/account' | Select-Object -First 1
Invoke-CaptureResend -Session $s                                    # same request, fresh connection
Invoke-CaptureResend -Session $s -Token $newToken -SetHeader @{ 'X-Debug' = '1' }
Invoke-CaptureResend -HarPath .\app-signin.replay.har -SessionId 12 -UseDefaultCredentials   # IWA: new handshake via SSPI
Invoke-CaptureResend -Session $s -Edit                              # edit in your editor first
```

Captured `Authorization: NTLM|Negotiate` headers are removed before sending, because they were valid only on the original connection. Use `-UseDefaultCredentials` or `-Credential` to authenticate again.

## Things to know

- **TLS is terminated at the proxy.**
  - The server sees the proxy's TLS handshake (Schannel from PowerShell), not the application's. HTTP-level behaviour is preserved: header order and case, the request sequence per connection, keep-alive, chunking and the IWA handshake on one socket. TLS-level details (cipher, renegotiation, session resumption) are not.
  - Each client connection gets exactly one upstream connection for its lifetime. There is no pooling, which IWA needs.
- **HTTP/2 is never negotiated** (ALPN `http/1.1` only). If a client normally talks h2 to the server, the capture shows HTTP/1.1 instead.
- **Bypass `<local>`.** Host names without a dot (`https://intranet/…`) and loopback addresses bypass the WinINET proxy. .NET's HttpClient never proxies `localhost` or `127.0.0.1` at all. Use the server's fully qualified name.
- **WinHTTP.** Some components use WinHTTP and not WinINET. If requests you expect are missing, run the printed `netsh winhttp set proxy …` command, and afterwards `netsh winhttp reset proxy` (or restore your previous setting).
- **Breakpoints during IWA or OAuth** can make the server or the application time out. Keep pauses short in the middle of NTLM handshakes.
- **Firefox and Java** use their own trust stores and won't trust the CA. Edge, Chrome, WebView2 and .NET applications use the Windows store.
- **Upstream NTLM/Kerberos (SSPI) is Windows-only.** On other platforms only Basic authentication to an upstream proxy is available.

## Tests

```powershell
./tests/Invoke-Tests.ps1                  # unit + integration (local test servers, no internet)
./tests/Invoke-Tests.ps1 -IncludeNetwork  # adds a public-HTTPS run through -UpstreamProxy System
./build/Test-Net48Compat.ps1              # compile check of the engine as C# 5 / .NET Framework 4.8 (PS 5.1)
```

- **Unit tests:** HTTP parsing, chunked coding, gzip/deflate/Brotli, the HAR writer (validated against a HAR 1.2 JSON schema), redaction, rules, certificates, and system proxy save/restore with WinINET mocked.
- **Integration tests:** an in-process HTTP and HTTPS test server, driven through the proxy by raw clients, curl and `Invoke-WebRequest`. They cover:
  - keep-alive with one upstream connection, chunked responses and request bodies;
  - HEAD, 204, 304, `Expect: 100-continue` (accepted and rejected);
  - a simulated NTLM handshake on a single socket, 10 parallel requests with their overlap;
  - origin idle close and RST, blind tunnels, TLS interception with origin validation on and off;
  - rules, breakpoints with a stub editor, resend, and upstream chaining.
- **Windows-only checks** (real WinINET, Schannel, CurrentUser\Root, SSPI) are tagged `Windows`. Run `Invoke-Pester -Path tests -Tag Windows` on a Windows machine.

## Licence

Copyright 2026 Dirk Tilger.

ProxyCapture is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for the copyright notice and third-party attributions.

## Disclaimer

THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING ANY WARRANTIES OF TITLE, NON-INFRINGEMENT, MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DAMAGES ARISING FROM ITS USE (see sections 7 and 8 of the licence).

ProxyCapture intercepts network traffic, can decrypt TLS with a locally created root certificate, changes per-user proxy settings, and writes captured data that may contain credentials to disk. Use it only on systems and traffic you are authorised to inspect. You are responsible for protecting the captures and deleting them when they are no longer needed.

## Third-party code

`ProxyCapture/src/Brotli` is the C# Brotli decoder from [google/brotli](https://github.com/google/brotli) (MIT licence, see `ProxyCapture/src/Brotli/LICENSE`). It is used when the runtime has no `BrotliStream`, as on Windows PowerShell 5.1. The Brotli test vectors in `tests/testdata/brotli` come from the same project.
