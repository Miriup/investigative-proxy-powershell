// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// Local HTTP/HTTPS origin server and a raw proxy client for ProxyCapture integration tests. C# 5.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using ProxyCapture;

namespace ProxyCaptureTests
{
    public sealed class ServerRequest
    {
        public string ConnectionId;
        public string Method;
        public string Target;
        public List<HttpHeader> Headers;
        public byte[] Body;
        public override string ToString() { return ConnectionId + " " + Method + " " + Target; }
    }

    public sealed class TestServer : IDisposable
    {
        readonly TcpListener _listener;
        readonly X509Certificate2 _cert;
        readonly Thread _accept;
        volatile bool _stop;
        int _conn;
        public readonly ConcurrentQueue<ServerRequest> Requests = new ConcurrentQueue<ServerRequest>();
        public int Port { get; private set; }
        public bool Tls { get { return _cert != null; } }
        public int ConnectionCount { get { return _conn; } }
        public byte[] BrotliSample;     // compressed bytes served at /br
        public X509Certificate2 Certificate { get { return _cert; } }

        public TestServer(bool tls)
        {
            if (tls) _cert = CreateSelfSigned();
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _accept = new Thread(AcceptLoop) { IsBackground = true };
            _accept.Start();
        }

        public static X509Certificate2 CreateSelfSigned()
        {
            using (var rsa = RSA.Create())
            {
                rsa.KeySize = 2048;
                var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("localhost");
                san.AddIpAddress(IPAddress.Loopback);
                req.CertificateExtensions.Add(san.Build());
                var eku = new OidCollection(); eku.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
                var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(7));
                string pw = "test";
                return new X509Certificate2(c.Export(X509ContentType.Pfx, pw), pw, X509KeyStorageFlags.Exportable);
            }
        }

        void AcceptLoop()
        {
            while (!_stop)
            {
                TcpClient c;
                try { c = _listener.AcceptTcpClient(); } catch { if (_stop) return; continue; }
                string id = "S" + Interlocked.Increment(ref _conn);
                var t = new Thread(() => Handle(c, id)) { IsBackground = true };
                t.Start();
            }
        }

        public void Dispose()
        {
            _stop = true;
            try { _listener.Stop(); } catch { }
        }

        static void Write(Stream s, string text) { var b = Latin1.Enc.GetBytes(text); s.Write(b, 0, b.Length); }

        static void Respond(Stream s, int status, string reason, string headers, byte[] body)
        {
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(status).Append(' ').Append(reason).Append("\r\n");
            sb.Append(headers ?? "");
            if (body != null) sb.Append("Content-Length: ").Append(body.Length).Append("\r\n");
            sb.Append("\r\n");
            Write(s, sb.ToString());
            if (body != null && body.Length > 0) s.Write(body, 0, body.Length);
            s.Flush();
        }

        static byte[] Utf8(string s) { return Encoding.UTF8.GetBytes(s); }

        static byte[] NtlmType2()
        {
            var m = new byte[48];
            Encoding.ASCII.GetBytes("NTLMSSP\0").CopyTo(m, 0);
            BitConverter.GetBytes(2).CopyTo(m, 8);
            // target name: empty security buffer at offset 48
            BitConverter.GetBytes((short)0).CopyTo(m, 12); BitConverter.GetBytes((short)0).CopyTo(m, 14); BitConverter.GetBytes(48).CopyTo(m, 16);
            BitConverter.GetBytes(0x00008201).CopyTo(m, 20);   // UNICODE | NTLM | ALWAYS_SIGN
            for (int i = 0; i < 8; i++) m[24 + i] = (byte)(0x11 * (i + 1)); // challenge
            BitConverter.GetBytes((short)0).CopyTo(m, 40); BitConverter.GetBytes((short)0).CopyTo(m, 42); BitConverter.GetBytes(48).CopyTo(m, 44);
            return m;
        }

        static int NtlmType(string authHeader)
        {
            if (authHeader == null) return 0;
            int sp = authHeader.IndexOf(' ');
            if (sp < 0) return 0;
            try
            {
                var b = Convert.FromBase64String(authHeader.Substring(sp + 1).Trim());
                if (b.Length < 12 || Encoding.ASCII.GetString(b, 0, 7) != "NTLMSSP") return 0;
                return BitConverter.ToInt32(b, 8);
            }
            catch { return 0; }
        }

        void Handle(TcpClient c, string id)
        {
            Stream s = c.GetStream();
            int reqNo = 0;
            bool ntlmChallenged = false;
            try
            {
                if (_cert != null)
                {
                    var ssl = new SslStream(s, false);
                    ssl.AuthenticateAsServer(_cert, false, SslProtocols.None, false);
                    s = ssl;
                }
                var r = new BufferedReader(s);
                while (true)
                {
                    long ts; bool sk;
                    byte[] raw = r.ReadHead(65536, out ts, out sk);
                    if (raw == null) return;
                    var head = HttpParser.ParseRequestHead(raw);
                    reqNo++;
                    string path = head.Target;
                    int q = path.IndexOf('?');
                    string pathOnly = q < 0 ? path : path.Substring(0, q);
                    var framing = Framing.ForRequest(head, null);
                    bool expect = Headers.HasToken(head.Headers, "Expect", "100-continue");
                    var sr = new ServerRequest { ConnectionId = id, Method = head.Method, Target = head.Target, Headers = head.Headers };
                    string common = "X-Conn: " + id + "\r\nX-Req: " + reqNo + "\r\n";

                    if (pathOnly == "/expect-reject" && expect)
                    {
                        Requests.Enqueue(sr);
                        Respond(s, 401, "Unauthorized", common + "WWW-Authenticate: Basic realm=\"t\"\r\n", Utf8("no"));
                        continue; // body (if any is sent) arrives later and is read as garbage -> client must not send it
                    }
                    if (expect && framing.Kind != BodyKind.None) Write(s, "HTTP/1.1 100 Continue\r\n\r\n");
                    var cap = new CaptureBuffer(long.MaxValue);
                    BodyRelay.Relay(r, null, framing, cap);
                    sr.Body = cap.ToArray();
                    Requests.Enqueue(sr);

                    switch (pathOnly)
                    {
                        case "/hello":
                            if (head.Method == "HEAD") { Write(s, "HTTP/1.1 200 OK\r\n" + common + "Content-Type: text/plain\r\nContent-Length: 5\r\n\r\n"); s.Flush(); }
                            else Respond(s, 200, "OK", common + "Content-Type: text/plain; charset=utf-8\r\n", Utf8("hello"));
                            break;
                        case "/chunked":
                            Write(s, "HTTP/1.1 200 OK\r\n" + common + "Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n");
                            Write(s, "5\r\nHello\r\n"); s.Flush(); Thread.Sleep(30);
                            Write(s, "7;ext=1\r\n, World\r\n"); s.Flush(); Thread.Sleep(30);
                            Write(s, "1\r\n!\r\n0\r\nX-Checksum: abc\r\n\r\n"); s.Flush();
                            break;
                        case "/gzip":
                            {
                                var ms = new MemoryStream();
                                using (var gz = new GZipStream(ms, CompressionMode.Compress, true)) { var d = Utf8("{\"message\":\"compressed hello\",\"n\":42}"); gz.Write(d, 0, d.Length); }
                                Respond(s, 200, "OK", common + "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", ms.ToArray());
                                break;
                            }
                        case "/br":
                            Respond(s, 200, "OK", common + "Content-Type: text/plain\r\nContent-Encoding: br\r\n", BrotliSample ?? new byte[0]);
                            break;
                        case "/204":
                            Write(s, "HTTP/1.1 204 No Content\r\n" + common + "\r\n"); s.Flush();
                            break;
                        case "/304":
                            Write(s, "HTTP/1.1 304 Not Modified\r\n" + common + "ETag: \"x\"\r\nContent-Length: 99\r\n\r\n"); s.Flush();
                            break;
                        case "/echo":
                            Respond(s, 200, "OK", common + "Content-Type: application/octet-stream\r\n", sr.Body);
                            break;
                        case "/slow":
                            Thread.Sleep(400);
                            Respond(s, 200, "OK", common + "Content-Type: text/plain\r\n", Utf8("slow " + DateTime.UtcNow.ToString("o")));
                            break;
                        case "/token":
                            Respond(s, 200, "OK", common + "Content-Type: application/json\r\nSet-Cookie: SESSIONID=secretcookie; Path=/; HttpOnly; Secure\r\n",
                                Utf8("{\"access_token\":\"secret-access-123\",\"refresh_token\":\"secret-refresh-456\",\"username\":\"jdoe\",\"expires_in\":1800}"));
                            break;
                        case "/binary":
                            {
                                var b = new byte[256];
                                for (int i = 0; i < 256; i++) b[i] = (byte)i;
                                Respond(s, 200, "OK", common + "Content-Type: application/octet-stream\r\n", b);
                                break;
                            }
                        case "/ntlm":
                            {
                                string auth = Headers.Get(head.Headers, "Authorization");
                                int t = NtlmType(auth);
                                if (t == 1) { ntlmChallenged = true; Respond(s, 401, "Unauthorized", common + "WWW-Authenticate: NTLM " + Convert.ToBase64String(NtlmType2()) + "\r\n", Utf8("")); }
                                else if (t == 3 && ntlmChallenged) Respond(s, 200, "OK", common + "Content-Type: text/plain\r\n", Utf8("authenticated on " + id));
                                else { ntlmChallenged = false; Respond(s, 401, "Unauthorized", common + "WWW-Authenticate: NTLM\r\nWWW-Authenticate: Negotiate\r\n", Utf8("")); }
                                break;
                            }
                        case "/close":
                            Respond(s, 200, "OK", common + "Connection: close\r\n", Utf8("bye"));
                            s.Dispose(); c.Close();
                            return;
                        case "/reset":
                            c.Client.LingerState = new LingerOption(true, 0);
                            c.Close();
                            return;
                        case "/idle-close":
                            Respond(s, 200, "OK", common, Utf8("closing soon"));
                            Thread.Sleep(300);
                            s.Dispose(); c.Close();
                            return;
                        case "/until-close":
                            Write(s, "HTTP/1.1 200 OK\r\n" + common + "Content-Type: text/plain\r\n\r\nbody until close");
                            s.Flush(); s.Dispose(); c.Close();
                            return;
                        default:
                            Respond(s, 404, "Not Found", common + "Content-Type: text/plain\r\n", Utf8("not found: " + head.Target));
                            break;
                    }
                }
            }
            catch (Exception) { }
            finally { try { c.Close(); } catch { } }
        }
    }

    /// <summary>Raw client that talks to the proxy (optionally through CONNECT + TLS) and sends several requests on one connection.</summary>
    public sealed class ProxyTestClient : IDisposable
    {
        readonly TcpClient _tcp;
        Stream _s;
        BufferedReader _r;
        public string TlsInfo;

        public ProxyTestClient(int proxyPort) { _tcp = new TcpClient(); _tcp.Connect(IPAddress.Loopback, proxyPort); _s = _tcp.GetStream(); _r = new BufferedReader(_s); _r.TimeoutMs = 20000; }

        public int Connect(string host, int port, X509Certificate2 trustedRoot)
        {
            var req = Latin1.Enc.GetBytes("CONNECT " + host + ":" + port + " HTTP/1.1\r\nHost: " + host + ":" + port + "\r\n\r\n");
            _s.Write(req, 0, req.Length);
            long ts; bool sk;
            var head = HttpParser.ParseResponseHead(_r.ReadHead(65536, out ts, out sk));
            if (head.Status != 200) return head.Status;
            var ssl = new SslStream(_s, false, (o, cert, chain, errors) =>
            {
                if (errors == SslPolicyErrors.None) return true;
                if (trustedRoot == null || cert == null) return false;
                var ch = new X509Chain();
                ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                ch.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                ch.ChainPolicy.ExtraStore.Add(trustedRoot);
                bool ok = ch.Build(new X509Certificate2(cert));
                var top = ch.ChainElements[ch.ChainElements.Count - 1].Certificate;
                return ok && top.Thumbprint == trustedRoot.Thumbprint && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
            });
            ssl.AuthenticateAsClient(host, null, SslProtocols.None, false);
            TlsInfo = ProxyCapture.TlsHelper.Describe(ssl);
            _s = ssl;
            _r = new BufferedReader(_s);
            _r.TimeoutMs = 20000;
            return 200;
        }

        public void SendRaw(string text) { var b = Latin1.Enc.GetBytes(text); _s.Write(b, 0, b.Length); _s.Flush(); }
        public void SendBytes(byte[] b) { _s.Write(b, 0, b.Length); _s.Flush(); }

        /// <summary>Reads one final response (interim 1xx are collected). Returns null on EOF.</summary>
        public TestResponse ReadResponse(string requestMethod)
        {
            var result = new TestResponse();
            while (true)
            {
                long ts; bool sk;
                byte[] raw = _r.ReadHead(65536, out ts, out sk);
                if (raw == null) return null;
                var head = HttpParser.ParseResponseHead(raw);
                if (head.Status >= 100 && head.Status < 200) { result.Interim.Add(head.Status); continue; }
                result.Head = head;
                var cap = new CaptureBuffer(long.MaxValue);
                BodyRelay.Relay(_r, null, Framing.ForResponse(requestMethod, head, null), cap);
                result.Body = cap.ToArray();
                return result;
            }
        }

        public bool IsClosed(int waitMs)
        {
            var t = _r.WhenDataAvailable();
            if (!t.Wait(waitMs)) return false;
            try { return !_r.Fill(); } catch { return true; }
        }

        public void Dispose() { try { _s.Dispose(); } catch { } try { _tcp.Close(); } catch { } }
    }

    public sealed class TestResponse
    {
        public HttpResponseHead Head;
        public byte[] Body;
        public List<int> Interim = new List<int>();
        public int Status { get { return Head == null ? 0 : Head.Status; } }
        public string Text { get { return Body == null ? null : Encoding.UTF8.GetString(Body); } }
        public string Header(string name) { return Head == null ? null : Headers.Get(Head.Headers, name); }
    }
}
