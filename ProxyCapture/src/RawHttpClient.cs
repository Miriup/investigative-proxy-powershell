// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - raw HTTP/1.1 client used by the composer (Invoke-CaptureResend). Sends exactly the given head/body.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;

namespace ProxyCapture
{
    public sealed class ResendOptions
    {
        public bool SkipOriginCertValidation;
        public UpstreamProxyConfig Upstream;
        public bool UseDefaultCredentials;
        public NetworkCredential Credential;
        public int TimeoutMs = 100000;
        public long MaxBodyBytes = 50L * 1024 * 1024;
    }

    public static class RawHttpClient
    {
        /// <summary>Sends one request on a fresh connection. With UseDefaultCredentials/Credential a 401 Negotiate/NTLM
        /// challenge is answered on the same connection. Returns one session per request sent.</summary>
        public static List<Session> Send(string method, string url, List<HttpHeader> headers, byte[] body, ResendOptions o, out List<string> log)
        {
            log = new List<string>();
            var result = new List<Session>();
            string scheme, host, target; int port;
            if (!HttpParser.TrySplitAbsoluteUrl(url, out scheme, out host, out port, out target) || (scheme != "http" && scheme != "https"))
                throw new ArgumentException("URL must be absolute http(s): " + url);
            headers = Headers.CloneList(headers ?? new List<HttpHeader>());
            body = body ?? new byte[0];
            if (!Headers.Has(headers, "Host")) headers.Insert(0, new HttpHeader("Host", HttpParser.HostPort(scheme, host, port)));
            Headers.Remove(headers, "Expect");   // we send the body immediately
            bool chunked = Headers.HasToken(headers, "Transfer-Encoding", "chunked");
            byte[] wireBody = body;
            if (chunked) wireBody = ChunkedDecoder.Encode(body, Math.Max(1, body.Length));
            else if (body.Length > 0 || Headers.Has(headers, "Content-Length") || method == "POST" || method == "PUT" || method == "PATCH")
                Headers.Set(headers, "Content-Length", body.Length.ToString(CultureInfo.InvariantCulture));

            long t0 = Stopwatch.GetTimestamp();
            DateTime start0 = DateTime.UtcNow;
            UpstreamConnection up = UpstreamConnector.Connect(scheme, host, port, scheme == "https", o.Upstream, o.TimeoutMs);
            try
            {
                foreach (var n in up.Notes) log.Add(n);
                double ssl = -1;
                string tlsError = null;
                if (scheme == "https")
                {
                    string validationError = null;
                    RemoteCertificateValidationCallback cb = (s, cert, chain, errors) =>
                    {
                        validationError = TlsHelper.DescribePolicyErrors(errors, chain);
                        return validationError == null || o.SkipOriginCertValidation;
                    };
                    long ts = Stopwatch.GetTimestamp();
                    try
                    {
                        var sslStream = TlsHelper.AuthenticateAsClient(up.Stream, host, cb);
                        up.Stream = sslStream;
                        up.Reader = new BufferedReader(sslStream);
                        log.Add("TLS: " + TlsHelper.Describe(sslStream));
                    }
                    catch (Exception ex)
                    {
                        throw new IOException("TLS handshake with " + host + " failed: " + (validationError ?? ex.Message), ex);
                    }
                    ssl = ProxyServer.Ms(ts, Stopwatch.GetTimestamp());
                    if (validationError != null) { tlsError = validationError; log.Add("WARNING: origin certificate validation failed (skipped): " + validationError); }
                }
                bool fresh = true;
                IAuthenticator auth = null;
                try
                {
                    for (int attempt = 0; attempt < 4; attempt++)
                    {
                        var s = new Session();
                        s.Id = attempt + 1;
                        s.ConnectionId = "resend";
                        s.StartedUtc = attempt == 0 ? start0 : DateTime.UtcNow;
                        s.Method = method; s.Url = url; s.HttpVersion = "HTTP/1.1";
                        s.Scheme = scheme; s.Host = host; s.Port = port;
                        s.ServerIp = up.ServerIp;
                        s.TlsError = tlsError;
                        if (fresh) { s.Dns = up.Dns; s.Connect = up.Connect >= 0 && ssl > 0 ? up.Connect + ssl : up.Connect; s.Ssl = ssl; fresh = false; }
                        var head = new HttpRequestHead { Method = method, Target = up.AbsoluteForm ? url : target, Version = "HTTP/1.1", Headers = Headers.CloneList(headers), Modified = true };
                        s.RequestHeaders = Headers.CloneList(head.Headers);
                        long sendStart = Stopwatch.GetTimestamp();
                        if (attempt == 0) s.Blocked = ProxyServer.Ms(t0, sendStart) - Math.Max(0, s.Connect) - Math.Max(0, s.Dns);
                        if (s.Blocked < 0) s.Blocked = 0;
                        byte[] h = head.Serialize();
                        s.RequestHeadersSize = h.Length;
                        up.Stream.Write(h, 0, h.Length);
                        if (wireBody.Length > 0) up.Stream.Write(wireBody, 0, wireBody.Length);
                        up.Stream.Flush();
                        long sendEnd = Stopwatch.GetTimestamp();
                        s.Send = ProxyServer.Ms(sendStart, sendEnd);
                        s.RequestBody = body;
                        s.RequestBodySize = body.Length;

                        up.Reader.TimeoutMs = o.TimeoutMs;
                        HttpResponseHead resp;
                        long first = 0;
                        while (true)
                        {
                            long hs; bool skipped;
                            byte[] raw = up.Reader.ReadHead(65536, out hs, out skipped);
                            if (raw == null) throw new EndOfStreamException("Origin closed the connection without a response");
                            if (first == 0) first = hs;
                            resp = HttpParser.ParseResponseHead(raw);
                            if (resp.Status >= 100 && resp.Status < 200 && resp.Status != 101) { s.InterimStatuses.Add(resp.Status); continue; }
                            break;
                        }
                        s.Status = resp.Status; s.StatusText = resp.Reason ?? ""; s.ResponseHttpVersion = resp.Version;
                        s.ResponseHeaders = Headers.CloneList(resp.Headers);
                        s.ResponseHeadersSize = resp.Raw.Length;
                        foreach (var a in resp.Anomalies) s.Anomalies.Add("response: " + a);
                        var f = Framing.ForResponse(method, resp, s.Anomalies);
                        var cap = new CaptureBuffer(o.MaxBodyBytes);
                        var rr = BodyRelay.Relay(up.Reader, null, f, cap);
                        long end = Stopwatch.GetTimestamp();
                        s.ResponseBody = cap.ToArray(); s.ResponseBodySize = cap.Total; s.ResponseTruncated = cap.Truncated;
                        s.ResponseWireSize = rr.WireBytes; s.ResponseTrailers = rr.Trailers; s.ResponseFraming = f.ToString();
                        s.Wait = ProxyServer.Ms(sendEnd, first); s.Receive = ProxyServer.Ms(first, end);
                        s.EndUtc = DateTime.UtcNow;
                        s.Completed = true;
                        string a2 = Headers.Get(s.RequestHeaders, "Authorization");
                        if (a2 != null) s.AuthStep = "request: " + AuthInspector.Describe(a2);
                        result.Add(s);

                        if (resp.Status != 401 || !(o.UseDefaultCredentials || o.Credential != null)) break;
                        var challenges = Headers.GetAll(resp.Headers, "WWW-Authenticate");
                        if (auth == null)
                        {
                            string chosen, why;
                            var mode = AuthMode.Auto;
                            auth = AuthSelector.Select(challenges, mode, o.Credential, host, out chosen, out why);
                            if (auth == null) { log.Add("401 not answered: " + why); break; }
                            log.Add("401: authenticating with " + chosen);
                        }
                        else if (!auth.IsConnectionBound) break;
                        if (Headers.HasToken(resp.Headers, "Connection", "close") || f.Kind == BodyKind.UntilClose) { log.Add("Server closed the connection during authentication"); break; }
                        string token = auth.IsConnectionBound ? SspiAuthenticator.ChallengeToken(challenges, auth.Scheme) : null;
                        string next = auth.NextHeaderValue(token);
                        if (next == null) break;
                        Headers.Set(headers, "Authorization", next);
                    }
                }
                finally { if (auth != null) auth.Dispose(); }
            }
            finally { up.Dispose(); }
            return result;
        }
    }
}
