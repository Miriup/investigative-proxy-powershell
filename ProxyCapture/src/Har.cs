// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - HAR 1.2 writer/reader and session journal.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace ProxyCapture
{
    public static class BodyText
    {
        static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public static string Charset(string contentType)
        {
            if (string.IsNullOrEmpty(contentType)) return null;
            foreach (string part in contentType.Split(';'))
            {
                string p = part.Trim();
                if (p.StartsWith("charset=", StringComparison.OrdinalIgnoreCase))
                    return p.Substring(8).Trim().Trim('"');
            }
            return null;
        }

        public static string MimeType(string contentType)
        {
            if (string.IsNullOrEmpty(contentType)) return "";
            int semi = contentType.IndexOf(';');
            return (semi < 0 ? contentType : contentType.Substring(0, semi)).Trim().ToLowerInvariant();
        }

        public static bool IsTextualMime(string contentType)
        {
            string m = MimeType(contentType);
            if (m.Length == 0) return false;
            return m.StartsWith("text/", StringComparison.Ordinal) || m.EndsWith("+json", StringComparison.Ordinal) ||
                   m.EndsWith("+xml", StringComparison.Ordinal) || m.Contains("json") || m.Contains("javascript") ||
                   m.Contains("xml") || m == "application/x-www-form-urlencoded" || m == "application/ecmascript" ||
                   m == "image/svg+xml";
        }

        static Encoding GetEncoding(string charset, bool strict)
        {
            if (string.IsNullOrEmpty(charset)) return null;
            try
            {
                var e = Encoding.GetEncoding(charset);
                if (e.CodePage == 65001) return strict ? (Encoding)StrictUtf8 : new UTF8Encoding(false);
                if (strict) return Encoding.GetEncoding(e.CodePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
                return e;
            }
            catch { return null; }
        }

        /// <summary>Lossless text for HAR when possible; returns null when the body must be base64-encoded.</summary>
        public static string TryGetLosslessText(byte[] body, string contentType)
        {
            if (body == null) return null;
            if (body.Length == 0) return "";
            var enc = GetEncoding(Charset(contentType), true);
            bool textual = IsTextualMime(contentType) || MimeType(contentType).Length == 0;
            if (enc == null) { if (!textual && !LooksLikeText(body)) return null; enc = StrictUtf8; }
            try
            {
                string s = enc.GetString(body);
                if (s.IndexOf('\0') >= 0) return null;
                return s;
            }
            catch (DecoderFallbackException) { return null; }
            catch (ArgumentException) { return null; }
        }

        static bool LooksLikeText(byte[] b)
        {
            int n = Math.Min(b.Length, 512);
            for (int i = 0; i < n; i++) if (b[i] == 0) return false;
            return true;
        }

        public static byte[] Encode(string text, string contentType)
        {
            var enc = GetEncoding(Charset(contentType), false) ?? new UTF8Encoding(false);
            return enc.GetBytes(text);
        }

        /// <summary>Lenient decoding for display.</summary>
        public static string Decode(byte[] body, string contentType)
        {
            if (body == null) return null;
            var enc = GetEncoding(Charset(contentType), false) ?? new UTF8Encoding(false);
            return enc.GetString(body);
        }
    }

    public sealed class HarWriteOptions
    {
        public Redactor Redactor;       // null = unredacted
        public string Comment;
        public bool Pretty = true;
        public string CreatorVersion = "1.0.0";
    }

    public sealed class HarDocument
    {
        public List<Session> Sessions = new List<Session>();
        public List<ConnectionRecord> Connections = new List<ConnectionRecord>();
        public bool WasRedacted;
    }

    public static class Har
    {
        public static string IsoTime(DateTime utc)
        {
            return utc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }

        public static DateTime ParseIsoTime(string s)
        {
            if (string.IsNullOrEmpty(s)) return DateTime.MinValue;
            DateTime d;
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out d)) return d;
            return DateTime.MinValue;
        }

        static DateTime EndOf(Session s)
        {
            if (s.EndUtc > s.StartedUtc) return s.EndUtc;
            return s.StartedUtc.AddMilliseconds(Math.Max(0, s.TotalMs));
        }

        /// <summary>Fills OverlapsWith for each session (sessions whose [start,end] intervals intersect).</summary>
        public static void ComputeOverlaps(List<Session> sessions)
        {
            var sorted = sessions.OrderBy(x => x.StartedUtc).ThenBy(x => x.Id).ToList();
            foreach (var s in sorted) s.OverlapsWith = new List<long>();
            for (int i = 0; i < sorted.Count; i++)
            {
                DateTime endI = EndOf(sorted[i]);
                for (int j = i + 1; j < sorted.Count && sorted[j].StartedUtc < endI; j++)
                {
                    sorted[i].OverlapsWith.Add(sorted[j].Id);
                    sorted[j].OverlapsWith.Add(sorted[i].Id);
                }
            }
            foreach (var s in sorted) s.OverlapsWith.Sort();
        }

        public static List<Session> PrepareForExport(IEnumerable<Session> sessions, Redactor redactor)
        {
            var list = sessions.Where(s => s != null).Select(s => s.Clone()).OrderBy(s => s.StartedUtc).ThenBy(s => s.Id).ToList();
            ComputeOverlaps(list);
            if (redactor != null)
            {
                redactor.Learn(list);
                foreach (var s in list) redactor.Apply(s);
            }
            return list;
        }

        public static void Write(string path, IEnumerable<Session> sessions, IEnumerable<ConnectionRecord> connections, HarWriteOptions options)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            // Truncate in place (FileMode.Create keeps an existing file's ACL, e.g. a protected replay HAR).
            using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var sw = new StreamWriter(fs, new UTF8Encoding(false), 1 << 16))
            {
                WriteTo(sw, sessions, connections, options);
            }
        }

        public static string ToJson(IEnumerable<Session> sessions, IEnumerable<ConnectionRecord> connections, HarWriteOptions options)
        {
            var sw = new StringWriter(CultureInfo.InvariantCulture);
            WriteTo(sw, sessions, connections, options);
            return sw.ToString();
        }

        public static void WriteTo(TextWriter tw, IEnumerable<Session> sessions, IEnumerable<ConnectionRecord> connections, HarWriteOptions options)
        {
            if (options == null) options = new HarWriteOptions();
            var list = PrepareForExport(sessions, options.Redactor);
            var j = new JsonOut(tw, options.Pretty);
            j.BeginObject().Name("log").BeginObject();
            j.Prop("version", "1.2");
            j.Name("creator").BeginObject().Prop("name", "ProxyCapture").Prop("version", options.CreatorVersion).EndObject();
            j.Name("pages").BeginArray().EndArray();
            j.Name("entries").BeginArray();
            foreach (var s in list) WriteEntry(j, s);
            j.EndArray();
            if (options.Comment != null) j.Prop("comment", options.Comment);
            j.Prop("_redacted", options.Redactor != null);
            j.Name("_connections").BeginArray();
            if (connections != null)
                foreach (var c in connections.Where(c => c != null).OrderBy(c => c.StartedUtc))
                    WriteConnection(j, options.Redactor == null ? c : options.Redactor.Apply(c.Clone()));
            j.EndArray();
            j.EndObject().EndObject();
            tw.Write('\n');
        }

        static void WriteHeaders(JsonOut j, string name, List<HttpHeader> headers)
        {
            j.Name(name).BeginArray();
            if (headers != null)
                foreach (var h in headers) j.BeginObject().Prop("name", h.Name).Prop("value", h.Value ?? "").EndObject();
            j.EndArray();
        }

        static void WriteNameValues(JsonOut j, string name, List<KeyValuePair<string, string>> pairs)
        {
            j.Name(name).BeginArray();
            foreach (var p in pairs) j.BeginObject().Prop("name", p.Key).Prop("value", p.Value).EndObject();
            j.EndArray();
        }

        public static string UrlDecode(string s)
        {
            if (s == null) return null;
            try { return Uri.UnescapeDataString(s.Replace('+', ' ')); }
            catch { return s; }
        }

        public static List<KeyValuePair<string, string>> ParsePairs(string text)
        {
            var r = new List<KeyValuePair<string, string>>();
            if (string.IsNullOrEmpty(text)) return r;
            foreach (string piece in text.Split('&'))
            {
                if (piece.Length == 0) continue;
                int eq = piece.IndexOf('=');
                if (eq < 0) r.Add(new KeyValuePair<string, string>(UrlDecode(piece), ""));
                else r.Add(new KeyValuePair<string, string>(UrlDecode(piece.Substring(0, eq)), UrlDecode(piece.Substring(eq + 1))));
            }
            return r;
        }

        public static string QueryOf(string url)
        {
            if (url == null) return null;
            int hash = url.IndexOf('#');
            string u = hash >= 0 ? url.Substring(0, hash) : url;
            int q = u.IndexOf('?');
            return q < 0 ? null : u.Substring(q + 1);
        }

        public static List<KeyValuePair<string, string>> ParseRequestCookies(List<HttpHeader> headers)
        {
            var r = new List<KeyValuePair<string, string>>();
            foreach (string v in Headers.GetAll(headers, "Cookie"))
                foreach (string part in v.Split(';'))
                {
                    string p = part.Trim();
                    if (p.Length == 0) continue;
                    int eq = p.IndexOf('=');
                    if (eq < 0) r.Add(new KeyValuePair<string, string>(p, ""));
                    else r.Add(new KeyValuePair<string, string>(p.Substring(0, eq).Trim(), p.Substring(eq + 1).Trim()));
                }
            return r;
        }

        static void WriteResponseCookies(JsonOut j, List<HttpHeader> headers)
        {
            j.Name("cookies").BeginArray();
            foreach (string v in Headers.GetAll(headers, "Set-Cookie"))
            {
                string[] parts = v.Split(';');
                string first = parts[0].Trim();
                int eq = first.IndexOf('=');
                j.BeginObject();
                j.Prop("name", eq < 0 ? first : first.Substring(0, eq).Trim());
                j.Prop("value", eq < 0 ? "" : first.Substring(eq + 1).Trim());
                for (int i = 1; i < parts.Length; i++)
                {
                    string a = parts[i].Trim();
                    int aeq = a.IndexOf('=');
                    string an = (aeq < 0 ? a : a.Substring(0, aeq)).Trim().ToLowerInvariant();
                    string av = aeq < 0 ? "" : a.Substring(aeq + 1).Trim();
                    if (an == "path") j.Prop("path", av);
                    else if (an == "domain") j.Prop("domain", av);
                    else if (an == "expires")
                    {
                        DateTime d;
                        if (DateTime.TryParse(av, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out d))
                            j.Prop("expires", IsoTime(d));
                    }
                    else if (an == "httponly") j.Prop("httpOnly", true);
                    else if (an == "secure") j.Prop("secure", true);
                    else if (an == "samesite") j.Prop("sameSite", av);
                }
                j.EndObject();
            }
            j.EndArray();
        }

        static void WriteStringList(JsonOut j, string name, IEnumerable<string> items)
        {
            j.Name(name).BeginArray();
            foreach (var s in items) j.Value(s);
            j.EndArray();
        }

        public static void WriteEntry(JsonOut j, Session s)
        {
            j.BeginObject();
            j.Prop("startedDateTime", IsoTime(s.StartedUtc));
            double send = Math.Max(0, s.Send), wait = Math.Max(0, s.Wait), receive = Math.Max(0, s.Receive);
            double time = send + wait + receive + Math.Max(0, s.Blocked) + Math.Max(0, s.Dns) + Math.Max(0, s.Connect);
            j.Prop("time", time);

            // request
            j.Name("request").BeginObject();
            j.Prop("method", s.Method ?? "");
            j.Prop("url", s.Url ?? "");
            j.Prop("httpVersion", s.HttpVersion ?? "");
            WriteNameValues(j, "cookies", ParseRequestCookies(s.RequestHeaders));
            WriteHeaders(j, "headers", s.RequestHeaders);
            WriteNameValues(j, "queryString", ParsePairs(QueryOf(s.Url)));
            if (s.RequestBody != null && (s.RequestBody.Length > 0 || s.RequestBodySize > 0))
            {
                string ct = s.RequestContentType ?? "";
                j.Name("postData").BeginObject();
                j.Prop("mimeType", ct);
                string text = BodyText.TryGetLosslessText(s.RequestBody, ct);
                if (text != null)
                {
                    j.Prop("text", text);
                    if (BodyText.MimeType(ct) == "application/x-www-form-urlencoded")
                        WriteNameValues(j, "params", ParsePairs(text));
                }
                else
                {
                    j.Prop("text", Convert.ToBase64String(s.RequestBody));
                    j.Prop("_encoding", "base64");
                }
                if (s.RequestTruncated) j.Prop("_truncated", true);
                j.EndObject();
            }
            j.Prop("headersSize", s.RequestHeadersSize);
            j.Prop("bodySize", s.RequestBodySize);
            if (s.RequestTrailers != null && s.RequestTrailers.Count > 0) WriteHeaders(j, "_trailers", s.RequestTrailers);
            if (s.RequestFraming != null) j.Prop("_framing", s.RequestFraming);
            j.EndObject();

            // response
            bool hasResponse = s.Status > 0;
            j.Name("response").BeginObject();
            j.Prop("status", (long)s.Status);
            j.Prop("statusText", s.StatusText ?? "");
            j.Prop("httpVersion", s.ResponseHttpVersion ?? "");
            WriteResponseCookies(j, s.ResponseHeaders);
            WriteHeaders(j, "headers", s.ResponseHeaders);
            j.Name("content").BeginObject();
            byte[] decoded = hasResponse ? s.GetDecodedResponseBody() : null;
            string ctype = s.ContentType ?? "";
            string enc = s.ContentEncoding;
            if (decoded == null && s.ResponseBody != null)
            {
                // could not decode: keep the encoded bytes so nothing is lost
                j.Prop("size", (long)s.ResponseBody.Length);
                j.Prop("mimeType", ctype);
                j.Prop("text", Convert.ToBase64String(s.ResponseBody));
                j.Prop("encoding", "base64");
                j.Prop("_contentEncodingNotRemoved", true);
            }
            else
            {
                long size = decoded == null ? 0 : decoded.Length;
                j.Prop("size", size);
                if (!string.IsNullOrEmpty(enc) && decoded != null) j.Prop("compression", size - s.ResponseBodySize);
                j.Prop("mimeType", ctype);
                if (decoded != null && (decoded.Length > 0))
                {
                    string text = BodyText.TryGetLosslessText(decoded, ctype);
                    if (text != null) j.Prop("text", text);
                    else { j.Prop("text", Convert.ToBase64String(decoded)); j.Prop("encoding", "base64"); }
                }
            }
            if (!string.IsNullOrEmpty(enc)) j.Prop("_contentEncoding", enc);
            if (s.DecodeError != null) j.Prop("_decodeError", s.DecodeError);
            if (s.ResponseTruncated) j.Prop("_truncated", true);
            j.EndObject();
            j.Prop("redirectURL", Headers.Get(s.ResponseHeaders, "Location") ?? "");
            j.Prop("headersSize", hasResponse ? s.ResponseHeadersSize : -1);
            j.Prop("bodySize", hasResponse ? s.ResponseBodySize : -1);
            if (hasResponse) j.Prop("_transferSize", Math.Max(0, s.ResponseHeadersSize) + s.ResponseWireSize);
            if (s.InterimStatuses.Count > 0)
            {
                j.Name("_interimStatuses").BeginArray();
                foreach (int st in s.InterimStatuses) j.Value((long)st);
                j.EndArray();
            }
            if (s.ResponseTrailers != null && s.ResponseTrailers.Count > 0) WriteHeaders(j, "_trailers", s.ResponseTrailers);
            if (s.ResponseFraming != null) j.Prop("_framing", s.ResponseFraming);
            j.EndObject();

            j.Name("cache").BeginObject().EndObject();
            j.Name("timings").BeginObject();
            j.Prop("blocked", s.Blocked).Prop("dns", s.Dns).Prop("connect", s.Connect);
            j.Prop("send", send).Prop("wait", wait).Prop("receive", receive).Prop("ssl", s.Ssl);
            j.EndObject();
            if (s.ServerIp != null) j.Prop("serverIPAddress", s.ServerIp);
            if (s.ConnectionId != null) j.Prop("connection", s.ConnectionId);
            if (s.Comment != null) j.Prop("comment", s.Comment);

            j.Prop("_sessionId", s.Id);
            if (s.EndUtc > DateTime.MinValue) j.Prop("_endedDateTime", IsoTime(s.EndUtc));
            if (s.Error != null) j.Prop("_error", s.Error);
            if (s.TlsError != null) j.Prop("_tlsError", s.TlsError);
            if (s.Rule != null) j.Prop("_rule", s.Rule);
            if (s.Breakpoint != null) j.Prop("_breakpoint", s.Breakpoint);
            if (s.AuthScheme != null) j.Prop("_authScheme", s.AuthScheme);
            if (s.AuthStep != null) j.Prop("_authStep", s.AuthStep);
            if (s.Synthetic) j.Prop("_synthetic", true);
            if (s.Anomalies.Count > 0) WriteStringList(j, "_anomalies", s.Anomalies);
            if (s.OverlapsWith != null)
            {
                j.Name("_overlapsWith").BeginArray();
                foreach (long id in s.OverlapsWith) j.Value(id);
                j.EndArray();
            }
            j.EndObject();
        }

        static void WriteConnection(JsonOut j, ConnectionRecord c)
        {
            j.BeginObject();
            j.Prop("id", c.Id);
            j.Prop("startedDateTime", IsoTime(c.StartedUtc));
            if (c.EndUtc > DateTime.MinValue) j.Prop("endedDateTime", IsoTime(c.EndUtc));
            j.Prop("mode", c.Mode);
            j.Prop("host", c.Host);
            j.Prop("port", (long)c.Port);
            j.Prop("recorded", c.Recorded);
            if (c.ClientEndPoint != null) j.Prop("clientEndPoint", c.ClientEndPoint);
            if (c.ServerIp != null) j.Prop("serverIPAddress", c.ServerIp);
            if (c.UpstreamProxy != null) j.Prop("upstreamProxy", c.UpstreamProxy);
            j.Prop("dns", c.Dns).Prop("connect", c.Connect).Prop("ssl", c.Ssl);
            if (c.ClientTls != null) j.Prop("clientTls", c.ClientTls);
            if (c.ServerTls != null) j.Prop("serverTls", c.ServerTls);
            if (c.ServerCertificate != null) j.Prop("serverCertificate", c.ServerCertificate);
            if (c.TlsError != null) j.Prop("tlsError", c.TlsError);
            if (c.Error != null) j.Prop("error", c.Error);
            j.Prop("bytesFromClient", c.BytesFromClient).Prop("bytesToClient", c.BytesToClient);
            j.Prop("requestCount", (long)c.RequestCount).Prop("upstreamConnects", (long)c.UpstreamConnects);
            if (c.ClosedBy != null) j.Prop("closedBy", c.ClosedBy);
            if (c.ConnectUserAgent != null) j.Prop("connectUserAgent", c.ConnectUserAgent);
            if (c.Notes.Count > 0) WriteStringList(j, "notes", c.Notes);
            j.EndObject();
        }

        // ---------------- journal ----------------

        public static string JournalLine(Session s)
        {
            var sw = new StringWriter(CultureInfo.InvariantCulture);
            var j = new JsonOut(sw, false);
            j.BeginObject().Prop("kind", "entry").Name("entry");
            WriteEntry(j, s);
            j.EndObject();
            return sw.ToString();
        }

        public static string JournalLine(ConnectionRecord c)
        {
            var sw = new StringWriter(CultureInfo.InvariantCulture);
            var j = new JsonOut(sw, false);
            j.BeginObject().Prop("kind", "connection").Name("connection");
            WriteConnection(j, c);
            j.EndObject();
            return sw.ToString();
        }

        // ---------------- reading ----------------

        public static HarDocument Load(string path)
        {
            string text = File.ReadAllText(path, Encoding.UTF8);
            var doc = new HarDocument();
            string trimmed = text.TrimStart('\uFEFF', ' ', '\r', '\n', '\t');
            bool isJournal = path.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase) || trimmed.StartsWith("{\"kind\"", StringComparison.Ordinal);
            if (!isJournal)
            {
                var root = MiniJson.Parse(text);
                var log = MiniJson.Obj(root, "log");
                if (log == null) throw new FormatException("Not a HAR file (no 'log' object)");
                doc.WasRedacted = MiniJson.Bool(log, "_redacted");
                var entries = MiniJson.Arr(log, "entries") ?? new List<object>();
                long nextId = 1;
                foreach (var e in entries) doc.Sessions.Add(SessionFromEntry(e, ref nextId));
                var conns = MiniJson.Arr(log, "_connections");
                if (conns != null) foreach (var c in conns) doc.Connections.Add(ConnectionFromJson(c));
            }
            else
            {
                long nextId = 1;
                var byId = new Dictionary<string, ConnectionRecord>();
                foreach (string line in text.Split('\n'))
                {
                    string l = line.Trim();
                    if (l.Length == 0) continue;
                    object o;
                    try { o = MiniJson.Parse(l); }
                    catch (FormatException) { continue; } // a crash may leave a partial last line
                    string kind = MiniJson.Str(o, "kind");
                    if (kind == "entry") doc.Sessions.Add(SessionFromEntry(MiniJson.Obj(o, "entry"), ref nextId));
                    else if (kind == "connection")
                    {
                        var c = ConnectionFromJson(MiniJson.Obj(o, "connection"));
                        byId[c.Id] = c; // later records (on close) supersede earlier ones
                    }
                }
                doc.Connections.AddRange(byId.Values);
            }
            doc.Sessions = doc.Sessions.OrderBy(s => s.StartedUtc).ThenBy(s => s.Id).ToList();
            return doc;
        }

        static List<HttpHeader> HeadersFrom(object o, string key)
        {
            var r = new List<HttpHeader>();
            var arr = MiniJson.Arr(o, key);
            if (arr == null) return r;
            foreach (var h in arr) r.Add(new HttpHeader(MiniJson.Str(h, "name") ?? "", MiniJson.Str(h, "value") ?? ""));
            return r;
        }

        static List<string> StringsFrom(object o, string key)
        {
            var r = new List<string>();
            var arr = MiniJson.Arr(o, key);
            if (arr != null) foreach (var x in arr) if (x is string) r.Add((string)x);
            return r;
        }

        public static Session SessionFromEntry(object e, ref long nextId)
        {
            var s = new Session();
            s.FromHar = true;
            double idNum = MiniJson.Num(e, "_sessionId", -1);
            s.Id = idNum >= 0 ? (long)idNum : nextId;
            nextId = Math.Max(nextId, s.Id + 1);
            s.StartedUtc = ParseIsoTime(MiniJson.Str(e, "startedDateTime"));
            s.EndUtc = ParseIsoTime(MiniJson.Str(e, "_endedDateTime"));
            s.ConnectionId = MiniJson.Str(e, "connection");
            s.ServerIp = MiniJson.Str(e, "serverIPAddress");
            s.Comment = MiniJson.Str(e, "comment");
            s.Error = MiniJson.Str(e, "_error");
            s.TlsError = MiniJson.Str(e, "_tlsError");
            s.Rule = MiniJson.Str(e, "_rule");
            s.Breakpoint = MiniJson.Str(e, "_breakpoint");
            s.AuthScheme = MiniJson.Str(e, "_authScheme");
            s.AuthStep = MiniJson.Str(e, "_authStep");
            s.Synthetic = MiniJson.Bool(e, "_synthetic");
            s.Anomalies = StringsFrom(e, "_anomalies");

            var t = MiniJson.Obj(e, "timings");
            s.Blocked = MiniJson.Num(t, "blocked", -1); s.Dns = MiniJson.Num(t, "dns", -1); s.Connect = MiniJson.Num(t, "connect", -1);
            s.Ssl = MiniJson.Num(t, "ssl", -1); s.Send = MiniJson.Num(t, "send", 0); s.Wait = MiniJson.Num(t, "wait", 0);
            s.Receive = MiniJson.Num(t, "receive", 0);
            if (s.EndUtc == DateTime.MinValue) s.EndUtc = s.StartedUtc.AddMilliseconds(MiniJson.Num(e, "time", 0));

            var rq = MiniJson.Obj(e, "request");
            s.Method = MiniJson.Str(rq, "method");
            s.Url = MiniJson.Str(rq, "url");
            s.HttpVersion = MiniJson.Str(rq, "httpVersion");
            s.RequestHeaders = HeadersFrom(rq, "headers");
            s.RequestTrailers = HeadersFrom(rq, "_trailers");
            s.RequestHeadersSize = (long)MiniJson.Num(rq, "headersSize", -1);
            s.RequestBodySize = (long)MiniJson.Num(rq, "bodySize", 0);
            s.RequestFraming = MiniJson.Str(rq, "_framing");
            var pd = MiniJson.Obj(rq, "postData");
            if (pd != null)
            {
                string text = MiniJson.Str(pd, "text") ?? "";
                s.RequestBody = MiniJson.Str(pd, "_encoding") == "base64" ? Convert.FromBase64String(text)
                    : BodyText.Encode(text, s.RequestContentType ?? MiniJson.Str(pd, "mimeType"));
                s.RequestTruncated = MiniJson.Bool(pd, "_truncated");
            }
            string scheme, host, pq; int port;
            if (s.Url != null && HttpParser.TrySplitAbsoluteUrl(s.Url, out scheme, out host, out port, out pq))
            { s.Scheme = scheme; s.Host = host; s.Port = port; }

            var rs = MiniJson.Obj(e, "response");
            s.Status = (int)MiniJson.Num(rs, "status", 0);
            s.StatusText = MiniJson.Str(rs, "statusText") ?? "";
            s.ResponseHttpVersion = MiniJson.Str(rs, "httpVersion") ?? "";
            s.ResponseHeaders = HeadersFrom(rs, "headers");
            s.ResponseTrailers = HeadersFrom(rs, "_trailers");
            s.ResponseHeadersSize = (long)MiniJson.Num(rs, "headersSize", -1);
            s.ResponseBodySize = (long)MiniJson.Num(rs, "bodySize", 0);
            s.ResponseFraming = MiniJson.Str(rs, "_framing");
            double transfer = MiniJson.Num(rs, "_transferSize", -1);
            s.ResponseWireSize = transfer >= 0 ? (long)transfer - Math.Max(0, s.ResponseHeadersSize) : s.ResponseBodySize;
            var interim = MiniJson.Arr(rs, "_interimStatuses");
            if (interim != null) foreach (var x in interim) if (x is double) s.InterimStatuses.Add((int)(double)x);
            var content = MiniJson.Obj(rs, "content");
            if (content != null)
            {
                string text = MiniJson.Str(content, "text");
                s.ResponseTruncated = MiniJson.Bool(content, "_truncated");
                if (text != null)
                {
                    byte[] bytes = MiniJson.Str(content, "encoding") == "base64" ? Convert.FromBase64String(text) : BodyText.Encode(text, s.ContentType);
                    if (MiniJson.Bool(content, "_contentEncodingNotRemoved")) s.ResponseBody = bytes;
                    else s.SetDecodedResponseBody(bytes);
                }
                else s.SetDecodedResponseBody(new byte[0]);
                string derr = MiniJson.Str(content, "_decodeError");
                if (derr != null) s.DecodeError = derr;
            }
            s.Completed = true;
            return s;
        }

        static ConnectionRecord ConnectionFromJson(object o)
        {
            var c = new ConnectionRecord();
            c.Id = MiniJson.Str(o, "id");
            c.StartedUtc = ParseIsoTime(MiniJson.Str(o, "startedDateTime"));
            c.EndUtc = ParseIsoTime(MiniJson.Str(o, "endedDateTime"));
            c.Mode = MiniJson.Str(o, "mode");
            c.Host = MiniJson.Str(o, "host");
            c.Port = (int)MiniJson.Num(o, "port", 0);
            c.Recorded = MiniJson.Bool(o, "recorded");
            c.ClientEndPoint = MiniJson.Str(o, "clientEndPoint");
            c.ServerIp = MiniJson.Str(o, "serverIPAddress");
            c.UpstreamProxy = MiniJson.Str(o, "upstreamProxy");
            c.Dns = MiniJson.Num(o, "dns", -1); c.Connect = MiniJson.Num(o, "connect", -1); c.Ssl = MiniJson.Num(o, "ssl", -1);
            c.ClientTls = MiniJson.Str(o, "clientTls");
            c.ServerTls = MiniJson.Str(o, "serverTls");
            c.ServerCertificate = MiniJson.Str(o, "serverCertificate");
            c.TlsError = MiniJson.Str(o, "tlsError");
            c.Error = MiniJson.Str(o, "error");
            c.BytesFromClient = (long)MiniJson.Num(o, "bytesFromClient", 0);
            c.BytesToClient = (long)MiniJson.Num(o, "bytesToClient", 0);
            c.RequestCount = (int)MiniJson.Num(o, "requestCount", 0);
            c.UpstreamConnects = (int)MiniJson.Num(o, "upstreamConnects", 0);
            c.ClosedBy = MiniJson.Str(o, "closedBy");
            c.ConnectUserAgent = MiniJson.Str(o, "connectUserAgent");
            c.Notes = StringsFrom(o, "notes");
            return c;
        }
    }
}
