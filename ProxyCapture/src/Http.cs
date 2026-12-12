// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - HTTP/1.x primitives: headers, message heads, parser.
// C# 5 only (Windows PowerShell 5.1 compiles Add-Type code with the .NET Framework csc).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ProxyCapture
{
    public sealed class HttpHeader
    {
        public string Name;
        public string Value;
        public HttpHeader(string name, string value) { Name = name; Value = value; }
        public HttpHeader Clone() { return new HttpHeader(Name, Value); }
        public override string ToString() { return Name + ": " + Value; }
    }

    public static class Latin1
    {
        public static readonly Encoding Enc = Encoding.GetEncoding(28591);
    }

    public class HttpParseException : Exception
    {
        public HttpParseException(string message) : base(message) { }
    }

    public static class Headers
    {
        public static string Get(IList<HttpHeader> headers, string name)
        {
            if (headers == null) return null;
            for (int i = 0; i < headers.Count; i++)
                if (string.Equals(headers[i].Name, name, StringComparison.OrdinalIgnoreCase)) return headers[i].Value;
            return null;
        }

        public static List<string> GetAll(IList<HttpHeader> headers, string name)
        {
            var result = new List<string>();
            if (headers == null) return result;
            for (int i = 0; i < headers.Count; i++)
                if (string.Equals(headers[i].Name, name, StringComparison.OrdinalIgnoreCase)) result.Add(headers[i].Value);
            return result;
        }

        public static bool Has(IList<HttpHeader> headers, string name) { return Get(headers, name) != null; }

        /// <summary>Replaces the first header with this name (keeping its position), removes the others; appends if absent.</summary>
        public static void Set(List<HttpHeader> headers, string name, string value)
        {
            int first = -1;
            for (int i = headers.Count - 1; i >= 0; i--)
            {
                if (string.Equals(headers[i].Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    if (first >= 0) headers.RemoveAt(first);
                    first = i;
                }
            }
            if (first >= 0) headers[first].Value = value;
            else headers.Add(new HttpHeader(name, value));
        }

        public static int Remove(List<HttpHeader> headers, string name)
        {
            return headers.RemoveAll(h => string.Equals(h.Name, name, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>True if any header with this name contains the comma-separated token (case-insensitive).</summary>
        public static bool HasToken(IList<HttpHeader> headers, string name, string token)
        {
            foreach (string v in GetAll(headers, name))
                foreach (string part in v.Split(','))
                    if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static List<HttpHeader> CloneList(IList<HttpHeader> headers)
        {
            if (headers == null) return null;
            var l = new List<HttpHeader>(headers.Count);
            foreach (var h in headers) l.Add(h.Clone());
            return l;
        }

        public static string Serialize(IList<HttpHeader> headers)
        {
            var sb = new StringBuilder();
            foreach (var h in headers) sb.Append(h.Name).Append(": ").Append(h.Value).Append("\r\n");
            return sb.ToString();
        }
    }

    public abstract class HttpMessageHead
    {
        public List<HttpHeader> Headers = new List<HttpHeader>();
        /// <summary>The exact bytes received (start line + headers + terminating empty line).</summary>
        public byte[] Raw;
        /// <summary>Set when anything was changed; Serialize() then rebuilds the head instead of reusing Raw.</summary>
        public bool Modified;
        public List<string> Anomalies = new List<string>();

        protected abstract string StartLine();

        public byte[] Serialize()
        {
            if (!Modified && Raw != null) return Raw;
            var sb = new StringBuilder();
            sb.Append(StartLine()).Append("\r\n");
            sb.Append(ProxyCapture.Headers.Serialize(Headers));
            sb.Append("\r\n");
            return Latin1.Enc.GetBytes(sb.ToString());
        }

        public string HeaderText()
        {
            return Latin1.Enc.GetString(Serialize());
        }
    }

    public sealed class HttpRequestHead : HttpMessageHead
    {
        public string Method;
        public string Target;
        public string Version;
        protected override string StartLine() { return Method + " " + Target + " " + Version; }
    }

    public sealed class HttpResponseHead : HttpMessageHead
    {
        public string Version;
        public int Status;
        public string Reason;
        protected override string StartLine()
        {
            return Version + " " + Status.ToString(CultureInfo.InvariantCulture) + (Reason == null ? "" : " " + Reason);
        }
    }

    public static class HttpParser
    {
        static List<string> SplitLines(string text, List<string> anomalies)
        {
            // text ends with the empty line terminator. Accept CRLF and bare LF.
            var lines = new List<string>();
            int start = 0;
            bool sawBareLf = false;
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] == '\n')
                {
                    int end = i;
                    if (end > start && text[end - 1] == '\r') end--;
                    else sawBareLf = true;
                    lines.Add(text.Substring(start, end - start));
                    start = i + 1;
                }
            }
            if (start < text.Length) lines.Add(text.Substring(start));
            if (sawBareLf) anomalies.Add("Bare LF line endings in message head");
            // strip trailing empty line(s)
            while (lines.Count > 0 && lines[lines.Count - 1].Length == 0) lines.RemoveAt(lines.Count - 1);
            return lines;
        }

        static void ParseHeaderLines(List<string> lines, int startIndex, List<HttpHeader> headers, List<string> anomalies)
        {
            for (int i = startIndex; i < lines.Count; i++)
            {
                string line = lines[i];
                if (line.Length > 0 && (line[0] == ' ' || line[0] == '\t'))
                {
                    anomalies.Add("Obsolete line folding (obs-fold) in header");
                    if (headers.Count > 0)
                        headers[headers.Count - 1].Value = headers[headers.Count - 1].Value + " " + line.Trim();
                    continue;
                }
                int colon = line.IndexOf(':');
                if (colon <= 0)
                {
                    anomalies.Add("Header line without name/colon: " + Truncate(line, 60));
                    continue;
                }
                string name = line.Substring(0, colon);
                if (name.Length != name.TrimEnd().Length)
                {
                    anomalies.Add("Whitespace between header name and colon: '" + Truncate(name, 60) + "'");
                    name = name.TrimEnd();
                }
                string value = line.Substring(colon + 1).Trim(' ', '\t');
                for (int c = 0; c < line.Length; c++)
                {
                    if (line[c] > 0x7E || (line[c] < 0x20 && line[c] != '\t'))
                    {
                        anomalies.Add("Non-ASCII or control byte in header '" + name + "'");
                        break;
                    }
                }
                headers.Add(new HttpHeader(name, value));
            }
            var cls = ProxyCapture.Headers.GetAll(headers, "Content-Length");
            if (cls.Count > 1)
            {
                bool same = true;
                foreach (var v in cls) if (v.Trim() != cls[0].Trim()) same = false;
                anomalies.Add(same ? "Duplicate Content-Length headers" : "Conflicting Content-Length headers");
            }
            if (cls.Count > 0 && ProxyCapture.Headers.Has(headers, "Transfer-Encoding"))
                anomalies.Add("Both Transfer-Encoding and Content-Length present");
        }

        static string Truncate(string s, int n) { return s.Length <= n ? s : s.Substring(0, n) + "..."; }

        public static HttpRequestHead ParseRequestHead(byte[] raw)
        {
            var head = new HttpRequestHead();
            head.Raw = raw;
            string text = Latin1.Enc.GetString(raw);
            var lines = SplitLines(text, head.Anomalies);
            if (lines.Count == 0) throw new HttpParseException("Empty request head");
            string first = lines[0];
            string[] parts = first.Split(' ');
            var tokens = new List<string>();
            foreach (var p in parts) if (p.Length > 0) tokens.Add(p);
            if (tokens.Count < 3) throw new HttpParseException("Malformed request line: " + Truncate(first, 100));
            if (tokens.Count > 3 || parts.Length != 3) head.Anomalies.Add("Request line has extra whitespace");
            head.Method = tokens[0];
            head.Version = tokens[tokens.Count - 1];
            head.Target = string.Join(" ", tokens.GetRange(1, tokens.Count - 2).ToArray());
            if (!head.Version.StartsWith("HTTP/", StringComparison.Ordinal))
                throw new HttpParseException("Malformed HTTP version in request line: " + Truncate(first, 100));
            ParseHeaderLines(lines, 1, head.Headers, head.Anomalies);
            return head;
        }

        public static HttpResponseHead ParseResponseHead(byte[] raw)
        {
            var head = new HttpResponseHead();
            head.Raw = raw;
            string text = Latin1.Enc.GetString(raw);
            var lines = SplitLines(text, head.Anomalies);
            if (lines.Count == 0) throw new HttpParseException("Empty response head");
            string first = lines[0];
            int sp1 = first.IndexOf(' ');
            if (sp1 <= 0 || !first.StartsWith("HTTP/", StringComparison.Ordinal))
                throw new HttpParseException("Malformed status line: " + Truncate(first, 100));
            head.Version = first.Substring(0, sp1);
            string rest = first.Substring(sp1 + 1);
            int sp2 = rest.IndexOf(' ');
            string code = sp2 < 0 ? rest : rest.Substring(0, sp2);
            head.Reason = sp2 < 0 ? null : rest.Substring(sp2 + 1);
            int status;
            if (code.Length != 3 || !int.TryParse(code, NumberStyles.None, CultureInfo.InvariantCulture, out status))
                throw new HttpParseException("Malformed status code: " + Truncate(first, 100));
            head.Status = status;
            ParseHeaderLines(lines, 1, head.Headers, head.Anomalies);
            return head;
        }

        /// <summary>True if the bytes look like the start of an HTTP request line ("TOKEN SP").</summary>
        public static bool LooksLikeRequestLine(byte[] buf, int offset, int count)
        {
            int i = 0;
            for (; i < count && i < 20; i++)
            {
                byte b = buf[offset + i];
                if (b == (byte)' ') return i > 0;
                if (!(b >= (byte)'A' && b <= (byte)'Z') && b != (byte)'-' && b != (byte)'_') return false;
            }
            return i == count && count > 0; // all token chars so far, undecided -> assume request
        }

        /// <summary>Splits an absolute-form request target (http://host:port/path) into its parts without normalising the path.</summary>
        public static bool TrySplitAbsoluteUrl(string url, out string scheme, out string host, out int port, out string pathAndQuery)
        {
            scheme = null; host = null; port = 0; pathAndQuery = null;
            int sep = url.IndexOf("://", StringComparison.Ordinal);
            if (sep <= 0) return false;
            scheme = url.Substring(0, sep).ToLowerInvariant();
            int authStart = sep + 3;
            int pathStart = url.IndexOfAny(new[] { '/', '?', '#' }, authStart);
            string authority = pathStart < 0 ? url.Substring(authStart) : url.Substring(authStart, pathStart - authStart);
            pathAndQuery = pathStart < 0 ? "/" : url.Substring(pathStart);
            if (pathAndQuery.StartsWith("?", StringComparison.Ordinal)) pathAndQuery = "/" + pathAndQuery;
            int hashIdx = pathAndQuery.IndexOf('#');
            if (hashIdx >= 0) pathAndQuery = pathAndQuery.Substring(0, hashIdx);
            int at = authority.LastIndexOf('@');
            if (at >= 0) authority = authority.Substring(at + 1);
            int defPort = scheme == "https" ? 443 : 80;
            return TrySplitHostPort(authority, defPort, out host, out port);
        }

        public static bool TrySplitHostPort(string authority, int defaultPort, out string host, out int port)
        {
            host = null; port = defaultPort;
            if (string.IsNullOrEmpty(authority)) return false;
            if (authority.StartsWith("[", StringComparison.Ordinal))
            {
                int close = authority.IndexOf(']');
                if (close < 0) return false;
                host = authority.Substring(1, close - 1);
                string rest = authority.Substring(close + 1);
                if (rest.StartsWith(":", StringComparison.Ordinal))
                    return int.TryParse(rest.Substring(1), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port > 0 && port < 65536;
                return rest.Length == 0;
            }
            int colon = authority.LastIndexOf(':');
            if (colon >= 0)
            {
                host = authority.Substring(0, colon);
                return int.TryParse(authority.Substring(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port) && port > 0 && port < 65536 && host.Length > 0;
            }
            host = authority;
            return true;
        }

        public static string HostPort(string scheme, string host, int port)
        {
            string h = host.IndexOf(':') >= 0 ? "[" + host + "]" : host;
            bool isDefault = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
            return isDefault ? h : h + ":" + port.ToString(CultureInfo.InvariantCulture);
        }
    }
}
