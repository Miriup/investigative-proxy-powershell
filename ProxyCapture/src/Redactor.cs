// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - redaction of secrets and identifiers for shareable exports and console output.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyCapture
{
    public sealed class Redactor
    {
        public static readonly string[] DefaultSecretNames = { "token", "access_token", "refresh_token", "client_secret", "code", "password" };
        public static readonly string[] DefaultUserParamNames = { "username", "user" };
        public static readonly string[] DefaultMaskedHeaders = { "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "WWW-Authenticate", "Proxy-Authenticate" };
        public static readonly string[] DefaultReservedUserSegments = { "self", "search" };

        public readonly HashSet<string> SecretNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> UserParamNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> MaskedHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> ExtraValues = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> ReservedUserSegments = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public bool MaskUserPaths = true;
        public bool MaskHexIds = true;
        public bool MaskRefererUuids = true;
        public bool MaskBodies = true;

        readonly HashSet<string> _users = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> _map = new Dictionary<string, string>(StringComparer.Ordinal);
        readonly byte[] _salt;
        readonly object _lock = new object();

        static readonly Regex HexId = new Regex("(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])", RegexOptions.Compiled | RegexOptions.CultureInvariant);
        static readonly Regex Uuid = new Regex("\\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}?", RegexOptions.Compiled | RegexOptions.CultureInvariant);
        static readonly Regex JsonStringProp = new Regex("\"(?<k>[^\"\\\\]{1,64})\"(?<sep>\\s*:\\s*)\"(?<v>(?:[^\"\\\\]|\\\\.)*)\"", RegexOptions.Compiled | RegexOptions.CultureInvariant);
        static readonly Regex Token68 = new Regex("^(?<scheme>[A-Za-z][A-Za-z0-9_-]*)\\s+(?<tok>[A-Za-z0-9._~+/-]+=*)\\s*$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

        public Redactor() : this(true) { }

        public Redactor(bool defaults)
        {
            _salt = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(_salt);
            if (defaults)
            {
                foreach (var n in DefaultSecretNames) SecretNames.Add(n);
                foreach (var n in DefaultUserParamNames) UserParamNames.Add(n);
                foreach (var n in DefaultMaskedHeaders) MaskedHeaders.Add(n);
                foreach (var n in DefaultReservedUserSegments) ReservedUserSegments.Add(n);
            }
        }

        /// <summary>Redactor for console lines: secrets only (tokens, passwords, auth headers), identifiers kept readable.</summary>
        public static Redactor ForConsole()
        {
            var r = new Redactor(true);
            r.MaskUserPaths = false;
            r.MaskHexIds = false;
            r.MaskRefererUuids = false;
            r.UserParamNames.Clear();
            return r;
        }

        public IEnumerable<string> LearnedUserNames { get { return _users; } }

        public string Mask(string value)
        {
            if (string.IsNullOrEmpty(value)) return value;
            if (value.StartsWith("REDACTED(", StringComparison.Ordinal)) return value;
            lock (_lock)
            {
                string m;
                if (_map.TryGetValue(value, out m)) return m;
                byte[] input = Encoding.UTF8.GetBytes(value);
                byte[] all = new byte[_salt.Length + input.Length];
                Buffer.BlockCopy(_salt, 0, all, 0, _salt.Length);
                Buffer.BlockCopy(input, 0, all, _salt.Length, input.Length);
                byte[] hash;
                using (var sha = SHA256.Create()) hash = sha.ComputeHash(all);
                var sb = new StringBuilder("REDACTED(sha256:");
                for (int i = 0; i < 4; i++) sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
                sb.Append(')');
                m = sb.ToString();
                _map[value] = m;
                return m;
            }
        }

        bool IsKnownValue(string decoded)
        {
            if (string.IsNullOrEmpty(decoded)) return false;
            return _users.Contains(decoded) || ExtraValues.Contains(decoded);
        }

        // ---------------- learning ----------------

        public void Learn(IEnumerable<Session> sessions)
        {
            foreach (var s in sessions)
            {
                LearnFromUrl(s.Url);
                LearnFromUrl(Headers.Get(s.RequestHeaders, "Referer"));
                LearnFromUrl(Headers.Get(s.ResponseHeaders, "Location"));
                if (!MaskBodies) continue;
                string reqText = SafeText(s.RequestBody, s.RequestContentType);
                if (reqText != null)
                {
                    if (IsForm(s.RequestContentType)) LearnFromPairs(reqText);
                    else if (IsJson(s.RequestContentType, reqText)) LearnFromJson(reqText);
                }
                byte[] dec = s.GetDecodedResponseBody();
                string respText = SafeText(dec, s.ContentType);
                if (respText != null && IsJson(s.ContentType, respText)) LearnFromJson(respText);
            }
        }

        public void LearnUserName(string name) { if (!string.IsNullOrEmpty(name)) _users.Add(name); }

        void LearnFromUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return;
            string prefix, path, query, fragment;
            SplitUrl(url, out prefix, out path, out query, out fragment);
            if (MaskUserPaths && path != null)
            {
                string[] segs = path.Split('/');
                for (int i = 1; i < segs.Length; i++)
                {
                    if (string.Equals(segs[i - 1], "users", StringComparison.OrdinalIgnoreCase) && segs[i].Length > 0)
                    {
                        string dec = Har.UrlDecode(segs[i]);
                        if (!ReservedUserSegments.Contains(dec)) _users.Add(dec);
                    }
                }
            }
            if (query != null) LearnFromPairs(query);
            if (fragment != null && fragment.IndexOf('=') >= 0) LearnFromPairs(fragment);
        }

        void LearnFromPairs(string text)
        {
            foreach (var kv in Har.ParsePairs(text))
                if (UserParamNames.Contains(kv.Key) && kv.Value.Length > 0) _users.Add(kv.Value);
        }

        void LearnFromJson(string text)
        {
            foreach (Match m in JsonStringProp.Matches(text))
                if (UserParamNames.Contains(m.Groups["k"].Value) && m.Groups["v"].Value.Length > 0) _users.Add(m.Groups["v"].Value);
        }

        // ---------------- applying ----------------

        public void Apply(Session s)
        {
            s.Url = RedactUrl(s.Url);
            foreach (var h in s.RequestHeaders) h.Value = RedactHeader(h.Name, h.Value);
            foreach (var h in s.ResponseHeaders) h.Value = RedactHeader(h.Name, h.Value);
            if (s.RequestTrailers != null) foreach (var h in s.RequestTrailers) h.Value = RedactHeader(h.Name, h.Value);
            if (s.ResponseTrailers != null) foreach (var h in s.ResponseTrailers) h.Value = RedactHeader(h.Name, h.Value);
            if (!MaskBodies) return;

            string reqText = SafeText(s.RequestBody, s.RequestContentType);
            if (reqText != null)
            {
                string red = reqText;
                if (IsForm(s.RequestContentType)) red = RedactPairs(reqText);
                else if (IsJson(s.RequestContentType, reqText)) red = RedactJson(reqText);
                if (!ReferenceEquals(red, reqText) && red != reqText) s.RequestBody = BodyText.Encode(red, s.RequestContentType);
            }

            byte[] dec = s.GetDecodedResponseBody();
            string respText = SafeText(dec, s.ContentType);
            if (respText != null)
            {
                string red = respText;
                if (IsJson(s.ContentType, respText)) red = RedactJson(respText);
                else if (IsForm(s.ContentType)) red = RedactPairs(respText);
                if (red != respText)
                {
                    s.SetDecodedResponseBody(BodyText.Encode(red, s.ContentType));
                    s.ResponseBody = null; // never ship the unredacted encoded original
                }
            }
        }

        public ConnectionRecord Apply(ConnectionRecord c)
        {
            return c; // connection records hold host names, timings and TLS details only
        }

        static string SafeText(byte[] body, string contentType)
        {
            if (body == null || body.Length == 0) return null;
            return BodyText.TryGetLosslessText(body, contentType);
        }

        static bool IsForm(string contentType)
        {
            return BodyText.MimeType(contentType) == "application/x-www-form-urlencoded";
        }

        static bool IsJson(string contentType, string text)
        {
            string m = BodyText.MimeType(contentType);
            if (m.Contains("json")) return true;
            string t = text.TrimStart();
            return (m.Length == 0 || m.StartsWith("text/", StringComparison.Ordinal) || m.Contains("javascript")) && (t.StartsWith("{", StringComparison.Ordinal) || t.StartsWith("[", StringComparison.Ordinal));
        }

        public static void SplitUrl(string url, out string prefix, out string path, out string query, out string fragment)
        {
            prefix = ""; path = null; query = null; fragment = null;
            string rest = url;
            int hash = rest.IndexOf('#');
            if (hash >= 0) { fragment = rest.Substring(hash + 1); rest = rest.Substring(0, hash); }
            int q = rest.IndexOf('?');
            if (q >= 0) { query = rest.Substring(q + 1); rest = rest.Substring(0, q); }
            int sep = rest.IndexOf("://", StringComparison.Ordinal);
            if (sep >= 0)
            {
                int slash = rest.IndexOf('/', sep + 3);
                if (slash < 0) { prefix = rest; path = ""; }
                else { prefix = rest.Substring(0, slash); path = rest.Substring(slash); }
            }
            else path = rest;
        }

        public string RedactUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return url;
            string prefix, path, query, fragment;
            SplitUrl(url, out prefix, out path, out query, out fragment);
            var sb = new StringBuilder(prefix);
            sb.Append(RedactPath(path ?? ""));
            if (query != null) sb.Append('?').Append(RedactPairs(query));
            if (fragment != null)
                sb.Append('#').Append(fragment.IndexOf('=') >= 0 ? RedactPairs(fragment) : RedactPathSegmentValue(fragment));
            return sb.ToString();
        }

        string RedactPath(string path)
        {
            if (path.Length == 0) return path;
            string[] segs = path.Split('/');
            for (int i = 0; i < segs.Length; i++)
            {
                string seg = segs[i];
                if (seg.Length == 0) continue;
                string dec = Har.UrlDecode(seg);
                if (MaskUserPaths && i > 0 && string.Equals(segs[i - 1], "users", StringComparison.OrdinalIgnoreCase) && !ReservedUserSegments.Contains(dec))
                    segs[i] = Mask(dec);
                else if (IsKnownValue(dec))
                    segs[i] = Mask(dec);
                else
                    segs[i] = RedactPathSegmentValue(seg);
            }
            return string.Join("/", segs);
        }

        string RedactPathSegmentValue(string text)
        {
            if (!MaskHexIds || string.IsNullOrEmpty(text)) return text;
            return HexId.Replace(text, m => Mask(m.Value.ToLowerInvariant()));
        }

        public string RedactPairs(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            string[] pieces = text.Split('&');
            for (int i = 0; i < pieces.Length; i++)
            {
                string p = pieces[i];
                if (p.Length == 0) continue;
                int eq = p.IndexOf('=');
                if (eq < 0)
                {
                    pieces[i] = IsKnownValue(Har.UrlDecode(p)) ? Mask(Har.UrlDecode(p)) : RedactPathSegmentValue(p);
                    continue;
                }
                string key = p.Substring(0, eq);
                string val = p.Substring(eq + 1);
                string keyDec = Har.UrlDecode(key);
                string valDec = Har.UrlDecode(val);
                if (val.Length == 0) continue;
                if (SecretNames.Contains(keyDec) || UserParamNames.Contains(keyDec) || IsKnownValue(valDec))
                    val = Mask(valDec);
                else
                    val = RedactPathSegmentValue(val);
                pieces[i] = key + "=" + val;
            }
            return string.Join("&", pieces);
        }

        public string RedactJson(string text)
        {
            return JsonStringProp.Replace(text, m =>
            {
                string k = m.Groups["k"].Value, v = m.Groups["v"].Value;
                if (v.Length == 0) return m.Value;
                if (SecretNames.Contains(k) || UserParamNames.Contains(k) || IsKnownValue(v))
                    return "\"" + k + "\"" + m.Groups["sep"].Value + "\"" + Mask(v) + "\"";
                return m.Value;
            });
        }

        public string RedactHeader(string name, string value)
        {
            if (value == null) return null;
            string n = name.ToLowerInvariant();
            if (n == "referer")
            {
                string v = RedactUrl(value);
                if (MaskRefererUuids) v = Uuid.Replace(v, m => Mask(m.Value.Trim('{', '}').ToLowerInvariant()));
                return v;
            }
            if (n == "location" || n == "content-location") return RedactUrl(value);
            // vendor-specific "X-...-Authorization" headers are treated like Authorization
            bool vendorAuth = n.EndsWith("-authorization", StringComparison.Ordinal) && n != "proxy-authorization";
            if (!MaskedHeaders.Contains(name) && !vendorAuth) return value;
            if (vendorAuth) n = "authorization";
            switch (n)
            {
                case "cookie":
                    {
                        string[] parts = value.Split(';');
                        for (int i = 0; i < parts.Length; i++)
                        {
                            int eq = parts[i].IndexOf('=');
                            if (eq >= 0) parts[i] = parts[i].Substring(0, eq + 1) + Mask(parts[i].Substring(eq + 1).Trim());
                            else if (parts[i].Trim().Length > 0) parts[i] = " " + Mask(parts[i].Trim());
                        }
                        return string.Join(";", parts);
                    }
                case "set-cookie":
                    {
                        int semi = value.IndexOf(';');
                        string first = semi < 0 ? value : value.Substring(0, semi);
                        string rest = semi < 0 ? "" : value.Substring(semi);
                        int eq = first.IndexOf('=');
                        if (eq < 0) return Mask(first.Trim()) + rest;
                        return first.Substring(0, eq + 1) + Mask(first.Substring(eq + 1).Trim()) + rest;
                    }
                case "www-authenticate":
                case "proxy-authenticate":
                    {
                        // keep schemes and parameters (realm=...), mask opaque challenge tokens
                        var m = Token68.Match(value);
                        if (m.Success) return m.Groups["scheme"].Value + " " + Mask(m.Groups["tok"].Value);
                        return value;
                    }
                case "authorization":
                case "proxy-authorization":
                    {
                        string v = value.Trim();
                        int sp = v.IndexOf(' ');
                        if (sp > 0) return v.Substring(0, sp) + " " + Mask(v.Substring(sp + 1).Trim());
                        return Mask(v);
                    }
                default:
                    return Mask(value);
            }
        }
    }
}
