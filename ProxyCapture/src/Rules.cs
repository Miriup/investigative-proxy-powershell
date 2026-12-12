// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - AutoResponder-style rules. First match wins.
using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace ProxyCapture
{
    public enum RuleAction { Respond, Delay, Drop, ModifyHeader }
    public enum DropMode { Close, Reset }
    public enum HeaderTarget { Request, Response }

    public sealed class Rule
    {
        public string Name;
        public string Method = "*";
        public Regex UrlPattern;
        public RuleAction Action;
        // respond
        public int Status = 200;
        public string Reason;
        public List<HttpHeader> Headers = new List<HttpHeader>();
        public byte[] Body = new byte[0];
        // delay
        public int DelayMs;
        // drop
        public DropMode DropMode = DropMode.Close;
        // modifyHeader
        public HeaderTarget Target = HeaderTarget.Request;
        public string HeaderName;
        public string HeaderValue;   // null removes the header

        public Rule() { }

        public Rule(string name, string method, string urlPattern, RuleAction action)
        {
            Name = name;
            Method = string.IsNullOrEmpty(method) ? "*" : method;
            UrlPattern = new Regex(urlPattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Action = action;
        }

        public bool Matches(string method, string url)
        {
            if (Method != "*" && !string.Equals(Method, method, StringComparison.OrdinalIgnoreCase)) return false;
            return UrlPattern == null || UrlPattern.IsMatch(url ?? "");
        }

        public void ApplyHeader(List<HttpHeader> headers)
        {
            if (HeaderValue == null) ProxyCapture.Headers.Remove(headers, HeaderName);
            else ProxyCapture.Headers.Set(headers, HeaderName, HeaderValue);
        }

        /// <summary>Builds the synthetic response for a Respond rule (adds Content-Length unless the rule sets framing itself).</summary>
        public byte[] BuildResponse(string httpVersion)
        {
            var head = new HttpResponseHead();
            head.Version = string.IsNullOrEmpty(httpVersion) ? "HTTP/1.1" : httpVersion;
            head.Status = Status;
            head.Reason = Reason ?? ReasonPhrase(Status);
            head.Headers = ProxyCapture.Headers.CloneList(Headers);
            if (!ProxyCapture.Headers.Has(head.Headers, "Content-Length") && !ProxyCapture.Headers.Has(head.Headers, "Transfer-Encoding") && Status != 204 && Status != 304)
                head.Headers.Add(new HttpHeader("Content-Length", Body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            head.Modified = true;
            byte[] h = head.Serialize();
            var all = new byte[h.Length + Body.Length];
            Buffer.BlockCopy(h, 0, all, 0, h.Length);
            Buffer.BlockCopy(Body, 0, all, h.Length, Body.Length);
            return all;
        }

        public static string ReasonPhrase(int status)
        {
            switch (status)
            {
                case 200: return "OK";
                case 201: return "Created";
                case 204: return "No Content";
                case 301: return "Moved Permanently";
                case 302: return "Found";
                case 304: return "Not Modified";
                case 400: return "Bad Request";
                case 401: return "Unauthorized";
                case 403: return "Forbidden";
                case 404: return "Not Found";
                case 407: return "Proxy Authentication Required";
                case 500: return "Internal Server Error";
                case 502: return "Bad Gateway";
                case 503: return "Service Unavailable";
                case 504: return "Gateway Timeout";
                default: return "Status";
            }
        }

        public override string ToString() { return Name + " (" + Action + " " + Method + " " + (UrlPattern == null ? "*" : UrlPattern.ToString()) + ")"; }
    }

    public sealed class RuleSet
    {
        public readonly List<Rule> Rules = new List<Rule>();
        public void Add(Rule r) { Rules.Add(r); }
        public Rule Match(string method, string url)
        {
            foreach (var r in Rules) if (r.Matches(method, url)) return r;
            return null;
        }
    }
}
