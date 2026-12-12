// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - origin connections: direct, or (opt-in) through an upstream proxy with Basic/Negotiate/NTLM auth.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyCapture
{
    public sealed class UpstreamProxyConfig
    {
        /// <summary>"Fixed" or "System".</summary>
        public string Mode = "Fixed";
        public Uri FixedProxy;
        public WinInetProxySettings System;
        public List<Regex> Bypass = new List<Regex>();
        public AuthMode Auth = AuthMode.Auto;
        public NetworkCredential Credential;
        public int LocalPort;   // our own listener, to refuse chaining to ourselves

        public string Describe()
        {
            string auth = Auth.ToString() + (Credential != null && !string.IsNullOrEmpty(Credential.UserName) ? " as " + Credential.UserName : (Auth == AuthMode.None ? "" : " (current user)"));
            if (Mode == "Fixed") return "upstream proxy " + FixedProxy.Authority + ", auth " + auth;
            if (System == null) return "system proxy settings (none found: direct)";
            string what = System.UsesPac ? "PAC " + System.AutoConfigUrl : System.UsesAutoDetect ? "WPAD auto-detect" : System.UsesProxy ? System.ProxyServer : "direct";
            return "system proxy settings (" + what + "), auth " + auth;
        }

        static bool IsLocal(string host)
        {
            return host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
        }

        bool Bypassed(string host)
        {
            foreach (var r in Bypass) if (r.IsMatch(host)) return true;
            return false;
        }

        /// <summary>Returns the proxy endpoint ("host:port") to use for this origin, or null for a direct connection.</summary>
        public string ResolveFor(string scheme, string host, int port)
        {
            if (Bypassed(host)) return null;
            string proxy = null;
            if (Mode == "Fixed") proxy = FixedProxy.Host + ":" + FixedProxy.Port.ToString(CultureInfo.InvariantCulture);
            else if (System != null)
            {
                if (System.UsesPac || System.UsesAutoDetect)
                {
                    string url = scheme + "://" + HttpParser.HostPort(scheme, host, port) + "/";
                    string r = WinInet.ResolvePac(url, System.UsesPac ? System.AutoConfigUrl : null, System.UsesAutoDetect);
                    if (r != null) proxy = r.Split(';', ' ')[0];
                }
                if (proxy == null && System.UsesProxy && !SystemBypassed(host))
                    proxy = PickFromProxyServer(System.ProxyServer, scheme);
            }
            if (proxy == null) return null;
            string ph; int pp;
            if (HttpParser.TrySplitHostPort(proxy, 8080, out ph, out pp) && IsLocal(ph) && pp == LocalPort)
                throw new InvalidOperationException("Upstream proxy points to this capture proxy (" + proxy + "); refusing to loop");
            return proxy;
        }

        bool SystemBypassed(string host)
        {
            if (System == null || string.IsNullOrEmpty(System.ProxyBypass)) return false;
            foreach (string raw in System.ProxyBypass.Split(';', ' ', ','))
            {
                string b = raw.Trim();
                if (b.Length == 0) continue;
                if (b == "<local>") { if (host.IndexOf('.') < 0) return true; continue; }
                string pattern = "^" + Regex.Escape(b).Replace("\\*", ".*") + "$";
                if (Regex.IsMatch(host, pattern, RegexOptions.IgnoreCase)) return true;
            }
            return false;
        }

        static string PickFromProxyServer(string proxyServer, string scheme)
        {
            // "host:port" or "http=host:port;https=host:port"
            if (proxyServer.IndexOf('=') < 0) return proxyServer.Split(';')[0].Trim();
            string fallback = null;
            foreach (string part in proxyServer.Split(';'))
            {
                int eq = part.IndexOf('=');
                if (eq < 0) continue;
                string k = part.Substring(0, eq).Trim().ToLowerInvariant(), v = part.Substring(eq + 1).Trim();
                if (k == scheme) return v;
                if (k == "http" && fallback == null) fallback = v;
            }
            return fallback;
        }
    }

    public sealed class UpstreamConnection : IDisposable
    {
        public TcpClient Tcp;
        public Stream Stream;
        public BufferedReader Reader;
        public string Host;
        public int Port;
        public string ServerIp;
        public string ViaProxy;               // "host:port" when chained
        public bool AbsoluteForm;             // plain HTTP via upstream proxy
        public double Dns = -1, Connect = -1, Ssl = -1;
        public IAuthenticator ProxyAuth;      // established proxy authentication (plain HTTP via proxy)
        public string ProxyAuthHeader;        // value to repeat on each request (Basic)
        public List<string> Notes = new List<string>();

        public void Dispose()
        {
            try { if (Stream != null) Stream.Dispose(); } catch { }
            try { if (Tcp != null) Tcp.Close(); } catch { }
            if (ProxyAuth != null) { try { ProxyAuth.Dispose(); } catch { } }
        }

        public void Reset()
        {
            try { if (Tcp != null) { Tcp.Client.LingerState = new LingerOption(true, 0); } } catch { }
            Dispose();
        }
    }

    public class UpstreamException : Exception
    {
        public int Status;
        public UpstreamException(string message) : base(message) { }
        public UpstreamException(string message, int status) : base(message) { Status = status; }
    }

    public static class UpstreamConnector
    {
        static double Ms(long from, long to) { return (to - from) * 1000.0 / Stopwatch.Frequency; }

        static TcpClient ConnectTcp(string host, int port, int timeoutMs, out string ip, out double dnsMs, out double connectMs)
        {
            long t0 = Stopwatch.GetTimestamp();
            IPAddress[] addrs;
            IPAddress literal;
            if (IPAddress.TryParse(host.Trim('[', ']'), out literal)) { addrs = new[] { literal }; dnsMs = -1; }
            else
            {
                addrs = Dns.GetHostAddresses(host);
                dnsMs = Ms(t0, Stopwatch.GetTimestamp());
            }
            if (addrs.Length == 0) throw new UpstreamException("DNS lookup for " + host + " returned no addresses");
            Exception last = null;
            long t1 = Stopwatch.GetTimestamp();
            // Prefer IPv4 first (matches typical Windows behaviour for intranet hosts), then the rest.
            var ordered = new List<IPAddress>();
            foreach (var a in addrs) if (a.AddressFamily == AddressFamily.InterNetwork) ordered.Add(a);
            foreach (var a in addrs) if (a.AddressFamily != AddressFamily.InterNetwork) ordered.Add(a);
            foreach (var a in ordered)
            {
                var tcp = new TcpClient(a.AddressFamily);
                try
                {
                    var ar = tcp.BeginConnect(a, port, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) { tcp.Close(); last = new TimeoutException("TCP connect to " + a + ":" + port + " timed out"); continue; }
                    tcp.EndConnect(ar);
                    tcp.NoDelay = true;
                    ip = a.ToString();
                    connectMs = Ms(t1, Stopwatch.GetTimestamp());
                    return tcp;
                }
                catch (Exception ex) { try { tcp.Close(); } catch { } last = ex; }
            }
            throw new UpstreamException("Could not connect to " + host + ":" + port + ": " + (last == null ? "no address" : last.Message));
        }

        /// <summary>Opens a TCP connection to the origin (directly or via the upstream proxy). For tunnel=true the
        /// returned stream is a raw tunnel to host:port (CONNECT through the proxy, with authentication if required).</summary>
        public static UpstreamConnection Connect(string scheme, string host, int port, bool tunnel, UpstreamProxyConfig cfg, int timeoutMs)
        {
            var c = new UpstreamConnection { Host = host, Port = port };
            string proxy = cfg == null ? null : cfg.ResolveFor(scheme, host, port);
            if (proxy == null)
            {
                string ip; double dns, conn;
                c.Tcp = ConnectTcp(host, port, timeoutMs, out ip, out dns, out conn);
                c.ServerIp = ip; c.Dns = dns; c.Connect = conn;
                c.Stream = c.Tcp.GetStream();
                c.Reader = new BufferedReader(c.Stream);
                return c;
            }
            string ph; int pp;
            if (!HttpParser.TrySplitHostPort(proxy, 8080, out ph, out pp)) throw new UpstreamException("Invalid upstream proxy '" + proxy + "'");
            c.ViaProxy = proxy;
            OpenToProxy(c, ph, pp, timeoutMs);
            if (!tunnel) { c.AbsoluteForm = true; return c; }

            // CONNECT through the proxy, authenticating if challenged (on the same connection for NTLM/Negotiate)
            IAuthenticator auth = null;
            string authHeader = null;
            try
            {
                for (int attempt = 0; attempt < 5; attempt++)
                {
                    var sb = new StringBuilder();
                    string target = HttpParser.HostPort("https", host, port);
                    if (target.IndexOf(':') < 0 || target.EndsWith("]", StringComparison.Ordinal)) target += ":" + port.ToString(CultureInfo.InvariantCulture);
                    sb.Append("CONNECT ").Append(target).Append(" HTTP/1.1\r\nHost: ").Append(target).Append("\r\n");
                    if (authHeader != null) sb.Append("Proxy-Authorization: ").Append(authHeader).Append("\r\n");
                    sb.Append("Proxy-Connection: Keep-Alive\r\n\r\n");
                    byte[] req = Latin1.Enc.GetBytes(sb.ToString());
                    c.Stream.Write(req, 0, req.Length);
                    long hs;
                    bool skipped;
                    c.Reader.TimeoutMs = timeoutMs;
                    byte[] raw = c.Reader.ReadHead(65536, out hs, out skipped);
                    if (raw == null) throw new UpstreamException("Upstream proxy closed the connection during CONNECT");
                    var resp = HttpParser.ParseResponseHead(raw);
                    if (resp.Status >= 200 && resp.Status < 300)
                    {
                        c.Notes.Add("CONNECT via " + proxy + ": " + resp.Status + (auth != null ? " (authenticated: " + auth.Scheme + ")" : ""));
                        c.Reader.TimeoutMs = System.Threading.Timeout.Infinite;
                        return c;
                    }
                    var framing = Framing.ForResponse("CONNECT", resp, null);
                    bool mustClose = Headers.HasToken(resp.Headers, "Connection", "close") || Headers.HasToken(resp.Headers, "Proxy-Connection", "close") || resp.Version == "HTTP/1.0" || framing.Kind == BodyKind.UntilClose;
                    if (framing.Kind != BodyKind.UntilClose) BodyRelay.Relay(c.Reader, null, framing, null);
                    if (resp.Status != 407 || cfg.Auth == AuthMode.None)
                        throw new UpstreamException("Upstream proxy " + proxy + " refused CONNECT " + target + ": " + resp.Status + " " + resp.Reason, resp.Status);

                    var challenges = Headers.GetAll(resp.Headers, "Proxy-Authenticate");
                    if (auth == null)
                    {
                        string chosen, why;
                        auth = AuthSelector.Select(challenges, cfg.Auth, cfg.Credential, ph, out chosen, out why);
                        if (auth == null) throw new UpstreamException("Upstream proxy requires authentication: " + why, 407);
                        c.Notes.Add("Upstream proxy 407; authenticating with " + chosen);
                    }
                    else if (!auth.IsConnectionBound || mustClose)
                    {
                        if (!auth.IsConnectionBound) throw new UpstreamException("Upstream proxy rejected " + auth.Scheme + " credentials", 407);
                    }
                    if (mustClose)
                    {
                        if (auth.IsConnectionBound && authHeader != null) throw new UpstreamException("Upstream proxy closed the connection during a connection-bound handshake", 407);
                        c.Dispose();
                        OpenToProxy(c, ph, pp, timeoutMs);
                    }
                    string token = auth.IsConnectionBound ? SspiAuthenticator.ChallengeToken(challenges, auth.Scheme) : null;
                    authHeader = auth.NextHeaderValue(token);
                    if (authHeader == null) throw new UpstreamException("Upstream proxy authentication (" + auth.Scheme + ") did not complete", 407);
                }
                throw new UpstreamException("Upstream proxy authentication did not complete after several attempts", 407);
            }
            catch
            {
                c.Dispose();
                throw;
            }
            finally
            {
                if (auth != null) auth.Dispose();
            }
        }

        static void OpenToProxy(UpstreamConnection c, string ph, int pp, int timeoutMs)
        {
            string ip; double dns, conn;
            c.Tcp = ConnectTcp(ph, pp, timeoutMs, out ip, out dns, out conn);
            c.ServerIp = ip; c.Dns = dns; c.Connect = conn;
            c.Stream = c.Tcp.GetStream();
            c.Reader = new BufferedReader(c.Stream);
        }
    }
}
