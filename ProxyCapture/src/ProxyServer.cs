// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - the proxy engine: loopback listener, one dedicated thread per client connection,
// each client connection paired 1:1 with its own upstream connection for its whole lifetime.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyCapture
{
    public sealed class ProxyOptions
    {
        public int Port = 8888;
        public Regex HostFilter;                  // null = all hosts
        public bool Decrypt;
        public CertificateAuthority Ca;
        public long MaxBodyBytes = 50L * 1024 * 1024;
        public bool SkipOriginCertValidation;
        public UpstreamProxyConfig Upstream;      // null = direct (default)
        public RuleSet Rules;
        public Regex Breakpoint;
        public string JournalPath;
        public int ConnectTimeoutMs = 20000;
        public int ResponseTimeoutMs = 300000;
        public int IdleTimeoutMs = 900000;
        public int HeadTimeoutMs = 60000;
        public int BreakpointTimeoutMs = 3600000;
    }

    public sealed class ProxyServer : IDisposable
    {
        public readonly ProxyOptions Options;
        public readonly ConcurrentDictionary<long, Session> Sessions = new ConcurrentDictionary<long, Session>();
        public readonly ConcurrentDictionary<string, ConnectionRecord> Connections = new ConcurrentDictionary<string, ConnectionRecord>();
        public readonly ConcurrentQueue<EngineEvent> Events = new ConcurrentQueue<EngineEvent>();
        public readonly ConcurrentQueue<BreakpointRequest> Breakpoints = new ConcurrentQueue<BreakpointRequest>();
        public readonly Redactor ConsoleRedactor = Redactor.ForConsole();
        public bool QueueEvents = true;

        readonly ConcurrentDictionary<string, ClientConnection> _active = new ConcurrentDictionary<string, ClientConnection>();
        TcpListener _listener;
        Thread _acceptThread;
        volatile bool _stopping;
        long _sessionCounter;
        long _connCounter;
        StreamWriter _journal;
        readonly object _journalLock = new object();
        DateTime _baseUtc;
        long _baseTs;

        public int Port { get; private set; }
        public bool IsRunning { get; private set; }
        public DateTime StartedUtc { get { return _baseUtc; } }
        public bool Stopping { get { return _stopping; } }
        public int ActiveConnectionCount { get { return _active.Count; } }

        public ProxyServer(ProxyOptions options)
        {
            Options = options;
            _baseUtc = DateTime.UtcNow;
            _baseTs = Stopwatch.GetTimestamp();
        }

        public DateTime Now() { return ToUtc(Stopwatch.GetTimestamp()); }
        public DateTime ToUtc(long ts) { return _baseUtc.AddTicks((long)((ts - _baseTs) * (10000000.0 / Stopwatch.Frequency))); }
        public static double Ms(long from, long to) { return from == 0 || to == 0 ? -1 : (to - from) * 1000.0 / Stopwatch.Frequency; }

        public void Start()
        {
            if (Options.Decrypt && Options.Ca == null) throw new InvalidOperationException("Decryption requires a root CA");
            if (Options.Upstream != null) Options.Upstream.LocalPort = Options.Port;
            // Loopback only, by design: never IPAddress.Any.
            _listener = new TcpListener(IPAddress.Loopback, Options.Port);
            _listener.Server.ExclusiveAddressUse = true;
            _listener.Start(128);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            if (Options.Upstream != null) Options.Upstream.LocalPort = Port;
            if (!string.IsNullOrEmpty(Options.JournalPath))
            {
                var fs = new FileStream(Options.JournalPath, FileMode.Append, FileAccess.Write, FileShare.Read);
                _journal = new StreamWriter(fs, new UTF8Encoding(false));
            }
            IsRunning = true;
            _acceptThread = new Thread(AcceptLoop);
            _acceptThread.IsBackground = true;
            _acceptThread.Name = "ProxyCapture accept";
            _acceptThread.Start();
            Log("Info", "Listening on 127.0.0.1:" + Port);
        }

        void AcceptLoop()
        {
            while (!_stopping)
            {
                TcpClient client;
                try { client = _listener.AcceptTcpClient(); }
                catch (Exception)
                {
                    if (_stopping) break;
                    Thread.Sleep(5);
                    continue;
                }
                try
                {
                    client.NoDelay = true;
                    string id = "C" + Interlocked.Increment(ref _connCounter).ToString(CultureInfo.InvariantCulture);
                    var cc = new ClientConnection(this, client, id);
                    _active[id] = cc;
                    var t = new Thread(cc.Run);
                    t.IsBackground = true;
                    t.Name = "ProxyCapture " + id;
                    t.Start();
                }
                catch (Exception ex)
                {
                    Log("Error", "Failed to start connection handler: " + ex.Message);
                    try { client.Close(); } catch { }
                }
            }
        }

        /// <summary>Stops accepting, lets in-flight requests finish for up to graceMs, then closes everything.</summary>
        public void Stop(int graceMs)
        {
            if (_stopping) return;
            _stopping = true;
            try { if (_listener != null) _listener.Stop(); } catch { }
            if (_acceptThread != null) _acceptThread.Join(2000);
            BreakpointRequest bp;
            while (Breakpoints.TryDequeue(out bp)) bp.Resolve(BreakpointDecision.Abort, null);
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < graceMs && _active.Values.Any(c => c.Busy)) Thread.Sleep(25);
            foreach (var c in _active.Values) c.Abort();
            sw.Restart();
            while (sw.ElapsedMilliseconds < 3000 && _active.Count > 0) Thread.Sleep(25);
            lock (_journalLock)
            {
                if (_journal != null) { try { _journal.Dispose(); } catch { } _journal = null; }
            }
            IsRunning = false;
            Log("Info", "Stopped");
        }

        public void Dispose() { Stop(0); }

        internal long NextSessionId() { return Interlocked.Increment(ref _sessionCounter); }

        internal void Enqueue(EngineEvent e)
        {
            if (!QueueEvents) return;
            if (Events.Count > 100000) return; // nobody is draining; avoid unbounded growth
            Events.Enqueue(e);
        }

        public void Log(string level, string message)
        {
            Enqueue(new EngineEvent { Kind = EngineEventKind.Log, TimeUtc = DateTime.UtcNow, Level = level, Message = message });
        }

        internal void Complete(Session s)
        {
            s.Completed = true;
            Sessions[s.Id] = s;
            Enqueue(new EngineEvent { Kind = EngineEventKind.SessionCompleted, TimeUtc = DateTime.UtcNow, Session = s });
            JournalWrite(Har.JournalLine(s));
        }

        internal void RegisterConnection(ConnectionRecord r) { Connections[r.Id] = r; }

        internal void ConnectionClosed(ClientConnection c, ConnectionRecord r)
        {
            ClientConnection removed;
            _active.TryRemove(r.Id, out removed);
            Enqueue(new EngineEvent { Kind = EngineEventKind.ConnectionClosed, TimeUtc = DateTime.UtcNow, Connection = r });
            JournalWrite(Har.JournalLine(r));
        }

        void JournalWrite(string line)
        {
            lock (_journalLock)
            {
                if (_journal == null) return;
                try { _journal.WriteLine(line); _journal.Flush(); }
                catch (Exception ex) { _journal = null; Log("Error", "Journal write failed, journal disabled: " + ex.Message); }
            }
        }

        public List<Session> GetSessions()
        {
            return Sessions.Values.OrderBy(s => s.StartedUtc).ThenBy(s => s.Id).ToList();
        }

        public List<ConnectionRecord> GetConnections()
        {
            return Connections.Values.OrderBy(c => c.StartedUtc).ToList();
        }
    }

    /// <summary>Counts bytes at the TCP level (below TLS).</summary>
    public sealed class CountingStream : Stream
    {
        readonly Stream _inner;
        public long BytesRead, BytesWritten;
        public CountingStream(Stream inner) { _inner = inner; }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { _inner.Flush(); }
        public override int Read(byte[] b, int o, int c) { int n = _inner.Read(b, o, c); Interlocked.Add(ref BytesRead, n); return n; }
        public override Task<int> ReadAsync(byte[] b, int o, int c, CancellationToken ct)
        {
            return _inner.ReadAsync(b, o, c, ct).ContinueWith(t => { Interlocked.Add(ref BytesRead, t.Result); return t.Result; }, TaskContinuationOptions.ExecuteSynchronously);
        }
        public override IAsyncResult BeginRead(byte[] b, int o, int c, AsyncCallback cb, object state) { return Apm.Begin(ReadAsync(b, o, c, CancellationToken.None), cb, state); }
        public override int EndRead(IAsyncResult ar) { return Apm.End(ar); }
        public override void Write(byte[] b, int o, int c) { _inner.Write(b, o, c); Interlocked.Add(ref BytesWritten, c); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    }

    /// <summary>Exposes a BufferedReader as a Stream so bytes already buffered are not lost when SslStream is layered on top.
    /// Async reads bypass the reader once its buffer is empty, so no thread is blocked while a connection is idle.</summary>
    public sealed class ReaderStream : Stream
    {
        readonly BufferedReader _reader;
        readonly Stream _inner;
        public ReaderStream(BufferedReader reader) { _reader = reader; _inner = reader.BaseStream; }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override bool CanWrite { get { return true; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override void Flush() { _inner.Flush(); }
        public override int Read(byte[] buffer, int offset, int count) { return _reader.Read(buffer, offset, count); }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        {
            if (_reader.Available > 0 || _reader.HasPendingRead || _reader.IsEof) return Task.FromResult(_reader.Read(buffer, offset, count));
            return _inner.ReadAsync(buffer, offset, count, ct);
        }
        public override IAsyncResult BeginRead(byte[] b, int o, int c, AsyncCallback cb, object state) { return Apm.Begin(ReadAsync(b, o, c, CancellationToken.None), cb, state); }
        public override int EndRead(IAsyncResult ar) { return Apm.End(ar); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); }
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); base.Dispose(disposing); }
    }

    static class Apm
    {
        public static IAsyncResult Begin(Task<int> task, AsyncCallback cb, object state)
        {
            var tcs = new TaskCompletionSource<int>(state);
            task.ContinueWith(t =>
            {
                if (t.IsFaulted) tcs.TrySetException(t.Exception.InnerExceptions);
                else if (t.IsCanceled) tcs.TrySetCanceled();
                else tcs.TrySetResult(t.Result);
                if (cb != null) cb(tcs.Task);
            }, TaskScheduler.Default);
            return tcs.Task;
        }

        public static int End(IAsyncResult ar)
        {
            try { return ((Task<int>)ar).Result; }
            catch (AggregateException ae) { System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ae.InnerException).Throw(); return 0; }
        }
    }

    public static class RequestEditing
    {
        /// <summary>Parses an edited request (head + decoded body). Line endings in the head are normalised to CRLF; a
        /// trailing newline added by an editor is dropped when the original body did not end with one.</summary>
        public static HttpRequestHead Parse(byte[] edited, byte[] originalBody, out byte[] body)
        {
            int headEnd = -1, bodyStart = -1;
            for (int i = 0; i < edited.Length; i++)
            {
                if (edited[i] != 10) continue;
                if (i + 1 < edited.Length && edited[i + 1] == 10) { headEnd = i + 1; bodyStart = i + 2; break; }
                if (i + 2 < edited.Length && edited[i + 1] == 13 && edited[i + 2] == 10) { headEnd = i + 1; bodyStart = i + 3; break; }
            }
            if (headEnd < 0) { headEnd = edited.Length; bodyStart = edited.Length; }
            string headText = Latin1.Enc.GetString(edited, 0, headEnd).Replace("\r\n", "\n").Replace("\n", "\r\n");
            if (!headText.EndsWith("\r\n", StringComparison.Ordinal)) headText += "\r\n";
            headText += "\r\n";
            var head = HttpParser.ParseRequestHead(Latin1.Enc.GetBytes(headText));
            body = new byte[edited.Length - bodyStart];
            Buffer.BlockCopy(edited, bodyStart, body, 0, body.Length);
            bool origEndsNl = originalBody != null && originalBody.Length > 0 && originalBody[originalBody.Length - 1] == 10;
            if (!origEndsNl && body.Length > 0 && body[body.Length - 1] == 10)
            {
                int cut = body.Length >= 2 && body[body.Length - 2] == 13 ? 2 : 1;
                Array.Resize(ref body, body.Length - cut);
            }
            return head;
        }

    }

    internal sealed class ClientConnection
    {
        readonly ProxyServer _srv;
        readonly ProxyOptions _o;
        readonly TcpClient _tcp;
        readonly ConnectionRecord _rec;
        CountingStream _raw;
        Stream _cs;
        BufferedReader _cr;
        UpstreamConnection _up;
        string _tlsHost;
        int _tlsPort;
        bool _upstreamFresh;          // the next session gets this upstream's dns/connect/ssl timings
        BodyFraming _lateBody;        // Expect: 100-continue body that may still arrive after a final response
        volatile bool _busy;
        volatile bool _aborted;

        public bool Busy { get { return _busy; } }

        public ClientConnection(ProxyServer srv, TcpClient tcp, string id)
        {
            _srv = srv;
            _o = srv.Options;
            _tcp = tcp;
            _rec = new ConnectionRecord { Id = id, StartedUtc = srv.Now() };
            try { _rec.ClientEndPoint = tcp.Client.RemoteEndPoint.ToString(); } catch { }
        }

        public void Abort()
        {
            _aborted = true;
            try { _tcp.Close(); } catch { }
            var up = _up;
            if (up != null) up.Dispose();
        }

        bool HostRecorded(string host) { return _o.HostFilter == null || _o.HostFilter.IsMatch(host); }

        public void Run()
        {
            _srv.RegisterConnection(_rec);
            try
            {
                _raw = new CountingStream(_tcp.GetStream());
                _cs = _raw;
                _cr = new BufferedReader(_cs);
                while (!_srv.Stopping && !_aborted)
                {
                    if (!WaitForClient()) break;
                    if (_lateBody != null) { HandleLateBody(); continue; }
                    _cr.TimeoutMs = _o.HeadTimeoutMs;
                    long headTs; bool skipped;
                    byte[] raw = _cr.ReadHead(65536, out headTs, out skipped);
                    if (raw == null) { if (_rec.ClosedBy == null) _rec.ClosedBy = "client"; break; }
                    _busy = true;
                    HttpRequestHead req;
                    try { req = HttpParser.ParseRequestHead(raw); }
                    catch (HttpParseException ex)
                    {
                        _rec.Error = "Unparseable request: " + ex.Message;
                        _srv.Log("Warning", _rec.Id + ": " + _rec.Error);
                        WriteSimpleResponse(400, "ProxyCapture: " + ex.Message);
                        break;
                    }
                    if (skipped) req.Anomalies.Add("Empty line(s) before request line");
                    _rec.RequestCount++;
                    bool keep;
                    if (string.Equals(req.Method, "CONNECT", StringComparison.OrdinalIgnoreCase))
                    {
                        if (_tlsHost != null || _up != null) { WriteSimpleResponse(400, "ProxyCapture: unexpected CONNECT on this connection"); break; }
                        keep = HandleConnect(req);
                    }
                    else keep = HandleRequest(req, headTs);
                    _busy = false;
                    if (!keep) break;
                }
            }
            catch (Exception ex)
            {
                if (!_srv.Stopping && !_aborted && _rec.Error == null) _rec.Error = Describe(ex);
            }
            finally
            {
                _busy = false;
                try { if (_cs != null) _cs.Dispose(); } catch { }
                try { _tcp.Close(); } catch { }
                if (_up != null) _up.Dispose();
                _rec.EndUtc = _srv.Now();
                if (_raw != null) { _rec.BytesFromClient = _raw.BytesRead; _rec.BytesToClient = _raw.BytesWritten; }
                if (_srv.Stopping && _rec.ClosedBy == null) _rec.ClosedBy = "proxy stopped";
                _srv.ConnectionClosed(this, _rec);
            }
        }

        static string Describe(Exception ex)
        {
            var inner = ex;
            while (inner.InnerException != null && (inner is IOException || inner is AggregateException)) inner = inner.InnerException;
            var se = inner as SocketException;
            if (se != null)
            {
                if (se.SocketErrorCode == SocketError.ConnectionReset) return "connection reset (RST)";
                if (se.SocketErrorCode == SocketError.ConnectionAborted) return "connection aborted";
                if (se.SocketErrorCode == SocketError.TimedOut) return "timeout";
                return "socket error " + se.SocketErrorCode;
            }
            if (inner is TimeoutException) return "timeout: " + inner.Message;
            if (inner is EndOfStreamException) return "connection closed: " + inner.Message;
            if (inner is ObjectDisposedException) return "connection closed";
            return inner.GetType().Name + ": " + inner.Message;
        }

        static bool IsReset(Exception ex)
        {
            for (var e = ex; e != null; e = e.InnerException)
            {
                var se = e as SocketException;
                if (se != null && (se.SocketErrorCode == SocketError.ConnectionReset || se.SocketErrorCode == SocketError.ConnectionAborted)) return true;
            }
            return false;
        }

        // ---------------- idle handling ----------------

        bool WaitForClient()
        {
            _cr.TimeoutMs = Timeout.Infinite;
            Task ct = _cr.WhenDataAvailable();
            if (_up == null || _up.Reader == null)
            {
                if (!ct.Wait(_o.IdleTimeoutMs) && !ct.IsCompleted) { _rec.ClosedBy = "proxy (client idle timeout)"; return false; }
                return true;
            }
            Task ut = _up.Reader.WhenDataAvailable();
            int idx;
            try { idx = Task.WaitAny(new[] { ct, ut }, _o.IdleTimeoutMs); }
            catch (Exception) { idx = 0; }
            if (idx < 0) { _rec.ClosedBy = "proxy (idle timeout)"; return false; }
            if (ct.IsCompleted) return true;
            HandleUpstreamWhileIdle();
            return false;
        }

        void HandleUpstreamWhileIdle()
        {
            bool hasData;
            try { hasData = _up.Reader.Fill(); }
            catch (Exception ex)
            {
                _rec.ClosedBy = "origin (" + Describe(ex) + " while idle)";
                _rec.Notes.Add("Origin connection failed while idle: " + Describe(ex) + "; closing client connection to mirror it");
                if (IsReset(ex)) ResetClient();
                return;
            }
            if (!hasData)
            {
                _rec.ClosedBy = "origin (closed idle connection)";
                _rec.Notes.Add("Origin closed the idle keep-alive connection; client connection closed to mirror it");
                return;
            }
            // Bytes from the origin with no request outstanding (e.g. a 408 before closing): record and forward them.
            string host = _tlsHost ?? (_up.Host);
            bool record = HostRecorded(host);
            var s = NewSession(record);
            s.Method = "(none)";
            s.Scheme = _tlsHost != null ? "https" : "http";
            s.Host = host;
            s.Port = _tlsHost != null ? _tlsPort : _up.Port;
            s.Url = s.Scheme + "://" + HttpParser.HostPort(s.Scheme, s.Host, s.Port) + "/";
            s.HttpVersion = "";
            s.Anomalies.Add("Unsolicited response from origin while the connection was idle (no request outstanding)");
            s.Error = "unsolicited response";
            s.ServerIp = _up.ServerIp;
            try
            {
                _up.Reader.TimeoutMs = 10000;
                long ts; bool skipped;
                byte[] raw = _up.Reader.ReadHead(65536, out ts, out skipped);
                if (raw != null)
                {
                    var resp = HttpParser.ParseResponseHead(raw);
                    FillResponse(s, resp);
                    _cs.Write(raw, 0, raw.Length);
                    var cap = new CaptureBuffer(_o.MaxBodyBytes);
                    var f = Framing.ForResponse("GET", resp, s.Anomalies);
                    var rr = BodyRelay.Relay(_up.Reader, _cs, f, cap);
                    FillResponseBody(s, cap, rr, f);
                }
            }
            catch (Exception ex) { s.Error = "unsolicited response; then " + Describe(ex); }
            s.EndUtc = _srv.Now();
            if (record) _srv.Complete(s);
            _rec.ClosedBy = "origin (unsolicited response)";
        }

        void HandleLateBody()
        {
            // After a final response to an "Expect: 100-continue" request, the client either sends the deferred body
            // or the next request. Anything that does not look like a request line is the body: forward it.
            var f = _lateBody;
            _lateBody = null;
            if (_cr.PeekLooksLikeRequestLine()) return;
            _rec.Notes.Add("Client sent the deferred request body after the final response (Expect: 100-continue); forwarded to origin");
            _srv.Log("Warning", _rec.Id + ": client sent a deferred 100-continue body after the final response");
            BodyRelay.Relay(_cr, _up == null ? null : _up.Stream, f, null);
        }

        // ---------------- CONNECT ----------------

        bool HandleConnect(HttpRequestHead req)
        {
            string host; int port;
            if (!HttpParser.TrySplitHostPort(req.Target, 443, out host, out port))
            {
                WriteSimpleResponse(400, "ProxyCapture: bad CONNECT target");
                return false;
            }
            _rec.Host = host;
            _rec.Port = port;
            _rec.ConnectUserAgent = Headers.Get(req.Headers, "User-Agent");
            bool record = HostRecorded(host);
            _rec.Recorded = record;
            bool decrypt = record && _o.Decrypt && _o.Ca != null;
            _rec.Mode = decrypt ? "decrypt" : "tunnel";

            try
            {
                _up = UpstreamConnector.Connect("https", host, port, true, _o.Upstream, _o.ConnectTimeoutMs);
                _rec.UpstreamConnects++;
                _rec.ServerIp = _up.ServerIp; _rec.Dns = _up.Dns; _rec.Connect = _up.Connect;
                _rec.UpstreamProxy = _up.ViaProxy;
                _rec.Notes.AddRange(_up.Notes);
            }
            catch (Exception ex)
            {
                _rec.Error = "Upstream connect failed: " + ex.Message;
                _srv.Log("Error", _rec.Id + " CONNECT " + host + ":" + port + " failed: " + ex.Message);
                var ue = ex as UpstreamException;
                WriteSimpleResponse(ue != null && ue.Status == 407 ? 502 : 502, "ProxyCapture: could not connect to " + host + ":" + port + ": " + ex.Message);
                return false;
            }

            if (!decrypt)
            {
                WriteRaw("HTTP/1.1 200 Connection Established\r\n\r\n");
                Tunnel();
                return false;
            }

            string validationError = null;
            RemoteCertificateValidationCallback cb = (sender, cert, chain, errors) =>
            {
                try { _rec.ServerCertificate = CertificateAuthority.Describe(cert); } catch { }
                validationError = TlsHelper.DescribePolicyErrors(errors, chain);
                return validationError == null || _o.SkipOriginCertValidation;
            };
            long t0 = Stopwatch.GetTimestamp();
            try
            {
                var ssl = TlsHelper.AuthenticateAsClient(_up.Stream, host, cb);
                _up.Stream = ssl;
                _up.Reader = new BufferedReader(ssl);
                _up.Ssl = ProxyServer.Ms(t0, Stopwatch.GetTimestamp());
                _rec.Ssl = _up.Ssl;
                _rec.ServerTls = TlsHelper.Describe(ssl);
            }
            catch (Exception ex)
            {
                _rec.TlsError = validationError ?? Describe(ex);
                _rec.Error = "Origin TLS handshake failed";
                _srv.Log("Error", "TLS handshake with " + host + ":" + port + " failed: " + _rec.TlsError +
                    (validationError != null ? " (certificate validation failed; use -SkipOriginCertValidation for a self-signed origin certificate)" : ""));
                WriteSimpleResponse(502, "ProxyCapture: TLS handshake with " + host + " failed: " + _rec.TlsError);
                return false;
            }
            if (validationError != null)
            {
                _rec.TlsError = validationError;
                _srv.Log("Warning", "Origin certificate for " + host + " failed validation (continuing because -SkipOriginCertValidation is set): " + validationError);
            }

            X509Certificate2 leaf;
            try { leaf = _o.Ca.GetLeaf(host); }
            catch (Exception ex)
            {
                _rec.Error = "Could not create leaf certificate: " + ex.Message;
                _srv.Log("Error", _rec.Error);
                WriteSimpleResponse(502, "ProxyCapture: " + _rec.Error);
                return false;
            }
            WriteRaw("HTTP/1.1 200 Connection Established\r\n\r\n");
            try
            {
                var cssl = TlsHelper.AuthenticateAsServer(new ReaderStream(_cr), leaf);
                _cs = cssl;
                _cr = new BufferedReader(cssl);
                _rec.ClientTls = TlsHelper.Describe(cssl);
            }
            catch (Exception ex)
            {
                _rec.Error = "Client TLS handshake failed: " + Describe(ex);
                _srv.Log("Warning", _rec.Id + " client TLS handshake for " + host + " failed (" + Describe(ex) + "). Is the ProxyCapture root CA trusted by the client?");
                return false;
            }
            _tlsHost = host;
            _tlsPort = port;
            _upstreamFresh = true;
            return true;
        }

        void Tunnel()
        {
            var clientSock = _tcp.Client;
            var upSock = _up.Tcp.Client;
            byte[] fromClient = _cr.TakeBuffered();
            byte[] fromUp = _up.Reader.TakeBuffered();
            if (fromClient.Length > 0) _up.Stream.Write(fromClient, 0, fromClient.Length);
            if (fromUp.Length > 0) _cs.Write(fromUp, 0, fromUp.Length);
            Exception downErr = null;
            var down = new Thread(() =>
            {
                try { Pump(_up.Stream, _cs, clientSock); } catch (Exception ex) { downErr = ex; try { clientSock.Close(); } catch { } }
            });
            down.IsBackground = true;
            down.Name = "ProxyCapture " + _rec.Id + " tunnel";
            down.Start();
            try { Pump(_cs, _up.Stream, upSock); }
            catch (Exception ex) { if (!_aborted) _rec.Error = "Tunnel: " + Describe(ex); try { upSock.Close(); } catch { } }
            down.Join();
            if (downErr != null && _rec.Error == null && !_aborted) _rec.Error = "Tunnel: " + Describe(downErr);
            _rec.ClosedBy = _rec.ClosedBy ?? "tunnel end";
        }

        static void Pump(Stream src, Stream dst, Socket dstSock)
        {
            var buf = new byte[65536];
            while (true)
            {
                int n = src.Read(buf, 0, buf.Length);
                if (n <= 0) break;
                dst.Write(buf, 0, n);
            }
            try { dstSock.Shutdown(SocketShutdown.Send); } catch { }
        }

        // ---------------- requests ----------------

        Session NewSession(bool record)
        {
            var s = new Session();
            s.Id = record ? _srv.NextSessionId() : 0;
            s.ConnectionId = _rec.Id;
            return s;
        }

        void FillResponse(Session s, HttpResponseHead resp)
        {
            s.Status = resp.Status;
            s.StatusText = resp.Reason ?? "";
            s.ResponseHttpVersion = resp.Version;
            s.ResponseHeaders = Headers.CloneList(resp.Headers);
            s.ResponseHeadersSize = resp.Raw.Length;
            foreach (var a in resp.Anomalies) s.Anomalies.Add("response: " + a);
        }

        static void FillResponseBody(Session s, CaptureBuffer cap, RelayResult rr, BodyFraming f)
        {
            s.ResponseBody = cap.ToArray();
            s.ResponseBodySize = cap.Total;
            s.ResponseTruncated = cap.Truncated;
            s.ResponseWireSize = rr.WireBytes;
            s.ResponseTrailers = rr.Trailers;
            s.ResponseFraming = f.ToString() + (rr.ChunkCount > 0 ? " (" + rr.ChunkCount + " chunks)" : "");
            if (rr.ChunkExtensions != null) s.Anomalies.Add("response: chunk extensions present");
        }

        bool HandleRequest(HttpRequestHead req, long headTs)
        {
            string scheme, host, target;
            int port;
            bool plain = _tlsHost == null;
            if (!plain)
            {
                scheme = "https"; host = _tlsHost; port = _tlsPort; target = req.Target;
                if (!target.StartsWith("/", StringComparison.Ordinal) && target != "*")
                {
                    string sc, h, pq; int p;
                    if (HttpParser.TrySplitAbsoluteUrl(target, out sc, out h, out p, out pq)) { target = pq; req.Anomalies.Add("Absolute-form request target inside TLS tunnel"); }
                }
            }
            else
            {
                if (!HttpParser.TrySplitAbsoluteUrl(req.Target, out scheme, out host, out port, out target) || scheme != "http")
                {
                    if (req.Target.StartsWith("/", StringComparison.Ordinal))
                        WriteSimpleResponse(400, "ProxyCapture is a proxy: configure 127.0.0.1:" + _srv.Port + " as HTTP proxy instead of sending requests to it directly.");
                    else
                        WriteSimpleResponse(501, "ProxyCapture: unsupported request target scheme");
                    return false;
                }
                if (_rec.Host == null) { _rec.Host = host; _rec.Port = port; }
            }
            bool record = HostRecorded(host);
            if (record) _rec.Recorded = true;

            var s = NewSession(record);
            s.StartedUtc = _srv.ToUtc(headTs);
            s.Method = req.Method;
            s.HttpVersion = req.Version;
            s.Scheme = scheme; s.Host = host; s.Port = port;
            s.Url = scheme + "://" + HttpParser.HostPort(scheme, host, port) + (target == "*" ? "" : target);
            s.Anomalies.AddRange(req.Anomalies);

            if (plain)
            {
                // hop-by-hop headers meant for this proxy
                if (Headers.Remove(req.Headers, "Proxy-Connection") + Headers.Remove(req.Headers, "Proxy-Authorization") > 0) req.Modified = true;
                req.Target = target;
                req.Modified = true;
            }

            // ---- rules ----
            Rule rule = _o.Rules == null ? null : _o.Rules.Match(req.Method, s.Url);
            Rule responseHeaderRule = null;
            if (rule != null)
            {
                s.Rule = rule.Name + " (" + rule.Action + ")";
                _srv.Enqueue(new EngineEvent { Kind = EngineEventKind.RuleFired, TimeUtc = DateTime.UtcNow, Session = s, Message = "Rule '" + rule.Name + "' (" + rule.Action + ") fired" });
                switch (rule.Action)
                {
                    case RuleAction.Delay:
                        Thread.Sleep(rule.DelayMs);
                        break;
                    case RuleAction.ModifyHeader:
                        if (rule.Target == HeaderTarget.Request)
                        {
                            rule.ApplyHeader(req.Headers);
                            req.Modified = true;
                            s.Anomalies.Add("Rule '" + rule.Name + "' modified request header '" + rule.HeaderName + "'");
                        }
                        else responseHeaderRule = rule;
                        break;
                    case RuleAction.Respond:
                        return DoRespond(s, req, rule, record);
                    case RuleAction.Drop:
                        return DoDrop(s, req, rule, record);
                }
            }

            var reqFraming = Framing.ForRequest(req, s.Anomalies);
            bool expect = Headers.HasToken(req.Headers, "Expect", "100-continue");
            byte[] bufferedBody = null;         // exact wire bytes of the body when it had to be read up front
            CaptureBuffer reqCap = new CaptureBuffer(_o.MaxBodyBytes);

            // ---- breakpoint ----
            if (_o.Breakpoint != null && _o.Breakpoint.IsMatch(s.Url))
            {
                if (expect && reqFraming.Kind != BodyKind.None)
                {
                    WriteRaw("HTTP/1.1 100 Continue\r\n\r\n");
                    Headers.Remove(req.Headers, "Expect");
                    req.Modified = true;
                    expect = false;
                    s.Anomalies.Add("Breakpoint: proxy answered 'Expect: 100-continue' itself and removed the header");
                }
                var wire = new MemoryStream();
                var full = new CaptureBuffer(long.MaxValue);
                var rr0 = BodyRelay.Relay(_cr, wire, reqFraming, full);
                byte[] decodedBody = full.ToArray();
                byte[] headBytes = req.Serialize();
                var bpReq = new BreakpointRequest { Session = s, RawRequest = Concat(headBytes, decodedBody) };
                _srv.Breakpoints.Enqueue(bpReq);
                _srv.Log("Info", "Breakpoint hit: #" + s.Id + " " + s.Method + " " + _srv.ConsoleRedactor.RedactUrl(s.Url));
                if (!bpReq.Wait(_o.BreakpointTimeoutMs)) bpReq.Resolve(BreakpointDecision.Abort, null);
                if (bpReq.Decision == BreakpointDecision.Abort)
                {
                    s.Breakpoint = "aborted";
                    s.Error = "aborted at breakpoint";
                    s.RequestHeaders = Headers.CloneList(req.Headers);
                    s.RequestBody = decodedBody;
                    s.RequestBodySize = decodedBody.Length;
                    s.EndUtc = _srv.Now();
                    if (record) _srv.Complete(s);
                    _rec.ClosedBy = "proxy (breakpoint abort)";
                    return false;
                }
                if (bpReq.Decision == BreakpointDecision.ContinueEdited && bpReq.EditedRequest != null)
                {
                    byte[] newBody;
                    var edited = RequestEditing.Parse(bpReq.EditedRequest, decodedBody, out newBody);
                    edited.Modified = true;
                    req = edited;
                    reqFraming = Framing.ForRequest(req, null);
                    if (reqFraming.Kind == BodyKind.Chunked) bufferedBody = ChunkedDecoder.Encode(newBody, Math.Max(1, newBody.Length));
                    else
                    {
                        if (newBody.Length > 0 || Headers.Has(req.Headers, "Content-Length"))
                            Headers.Set(req.Headers, "Content-Length", newBody.Length.ToString(CultureInfo.InvariantCulture));
                        bufferedBody = newBody;
                        reqFraming = Framing.ForRequest(req, null);
                    }
                    reqCap = new CaptureBuffer(_o.MaxBodyBytes);
                    reqCap.Write(newBody, 0, newBody.Length);
                    s.Method = req.Method;
                    string sc2, h2, pq2; int p2;
                    if (req.Target.StartsWith("/", StringComparison.Ordinal)) s.Url = scheme + "://" + HttpParser.HostPort(scheme, host, port) + req.Target;
                    else if (HttpParser.TrySplitAbsoluteUrl(req.Target, out sc2, out h2, out p2, out pq2)) { s.Url = req.Target; req.Target = pq2; }
                    s.Breakpoint = "edited";
                }
                else
                {
                    bufferedBody = wire.ToArray();
                    reqCap.Write(decodedBody, 0, decodedBody.Length);
                    s.Breakpoint = "continued";
                }
                expect = false;
            }

            // ---- upstream ----
            long beforeConnect = Stopwatch.GetTimestamp();
            try { EnsureUpstream(scheme, host, port); }
            catch (Exception ex)
            {
                s.Error = "Upstream connect failed: " + ex.Message;
                s.RequestHeaders = Headers.CloneList(req.Headers);
                s.EndUtc = _srv.Now();
                if (record) _srv.Complete(s);
                _srv.Log("Error", "#" + s.Id + " " + s.Error);
                WriteSimpleResponse(502, "ProxyCapture: " + s.Error);
                return false;
            }
            if (_upstreamFresh)
            {
                s.Dns = _up.Dns; s.Connect = _up.Connect; s.Ssl = _up.Ssl;
                if (s.Connect >= 0 && s.Ssl > 0) s.Connect += s.Ssl; // HAR: ssl is included in connect
                _upstreamFresh = false;
            }
            s.ServerIp = _up.ServerIp;
            if (_rec.TlsError != null) s.TlsError = _rec.TlsError;

            // plain HTTP through an upstream proxy keeps the absolute-form target
            bool viaProxyAbsolute = plain && _up.AbsoluteForm;
            if (viaProxyAbsolute)
            {
                req.Target = s.Url;
                if (_up.ProxyAuthHeader != null) Headers.Set(req.Headers, "Proxy-Authorization", _up.ProxyAuthHeader);
                if (bufferedBody == null && reqFraming.Kind != BodyKind.None)
                {
                    // buffer so the request can be re-sent after a 407 challenge
                    if (expect) { WriteRaw("HTTP/1.1 100 Continue\r\n\r\n"); Headers.Remove(req.Headers, "Expect"); expect = false; s.Anomalies.Add("Upstream proxy: proxy answered 'Expect: 100-continue' itself"); }
                    var wire = new MemoryStream();
                    BodyRelay.Relay(_cr, wire, reqFraming, reqCap);
                    bufferedBody = wire.ToArray();
                }
            }
            s.RequestHeaders = Headers.CloneList(req.Headers);
            s.RequestFraming = reqFraming.ToString();

            long sendStart = Stopwatch.GetTimestamp();
            s.Blocked = ProxyServer.Ms(headTs, beforeConnect) + (_up == null ? 0 : 0);
            if (s.Blocked < 0) s.Blocked = 0;

            HttpResponseHead early = null;   // final response that arrived before an Expect body was sent
            RelayResult reqRelay = null;
            long sendEnd;
            try
            {
                byte[] headOut = req.Serialize();
                s.RequestHeadersSize = headOut.Length;
                _up.Stream.Write(headOut, 0, headOut.Length);
                if (bufferedBody != null)
                {
                    if (bufferedBody.Length > 0) _up.Stream.Write(bufferedBody, 0, bufferedBody.Length);
                    _up.Stream.Flush();
                }
                else if (reqFraming.Kind == BodyKind.None)
                {
                    _up.Stream.Flush();
                }
                else if (!expect)
                {
                    reqRelay = BodyRelay.Relay(_cr, _up.Stream, reqFraming, reqCap);
                }
                else
                {
                    _up.Stream.Flush();
                    early = HandleExpectContinue(s, reqFraming, reqCap, out reqRelay);
                }
                sendEnd = Stopwatch.GetTimestamp();
            }
            catch (Exception ex)
            {
                return FailSession(s, reqCap, record, "Sending request failed: " + Describe(ex), ex);
            }
            s.RequestBody = reqCap.ToArray();
            s.RequestBodySize = reqCap.Total;
            s.RequestTruncated = reqCap.Truncated;
            if (reqRelay != null) s.RequestTrailers = reqRelay.Trailers;
            s.Send = ProxyServer.Ms(sendStart, sendEnd);

            // ---- response ----
            HttpResponseHead resp;
            BodyFraming respFraming;
            long firstByteTs = 0;
            var respCap = new CaptureBuffer(_o.MaxBodyBytes);
            RelayResult respRelay;
            try
            {
                resp = early;
                if (resp != null) firstByteTs = _up.Reader.LastFillTimestamp;
                while (true)
                {
                    if (resp == null)
                    {
                        _up.Reader.TimeoutMs = _o.ResponseTimeoutMs;
                        long ts; bool skipped;
                        byte[] raw = _up.Reader.ReadHead(65536, out ts, out skipped);
                        if (raw == null) return FailSession(s, reqCap, record, "Origin closed the connection without sending a response", null);
                        if (firstByteTs == 0) firstByteTs = ts;
                        resp = HttpParser.ParseResponseHead(raw);
                    }
                    if (resp.Status >= 100 && resp.Status < 200 && resp.Status != 101)
                    {
                        s.InterimStatuses.Add(resp.Status);
                        WriteBytes(resp.Raw);
                        resp = null;
                        continue;
                    }
                    if (resp.Status == 407 && viaProxyAbsolute && _o.Upstream != null && _o.Upstream.Auth != AuthMode.None)
                    {
                        resp = AuthenticateToUpstreamProxy(s, req, resp, bufferedBody);
                        if (resp == null) continue; // re-sent; read the next head
                    }
                    break;
                }
                FillResponse(s, resp);
                respFraming = Framing.ForResponse(req.Method, resp, s.Anomalies);
                byte[] headToClient = resp.Raw;
                if (responseHeaderRule != null)
                {
                    var copy = HttpParser.ParseResponseHead(resp.Raw);
                    responseHeaderRule.ApplyHeader(copy.Headers);
                    copy.Modified = true;
                    headToClient = copy.Serialize();
                    s.Anomalies.Add("Rule '" + responseHeaderRule.Name + "' modified response header '" + responseHeaderRule.HeaderName + "' before forwarding (HAR shows the origin's headers)");
                }
                try { WriteBytes(headToClient); }
                catch (Exception ex) { return FailSession(s, reqCap, record, "Client went away: " + Describe(ex), null); }
                if (resp.Status == 101)
                {
                    s.Wait = ProxyServer.Ms(sendEnd, firstByteTs);
                    s.EndUtc = _srv.Now();
                    s.Anomalies.Add("Protocol switch (101); further bytes are tunnelled unrecorded");
                    if (record) _srv.Complete(s);
                    Tunnel();
                    return false;
                }
                respRelay = BodyRelay.Relay(_up.Reader, _cs, respFraming, respCap);
            }
            catch (Exception ex)
            {
                return FailSession(s, reqCap, record, "Response failed: " + Describe(ex), ex, respCap);
            }
            long end = Stopwatch.GetTimestamp();
            FillResponseBody(s, respCap, respRelay, respFraming);
            s.Wait = ProxyServer.Ms(sendEnd, firstByteTs);
            if (s.Wait < 0) s.Wait = 0;
            s.Receive = ProxyServer.Ms(firstByteTs, end);
            s.EndUtc = _srv.ToUtc(end);
            AnnotateAuth(s);
            if (early != null)
            {
                s.Anomalies.Add("Final response arrived before the request body was sent (Expect: 100-continue)");
                _lateBody = reqFraming;
            }

            bool reqClose = Headers.HasToken(req.Headers, "Connection", "close") || (req.Version == "HTTP/1.0" && !Headers.HasToken(req.Headers, "Connection", "keep-alive"));
            bool respClose = Headers.HasToken(resp.Headers, "Connection", "close") || (resp.Version == "HTTP/1.0" && !Headers.HasToken(resp.Headers, "Connection", "keep-alive")) || respFraming.Kind == BodyKind.UntilClose;
            if (respClose) _rec.ClosedBy = "origin (Connection: close)";
            else if (reqClose) _rec.ClosedBy = "client (Connection: close)";
            if (record) _srv.Complete(s);
            return !(reqClose || respClose);
        }

        HttpResponseHead HandleExpectContinue(Session s, BodyFraming reqFraming, CaptureBuffer reqCap, out RelayResult reqRelay)
        {
            reqRelay = null;
            // Wait for whichever comes first: the origin's interim/final response, or the client sending the body anyway.
            Task ut = _up.Reader.WhenDataAvailable();
            Task ct = _cr.WhenDataAvailable();
            int idx = Task.WaitAny(new[] { ut, ct }, _o.ResponseTimeoutMs);
            if (idx < 0) throw new TimeoutException("Neither a 100 Continue nor the request body arrived");
            if (ut.IsCompleted)
            {
                _up.Reader.TimeoutMs = _o.ResponseTimeoutMs;
                long ts; bool skipped;
                byte[] raw = _up.Reader.ReadHead(65536, out ts, out skipped);
                if (raw == null) throw new EndOfStreamException("Origin closed the connection while client awaited 100-continue");
                var resp = HttpParser.ParseResponseHead(raw);
                if (resp.Status >= 100 && resp.Status < 200 && resp.Status != 101)
                {
                    s.InterimStatuses.Add(resp.Status);
                    WriteBytes(resp.Raw);
                    reqRelay = BodyRelay.Relay(_cr, _up.Stream, reqFraming, reqCap);
                    return null;
                }
                return resp; // final response without 100: the body was not sent
            }
            s.Anomalies.Add("Client sent the body before the origin answered 'Expect: 100-continue'");
            reqRelay = BodyRelay.Relay(_cr, _up.Stream, reqFraming, reqCap);
            return null;
        }

        HttpResponseHead AuthenticateToUpstreamProxy(Session s, HttpRequestHead req, HttpResponseHead resp407, byte[] body)
        {
            // Plain HTTP through an authenticating upstream proxy: answer the 407 and re-send the buffered request.
            var f = Framing.ForResponse(req.Method, resp407, null);
            if (f.Kind == BodyKind.UntilClose) return resp407;
            BodyRelay.Relay(_up.Reader, null, f, null);
            bool mustClose = Headers.HasToken(resp407.Headers, "Connection", "close") || Headers.HasToken(resp407.Headers, "Proxy-Connection", "close");
            var challenges = Headers.GetAll(resp407.Headers, "Proxy-Authenticate");
            if (_up.ProxyAuth == null)
            {
                string chosen, why;
                string ph; int pp;
                HttpParser.TrySplitHostPort(_up.ViaProxy, 8080, out ph, out pp);
                _up.ProxyAuth = AuthSelector.Select(challenges, _o.Upstream.Auth, _o.Upstream.Credential, ph, out chosen, out why);
                if (_up.ProxyAuth == null) { s.Anomalies.Add("Upstream proxy 407 not answered: " + why); return resp407; }
                s.Anomalies.Add("Upstream proxy 407: authenticating with " + chosen);
            }
            else if (!_up.ProxyAuth.IsConnectionBound || s.Anomalies.Count(a => a.StartsWith("Upstream proxy 407 round", StringComparison.Ordinal)) > 3)
            {
                return resp407;
            }
            if (mustClose) return resp407;
            string token = _up.ProxyAuth.IsConnectionBound ? SspiAuthenticator.ChallengeToken(challenges, _up.ProxyAuth.Scheme) : null;
            string header = _up.ProxyAuth.NextHeaderValue(token);
            if (header == null) return resp407;
            s.Anomalies.Add("Upstream proxy 407 round");
            if (!_up.ProxyAuth.IsConnectionBound) _up.ProxyAuthHeader = header;
            Headers.Set(req.Headers, "Proxy-Authorization", header);
            req.Modified = true;
            byte[] headOut = req.Serialize();
            _up.Stream.Write(headOut, 0, headOut.Length);
            if (body != null && body.Length > 0) _up.Stream.Write(body, 0, body.Length);
            _up.Stream.Flush();
            Headers.Remove(req.Headers, "Proxy-Authorization");
            return null;
        }

        void EnsureUpstream(string scheme, string host, int port)
        {
            if (_up != null)
            {
                if (_tlsHost != null) return;
                if (string.Equals(_up.Host, host, StringComparison.OrdinalIgnoreCase) && _up.Port == port) return;
                _rec.Notes.Add("Client reused the proxy connection for a different host; upstream to " + _up.Host + ":" + _up.Port + " closed, new upstream to " + host + ":" + port + " opened");
                _up.Dispose();
                _up = null;
            }
            _up = UpstreamConnector.Connect(scheme, host, port, false, _o.Upstream, _o.ConnectTimeoutMs);
            _rec.UpstreamConnects++;
            _rec.ServerIp = _up.ServerIp;
            _rec.Dns = _up.Dns; _rec.Connect = _up.Connect;
            _rec.UpstreamProxy = _up.ViaProxy;
            _upstreamFresh = true;
        }

        bool FailSession(Session s, CaptureBuffer reqCap, bool record, string error, Exception ex, CaptureBuffer respCap = null)
        {
            s.Error = error;
            if (s.RequestBody == null && reqCap != null) { s.RequestBody = reqCap.ToArray(); s.RequestBodySize = reqCap.Total; }
            if (respCap != null && s.Status > 0) { s.ResponseBody = respCap.ToArray(); s.ResponseBodySize = respCap.Total; s.ResponseTruncated = true; }
            s.EndUtc = _srv.Now();
            AnnotateAuth(s);
            if (record) _srv.Complete(s);
            _srv.Log("Warning", "#" + s.Id + " " + error);
            // mirror an origin reset to the client; otherwise just close
            if (ex != null && IsReset(ex)) { ResetClient(); _rec.ClosedBy = "origin (reset, mirrored to client)"; }
            else if (_rec.ClosedBy == null) _rec.ClosedBy = "proxy (" + error + ")";
            return false;
        }

        static void AnnotateAuth(Session s)
        {
            string a = Headers.Get(s.RequestHeaders, "Authorization");
            var ch = Headers.GetAll(s.ResponseHeaders, "WWW-Authenticate");
            var parts = new List<string>();
            if (a != null)
            {
                s.AuthScheme = AuthInspector.Scheme(a);
                parts.Add("request: " + AuthInspector.Describe(a));
            }
            if (s.Status == 401 && ch.Count > 0)
            {
                parts.Add("401 challenge: " + string.Join(", ", ch.Select(x => AuthInspector.Describe(x)).ToArray()));
                if (s.AuthScheme == null) s.AuthScheme = AuthInspector.Scheme(ch[0]);
            }
            else if (a != null && s.Status >= 200 && s.Status < 400)
            {
                parts.Add("accepted (" + s.Status + ")");
                if (ch.Count > 0) parts.Add("server token: " + AuthInspector.Describe(ch[0]));
            }
            if (parts.Count > 0) s.AuthStep = string.Join("; ", parts.ToArray());
        }

        bool DoRespond(Session s, HttpRequestHead req, Rule rule, bool record)
        {
            var reqFraming = Framing.ForRequest(req, s.Anomalies);
            bool expect = Headers.HasToken(req.Headers, "Expect", "100-continue");
            var reqCap = new CaptureBuffer(_o.MaxBodyBytes);
            bool close = false;
            if (reqFraming.Kind != BodyKind.None)
            {
                if (expect) close = true; // do not read a body the client may never send
                else BodyRelay.Relay(_cr, null, reqFraming, reqCap);
            }
            s.RequestHeaders = Headers.CloneList(req.Headers);
            s.RequestHeadersSize = req.Raw.Length;
            s.RequestBody = reqCap.ToArray();
            s.RequestBodySize = reqCap.Total;
            byte[] respBytes = rule.BuildResponse(req.Version);
            long t0 = Stopwatch.GetTimestamp();
            WriteBytes(respBytes);
            var head = HttpParser.ParseResponseHead(SplitHead(respBytes));
            FillResponse(s, head);
            s.ResponseBody = rule.Body;
            s.ResponseBodySize = rule.Body.Length;
            s.ResponseWireSize = rule.Body.Length;
            s.Synthetic = true;
            s.Blocked = 0; s.Send = 0; s.Wait = 0;
            s.Receive = ProxyServer.Ms(t0, Stopwatch.GetTimestamp());
            s.EndUtc = _srv.Now();
            if (record) _srv.Complete(s);
            return !close && !Headers.HasToken(head.Headers, "Connection", "close");
        }

        bool DoDrop(Session s, HttpRequestHead req, Rule rule, bool record)
        {
            s.RequestHeaders = Headers.CloneList(req.Headers);
            s.RequestHeadersSize = req.Raw.Length;
            s.Error = "Dropped by rule '" + rule.Name + "' (" + rule.DropMode + ")";
            s.EndUtc = _srv.Now();
            if (record) _srv.Complete(s);
            if (rule.DropMode == DropMode.Reset) ResetClient();
            _rec.ClosedBy = "proxy (rule drop)";
            return false;
        }

        static byte[] SplitHead(byte[] message)
        {
            for (int i = 0; i + 3 < message.Length; i++)
                if (message[i] == 13 && message[i + 1] == 10 && message[i + 2] == 13 && message[i + 3] == 10)
                {
                    var h = new byte[i + 4];
                    Buffer.BlockCopy(message, 0, h, 0, h.Length);
                    return h;
                }
            return message;
        }

        static byte[] Concat(byte[] a, byte[] b)
        {
            var r = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, r, 0, a.Length);
            Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
            return r;
        }

        // ---------------- client writes ----------------

        void WriteBytes(byte[] b)
        {
            _cs.Write(b, 0, b.Length);
            _cs.Flush();
        }

        void WriteRaw(string s) { WriteBytes(Latin1.Enc.GetBytes(s)); }

        void WriteSimpleResponse(int status, string text)
        {
            try
            {
                byte[] body = Encoding.UTF8.GetBytes(text + "\n");
                string head = "HTTP/1.1 " + status + " " + Rule.ReasonPhrase(status) + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + body.Length +
                              "\r\nConnection: close\r\nX-ProxyCapture: generated\r\n\r\n";
                WriteBytes(Concat(Latin1.Enc.GetBytes(head), body));
            }
            catch { }
        }

        void ResetClient()
        {
            try { _tcp.Client.LingerState = new LingerOption(true, 0); } catch { }
            try { _tcp.Client.Close(); } catch { }
        }
    }
}
