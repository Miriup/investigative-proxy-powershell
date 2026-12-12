// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - captured session / connection model and engine events.
using System;
using System.Collections.Generic;
using System.Threading;

namespace ProxyCapture
{
    public sealed class Session
    {
        public long Id;
        public string ConnectionId;
        public DateTime StartedUtc;
        public DateTime EndUtc;

        // HAR timings in ms; -1 = not applicable (e.g. connection reused)
        public double Blocked = -1, Dns = -1, Connect = -1, Ssl = -1, Send, Wait, Receive;

        public string Method;
        public string Url;
        public string HttpVersion;
        public string Scheme;
        public string Host;
        public int Port;

        public List<HttpHeader> RequestHeaders = new List<HttpHeader>();
        public long RequestHeadersSize = -1;
        public byte[] RequestBody;          // de-chunked payload as sent (still content-encoded if the client compressed it)
        public long RequestBodySize;        // payload size
        public bool RequestTruncated;
        public List<HttpHeader> RequestTrailers;
        public string RequestFraming;

        public int Status;
        public string StatusText = "";
        public string ResponseHttpVersion = "";
        public List<HttpHeader> ResponseHeaders = new List<HttpHeader>();
        public long ResponseHeadersSize = -1;
        public byte[] ResponseBody;         // de-chunked, still content-encoded (null if unknown)
        public long ResponseBodySize;       // de-chunked, content-encoded size
        public long ResponseWireSize;       // bytes on the wire incl. chunk framing
        public bool ResponseTruncated;
        public List<HttpHeader> ResponseTrailers;
        public List<int> InterimStatuses = new List<int>();
        public string ResponseFraming;

        byte[] _decodedResponse;
        bool _decodedSet;
        public string DecodeError;

        public string ServerIp;
        public string Error;
        public string TlsError;
        public string Rule;
        public string Breakpoint;
        public string AuthScheme;
        public string AuthStep;
        public List<string> Anomalies = new List<string>();
        public List<long> OverlapsWith;
        public bool Synthetic;
        public bool Completed;
        public string Comment;
        public bool FromHar;

        public double TotalMs
        {
            get
            {
                if (EndUtc > StartedUtc) return (EndUtc - StartedUtc).TotalMilliseconds;
                double t = 0;
                foreach (double v in new[] { Blocked, Dns, Connect, Send, Wait, Receive }) if (v > 0) t += v;
                return t;
            }
        }

        public string ContentEncoding { get { return Headers.Get(ResponseHeaders, "Content-Encoding"); } }
        public string ContentType { get { return Headers.Get(ResponseHeaders, "Content-Type"); } }
        public string RequestContentType { get { return Headers.Get(RequestHeaders, "Content-Type"); } }

        /// <summary>Response payload with content-coding removed (cached). Null when not decodable.</summary>
        public byte[] GetDecodedResponseBody()
        {
            if (_decodedSet) return _decodedResponse;
            string err;
            _decodedResponse = ContentDecoder.Decode(ResponseBody, ContentEncoding, out err);
            DecodeError = err;
            _decodedSet = true;
            return _decodedResponse;
        }

        public void SetDecodedResponseBody(byte[] decoded)
        {
            _decodedResponse = decoded;
            _decodedSet = true;
            DecodeError = null;
        }

        public string GetResponseText()
        {
            var b = GetDecodedResponseBody();
            return b == null ? null : BodyText.Decode(b, ContentType);
        }

        public string GetRequestText()
        {
            return RequestBody == null ? null : BodyText.Decode(RequestBody, RequestContentType);
        }

        public Session Clone()
        {
            var c = (Session)MemberwiseClone();
            c.RequestHeaders = Headers.CloneList(RequestHeaders);
            c.ResponseHeaders = Headers.CloneList(ResponseHeaders);
            c.RequestTrailers = Headers.CloneList(RequestTrailers);
            c.ResponseTrailers = Headers.CloneList(ResponseTrailers);
            c.InterimStatuses = new List<int>(InterimStatuses);
            c.Anomalies = new List<string>(Anomalies);
            c.OverlapsWith = OverlapsWith == null ? null : new List<long>(OverlapsWith);
            return c;
        }

        public override string ToString()
        {
            return "#" + Id + " " + Method + " " + Status + " " + Url;
        }
    }

    public sealed class ConnectionRecord
    {
        public string Id;
        public DateTime StartedUtc;
        public DateTime EndUtc;
        public string ClientEndPoint;
        public string Mode = "http";       // http | tunnel | decrypt | rejected
        public string Host;
        public int Port;
        public bool Recorded;              // host matched HostFilter
        public string ServerIp;
        public string UpstreamProxy;
        public double Dns = -1, Connect = -1, Ssl = -1;
        public string ClientTls;
        public string ServerTls;
        public string ServerCertificate;
        public string TlsError;
        public string Error;
        public long BytesFromClient;
        public long BytesToClient;
        public int RequestCount;
        public int UpstreamConnects;
        public string ClosedBy;
        public string ConnectUserAgent;
        public List<string> Notes = new List<string>();

        public ConnectionRecord Clone()
        {
            var c = (ConnectionRecord)MemberwiseClone();
            c.Notes = new List<string>(Notes);
            return c;
        }

        public override string ToString() { return Id + " " + Mode + " " + Host + ":" + Port; }
    }

    public enum EngineEventKind { SessionCompleted, Log, ConnectionClosed, RuleFired }

    public sealed class EngineEvent
    {
        public EngineEventKind Kind;
        public DateTime TimeUtc;
        public Session Session;
        public ConnectionRecord Connection;
        public string Level;      // Info | Warning | Error | Debug
        public string Message;    // never contains secrets
    }

    public enum BreakpointDecision { Pending, Continue, ContinueEdited, Abort }

    public sealed class BreakpointRequest
    {
        public Session Session;
        public byte[] RawRequest;     // head + de-chunked body as received
        public byte[] EditedRequest;
        public BreakpointDecision Decision = BreakpointDecision.Pending;
        readonly ManualResetEvent _done = new ManualResetEvent(false);

        public void Resolve(BreakpointDecision decision, byte[] edited)
        {
            Decision = decision;
            EditedRequest = edited;
            _done.Set();
        }

        public bool Wait(int timeoutMs) { return _done.WaitOne(timeoutMs); }
        public bool IsResolved { get { return _done.WaitOne(0); } }
    }
}
