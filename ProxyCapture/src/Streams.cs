// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - buffered reading with a single outstanding async fill, message framing and body relay.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Threading.Tasks;

namespace ProxyCapture
{
    /// <summary>
    /// Buffered reader over a stream. All reads go through ReadAsync + Wait(timeout) so that a pending
    /// "watch" read (used to notice an origin closing an idle connection) and normal reads never overlap.
    /// </summary>
    public sealed class BufferedReader
    {
        readonly Stream _stream;
        byte[] _buf;
        int _pos, _len;
        Task<int> _pending;
        bool _eof;
        public int TimeoutMs = System.Threading.Timeout.Infinite;
        /// <summary>Stopwatch timestamp of the most recent fill that returned data.</summary>
        public long LastFillTimestamp;
        public long TotalBytesRead;

        public BufferedReader(Stream stream) : this(stream, 65536) { }
        public BufferedReader(Stream stream, int bufferSize)
        {
            _stream = stream;
            _buf = new byte[bufferSize];
        }

        public Stream BaseStream { get { return _stream; } }
        public int Available { get { return _len - _pos; } }
        public bool IsEof { get { return _eof && Available == 0; } }
        public bool HasPendingRead { get { return _pending != null; } }

        void Compact()
        {
            if (_pos > 0)
            {
                if (_len > _pos) Buffer.BlockCopy(_buf, _pos, _buf, 0, _len - _pos);
                _len -= _pos;
                _pos = 0;
            }
        }

        void BeginFill()
        {
            if (_pending != null || _eof) return;
            Compact();
            if (_len == _buf.Length) Array.Resize(ref _buf, _buf.Length * 2);
            _pending = _stream.ReadAsync(_buf, _len, _buf.Length - _len);
        }

        static readonly Task<int> CompletedZero = Task.FromResult(0);

        /// <summary>Returns a task that completes when data (or EOF/error) is available, starting a fill if needed.</summary>
        public Task WhenDataAvailable()
        {
            if (Available > 0 || _eof) return CompletedZero;
            BeginFill();
            return _pending ?? (Task)CompletedZero;
        }

        void CompletePending()
        {
            if (_pending == null) return;
            var t = _pending;
            try
            {
                if (!t.Wait(TimeoutMs)) throw new TimeoutException("Timed out after " + TimeoutMs + " ms waiting for data");
            }
            catch (AggregateException ae)
            {
                _pending = null;
                _eof = true;
                ExceptionDispatchInfo.Capture(ae.InnerException ?? ae).Throw();
            }
            _pending = null;
            int n = t.Result;
            if (n <= 0) _eof = true;
            else
            {
                _len += n;
                TotalBytesRead += n;
                LastFillTimestamp = Stopwatch.GetTimestamp();
            }
        }

        /// <summary>Ensures at least one byte is buffered. Returns false on EOF.</summary>
        public bool Fill()
        {
            CompletePending();
            if (Available > 0) return true;
            if (_eof) return false;
            BeginFill();
            CompletePending();
            return Available > 0;
        }

        bool FillMore()
        {
            // append more data even if some is buffered
            CompletePending();
            if (_eof) return false;
            BeginFill();
            int before = _len;
            CompletePending();
            return _len > before;
        }

        /// <summary>Reads a message head up to and including the empty line. Returns null on EOF before any byte.
        /// Leading empty lines are skipped (RFC 7230 3.5). headStartTimestamp is when its first byte was available.</summary>
        public byte[] ReadHead(int maxBytes, out long headStartTimestamp, out bool skippedEmptyLines)
        {
            skippedEmptyLines = false;
            headStartTimestamp = 0;
            if (!Fill()) return null;
            while (true)
            {
                while (Available > 0 && (_buf[_pos] == (byte)'\r' || _buf[_pos] == (byte)'\n')) { _pos++; skippedEmptyLines = true; }
                if (Available > 0) break;
                if (!Fill()) return null;
            }
            headStartTimestamp = LastFillTimestamp;
            int scanOffset = 0; // relative to _pos: Compact() may move the buffered data
            while (true)
            {
                for (int i = _pos + scanOffset; i < _len; i++)
                {
                    if (_buf[i] != (byte)'\n') continue;
                    // \n\n or \n\r\n
                    if (i + 1 < _len && _buf[i + 1] == (byte)'\n') return Take(i + 2);
                    if (i + 2 < _len && _buf[i + 1] == (byte)'\r' && _buf[i + 2] == (byte)'\n') return Take(i + 3);
                }
                scanOffset = Math.Max(0, Available - 2);
                if (Available > maxBytes) throw new HttpParseException("Message head exceeds " + maxBytes + " bytes");
                if (!FillMore()) throw new EndOfStreamException("Connection closed in the middle of a message head");
            }
        }

        byte[] Take(int endExclusive)
        {
            int n = endExclusive - _pos;
            var r = new byte[n];
            Buffer.BlockCopy(_buf, _pos, r, 0, n);
            _pos += n;
            return r;
        }

        /// <summary>Reads one line including its line terminator. Returns null on EOF before any byte.</summary>
        public byte[] ReadLineRaw(int maxBytes)
        {
            if (!Fill()) return null;
            int scanOffset = 0;
            while (true)
            {
                for (int i = _pos + scanOffset; i < _len; i++)
                    if (_buf[i] == (byte)'\n') return Take(i + 1);
                scanOffset = Available;
                if (Available > maxBytes) throw new HttpParseException("Line exceeds " + maxBytes + " bytes");
                if (!FillMore()) throw new EndOfStreamException("Connection closed in the middle of a line");
            }
        }

        public int Read(byte[] dst, int offset, int count)
        {
            if (count == 0) return 0;
            if (!Fill()) return 0;
            int n = Math.Min(count, Available);
            Buffer.BlockCopy(_buf, _pos, dst, offset, n);
            _pos += n;
            return n;
        }

        /// <summary>Peeks at up to count buffered bytes (filling once if empty).</summary>
        public bool PeekLooksLikeRequestLine()
        {
            if (!Fill()) return false;
            return HttpParser.LooksLikeRequestLine(_buf, _pos, Available);
        }

        /// <summary>Drains everything currently buffered (used when switching to a blind tunnel).</summary>
        public byte[] TakeBuffered()
        {
            var r = new byte[Available];
            Buffer.BlockCopy(_buf, _pos, r, 0, r.Length);
            _pos = _len;
            return r;
        }
    }

    public enum BodyKind { None, ContentLength, Chunked, UntilClose }

    public sealed class BodyFraming
    {
        public BodyKind Kind;
        public long Length;
        public BodyFraming(BodyKind kind, long length) { Kind = kind; Length = length; }
        public override string ToString() { return Kind == BodyKind.ContentLength ? "Content-Length " + Length : Kind.ToString(); }
    }

    public static class Framing
    {
        static bool IsChunkedLast(IList<HttpHeader> headers)
        {
            var te = Headers.GetAll(headers, "Transfer-Encoding");
            if (te.Count == 0) return false;
            string all = string.Join(",", te.ToArray());
            string[] codings = all.Split(',');
            string last = codings[codings.Length - 1].Trim();
            return string.Equals(last, "chunked", StringComparison.OrdinalIgnoreCase);
        }

        static bool TryContentLength(IList<HttpHeader> headers, out long length, out bool invalid)
        {
            length = 0; invalid = false;
            var cls = Headers.GetAll(headers, "Content-Length");
            if (cls.Count == 0) return false;
            // "Content-Length: 5, 5" or repeated identical values are tolerated
            string v = cls[0].Split(',')[0].Trim();
            if (!long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 0)
            {
                invalid = true;
                return false;
            }
            return true;
        }

        public static BodyFraming ForRequest(HttpRequestHead head, List<string> anomalies)
        {
            if (Headers.Has(head.Headers, "Transfer-Encoding"))
            {
                if (IsChunkedLast(head.Headers)) return new BodyFraming(BodyKind.Chunked, -1);
                if (anomalies != null) anomalies.Add("Request Transfer-Encoding without final 'chunked'");
                return new BodyFraming(BodyKind.UntilClose, -1);
            }
            long len; bool invalid;
            if (TryContentLength(head.Headers, out len, out invalid))
                return len == 0 ? new BodyFraming(BodyKind.None, 0) : new BodyFraming(BodyKind.ContentLength, len);
            if (invalid && anomalies != null) anomalies.Add("Invalid request Content-Length");
            return new BodyFraming(BodyKind.None, 0);
        }

        public static BodyFraming ForResponse(string requestMethod, HttpResponseHead head, List<string> anomalies)
        {
            int s = head.Status;
            if (string.Equals(requestMethod, "HEAD", StringComparison.OrdinalIgnoreCase) || (s >= 100 && s < 200) || s == 204 || s == 304)
                return new BodyFraming(BodyKind.None, 0);
            if (Headers.Has(head.Headers, "Transfer-Encoding"))
            {
                if (IsChunkedLast(head.Headers)) return new BodyFraming(BodyKind.Chunked, -1);
                return new BodyFraming(BodyKind.UntilClose, -1);
            }
            long len; bool invalid;
            if (TryContentLength(head.Headers, out len, out invalid))
                return len == 0 ? new BodyFraming(BodyKind.None, 0) : new BodyFraming(BodyKind.ContentLength, len);
            if (invalid && anomalies != null) anomalies.Add("Invalid response Content-Length");
            return new BodyFraming(BodyKind.UntilClose, -1);
        }
    }

    /// <summary>Bounded in-memory copy of a body for the log.</summary>
    public sealed class CaptureBuffer
    {
        readonly MemoryStream _ms = new MemoryStream();
        readonly long _max;
        public bool Truncated;
        public long Total;
        public CaptureBuffer(long maxBytes) { _max = maxBytes; }
        public void Write(byte[] b, int off, int count)
        {
            Total += count;
            long room = _max - _ms.Length;
            if (room <= 0) { if (count > 0) Truncated = true; return; }
            int n = (int)Math.Min(room, count);
            _ms.Write(b, off, n);
            if (n < count) Truncated = true;
        }
        public byte[] ToArray() { return _ms.ToArray(); }
    }

    public sealed class RelayResult
    {
        public long WireBytes;
        public List<HttpHeader> Trailers;
        public List<string> ChunkExtensions;
        public int ChunkCount;
    }

    public static class BodyRelay
    {
        const int MaxLine = 16384;

        static void Out(Stream dst, byte[] b, int off, int n, RelayResult r)
        {
            r.WireBytes += n;
            if (dst != null && n > 0) dst.Write(b, off, n);
        }

        /// <summary>Copies a message body from src to dst (dst may be null) according to framing, unchanged on the wire.
        /// The de-chunked payload goes to capture (may be null).</summary>
        public static RelayResult Relay(BufferedReader src, Stream dst, BodyFraming framing, CaptureBuffer capture)
        {
            var r = new RelayResult();
            var buf = new byte[65536];
            switch (framing.Kind)
            {
                case BodyKind.None:
                    break;
                case BodyKind.ContentLength:
                    CopyExact(src, dst, framing.Length, capture, r, buf);
                    break;
                case BodyKind.UntilClose:
                    while (true)
                    {
                        int n = src.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        Out(dst, buf, 0, n, r);
                        if (capture != null) capture.Write(buf, 0, n);
                    }
                    break;
                case BodyKind.Chunked:
                    RelayChunked(src, dst, capture, r, buf);
                    break;
            }
            if (dst != null) dst.Flush();
            return r;
        }

        static void CopyExact(BufferedReader src, Stream dst, long length, CaptureBuffer capture, RelayResult r, byte[] buf)
        {
            long remaining = length;
            while (remaining > 0)
            {
                int n = src.Read(buf, 0, (int)Math.Min(buf.Length, remaining));
                if (n <= 0) throw new EndOfStreamException("Connection closed with " + remaining + " of " + length + " body bytes outstanding");
                Out(dst, buf, 0, n, r);
                if (capture != null) capture.Write(buf, 0, n);
                remaining -= n;
            }
        }

        public static long ParseChunkSize(string line, out string extension)
        {
            extension = null;
            string s = line.TrimEnd('\r', '\n');
            int semi = s.IndexOf(';');
            if (semi >= 0) { extension = s.Substring(semi + 1); s = s.Substring(0, semi); }
            s = s.Trim(' ', '\t');
            long size;
            if (s.Length == 0 || s.Length > 15 || !long.TryParse(s, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out size))
                throw new HttpParseException("Invalid chunk size line: '" + (line.Length > 40 ? line.Substring(0, 40) : line).TrimEnd('\r', '\n') + "'");
            return size;
        }

        static void RelayChunked(BufferedReader src, Stream dst, CaptureBuffer capture, RelayResult r, byte[] buf)
        {
            while (true)
            {
                byte[] lineBytes = src.ReadLineRaw(MaxLine);
                if (lineBytes == null) throw new EndOfStreamException("Connection closed before chunk size line");
                Out(dst, lineBytes, 0, lineBytes.Length, r);
                string ext;
                long size = ParseChunkSize(Latin1.Enc.GetString(lineBytes), out ext);
                if (ext != null)
                {
                    if (r.ChunkExtensions == null) r.ChunkExtensions = new List<string>();
                    if (r.ChunkExtensions.Count < 20) r.ChunkExtensions.Add(ext);
                }
                if (size == 0)
                {
                    // trailers until empty line
                    while (true)
                    {
                        byte[] t = src.ReadLineRaw(MaxLine);
                        if (t == null) throw new EndOfStreamException("Connection closed in chunked trailer");
                        Out(dst, t, 0, t.Length, r);
                        string ts = Latin1.Enc.GetString(t).TrimEnd('\r', '\n');
                        if (ts.Length == 0) return;
                        int colon = ts.IndexOf(':');
                        if (colon > 0)
                        {
                            if (r.Trailers == null) r.Trailers = new List<HttpHeader>();
                            r.Trailers.Add(new HttpHeader(ts.Substring(0, colon).Trim(), ts.Substring(colon + 1).Trim()));
                        }
                    }
                }
                r.ChunkCount++;
                CopyExact(src, dst, size, capture, r, buf);
                byte[] crlf = src.ReadLineRaw(MaxLine);
                if (crlf == null) throw new EndOfStreamException("Connection closed after chunk data");
                Out(dst, crlf, 0, crlf.Length, r);
                if (Latin1.Enc.GetString(crlf).TrimEnd('\r', '\n').Length != 0)
                    throw new HttpParseException("Chunk data not followed by CRLF");
            }
        }
    }

    public static class ChunkedDecoder
    {
        /// <summary>Decodes a complete chunked body (for tests and offline use).</summary>
        public static byte[] Decode(byte[] chunked, out List<HttpHeader> trailers)
        {
            var reader = new BufferedReader(new MemoryStream(chunked), 7); // tiny buffer exercises split reads
            var cap = new CaptureBuffer(long.MaxValue);
            var r = BodyRelay.Relay(reader, null, new BodyFraming(BodyKind.Chunked, -1), cap);
            trailers = r.Trailers ?? new List<HttpHeader>();
            return cap.ToArray();
        }

        public static byte[] Encode(byte[] data, int chunkSize)
        {
            var ms = new MemoryStream();
            int pos = 0;
            while (pos < data.Length)
            {
                int n = Math.Min(chunkSize, data.Length - pos);
                var line = Latin1.Enc.GetBytes(n.ToString("x", CultureInfo.InvariantCulture) + "\r\n");
                ms.Write(line, 0, line.Length);
                ms.Write(data, pos, n);
                ms.WriteByte(13); ms.WriteByte(10);
                pos += n;
            }
            var end = Latin1.Enc.GetBytes("0\r\n\r\n");
            ms.Write(end, 0, end.Length);
            return ms.ToArray();
        }
    }
}
