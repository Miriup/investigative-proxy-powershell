// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - content-coding decoder (gzip, deflate/zlib, br) for display/HAR only. Wire bytes are never altered.
using System;
using System.IO;
using System.IO.Compression;

namespace ProxyCapture
{
    public static class ContentDecoder
    {
        /// <summary>Set by tests to force the vendored managed Brotli decoder even when BrotliStream exists.</summary>
        public static bool ForceManagedBrotli;

        static readonly Type BrotliStreamType = FindBrotliStream();

        static Type FindBrotliStream()
        {
            try { return Type.GetType("System.IO.Compression.BrotliStream, System.IO.Compression.Brotli", false); }
            catch { return null; }
        }

        public static bool HasNativeBrotli { get { return BrotliStreamType != null; } }

        /// <summary>Decodes data per a Content-Encoding header value (codings applied in order, so decoded in reverse).
        /// Returns the input unchanged when there is nothing to decode. On failure returns null and sets error.</summary>
        public static byte[] Decode(byte[] data, string contentEncoding, out string error)
        {
            error = null;
            if (data == null) return null;
            if (string.IsNullOrEmpty(contentEncoding) || data.Length == 0) return data;
            string[] codings = contentEncoding.Split(',');
            byte[] cur = data;
            for (int i = codings.Length - 1; i >= 0; i--)
            {
                string c = codings[i].Trim().ToLowerInvariant();
                try
                {
                    switch (c)
                    {
                        case "": case "identity": break;
                        case "gzip": case "x-gzip": cur = Gunzip(cur); break;
                        case "deflate": cur = Inflate(cur); break;
                        case "br": cur = Unbrotli(cur); break;
                        default:
                            error = "Unsupported content-coding '" + c + "'";
                            return null;
                    }
                }
                catch (Exception ex)
                {
                    error = "Failed to decode content-coding '" + c + "': " + ex.Message;
                    return null;
                }
            }
            return cur;
        }

        static byte[] ReadAll(Stream s)
        {
            // not Stream.CopyTo: the vendored Brotli stream returns -1 at end of stream (Java semantics)
            var ms = new MemoryStream();
            var buf = new byte[65536];
            int n;
            while ((n = s.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
            return ms.ToArray();
        }

        static byte[] Gunzip(byte[] data)
        {
            if (!(data.Length >= 2 && data[0] == 0x1f && data[1] == 0x8b))
                throw new InvalidDataException("Not gzip data (missing 1F 8B magic)");
            // Note: .NET Framework decodes only the first member of a multi-member gzip stream; .NET Core decodes all.
            using (var gz = new GZipStream(new MemoryStream(data), CompressionMode.Decompress))
                return ReadAll(gz);
        }

        static byte[] Inflate(byte[] data)
        {
            // "deflate" is supposed to be zlib-wrapped (RFC 1950) but some servers send raw deflate (RFC 1951).
            int offset = 0;
            if (data.Length >= 2 && (data[0] & 0x0F) == 8 && ((data[0] << 8) | data[1]) % 31 == 0) offset = 2;
            try
            {
                using (var ds = new DeflateStream(new MemoryStream(data, offset, data.Length - offset), CompressionMode.Decompress))
                    return ReadAll(ds);
            }
            catch (InvalidDataException)
            {
                if (offset == 0) throw;
                using (var ds = new DeflateStream(new MemoryStream(data), CompressionMode.Decompress))
                    return ReadAll(ds);
            }
        }

        static byte[] Unbrotli(byte[] data)
        {
            if (BrotliStreamType != null && !ForceManagedBrotli)
            {
                var s = (Stream)Activator.CreateInstance(BrotliStreamType, new object[] { new MemoryStream(data), CompressionMode.Decompress });
                using (s) return ReadAll(s);
            }
            using (var bs = new Org.Brotli.Dec.BrotliInputStream(new MemoryStream(data)))
                return ReadAll(bs);
        }
    }
}
