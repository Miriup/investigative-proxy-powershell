// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - root CA and per-host leaf certificates; TLS helpers (ALPN where the runtime supports it).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Security;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ProxyCapture
{
    public sealed class CertificateAuthority : IDisposable
    {
        public const string FriendlyName = "ProxyCapture Root CA";
        public const string KeyNamePrefix = "ProxyCapture-RootCA-";

        readonly X509Certificate2 _ca;
        readonly RSA _leafKey;
        readonly ConcurrentDictionary<string, X509Certificate2> _cache = new ConcurrentDictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase);
        readonly object _createLock = new object();

        public CertificateAuthority(X509Certificate2 caWithPrivateKey)
        {
            if (caWithPrivateKey == null || !caWithPrivateKey.HasPrivateKey)
                throw new ArgumentException("The root CA certificate must have an accessible private key");
            _ca = caWithPrivateKey;
            _leafKey = NewRsa(2048);
        }

        public X509Certificate2 Root { get { return _ca; } }
        public int CachedLeafCount { get { return _cache.Count; } }

        static bool IsWindows { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        static RSA NewRsa(int bits)
        {
            // RSA.Create() is RSACryptoServiceProvider on .NET Framework (fixed 1024-bit), so use CNG on Windows.
            if (IsWindows) return new RSACng(bits);
            var rsa = RSA.Create();
            rsa.KeySize = bits;
            return rsa;
        }

        static byte[] RandomSerial()
        {
            var b = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            b[0] &= 0x7F; // positive
            if (b[0] == 0) b[0] = 1;
            return b;
        }

        /// <summary>
        /// Creates the root CA (RSA 2048, SHA-256). On Windows the key is a persisted CNG key in the user's key store
        /// (DPAPI-protected), non-exportable unless exportable is true. Elsewhere an ephemeral key is returned and the caller
        /// imports the certificate into the store.
        /// </summary>
        public static X509Certificate2 CreateRoot(string subjectName, int validDays, bool exportable)
        {
            RSA rsa;
            if (IsWindows)
            {
                var p = new CngKeyCreationParameters();
                p.ExportPolicy = exportable ? CngExportPolicies.AllowExport : CngExportPolicies.None;
                p.KeyCreationOptions = CngKeyCreationOptions.None;      // per-user key
                p.KeyUsage = CngKeyUsages.AllUsages;
                p.Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
                p.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
                var key = CngKey.Create(CngAlgorithm.Rsa, KeyNamePrefix + Guid.NewGuid().ToString("N"), p);
                rsa = new RSACng(key);
            }
            else
            {
                rsa = NewRsa(2048);
            }
            var dn = new X500DistinguishedName("CN=" + subjectName + ", O=ProxyCapture (local debugging CA)");
            var req = new CertificateRequest(dn, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddDays(validDays));
            try { if (IsWindows) cert.FriendlyName = FriendlyName; } catch { }
            return cert;
        }

        /// <summary>Deletes the persisted CNG key behind a CA certificate (Windows only; no-op otherwise).</summary>
        public static bool DeletePersistedKey(X509Certificate2 cert)
        {
            if (!IsWindows || cert == null || !cert.HasPrivateKey) return false;
            try
            {
                var rsa = cert.GetRSAPrivateKey() as RSACng;
                if (rsa != null && rsa.Key != null && !string.IsNullOrEmpty(rsa.Key.KeyName))
                {
                    rsa.Key.Delete();
                    return true;
                }
            }
            catch (CryptographicException) { }
            return false;
        }

        static byte[] AuthorityKeyIdentifier(X509Certificate2 issuer)
        {
            foreach (var ext in issuer.Extensions)
            {
                var ski = ext as X509SubjectKeyIdentifierExtension;
                if (ski == null) continue;
                byte[] id = HexToBytes(ski.SubjectKeyIdentifier);
                // SEQUENCE { [0] IMPLICIT OCTET STRING keyIdentifier }
                var inner = new byte[2 + id.Length];
                inner[0] = 0x80; inner[1] = (byte)id.Length;
                Buffer.BlockCopy(id, 0, inner, 2, id.Length);
                var seq = new byte[2 + inner.Length];
                seq[0] = 0x30; seq[1] = (byte)inner.Length;
                Buffer.BlockCopy(inner, 0, seq, 2, inner.Length);
                return seq;
            }
            return null;
        }

        static byte[] HexToBytes(string hex)
        {
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return b;
        }

        public X509Certificate2 GetLeaf(string host)
        {
            X509Certificate2 c;
            if (_cache.TryGetValue(host, out c)) return c;
            lock (_createLock)
            {
                if (_cache.TryGetValue(host, out c)) return c;
                c = CreateLeaf(host);
                _cache[host] = c;
                return c;
            }
        }

        public X509Certificate2 CreateLeaf(string host)
        {
            string cn = host.Length > 64 ? host.Substring(0, 64) : host;
            var req = new CertificateRequest(new X500DistinguishedName("CN=" + cn.Replace(",", "") + ", O=ProxyCapture"), _leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            IPAddress ip;
            if (IPAddress.TryParse(host.Trim('[', ']'), out ip)) san.AddIpAddress(ip);
            else san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build(false));
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            var eku = new OidCollection();
            eku.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            byte[] aki = AuthorityKeyIdentifier(_ca);
            if (aki != null) req.CertificateExtensions.Add(new X509Extension("2.5.29.35", aki, false));

            DateTimeOffset now = DateTimeOffset.UtcNow;
            DateTimeOffset notAfter = now.AddDays(30);
            DateTimeOffset caNotAfter = new DateTimeOffset(_ca.NotAfter.ToUniversalTime());
            if (notAfter > caNotAfter) notAfter = caNotAfter;
            using (var signed = req.Create(_ca, now.AddDays(-1), notAfter, RandomSerial()))
            {
                var withKey = signed.CopyWithPrivateKey(_leafKey);
                // Schannel cannot use an ephemeral key handle; round-trip through PFX. Without PersistKeySet the
                // temporary key container is removed when the certificate is disposed.
                string pw = Guid.NewGuid().ToString("N");
                byte[] pfx = withKey.Export(X509ContentType.Pfx, pw);
                withKey.Dispose();
                return new X509Certificate2(pfx, pw, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
            }
        }

        public void Dispose()
        {
            foreach (var kv in _cache) { try { kv.Value.Dispose(); } catch { } }
            _cache.Clear();
            try { _leafKey.Dispose(); } catch { }
        }

        public static string Describe(X509Certificate cert)
        {
            if (cert == null) return null;
            var c2 = cert as X509Certificate2 ?? new X509Certificate2(cert);
            return "subject=" + c2.Subject + "; issuer=" + c2.Issuer + "; notAfter=" + c2.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd") + "; thumbprint=" + c2.Thumbprint;
        }
    }

    public static class TlsHelper
    {
        static readonly Type ServerOptionsType = Type.GetType("System.Net.Security.SslServerAuthenticationOptions, System.Net.Security", false);
        static readonly Type ClientOptionsType = Type.GetType("System.Net.Security.SslClientAuthenticationOptions, System.Net.Security", false);
        static readonly Type AlpnType = Type.GetType("System.Net.Security.SslApplicationProtocol, System.Net.Security", false);

        /// <summary>True when the runtime supports ALPN (pwsh 7 / .NET Core). On .NET Framework no ALPN is sent at all,
        /// so peers fall back to HTTP/1.1 as well.</summary>
        public static bool AlpnSupported { get { return ServerOptionsType != null && ClientOptionsType != null && AlpnType != null; } }

        static object Http11List()
        {
            var listType = typeof(List<>).MakeGenericType(AlpnType);
            var list = Activator.CreateInstance(listType);
            object http11 = AlpnType.GetField("Http11", BindingFlags.Public | BindingFlags.Static).GetValue(null);
            listType.GetMethod("Add").Invoke(list, new[] { http11 });
            return list;
        }

        static void Set(object target, string prop, object value)
        {
            target.GetType().GetProperty(prop).SetValue(target, value, null);
        }

        static string NegotiatedAlpn(SslStream s)
        {
            var p = typeof(SslStream).GetProperty("NegotiatedApplicationProtocol");
            if (p == null) return null;
            object v = p.GetValue(s, null);
            string str = v == null ? null : v.ToString();
            return string.IsNullOrEmpty(str) ? null : str;
        }

        static void Invoke(SslStream s, string syncName, string asyncName, object options)
        {
            var sync = typeof(SslStream).GetMethod(syncName, new[] { options.GetType() });
            try
            {
                if (sync != null) { sync.Invoke(s, new[] { options }); return; }
                var async = typeof(SslStream).GetMethod(asyncName, new[] { options.GetType(), typeof(System.Threading.CancellationToken) });
                var task = (System.Threading.Tasks.Task)async.Invoke(s, new[] { options, (object)System.Threading.CancellationToken.None });
                task.GetAwaiter().GetResult();
            }
            catch (TargetInvocationException tie)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(tie.InnerException).Throw();
            }
        }

        public static string Describe(SslStream s)
        {
            var sb = new StringBuilder();
            sb.Append(s.SslProtocol);
            var cs = typeof(SslStream).GetProperty("NegotiatedCipherSuite");
            if (cs != null) { try { sb.Append(' ').Append(cs.GetValue(s, null)); } catch { } }
            else sb.Append(' ').Append(s.CipherAlgorithm).Append('/').Append(s.HashAlgorithm);
            string alpn = NegotiatedAlpn(s);
            sb.Append("; alpn=").Append(alpn ?? "none");
            return sb.ToString();
        }

        /// <summary>Server side towards the client. Only http/1.1 is offered via ALPN.</summary>
        public static SslStream AuthenticateAsServer(System.IO.Stream inner, X509Certificate2 cert)
        {
            var ssl = new SslStream(inner, false);
            if (AlpnSupported)
            {
                var o = Activator.CreateInstance(ServerOptionsType);
                Set(o, "ServerCertificate", cert);
                Set(o, "ClientCertificateRequired", false);
                Set(o, "EnabledSslProtocols", SslProtocols.None);
                Set(o, "ApplicationProtocols", Http11List());
                Invoke(ssl, "AuthenticateAsServer", "AuthenticateAsServerAsync", o);
            }
            else
            {
                ssl.AuthenticateAsServer(cert, false, SslProtocols.None, false);
            }
            return ssl;
        }

        /// <summary>Client side towards the origin, with SNI = host and only http/1.1 offered via ALPN.</summary>
        public static SslStream AuthenticateAsClient(System.IO.Stream inner, string host, RemoteCertificateValidationCallback validate)
        {
            SslStream ssl;
            string sni = host.Trim('[', ']');
            if (AlpnSupported)
            {
                ssl = new SslStream(inner, false);
                var o = Activator.CreateInstance(ClientOptionsType);
                Set(o, "TargetHost", sni);
                Set(o, "EnabledSslProtocols", SslProtocols.None);
                Set(o, "ApplicationProtocols", Http11List());
                Set(o, "RemoteCertificateValidationCallback", validate);
                Invoke(ssl, "AuthenticateAsClient", "AuthenticateAsClientAsync", o);
            }
            else
            {
                ssl = new SslStream(inner, false, validate);
                ssl.AuthenticateAsClient(sni, null, SslProtocols.None, false);
            }
            return ssl;
        }

        public static string DescribePolicyErrors(SslPolicyErrors errors, X509Chain chain)
        {
            if (errors == SslPolicyErrors.None) return null;
            var sb = new StringBuilder(errors.ToString());
            if (chain != null)
            {
                foreach (var st in chain.ChainStatus)
                    if (st.Status != X509ChainStatusFlags.NoError)
                        sb.Append("; ").Append(st.Status).Append(": ").Append((st.StatusInformation ?? "").Trim());
            }
            return sb.ToString();
        }
    }
}
