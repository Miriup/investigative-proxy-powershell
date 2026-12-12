// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - HTTP authentication: handshake inspection for the log, Basic and SSPI (Negotiate/NTLM) clients.
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxyCapture
{
    /// <summary>Describes Authorization / WWW-Authenticate values without revealing secrets.</summary>
    public static class AuthInspector
    {
        static readonly byte[] NtlmSig = Encoding.ASCII.GetBytes("NTLMSSP\0");
        static readonly byte[] KerberosOid = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };     // 1.2.840.113554.1.2.2
        static readonly byte[] MsKerberosOid = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02 };   // 1.2.840.48018.1.2.2

        public static string Scheme(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string v = value.Trim();
            int sp = v.IndexOf(' ');
            return sp < 0 ? v : v.Substring(0, sp);
        }

        static int IndexOf(byte[] hay, byte[] needle)
        {
            for (int i = 0; i + needle.Length <= hay.Length; i++)
            {
                int k = 0;
                while (k < needle.Length && hay[i + k] == needle[k]) k++;
                if (k == needle.Length) return i;
            }
            return -1;
        }

        /// <summary>E.g. "NTLM type 1", "Negotiate (NTLM type 3)", "Negotiate (Kerberos)", "Bearer", "Basic".</summary>
        public static string Describe(string value)
        {
            string scheme = Scheme(value);
            if (scheme == null) return null;
            string token = value.Trim().Length > scheme.Length ? value.Trim().Substring(scheme.Length).Trim() : "";
            string lower = scheme.ToLowerInvariant();
            if ((lower == "ntlm" || lower == "negotiate") && token.Length > 0 && token.IndexOf('=') != 0)
            {
                byte[] b = null;
                try { b = Convert.FromBase64String(token); } catch { }
                if (b != null)
                {
                    int i = IndexOf(b, NtlmSig);
                    string inner = null;
                    if (i >= 0 && i + 12 <= b.Length) inner = "NTLM type " + BitConverter.ToInt32(b, i + 8);
                    else if (IndexOf(b, KerberosOid) >= 0 || IndexOf(b, MsKerberosOid) >= 0) inner = "Kerberos";
                    else if (lower == "negotiate") inner = "SPNEGO";
                    if (inner != null) return lower == "ntlm" ? inner : scheme + " (" + inner + ")";
                }
            }
            return scheme;
        }

        public static bool IsConnectionBound(string scheme)
        {
            if (scheme == null) return false;
            string s = scheme.ToLowerInvariant();
            return s == "ntlm" || s == "negotiate" || s == "kerberos";
        }
    }

    public interface IAuthenticator : IDisposable
    {
        string Scheme { get; }
        /// <summary>Returns the next header value (e.g. "NTLM TlRM..."), or null when no further token is produced.</summary>
        string NextHeaderValue(string challengeToken);
        bool IsConnectionBound { get; }
    }

    public sealed class BasicAuthenticator : IAuthenticator
    {
        readonly NetworkCredential _cred;
        public BasicAuthenticator(NetworkCredential cred) { _cred = cred; }
        public string Scheme { get { return "Basic"; } }
        public bool IsConnectionBound { get { return false; } }
        public string NextHeaderValue(string challengeToken)
        {
            string user = string.IsNullOrEmpty(_cred.Domain) ? _cred.UserName : _cred.Domain + "\\" + _cred.UserName;
            return "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + _cred.Password));
        }
        public void Dispose() { }
    }

    public enum AuthMode { None, Auto, Negotiate, NTLM, Basic }

    public static class AuthSelector
    {
        /// <summary>Chooses an authenticator for the offered challenges (Negotiate &gt; NTLM &gt; Basic), limited by mode.</summary>
        public static IAuthenticator Select(List<string> challenges, AuthMode mode, NetworkCredential cred, string spnHost, out string chosenScheme, out string why)
        {
            chosenScheme = null; why = null;
            if (mode == AuthMode.None) { why = "authentication disabled"; return null; }
            var offered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var c in challenges) { var s = AuthInspector.Scheme(c); if (s != null) offered.Add(s); }
            var order = new List<string>();
            if (mode == AuthMode.Auto) { order.Add("Negotiate"); order.Add("NTLM"); order.Add("Basic"); }
            else order.Add(mode.ToString());
            foreach (var scheme in order)
            {
                if (!offered.Contains(scheme)) continue;
                if (scheme == "Basic")
                {
                    if (cred == null || string.IsNullOrEmpty(cred.UserName)) { why = "Basic offered but no credential given"; continue; }
                    chosenScheme = "Basic";
                    return new BasicAuthenticator(cred);
                }
                if (!SspiAuthenticator.IsSupported) { why = scheme + " needs Windows SSPI (not available on this platform)"; continue; }
                chosenScheme = scheme;
                return new SspiAuthenticator(scheme, "HTTP/" + spnHost, cred);
            }
            if (why == null) why = "no supported scheme offered (" + string.Join(", ", new List<string>(offered).ToArray()) + ")";
            return null;
        }
    }

    /// <summary>Windows SSPI client for Negotiate/NTLM, using the logged-on user's credentials or an explicit one.</summary>
    public sealed class SspiAuthenticator : IAuthenticator
    {
        [StructLayout(LayoutKind.Sequential)]
        struct SecHandle { public IntPtr Lower; public IntPtr Upper; }

        [StructLayout(LayoutKind.Sequential)]
        struct SecBuffer { public int cbBuffer; public int BufferType; public IntPtr pvBuffer; }

        [StructLayout(LayoutKind.Sequential)]
        struct SecBufferDesc { public int ulVersion; public int cBuffers; public IntPtr pBuffers; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct SecWinntAuthIdentity
        {
            public string User; public int UserLength;
            public string Domain; public int DomainLength;
            public string Password; public int PasswordLength;
            public int Flags;
        }

        [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "AcquireCredentialsHandleW")]
        static extern int AcquireCredentialsHandle(string principal, string package, int credentialUse, IntPtr logonId,
            IntPtr authData, IntPtr getKeyFn, IntPtr getKeyArg, ref SecHandle credential, out long expiry);

        [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "AcquireCredentialsHandleW")]
        static extern int AcquireCredentialsHandleExplicit(string principal, string package, int credentialUse, IntPtr logonId,
            ref SecWinntAuthIdentity authData, IntPtr getKeyFn, IntPtr getKeyArg, ref SecHandle credential, out long expiry);

        [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "InitializeSecurityContextW")]
        static extern int InitializeSecurityContextFirst(ref SecHandle credential, IntPtr context, string targetName, int contextReq,
            int reserved1, int targetDataRep, IntPtr input, int reserved2, ref SecHandle newContext, ref SecBufferDesc output,
            out int contextAttr, out long expiry);

        [DllImport("secur32.dll", CharSet = CharSet.Unicode, EntryPoint = "InitializeSecurityContextW")]
        static extern int InitializeSecurityContextNext(ref SecHandle credential, ref SecHandle context, string targetName, int contextReq,
            int reserved1, int targetDataRep, ref SecBufferDesc input, int reserved2, ref SecHandle newContext, ref SecBufferDesc output,
            out int contextAttr, out long expiry);

        [DllImport("secur32.dll")] static extern int FreeContextBuffer(IntPtr buffer);
        [DllImport("secur32.dll")] static extern int DeleteSecurityContext(ref SecHandle context);
        [DllImport("secur32.dll")] static extern int FreeCredentialsHandle(ref SecHandle credential);

        const int SECPKG_CRED_OUTBOUND = 2;
        const int SECURITY_NATIVE_DREP = 0x10;
        const int ISC_REQ_ALLOCATE_MEMORY = 0x100;
        const int ISC_REQ_CONNECTION = 0x800;
        const int SECBUFFER_TOKEN = 2;
        const int SEC_E_OK = 0;
        const int SEC_I_CONTINUE_NEEDED = 0x00090312;

        public static bool IsSupported { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        readonly string _package;
        readonly string _target;
        SecHandle _cred;
        SecHandle _ctx;
        bool _haveCtx;
        bool _done;

        public SspiAuthenticator(string package, string targetName, NetworkCredential explicitCred)
        {
            if (!IsSupported) throw new PlatformNotSupportedException("SSPI is only available on Windows");
            _package = package;
            _target = targetName;
            long expiry;
            int rc;
            if (explicitCred != null && !string.IsNullOrEmpty(explicitCred.UserName))
            {
                var id = new SecWinntAuthIdentity();
                id.User = explicitCred.UserName; id.UserLength = id.User.Length;
                id.Domain = explicitCred.Domain ?? ""; id.DomainLength = id.Domain.Length;
                id.Password = explicitCred.Password ?? ""; id.PasswordLength = id.Password.Length;
                id.Flags = 2; // SEC_WINNT_AUTH_IDENTITY_UNICODE
                rc = AcquireCredentialsHandleExplicit(null, package, SECPKG_CRED_OUTBOUND, IntPtr.Zero, ref id, IntPtr.Zero, IntPtr.Zero, ref _cred, out expiry);
            }
            else
            {
                rc = AcquireCredentialsHandle(null, package, SECPKG_CRED_OUTBOUND, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ref _cred, out expiry);
            }
            if (rc != SEC_E_OK) throw new InvalidOperationException("AcquireCredentialsHandle(" + package + ") failed: 0x" + rc.ToString("X8"));
        }

        public string Scheme { get { return _package; } }
        public bool IsConnectionBound { get { return true; } }

        public string NextHeaderValue(string challengeToken)
        {
            if (_done) return null;
            byte[] input = string.IsNullOrEmpty(challengeToken) ? null : Convert.FromBase64String(challengeToken);
            if (_haveCtx && input == null) return null; // server did not continue the handshake

            var outBuf = new SecBuffer { cbBuffer = 0, BufferType = SECBUFFER_TOKEN, pvBuffer = IntPtr.Zero };
            IntPtr outBufPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecBuffer)));
            IntPtr inBufPtr = IntPtr.Zero, inData = IntPtr.Zero;
            try
            {
                Marshal.StructureToPtr(outBuf, outBufPtr, false);
                var outDesc = new SecBufferDesc { ulVersion = 0, cBuffers = 1, pBuffers = outBufPtr };
                int attrs; long expiry; int rc;
                int req = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION;
                if (!_haveCtx)
                {
                    rc = InitializeSecurityContextFirst(ref _cred, IntPtr.Zero, _target, req, 0, SECURITY_NATIVE_DREP, IntPtr.Zero, 0, ref _ctx, ref outDesc, out attrs, out expiry);
                    _haveCtx = true;
                }
                else
                {
                    inData = Marshal.AllocHGlobal(input.Length);
                    Marshal.Copy(input, 0, inData, input.Length);
                    var inBuf = new SecBuffer { cbBuffer = input.Length, BufferType = SECBUFFER_TOKEN, pvBuffer = inData };
                    inBufPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(SecBuffer)));
                    Marshal.StructureToPtr(inBuf, inBufPtr, false);
                    var inDesc = new SecBufferDesc { ulVersion = 0, cBuffers = 1, pBuffers = inBufPtr };
                    rc = InitializeSecurityContextNext(ref _cred, ref _ctx, _target, req, 0, SECURITY_NATIVE_DREP, ref inDesc, 0, ref _ctx, ref outDesc, out attrs, out expiry);
                }
                if (rc != SEC_E_OK && rc != SEC_I_CONTINUE_NEEDED)
                    throw new InvalidOperationException("InitializeSecurityContext(" + _package + ", " + _target + ") failed: 0x" + rc.ToString("X8"));
                if (rc == SEC_E_OK) _done = true;
                var result = (SecBuffer)Marshal.PtrToStructure(outBufPtr, typeof(SecBuffer));
                if (result.cbBuffer == 0 || result.pvBuffer == IntPtr.Zero) return null;
                var token = new byte[result.cbBuffer];
                Marshal.Copy(result.pvBuffer, token, 0, token.Length);
                FreeContextBuffer(result.pvBuffer);
                return _package + " " + Convert.ToBase64String(token);
            }
            finally
            {
                Marshal.FreeHGlobal(outBufPtr);
                if (inBufPtr != IntPtr.Zero) Marshal.FreeHGlobal(inBufPtr);
                if (inData != IntPtr.Zero) Marshal.FreeHGlobal(inData);
            }
        }

        public void Dispose()
        {
            if (_haveCtx) { DeleteSecurityContext(ref _ctx); _haveCtx = false; }
            if (_cred.Lower != IntPtr.Zero || _cred.Upper != IntPtr.Zero) { FreeCredentialsHandle(ref _cred); _cred = new SecHandle(); }
        }

        /// <summary>Extracts the token for the given scheme from a list of challenge header values.</summary>
        public static string ChallengeToken(List<string> challenges, string scheme)
        {
            foreach (var c in challenges)
            {
                string v = c.Trim();
                if (v.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) && (v.Length == scheme.Length || v[scheme.Length] == ' '))
                    return v.Length > scheme.Length ? v.Substring(scheme.Length).Trim() : null;
            }
            return null;
        }
    }
}
