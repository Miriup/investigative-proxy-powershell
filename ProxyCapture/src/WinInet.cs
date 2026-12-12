// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - WinINET per-user proxy settings (read/write/notify), PAC resolution via WinHTTP,
// and a last-resort guard that restores the settings when the process exits or the console window is closed.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace ProxyCapture
{
    public sealed class WinInetProxySettings
    {
        public int Flags;              // PROXY_TYPE_* bit set
        public string ProxyServer;
        public string ProxyBypass;
        public string AutoConfigUrl;
        public int AutoDiscoveryFlags;

        public const int PROXY_TYPE_DIRECT = 1, PROXY_TYPE_PROXY = 2, PROXY_TYPE_AUTO_PROXY_URL = 4, PROXY_TYPE_AUTO_DETECT = 8;

        public bool UsesProxy { get { return (Flags & PROXY_TYPE_PROXY) != 0 && !string.IsNullOrEmpty(ProxyServer); } }
        public bool UsesPac { get { return (Flags & PROXY_TYPE_AUTO_PROXY_URL) != 0 && !string.IsNullOrEmpty(AutoConfigUrl); } }
        public bool UsesAutoDetect { get { return (Flags & PROXY_TYPE_AUTO_DETECT) != 0; } }

        public override string ToString()
        {
            return "Flags=" + Flags + " ProxyServer=" + (ProxyServer ?? "") + " Bypass=" + (ProxyBypass ?? "") +
                   " AutoConfigUrl=" + (AutoConfigUrl ?? "") + " AutoDetect=" + UsesAutoDetect;
        }
    }

    public static class WinInet
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct INTERNET_PER_CONN_OPTION_LIST
        {
            public int dwSize;
            public IntPtr pszConnection;
            public int dwOptionCount;
            public int dwOptionError;
            public IntPtr pOptions;
        }

        // dwOption followed by a pointer-sized union (DWORD / LPWSTR / FILETIME); sequential layout pads correctly on x86 and x64.
        [StructLayout(LayoutKind.Sequential)]
        struct INTERNET_PER_CONN_OPTION
        {
            public int dwOption;
            public IntPtr Value;
        }

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "InternetQueryOptionW")]
        static extern bool InternetQueryOption(IntPtr hInternet, int dwOption, ref INTERNET_PER_CONN_OPTION_LIST lpBuffer, ref int lpdwBufferLength);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "InternetSetOptionW")]
        static extern bool InternetSetOption(IntPtr hInternet, int dwOption, ref INTERNET_PER_CONN_OPTION_LIST lpBuffer, int dwBufferLength);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "InternetSetOptionW")]
        static extern bool InternetSetOptionNull(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

        [DllImport("kernel32.dll")]
        static extern IntPtr GlobalFree(IntPtr hMem);

        const int INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        const int INTERNET_OPTION_REFRESH = 37;
        const int INTERNET_OPTION_PROXY_SETTINGS_CHANGED = 95;
        const int INTERNET_PER_CONN_FLAGS = 1, INTERNET_PER_CONN_PROXY_SERVER = 2, INTERNET_PER_CONN_PROXY_BYPASS = 3,
                  INTERNET_PER_CONN_AUTOCONFIG_URL = 4, INTERNET_PER_CONN_AUTODISCOVERY_FLAGS = 5, INTERNET_PER_CONN_FLAGS_UI = 10;

        public static bool IsSupported { get { return Environment.OSVersion.Platform == PlatformID.Win32NT; } }

        static void Require()
        {
            if (!IsSupported) throw new PlatformNotSupportedException("WinINET proxy settings are only available on Windows");
        }

        public static WinInetProxySettings Query()
        {
            Require();
            // FLAGS_UI reflects what the user configured (Windows 7+); fall back to FLAGS if it is rejected.
            var s = QueryWith(INTERNET_PER_CONN_FLAGS_UI);
            return s ?? QueryWith(INTERNET_PER_CONN_FLAGS);
        }

        static WinInetProxySettings QueryWith(int flagsOption)
        {
            int[] ids = { flagsOption, INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_AUTODISCOVERY_FLAGS };
            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION));
            IntPtr opts = Marshal.AllocHGlobal(optSize * ids.Length);
            try
            {
                for (int i = 0; i < ids.Length; i++)
                {
                    var o = new INTERNET_PER_CONN_OPTION { dwOption = ids[i], Value = IntPtr.Zero };
                    Marshal.StructureToPtr(o, new IntPtr(opts.ToInt64() + i * optSize), false);
                }
                var list = new INTERNET_PER_CONN_OPTION_LIST();
                list.dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LIST));
                list.pszConnection = IntPtr.Zero;
                list.dwOptionCount = ids.Length;
                list.pOptions = opts;
                int size = list.dwSize;
                if (!InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref size)) return null;
                var r = new WinInetProxySettings();
                for (int i = 0; i < ids.Length; i++)
                {
                    var o = (INTERNET_PER_CONN_OPTION)Marshal.PtrToStructure(new IntPtr(opts.ToInt64() + i * optSize), typeof(INTERNET_PER_CONN_OPTION));
                    switch (i)
                    {
                        case 0: r.Flags = o.Value.ToInt32(); break;
                        case 1: r.ProxyServer = TakeString(o.Value); break;
                        case 2: r.ProxyBypass = TakeString(o.Value); break;
                        case 3: r.AutoConfigUrl = TakeString(o.Value); break;
                        case 4: r.AutoDiscoveryFlags = o.Value.ToInt32(); break;
                    }
                }
                return r;
            }
            finally { Marshal.FreeHGlobal(opts); }
        }

        static string TakeString(IntPtr p)
        {
            if (p == IntPtr.Zero) return null;
            string s = Marshal.PtrToStringUni(p);
            GlobalFree(p);
            return s;
        }

        public static void Apply(WinInetProxySettings s)
        {
            Require();
            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION));
            var strings = new List<IntPtr>();
            IntPtr opts = Marshal.AllocHGlobal(optSize * 4);
            try
            {
                // null and "" both mean "not set": PowerShell turns $null into "" for string fields.
                Func<string, IntPtr> str = v => { if (string.IsNullOrEmpty(v)) return IntPtr.Zero; var p = Marshal.StringToHGlobalUni(v); strings.Add(p); return p; };
                var items = new[]
                {
                    new INTERNET_PER_CONN_OPTION { dwOption = INTERNET_PER_CONN_FLAGS, Value = new IntPtr(s.Flags) },
                    new INTERNET_PER_CONN_OPTION { dwOption = INTERNET_PER_CONN_PROXY_SERVER, Value = str(s.ProxyServer) },
                    new INTERNET_PER_CONN_OPTION { dwOption = INTERNET_PER_CONN_PROXY_BYPASS, Value = str(s.ProxyBypass) },
                    new INTERNET_PER_CONN_OPTION { dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL, Value = str(s.AutoConfigUrl) },
                };
                for (int i = 0; i < items.Length; i++)
                    Marshal.StructureToPtr(items[i], new IntPtr(opts.ToInt64() + i * optSize), false);
                var list = new INTERNET_PER_CONN_OPTION_LIST();
                list.dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LIST));
                list.pszConnection = IntPtr.Zero;
                list.dwOptionCount = items.Length;
                list.pOptions = opts;
                if (!InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, list.dwSize))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "InternetSetOption(PER_CONNECTION_OPTION) failed");
                NotifyChanged();
            }
            finally
            {
                foreach (var p in strings) Marshal.FreeHGlobal(p);
                Marshal.FreeHGlobal(opts);
            }
        }

        public static void NotifyChanged()
        {
            InternetSetOptionNull(IntPtr.Zero, INTERNET_OPTION_PROXY_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOptionNull(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOptionNull(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }

        // ---------------- PAC / WPAD resolution via WinHTTP ----------------

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINHTTP_AUTOPROXY_OPTIONS
        {
            public int dwFlags;
            public int dwAutoDetectFlags;
            public string lpszAutoConfigUrl;
            public IntPtr lpvReserved;
            public int dwReserved;
            public bool fAutoLogonIfChallenged;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WINHTTP_PROXY_INFO
        {
            public int dwAccessType;
            public IntPtr lpszProxy;
            public IntPtr lpszProxyBypass;
        }

        [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern IntPtr WinHttpOpen(string agent, int accessType, string proxyName, string proxyBypass, int flags);

        [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool WinHttpGetProxyForUrl(IntPtr session, string url, ref WINHTTP_AUTOPROXY_OPTIONS options, out WINHTTP_PROXY_INFO info);

        [DllImport("winhttp.dll")]
        static extern bool WinHttpCloseHandle(IntPtr h);

        /// <summary>Evaluates a PAC script (or WPAD auto-detection) for a URL. Returns e.g. "proxy:8080;proxy2:8080",
        /// or null for DIRECT.</summary>
        public static string ResolvePac(string url, string pacUrl, bool autoDetect)
        {
            Require();
            IntPtr session = WinHttpOpen("ProxyCapture", 1 /*NO_PROXY*/, null, null, 0);
            if (session == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "WinHttpOpen failed");
            try
            {
                var o = new WINHTTP_AUTOPROXY_OPTIONS();
                if (!string.IsNullOrEmpty(pacUrl)) { o.dwFlags = 2; /*CONFIG_URL*/ o.lpszAutoConfigUrl = pacUrl; }
                else if (autoDetect) { o.dwFlags = 1; /*AUTO_DETECT*/ o.dwAutoDetectFlags = 1 | 2; /*DHCP|DNS_A*/ }
                else return null;
                o.fAutoLogonIfChallenged = true;
                WINHTTP_PROXY_INFO info;
                if (!WinHttpGetProxyForUrl(session, url, ref o, out info))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "WinHttpGetProxyForUrl failed");
                string proxy = info.lpszProxy == IntPtr.Zero ? null : Marshal.PtrToStringUni(info.lpszProxy);
                if (info.lpszProxy != IntPtr.Zero) GlobalFree(info.lpszProxy);
                if (info.lpszProxyBypass != IntPtr.Zero) GlobalFree(info.lpszProxyBypass);
                return info.dwAccessType == 3 /*NAMED_PROXY*/ ? proxy : null;
            }
            finally { WinHttpCloseHandle(session); }
        }
    }

    /// <summary>Restores saved WinINET settings if the process exits or the console window is closed while armed.</summary>
    public static class SystemProxyGuard
    {
        delegate bool ConsoleCtrlHandler(int ctrlType);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetConsoleCtrlHandler(ConsoleCtrlHandler handler, bool add);

        static readonly object Lock = new object();
        static WinInetProxySettings _saved;
        static bool _hooked;
        static ConsoleCtrlHandler _handler; // keep the delegate alive

        public static bool IsArmed { get { lock (Lock) return _saved != null; } }

        public static void Arm(WinInetProxySettings saved)
        {
            lock (Lock)
            {
                _saved = saved;
                if (_hooked || !WinInet.IsSupported) return;
                AppDomain.CurrentDomain.ProcessExit += (s, e) => RestoreNow();
                _handler = OnCtrl;
                try { SetConsoleCtrlHandler(_handler, true); } catch { }
                _hooked = true;
            }
        }

        public static void Disarm() { lock (Lock) _saved = null; }

        static bool OnCtrl(int ctrlType)
        {
            // 2 = CTRL_CLOSE_EVENT, 5 = CTRL_LOGOFF_EVENT, 6 = CTRL_SHUTDOWN_EVENT. Ctrl+C (0) is handled by the console loop.
            if (ctrlType == 2 || ctrlType == 5 || ctrlType == 6) RestoreNow();
            return false;
        }

        public static bool RestoreNow()
        {
            WinInetProxySettings s;
            lock (Lock) { s = _saved; _saved = null; }
            if (s == null) return false;
            try { WinInet.Apply(s); return true; } catch { return false; }
        }
    }
}
