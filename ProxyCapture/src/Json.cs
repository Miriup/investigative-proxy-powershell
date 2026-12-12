// Copyright 2026 Dirk Tilger <dirk@systemication.com>
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (see LICENSE). Distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

// ProxyCapture - minimal JSON writer/reader (no dependency on System.Web.Extensions / System.Text.Json).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace ProxyCapture
{
    public sealed class JsonOut
    {
        readonly TextWriter _w;
        readonly bool _pretty;
        readonly Stack<bool> _first = new Stack<bool>();
        bool _afterName;
        int _depth;

        public JsonOut(TextWriter w, bool pretty) { _w = w; _pretty = pretty; }

        void Newline()
        {
            if (!_pretty) return;
            _w.Write('\n');
            for (int i = 0; i < _depth; i++) _w.Write("  ");
        }

        void BeforeValue()
        {
            if (_afterName) { _afterName = false; return; }
            if (_first.Count > 0)
            {
                if (!_first.Peek()) _w.Write(',');
                _first.Pop(); _first.Push(false);
                Newline();
            }
        }

        public JsonOut BeginObject() { BeforeValue(); _w.Write('{'); _first.Push(true); _depth++; return this; }
        public JsonOut EndObject() { bool empty = _first.Pop(); _depth--; if (!empty) Newline(); _w.Write('}'); return this; }
        public JsonOut BeginArray() { BeforeValue(); _w.Write('['); _first.Push(true); _depth++; return this; }
        public JsonOut EndArray() { bool empty = _first.Pop(); _depth--; if (!empty) Newline(); _w.Write(']'); return this; }

        public JsonOut Name(string name)
        {
            BeforeValue();
            WriteString(_w, name);
            _w.Write(_pretty ? ": " : ":");
            _afterName = true;
            return this;
        }

        public JsonOut Value(string s) { BeforeValue(); if (s == null) _w.Write("null"); else WriteString(_w, s); return this; }
        public JsonOut Value(long v) { BeforeValue(); _w.Write(v.ToString(CultureInfo.InvariantCulture)); return this; }
        public JsonOut Value(bool v) { BeforeValue(); _w.Write(v ? "true" : "false"); return this; }
        public JsonOut Value(double v)
        {
            BeforeValue();
            if (double.IsNaN(v) || double.IsInfinity(v)) _w.Write("-1");
            else _w.Write(Math.Round(v, 3).ToString("0.###", CultureInfo.InvariantCulture));
            return this;
        }
        public JsonOut Null() { BeforeValue(); _w.Write("null"); return this; }

        public JsonOut Prop(string name, string v) { return Name(name).Value(v); }
        public JsonOut Prop(string name, long v) { return Name(name).Value(v); }
        public JsonOut Prop(string name, bool v) { return Name(name).Value(v); }
        public JsonOut Prop(string name, double v) { return Name(name).Value(v); }

        public static void WriteString(TextWriter w, string s)
        {
            w.Write('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"': w.Write("\\\""); break;
                    case '\\': w.Write("\\\\"); break;
                    case '\n': w.Write("\\n"); break;
                    case '\r': w.Write("\\r"); break;
                    case '\t': w.Write("\\t"); break;
                    case '\b': w.Write("\\b"); break;
                    case '\f': w.Write("\\f"); break;
                    default:
                        if (c < 0x20 || c == '\u2028' || c == '\u2029' || (char.IsSurrogate(c) && !IsValidSurrogateAt(s, i)))
                            w.Write("\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else if (char.IsHighSurrogate(c)) { w.Write(c); w.Write(s[++i]); }
                        else w.Write(c);
                        break;
                }
            }
            w.Write('"');
        }

        static bool IsValidSurrogateAt(string s, int i)
        {
            if (char.IsHighSurrogate(s[i])) return i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]);
            return false; // lone low surrogate (a valid low is consumed with its high)
        }

        public static string Escape(string s)
        {
            var sw = new StringWriter(CultureInfo.InvariantCulture);
            WriteString(sw, s);
            return sw.ToString();
        }
    }

    /// <summary>Parses JSON into Dictionary&lt;string,object&gt; / List&lt;object&gt; / string / double / bool / null.</summary>
    public sealed class MiniJson
    {
        readonly string _s;
        int _i;

        MiniJson(string s) { _s = s; }

        public static object Parse(string json)
        {
            var p = new MiniJson(json);
            p.Ws();
            object v = p.ReadValue();
            p.Ws();
            if (p._i != p._s.Length) throw p.Err("Unexpected trailing characters");
            return v;
        }

        FormatException Err(string msg) { return new FormatException(msg + " at offset " + _i); }

        void Ws() { while (_i < _s.Length && (_s[_i] == ' ' || _s[_i] == '\t' || _s[_i] == '\r' || _s[_i] == '\n' || _s[_i] == '\uFEFF')) _i++; }

        object ReadValue()
        {
            if (_i >= _s.Length) throw Err("Unexpected end");
            char c = _s[_i];
            if (c == '{') return ReadObject();
            if (c == '[') return ReadArray();
            if (c == '"') return ReadString();
            if (c == 't' && Lit("true")) return true;
            if (c == 'f' && Lit("false")) return false;
            if (c == 'n' && Lit("null")) return null;
            return ReadNumber();
        }

        bool Lit(string l)
        {
            if (string.CompareOrdinal(_s, _i, l, 0, l.Length) == 0) { _i += l.Length; return true; }
            throw Err("Invalid literal");
        }

        Dictionary<string, object> ReadObject()
        {
            var d = new Dictionary<string, object>(StringComparer.Ordinal);
            _i++; Ws();
            if (_i < _s.Length && _s[_i] == '}') { _i++; return d; }
            while (true)
            {
                Ws();
                if (_i >= _s.Length || _s[_i] != '"') throw Err("Expected property name");
                string k = ReadString();
                Ws();
                if (_i >= _s.Length || _s[_i] != ':') throw Err("Expected ':'");
                _i++; Ws();
                d[k] = ReadValue();
                Ws();
                if (_i >= _s.Length) throw Err("Unexpected end in object");
                if (_s[_i] == ',') { _i++; continue; }
                if (_s[_i] == '}') { _i++; return d; }
                throw Err("Expected ',' or '}'");
            }
        }

        List<object> ReadArray()
        {
            var l = new List<object>();
            _i++; Ws();
            if (_i < _s.Length && _s[_i] == ']') { _i++; return l; }
            while (true)
            {
                Ws();
                l.Add(ReadValue());
                Ws();
                if (_i >= _s.Length) throw Err("Unexpected end in array");
                if (_s[_i] == ',') { _i++; continue; }
                if (_s[_i] == ']') { _i++; return l; }
                throw Err("Expected ',' or ']'");
            }
        }

        string ReadString()
        {
            _i++;
            var sb = new StringBuilder();
            while (true)
            {
                if (_i >= _s.Length) throw Err("Unterminated string");
                char c = _s[_i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (_i >= _s.Length) throw Err("Bad escape");
                char e = _s[_i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        if (_i + 4 > _s.Length) throw Err("Bad \\u escape");
                        sb.Append((char)int.Parse(_s.Substring(_i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture));
                        _i += 4;
                        break;
                    default: throw Err("Bad escape");
                }
            }
        }

        object ReadNumber()
        {
            int start = _i;
            while (_i < _s.Length && "+-0123456789.eE".IndexOf(_s[_i]) >= 0) _i++;
            if (start == _i) throw Err("Unexpected character '" + _s[_i] + "'");
            return double.Parse(_s.Substring(start, _i - start), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        // helpers for navigating parsed data
        public static Dictionary<string, object> Obj(object o, string key)
        {
            var d = o as Dictionary<string, object>;
            object v;
            return d != null && d.TryGetValue(key, out v) ? v as Dictionary<string, object> : null;
        }
        public static List<object> Arr(object o, string key)
        {
            var d = o as Dictionary<string, object>;
            object v;
            return d != null && d.TryGetValue(key, out v) ? v as List<object> : null;
        }
        public static string Str(object o, string key)
        {
            var d = o as Dictionary<string, object>;
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return null;
            if (v is double) return ((double)v).ToString(CultureInfo.InvariantCulture);
            if (v is bool) return ((bool)v) ? "true" : "false";
            return v as string;
        }
        public static double Num(object o, string key, double dflt)
        {
            var d = o as Dictionary<string, object>;
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return dflt;
            if (v is double) return (double)v;
            double r;
            return double.TryParse(v as string, NumberStyles.Float, CultureInfo.InvariantCulture, out r) ? r : dflt;
        }
        public static bool Bool(object o, string key)
        {
            var d = o as Dictionary<string, object>;
            object v;
            return d != null && d.TryGetValue(key, out v) && v is bool && (bool)v;
        }
    }
}
