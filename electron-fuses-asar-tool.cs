using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ElectronFuseAsarTool
{
    static class Fuses
    {
        public static readonly byte[] Sentinel = Encoding.ASCII.GetBytes("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
        public const byte Version1 = 0x01;
        public const byte Disable = 0x30;
        public const byte Enable = 0x31;
        public const byte Removed = 0x72;
        public const byte Inherit = 0x90;

        public static readonly string[] Names = new string[]
        {
            "RunAsNode",
            "EnableCookieEncryption",
            "EnableNodeOptionsEnvironmentVariable",
            "EnableNodeCliInspectArguments",
            "EnableEmbeddedAsarIntegrityValidation",
            "OnlyLoadAppFromAsar",
            "LoadBrowserProcessSpecificV8Snapshot",
            "GrantFileProtocolExtraPrivileges",
            "WasmTrapHandlers"
        };

        public static readonly string[] Descriptions = new string[]
        {
            "Разрешает ELECTRON_RUN_AS_NODE: запуск бинарника как Node.js. Включён = слабее.",
            "Шифрует cookies на диске ключами ОС. Включён = сильнее.",
            "Разрешает NODE_OPTIONS. Включён = можно подгрузить свой код.",
            "Разрешает --inspect и подобные аргументы отладчика.",
            "Проверяет хэш заголовка app.asar при старте (нужен ресурс INTEGRITY).",
            "Грузит приложение только из app.asar, игнорируя папку app.",
            "Браузерный процесс берёт свой снапшот V8. На безопасность не влияет.",
            "Даёт file:// расширенные привилегии. Выключен = сильнее.",
            "Аппаратные обработчики ловушек WebAssembly."
        };

        public static string StateText(byte b)
        {
            if (b == Enable) return "включён";
            if (b == Disable) return "выключен";
            if (b == Removed) return "удалён";
            if (b == Inherit) return "inherit";
            return "0x" + b.ToString("x2");
        }
    }

    sealed class FuseWire
    {
        public long SentinelPos;
        public long WirePos;
        public byte[] States;
    }

    sealed class ElectronBinary
    {
        public string Path;
        public long FileSize;
        public List<FuseWire> Wires = new List<FuseWire>();

        public int WireLength
        {
            get { return Wires.Count == 0 ? 0 : Wires[0].States.Length; }
        }

        public byte[] CurrentStates
        {
            get
            {
                if (Wires.Count == 0) return new byte[0];
                byte[] copy = new byte[Wires[0].States.Length];
                Array.Copy(Wires[0].States, copy, copy.Length);
                return copy;
            }
        }
    }

    sealed class AsarHeader
    {
        public string Path;
        public long FileSize;
        public long HeaderPickleSize;
        public byte[] JsonBytes;
        public string Json;
        public string Sha256Hex;
    }

    sealed class IntegrityEntry
    {
        public string File;
        public string Alg;
        public string Value;
    }

    static class Core
    {
        public static int ReadExact(Stream s, byte[] buf, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = s.Read(buf, offset + total, count - total);
                if (n <= 0) break;
                total += n;
            }
            return total;
        }

        static int IndexOf(byte[] haystack, int length, byte[] needle, int from)
        {
            int last = length - needle.Length;
            for (int i = from; i <= last; i++)
            {
                if (haystack[i] != needle[0]) continue;
                bool ok = true;
                for (int k = 1; k < needle.Length; k++)
                {
                    if (haystack[i + k] != needle[k]) { ok = false; break; }
                }
                if (ok) return i;
            }
            return -1;
        }

        public static List<long> FindSentinels(string path)
        {
            List<long> found = new List<long>();
            const int chunk = 4 * 1024 * 1024;
            int overlap = Fuses.Sentinel.Length - 1;
            byte[] buf = new byte[chunk + overlap];

            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.RandomAccess))
            {
                long length = fs.Length;
                for (long pos = 0; pos < length; pos += chunk)
                {
                    int want = (int)Math.Min((long)chunk + overlap, length - pos);
                    fs.Position = pos;
                    int read = ReadExact(fs, buf, 0, want);
                    int idx = IndexOf(buf, read, Fuses.Sentinel, 0);
                    while (idx >= 0)
                    {
                        found.Add(pos + idx);
                        idx = IndexOf(buf, read, Fuses.Sentinel, idx + 1);
                    }
                }
            }
            return found;
        }

        public static FuseWire ReadWire(string path, long sentinelPos)
        {
            FuseWire wire = new FuseWire();
            wire.SentinelPos = sentinelPos;

            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] head = new byte[2];
                fs.Position = sentinelPos + Fuses.Sentinel.Length;
                if (ReadExact(fs, head, 0, 2) < 2)
                    throw new InvalidDataException("Заголовок fuse wire обрезан концом файла.");

                if (head[0] != Fuses.Version1)
                    throw new InvalidDataException("Неизвестная версия fuse wire: 0x" + head[0].ToString("x2"));

                int len = head[1];
                if (len == 0 || len > 64)
                    throw new InvalidDataException("Неправдоподобная длина fuse wire: " + len);

                wire.WirePos = sentinelPos + Fuses.Sentinel.Length + 2;
                wire.States = new byte[len];
                fs.Position = wire.WirePos;
                if (ReadExact(fs, wire.States, 0, len) < len)
                    throw new InvalidDataException("Fuse wire обрезан концом файла.");
            }
            return wire;
        }

        public static ElectronBinary Open(string path)
        {
            ElectronBinary bin = new ElectronBinary();
            bin.Path = path;
            bin.FileSize = new FileInfo(path).Length;

            List<long> positions = FindSentinels(path);
            foreach (long p in positions)
                bin.Wires.Add(ReadWire(path, p));
            return bin;
        }

        public static void ApplyFuses(string exePath, ElectronBinary bin, byte[] desired)
        {
            using (FileStream fs = new FileStream(exePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                foreach (FuseWire wire in bin.Wires)
                {
                    byte[] next = new byte[wire.States.Length];
                    for (int i = 0; i < next.Length; i++)
                    {
                        byte cur = wire.States[i];
                        if (cur == Fuses.Removed || cur == Fuses.Inherit)
                        {
                            next[i] = cur;
                            continue;
                        }
                        next[i] = i < desired.Length ? desired[i] : cur;
                    }
                    fs.Position = wire.WirePos;
                    fs.Write(next, 0, next.Length);
                }
                fs.Flush(true);
            }
        }

        public static AsarHeader ReadAsar(string path)
        {
            AsarHeader header = new AsarHeader();
            header.Path = path;

            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                header.FileSize = fs.Length;
                if (fs.Length < 16)
                    throw new InvalidDataException("Файл слишком мал для asar.");

                byte[] sizeBuf = new byte[8];
                if (ReadExact(fs, sizeBuf, 0, 8) < 8)
                    throw new InvalidDataException("Не удалось прочитать размер заголовка asar.");

                uint pickleSize = BitConverter.ToUInt32(sizeBuf, 4);
                if (pickleSize < 8 || pickleSize > fs.Length - 8)
                    throw new InvalidDataException("Заголовок asar повреждён: заявленный размер " + pickleSize + " не влезает в файл.");

                byte[] pickle = new byte[pickleSize];
                if (ReadExact(fs, pickle, 0, (int)pickleSize) < pickleSize)
                    throw new InvalidDataException("Заголовок asar обрезан.");

                uint jsonLen = BitConverter.ToUInt32(pickle, 4);
                if (jsonLen > pickleSize - 8)
                    throw new InvalidDataException("Длина JSON-заголовка asar не сходится с pickle.");

                header.HeaderPickleSize = pickleSize;
                header.JsonBytes = new byte[jsonLen];
                Buffer.BlockCopy(pickle, 8, header.JsonBytes, 0, (int)jsonLen);

                if (header.JsonBytes.Length == 0 || header.JsonBytes[0] != (byte)'{')
                    throw new InvalidDataException("JSON-заголовок asar не начинается с фигурной скобки.");

                header.Json = Encoding.UTF8.GetString(header.JsonBytes);
                header.Sha256Hex = Sha256Hex(header.JsonBytes);
            }
            return header;
        }

        public static string Sha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        public static string DefaultAsarPath(string exePath)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(exePath));
            return Path.Combine(Path.Combine(dir, "resources"), "app.asar");
        }
    }

    static class IntegrityJson
    {
        public static List<IntegrityEntry> Parse(string s)
        {
            List<IntegrityEntry> list = new List<IntegrityEntry>();
            int i = 0;
            SkipWs(s, ref i);
            Expect(s, ref i, '[');
            SkipWs(s, ref i);
            if (Peek(s, i) == ']') return list;

            while (true)
            {
                SkipWs(s, ref i);
                Expect(s, ref i, '{');
                IntegrityEntry entry = new IntegrityEntry();
                while (true)
                {
                    SkipWs(s, ref i);
                    if (Peek(s, i) == '}') { i++; break; }
                    string key = ReadString(s, ref i);
                    SkipWs(s, ref i);
                    Expect(s, ref i, ':');
                    SkipWs(s, ref i);
                    if (Peek(s, i) == '"')
                    {
                        string value = ReadString(s, ref i);
                        if (key == "file") entry.File = value;
                        else if (key == "alg" || key == "algorithm") entry.Alg = value;
                        else if (key == "value" || key == "hash") entry.Value = value;
                    }
                    else
                    {
                        SkipValue(s, ref i);
                    }
                    SkipWs(s, ref i);
                    if (Peek(s, i) == ',') { i++; continue; }
                }
                list.Add(entry);
                SkipWs(s, ref i);
                if (Peek(s, i) == ',') { i++; continue; }
                Expect(s, ref i, ']');
                break;
            }
            return list;
        }

        public static string Build(List<IntegrityEntry> entries)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append('[');
            for (int i = 0; i < entries.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append("{\"file\":\"").Append(Escape(entries[i].File));
                sb.Append("\",\"alg\":\"").Append(Escape(entries[i].Alg));
                sb.Append("\",\"value\":\"").Append(Escape(entries[i].Value)).Append("\"}");
            }
            sb.Append(']');
            return sb.ToString();
        }

        static string Escape(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length + 8);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '\\') sb.Append("\\\\");
                else if (c == '"') sb.Append("\\\"");
                else if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                else sb.Append(c);
            }
            return sb.ToString();
        }

        static void SkipWs(string s, ref int i)
        {
            while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
        }

        static char Peek(string s, int i)
        {
            return i < s.Length ? s[i] : '\0';
        }

        static void Expect(string s, ref int i, char c)
        {
            SkipWs(s, ref i);
            if (i >= s.Length || s[i] != c)
                throw new FormatException("Некорректный JSON ресурса: ожидался '" + c + "'.");
            i++;
        }

        static string ReadString(string s, ref int i)
        {
            Expect(s, ref i, '"');
            StringBuilder sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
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
                        if (i + 4 > s.Length) throw new FormatException("Обрезанная escape-последовательность JSON.");
                        sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16));
                        i += 4;
                        break;
                    default: sb.Append(e); break;
                }
            }
            throw new FormatException("Незакрытая строка в JSON ресурса.");
        }

        static void SkipValue(string s, ref int i)
        {
            SkipWs(s, ref i);
            char c = Peek(s, i);
            if (c == '"') { ReadString(s, ref i); return; }
            if (c == '{' || c == '[')
            {
                char open = c;
                char close = c == '{' ? '}' : ']';
                int depth = 0;
                while (i < s.Length)
                {
                    char ch = s[i];
                    if (ch == '"') { ReadString(s, ref i); continue; }
                    if (ch == open) depth++;
                    else if (ch == close)
                    {
                        depth--;
                        i++;
                        if (depth == 0) return;
                        continue;
                    }
                    i++;
                }
                return;
            }
            while (i < s.Length && s[i] != ',' && s[i] != '}' && s[i] != ']') i++;
        }
    }

    sealed class JNode
    {
        public const int TObject = 0;
        public const int TArray = 1;
        public const int TString = 2;
        public const int TNumber = 3;
        public const int TBool = 4;
        public const int TNull = 5;

        public int Type;
        public string Text;
        public List<KeyValuePair<string, JNode>> Members = new List<KeyValuePair<string, JNode>>();
        public List<JNode> Items = new List<JNode>();

        public static JNode Obj()
        {
            JNode n = new JNode();
            n.Type = TObject;
            return n;
        }

        public static JNode Arr()
        {
            JNode n = new JNode();
            n.Type = TArray;
            return n;
        }

        public static JNode Str(string s)
        {
            JNode n = new JNode();
            n.Type = TString;
            n.Text = s;
            return n;
        }

        public static JNode Num(long v)
        {
            JNode n = new JNode();
            n.Type = TNumber;
            n.Text = v.ToString();
            return n;
        }

        public JNode Get(string key)
        {
            if (Type != TObject) return null;
            for (int i = 0; i < Members.Count; i++)
                if (Members[i].Key == key) return Members[i].Value;
            return null;
        }

        public void Set(string key, JNode value)
        {
            for (int i = 0; i < Members.Count; i++)
            {
                if (Members[i].Key == key)
                {
                    Members[i] = new KeyValuePair<string, JNode>(key, value);
                    return;
                }
            }
            Members.Add(new KeyValuePair<string, JNode>(key, value));
        }
    }

    static class Json2
    {
        public static JNode Parse(string s)
        {
            int i = 0;
            JNode node = ParseValue(s, ref i);
            SkipWs(s, ref i);
            return node;
        }

        public static string Serialize(JNode node)
        {
            StringBuilder sb = new StringBuilder(1024);
            Write(sb, node);
            return sb.ToString();
        }

        static void Write(StringBuilder sb, JNode n)
        {
            if (n == null) { sb.Append("null"); return; }
            switch (n.Type)
            {
                case JNode.TObject:
                    sb.Append('{');
                    for (int i = 0; i < n.Members.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        sb.Append('"').Append(Escape(n.Members[i].Key)).Append("\":");
                        Write(sb, n.Members[i].Value);
                    }
                    sb.Append('}');
                    break;
                case JNode.TArray:
                    sb.Append('[');
                    for (int i = 0; i < n.Items.Count; i++)
                    {
                        if (i > 0) sb.Append(',');
                        Write(sb, n.Items[i]);
                    }
                    sb.Append(']');
                    break;
                case JNode.TString:
                    sb.Append('"').Append(Escape(n.Text)).Append('"');
                    break;
                case JNode.TNumber:
                    sb.Append(n.Text);
                    break;
                case JNode.TBool:
                    sb.Append(n.Text == "true" ? "true" : "false");
                    break;
                default:
                    sb.Append("null");
                    break;
            }
        }

        public static string Escape(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length + 16);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        static void SkipWs(string s, ref int i)
        {
            while (i < s.Length)
            {
                char c = s[i];
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') i++;
                else break;
            }
        }

        static JNode ParseValue(string s, ref int i)
        {
            SkipWs(s, ref i);
            if (i >= s.Length) throw new FormatException("Неожиданный конец JSON.");
            char c = s[i];
            if (c == '{') return ParseObject(s, ref i);
            if (c == '[') return ParseArray(s, ref i);
            if (c == '"')
            {
                JNode n = new JNode();
                n.Type = JNode.TString;
                n.Text = ParseString(s, ref i);
                return n;
            }
            if (c == 't' || c == 'f')
            {
                bool value = c == 't';
                string word = value ? "true" : "false";
                if (i + word.Length > s.Length || s.Substring(i, word.Length) != word)
                    throw new FormatException("Некорректное литеральное значение JSON.");
                i += word.Length;
                JNode n = new JNode();
                n.Type = JNode.TBool;
                n.Text = word;
                return n;
            }
            if (c == 'n')
            {
                if (i + 4 > s.Length || s.Substring(i, 4) != "null")
                    throw new FormatException("Некорректное литеральное значение JSON.");
                i += 4;
                JNode n = new JNode();
                n.Type = JNode.TNull;
                return n;
            }
            return ParseNumber(s, ref i);
        }

        static JNode ParseObject(string s, ref int i)
        {
            JNode node = JNode.Obj();
            i++;
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == '}') { i++; return node; }
            while (true)
            {
                SkipWs(s, ref i);
                string key = ParseString(s, ref i);
                SkipWs(s, ref i);
                if (i >= s.Length || s[i] != ':') throw new FormatException("Ожидалось ':' в JSON.");
                i++;
                JNode value = ParseValue(s, ref i);
                node.Members.Add(new KeyValuePair<string, JNode>(key, value));
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == '}') { i++; return node; }
                throw new FormatException("Ожидалась ',' или '}' в JSON.");
            }
        }

        static JNode ParseArray(string s, ref int i)
        {
            JNode node = JNode.Arr();
            i++;
            SkipWs(s, ref i);
            if (i < s.Length && s[i] == ']') { i++; return node; }
            while (true)
            {
                node.Items.Add(ParseValue(s, ref i));
                SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == ']') { i++; return node; }
                throw new FormatException("Ожидалась ',' или ']' в JSON.");
            }
        }

        static string ParseString(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("Ожидалась строка в JSON.");
            i++;
            StringBuilder sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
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
                        if (i + 4 > s.Length) throw new FormatException("Обрезанный \\u escape в JSON.");
                        sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16));
                        i += 4;
                        break;
                    default: sb.Append(e); break;
                }
            }
            throw new FormatException("Незакрытая строка в JSON.");
        }

        static JNode ParseNumber(string s, ref int i)
        {
            int start = i;
            while (i < s.Length)
            {
                char c = s[i];
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') i++;
                else break;
            }
            if (i == start) throw new FormatException("Некорректное число в JSON.");
            JNode n = new JNode();
            n.Type = JNode.TNumber;
            n.Text = s.Substring(start, i - start);
            return n;
        }
    }

    sealed class AsarEntry
    {
        public string Path;
        public JNode Node;
        public long Offset;
        public long OldOffset;
        public long Size;
        public bool Unpacked;
    }

    sealed class AsarArchive
    {
        public string Path;
        public long FileSize;
        public long HeaderPickleSize;
        public JNode Root;
        public List<AsarEntry> Files = new List<AsarEntry>();

        public long ContentStart
        {
            get { return 8 + HeaderPickleSize; }
        }

        public static AsarArchive Open(string path)
        {
            AsarArchive a = new AsarArchive();
            a.Path = path;

            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                a.FileSize = fs.Length;
                byte[] sizeBuf = new byte[8];
                if (Core.ReadExact(fs, sizeBuf, 0, 8) < 8)
                    throw new InvalidDataException("Не удалось прочитать размер заголовка asar.");

                uint pickleSize = BitConverter.ToUInt32(sizeBuf, 4);
                if (pickleSize < 8 || pickleSize > fs.Length - 8)
                    throw new InvalidDataException("Заголовок asar повреждён.");

                byte[] pickle = new byte[pickleSize];
                if (Core.ReadExact(fs, pickle, 0, (int)pickleSize) < pickleSize)
                    throw new InvalidDataException("Заголовок asar обрезан.");

                uint jsonLen = BitConverter.ToUInt32(pickle, 4);
                if (jsonLen > pickleSize - 8)
                    throw new InvalidDataException("Длина JSON-заголовка не сходится с pickle.");

                a.HeaderPickleSize = pickleSize;
                byte[] json = new byte[jsonLen];
                Buffer.BlockCopy(pickle, 8, json, 0, (int)jsonLen);
                a.Root = Json2.Parse(Encoding.UTF8.GetString(json));
            }

            a.Walk(a.Root, "");
            return a;
        }

        void Walk(JNode dir, string prefix)
        {
            JNode files = dir.Get("files");
            if (files == null) return;
            for (int i = 0; i < files.Members.Count; i++)
            {
                string name = files.Members[i].Key;
                JNode child = files.Members[i].Value;
                string path = prefix.Length == 0 ? name : prefix + "/" + name;

                if (child.Get("link") != null) continue;
                if (child.Get("files") != null)
                {
                    Walk(child, path);
                    continue;
                }

                AsarEntry e = new AsarEntry();
                e.Path = path;
                e.Node = child;
                JNode size = child.Get("size");
                if (size != null) long.TryParse(size.Text, out e.Size);
                JNode offset = child.Get("offset");
                if (offset != null) long.TryParse(offset.Text, out e.Offset);
                else e.Offset = -1;
                JNode unpacked = child.Get("unpacked");
                e.Unpacked = unpacked != null && unpacked.Text == "true";
                Files.Add(e);
            }
        }

        public AsarEntry Find(string path)
        {
            for (int i = 0; i < Files.Count; i++)
                if (string.Equals(Files[i].Path, path, StringComparison.Ordinal)) return Files[i];
            return null;
        }

        public byte[] ReadEntry(AsarEntry e)
        {
            if (e.Unpacked)
            {
                string disk = Path + ".unpacked" + System.IO.Path.DirectorySeparatorChar + e.Path.Replace('/', System.IO.Path.DirectorySeparatorChar);
                return File.ReadAllBytes(disk);
            }
            if (e.Size <= 0 || e.Offset < 0) return new byte[0];
            if (e.Size > int.MaxValue) throw new InvalidDataException("Файл внутри asar слишком велик.");

            using (FileStream fs = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                fs.Position = ContentStart + e.Offset;
                byte[] data = new byte[e.Size];
                if (Core.ReadExact(fs, data, 0, data.Length) < data.Length)
                    throw new InvalidDataException("Файл внутри asar обрезан.");
                return data;
            }
        }

        public int ExtractTo(string destDir, out int unpackedMissing)
        {
            Directory.CreateDirectory(destDir);
            int written = 0;
            unpackedMissing = 0;
            for (int i = 0; i < Files.Count; i++)
            {
                AsarEntry e = Files[i];
                if (e.Unpacked)
                {
                    string disk = Path + ".unpacked" + System.IO.Path.DirectorySeparatorChar +
                                  e.Path.Replace('/', System.IO.Path.DirectorySeparatorChar);
                    if (!File.Exists(disk)) { unpackedMissing++; continue; }
                }
                byte[] data = ReadEntry(e);
                string rel = e.Path.Replace('/', System.IO.Path.DirectorySeparatorChar);
                string full = System.IO.Path.Combine(destDir, rel);
                string dir = System.IO.Path.GetDirectoryName(full);
                if (dir.Length > 0) Directory.CreateDirectory(dir);
                File.WriteAllBytes(full, data);
                written++;
            }
            return written;
        }
    }

    sealed class MatchHit
    {
        public int Position;
        public int LineStart;
        public int LineEnd;
        public int LineNumber;
        public string LineText;
        public string Snippet;
    }

    sealed class AsarMatch
    {
        public AsarEntry Entry;
        public long Position;
        public int LineStart;
        public int LineEnd;
        public int LineNumber;
        public string Snippet;
        public string LineText;
        public int ContextStart;
        public int ContextEnd;
    }

    sealed class BlockInfo
    {
        public int Start;
        public int End;
        public string Kind;
        public int Lines;
    }

    sealed class AsarSearchResult
    {        public List<AsarMatch> Matches = new List<AsarMatch>();
        public int FilesScanned;
        public int SkippedBig;
        public int SkippedBinary;
        public int SkippedUnreadable;
        public bool Truncated;

        public string SkipNote()
        {
            List<string> parts = new List<string>();
            if (SkippedBig > 0) parts.Add("больших файлов " + SkippedBig);
            if (SkippedBinary > 0) parts.Add("двоичных " + SkippedBinary);
            if (SkippedUnreadable > 0) parts.Add("нечитаемых " + SkippedUnreadable);
            return parts.Count == 0 ? "" : "пропущено: " + string.Join(", ", parts.ToArray());
        }
    }

    static class AsarEditor
    {
        public const int MaxFileSize = 64 * 1024 * 1024;

        static int IndexOfBytes(byte[] hay, int length, byte[] needle, int from, bool ignoreCase)
        {
            int last = length - needle.Length;
            for (int i = from; i <= last; i++)
            {
                bool ok = true;
                for (int k = 0; k < needle.Length; k++)
                {
                    byte a = hay[i + k];
                    byte b = needle[k];
                    if (ignoreCase)
                    {
                        if (a >= 'A' && a <= 'Z') a = (byte)(a + 32);
                        if (b >= 'A' && b <= 'Z') b = (byte)(b + 32);
                    }
                    if (a != b) { ok = false; break; }
                }
                if (ok) return i;
            }
            return -1;
        }

        static void LineBounds(byte[] data, int pos, out int start, out int end)
        {
            start = pos;
            while (start > 0 && data[start - 1] != (byte)'\n') start--;
            end = pos;
            while (end < data.Length && data[end] != (byte)'\n') end++;
            if (end > start && data[end - 1] == (byte)'\r') end--;
        }

        static int CountLines(byte[] data, int upTo)
        {
            int count = 1;
            for (int i = 0; i < upTo && i < data.Length; i++)
                if (data[i] == (byte)'\n') count++;
            return count;
        }

        public static bool LooksBinary(byte[] data)
        {
            int limit = Math.Min(data.Length, 2048);
            for (int i = 0; i < limit; i++)
                if (data[i] == 0) return true;
            return false;
        }

        public static AsarSearchResult Find(AsarArchive archive, string query, bool caseSensitive,
                                            int maxMatches, int maxPerFile)
        {
            AsarSearchResult result = new AsarSearchResult();
            if (string.IsNullOrEmpty(query)) return result;

            for (int f = 0; f < archive.Files.Count; f++)
            {
                if (result.Matches.Count >= maxMatches) { result.Truncated = true; break; }

                AsarEntry entry = archive.Files[f];
                if (entry.Unpacked && entry.Size <= 0) continue;
                if (entry.Size > MaxFileSize) { result.SkippedBig++; continue; }

                byte[] data;
                try { data = archive.ReadEntry(entry); }
                catch (Exception) { result.SkippedUnreadable++; continue; }
                if (data.Length == 0) continue;
                if (LooksBinary(data)) { result.SkippedBinary++; continue; }

                result.FilesScanned++;

                List<MatchHit> hits = FindMatchesInData(data, query, caseSensitive, maxPerFile);
                for (int i = 0; i < hits.Count && result.Matches.Count < maxMatches; i++)
                {
                    AsarMatch match = new AsarMatch();
                    match.Entry = entry;
                    match.Position = hits[i].Position;
                    match.LineStart = hits[i].LineStart;
                    match.LineEnd = hits[i].LineEnd;
                    match.LineNumber = hits[i].LineNumber;
                    match.LineText = hits[i].LineText;
                    match.Snippet = hits[i].Snippet;
                    result.Matches.Add(match);
                }
            }
            return result;
        }

        public static List<MatchHit> FindMatchesInData(byte[] data, string query, bool caseSensitive, int maxPerFile)
        {
            List<MatchHit> hits = new List<MatchHit>();
            if (string.IsNullOrEmpty(query) || data == null || data.Length == 0) return hits;

            byte[] needle = Encoding.UTF8.GetBytes(query);
            bool ignoreCase = !caseSensitive;

            bool asciiOnly = true;
            for (int i = 0; i < query.Length; i++)
            {
                if (query[i] > 127) { asciiOnly = false; break; }
            }

            int linePos = 0;
            int lineNo = 1;
            int found = 0;

            if (ignoreCase && !asciiOnly)
            {
                string text = Encoding.UTF8.GetString(data);
                int charFrom = 0;
                int bytesAt = 0;
                while (found < maxPerFile)
                {
                    int idx = text.IndexOf(query, charFrom, StringComparison.OrdinalIgnoreCase);
                    if (idx < 0) break;

                    bytesAt += Encoding.UTF8.GetByteCount(text.Substring(charFrom, idx - charFrom));
                    charFrom = idx + query.Length;

                    hits.Add(MakeHit(data, bytesAt, ref linePos, ref lineNo, query));
                    found++;
                }
            }
            else
            {
                int index = IndexOfBytes(data, data.Length, needle, 0, ignoreCase);
                while (index >= 0 && found < maxPerFile)
                {
                    hits.Add(MakeHit(data, index, ref linePos, ref lineNo, query));
                    found++;
                    index = IndexOfBytes(data, data.Length, needle, index + 1, ignoreCase);
                }
            }
            return hits;
        }

        static MatchHit MakeHit(byte[] data, int position, ref int linePos, ref int lineNo, string query)
        {
            int lineStart, lineEnd;
            LineBounds(data, position, out lineStart, out lineEnd);

            while (linePos < lineStart && linePos < data.Length)
            {
                if (data[linePos] == (byte)'\n') lineNo++;
                linePos++;
            }

            MatchHit hit = new MatchHit();
            hit.Position = position;
            hit.LineStart = lineStart;
            hit.LineEnd = lineEnd;
            hit.LineNumber = lineNo;
            hit.LineText = Encoding.UTF8.GetString(data, lineStart, Math.Max(0, lineEnd - lineStart));
            hit.Snippet = MakeSnippet(hit.LineText, query);
            return hit;
        }

        static string MakeSnippet(string line, string query)
        {
            string snippet = line.Trim();
            if (snippet.Length <= 240) return snippet;

            int at = snippet.IndexOf(query, StringComparison.OrdinalIgnoreCase);
            int from = Math.Max(0, at - 90);
            return (from > 0 ? "…" : "") +
                   snippet.Substring(from, Math.Min(180, snippet.Length - from)).Trim() +
                   "…";
        }

        static int SkipString(byte[] d, int i)
        {
            byte q = d[i];
            i++;
            while (i < d.Length)
            {
                if (d[i] == (byte)'\\') { i += 2; continue; }
                if (d[i] == q) return i + 1;
                if (d[i] == (byte)'\n') return i + 1;
                i++;
            }
            return i;
        }

        static int SkipTemplate(byte[] d, int i)
        {
            i++;
            while (i < d.Length)
            {
                byte c = d[i];
                if (c == (byte)'\\') { i += 2; continue; }
                if (c == (byte)'`') return i + 1;
                if (c == (byte)'$' && i + 1 < d.Length && d[i + 1] == (byte)'{')
                {
                    i = SkipExpression(d, i + 2);
                    continue;
                }
                i++;
            }
            return i;
        }

        static int SkipExpression(byte[] d, int i)
        {
            int depth = 1;
            while (i < d.Length)
            {
                byte c = d[i];
                if (c == (byte)'\'' || c == (byte)'"') { i = SkipString(d, i); continue; }
                if (c == (byte)'`') { i = SkipTemplate(d, i); continue; }
                if (c == (byte)'/' && i + 1 < d.Length && d[i + 1] == (byte)'/')
                {
                    i += 2;
                    while (i < d.Length && d[i] != (byte)'\n') i++;
                    continue;
                }
                if (c == (byte)'/' && i + 1 < d.Length && d[i + 1] == (byte)'*')
                {
                    i += 2;
                    while (i + 1 < d.Length && !(d[i] == (byte)'*' && d[i + 1] == (byte)'/')) i++;
                    i += 2;
                    continue;
                }
                if (c == (byte)'{') depth++;
                else if (c == (byte)'}')
                {
                    depth--;
                    if (depth == 0) return i + 1;
                }
                i++;
            }
            return i;
        }

        static byte[] scanSource;
        static List<int[]> scanTemplates;
        static List<int[]> scanBraces;

        static void EnsureScan(byte[] data)
        {
            if (ReferenceEquals(scanSource, data) && scanTemplates != null) return;

            List<int[]> templates = new List<int[]>();
            List<int[]> braces = new List<int[]>();
            Stack<int> braceStack = new Stack<int>();

            int i = 0;
            while (i < data.Length)
            {
                byte c = data[i];

                if (c == (byte)'/' && i + 1 < data.Length && data[i + 1] == (byte)'/')
                {
                    i += 2;
                    while (i < data.Length && data[i] != (byte)'\n') i++;
                    continue;
                }
                if (c == (byte)'/' && i + 1 < data.Length && data[i + 1] == (byte)'*')
                {
                    i += 2;
                    while (i + 1 < data.Length && !(data[i] == (byte)'*' && data[i + 1] == (byte)'/')) i++;
                    i += 2;
                    continue;
                }
                if (c == (byte)'\'' || c == (byte)'"')
                {
                    i = SkipString(data, i);
                    continue;
                }
                if (c == (byte)'`')
                {
                    int start = i;
                    int after = SkipTemplate(data, i);
                    templates.Add(new int[] { start, Math.Min(after - 1, data.Length - 1) });
                    i = after;
                    continue;
                }
                if (c == (byte)'{')
                {
                    if (braceStack.Count < 2000000) braceStack.Push(i);
                    i++;
                    continue;
                }
                if (c == (byte)'}')
                {
                    if (braceStack.Count > 0)
                    {
                        int start = braceStack.Pop();
                        braces.Add(new int[] { start, i });
                    }
                    i++;
                    continue;
                }
                i++;
            }

            scanSource = data;
            scanTemplates = templates;
            scanBraces = braces;
        }

        public static BlockInfo DetectBlock(byte[] data, int position, int lineStart, int lineEnd)
        {
            EnsureScan(data);
            List<int[]> templates = scanTemplates;
            List<int[]> braces = scanBraces;

            BlockInfo best = null;

            for (int t = 0; t < templates.Count; t++)
            {
                int[] range = templates[t];
                if (position < range[0] || position > range[1]) continue;
                if (best == null || range[1] - range[0] < best.End - best.Start)
                {
                    best = new BlockInfo();
                    best.Start = range[0];
                    best.End = range[1] + 1;
                    best.Kind = "шаблонная строка";
                }
            }

            if (best == null)
            {
                for (int b = 0; b < braces.Count; b++)
                {
                    int[] range = braces[b];
                    if (position < range[0] || position > range[1]) continue;
                    if (best == null || range[1] - range[0] < best.End - best.Start)
                    {
                        best = new BlockInfo();
                        best.Start = range[0];
                        best.End = range[1] + 1;
                        best.Kind = "блок { }";
                    }
                }
            }

            if (best == null)
            {
                best = new BlockInfo();
                best.Start = lineStart;
                best.End = lineEnd;
                best.Kind = "строка";
            }

            if (best.Kind != "строка" && best.End - best.Start > 256 * 1024)
            {
                best.Start = lineStart;
                best.End = lineEnd;
                best.Kind = "строка";
            }
            if (best.Kind == "строка" && best.End - best.Start > 64 * 1024)
            {
                best.Start = Math.Max(0, position - 1500);
                best.End = Math.Min(data.Length, position + 1500);
                best.Kind = "окно ±1500 байт (очень длинная строка)";
            }

            int lines = 1;
            for (int k = best.Start; k < best.End && k < data.Length; k++)
                if (data[k] == (byte)'\n') lines++;
            best.Lines = lines;

            if (lines > 4000)
            {
                best.Start = lineStart;
                best.End = lineEnd;
                best.Kind = "строка (блок больше 4000 строк)";
                best.Lines = 1;
            }

            return best;
        }

        public static bool UsesCrLf(string text)
        {
            return text.IndexOf("\r\n", StringComparison.Ordinal) >= 0;
        }

        public static string ForEditor(string text, bool crlf)
        {
            return crlf ? text : text.Replace("\n", "\r\n");
        }

        public static string FromEditor(string text, bool crlf)
        {
            return crlf ? text : text.Replace("\r\n", "\n");
        }

        public static BlockInfo ComputeBlock(byte[] data, int position, int lineStart, int lineEnd,
                                             bool auto, int context)
        {
            if (auto) return DetectBlock(data, position, lineStart, lineEnd);

            int ctxStart, ctxEnd;
            ContextBounds(data, lineStart, lineEnd, context, out ctxStart, out ctxEnd);

            int lines = 1;
            for (int k = ctxStart; k < ctxEnd && k < data.Length; k++)
                if (data[k] == (byte)'\n') lines++;

            BlockInfo block = new BlockInfo();
            block.Start = ctxStart;
            block.End = ctxEnd;
            block.Kind = "фрагмент ±" + context;
            block.Lines = lines;
            return block;
        }

        public static void ContextBounds(byte[] data, int lineStart, int lineEnd, int context,
                                         out int start, out int end)
        {            start = lineStart;
            for (int n = 0; n < context && start > 0; n++)
            {
                int q = start - 1;
                while (q > 0 && data[q - 1] != (byte)'\n') q--;
                start = q;
            }

            end = lineEnd;
            for (int n = 0; n < context; n++)
            {
                if (end >= data.Length) break;
                end++;
                while (end < data.Length && data[end] != (byte)'\n') end++;
            }
            if (end > start && end > 0 && data[end - 1] == (byte)'\r') end--;
        }

        public static void ReplaceRange(AsarArchive archive, AsarEntry entry, int start, int end, string newText)
        {
            byte[] data = archive.ReadEntry(entry);
            if (start < 0 || end < start || end > data.Length)
                throw new InvalidDataException("Диапазон вышел за пределы файла, перечитайте поиск.");

            byte[] replacement = Encoding.UTF8.GetBytes(newText);
            byte[] updated = new byte[data.Length - (end - start) + replacement.Length];
            Buffer.BlockCopy(data, 0, updated, 0, start);
            Buffer.BlockCopy(replacement, 0, updated, start, replacement.Length);
            Buffer.BlockCopy(data, end, updated, start + replacement.Length, data.Length - end);

            if (entry.Unpacked)
            {
                string disk = archive.Path + ".unpacked" + Path.DirectorySeparatorChar +
                              entry.Path.Replace('/', Path.DirectorySeparatorChar);
                File.WriteAllBytes(disk, updated);
                entry.Size = updated.Length;
                return;
            }

            Rebuild(archive, entry, updated);
        }

        static void Rebuild(AsarArchive archive, AsarEntry target, byte[] newContent)
        {
            List<AsarEntry> ordered = new List<AsarEntry>();
            for (int i = 0; i < archive.Files.Count; i++)
                if (!archive.Files[i].Unpacked && archive.Files[i].Offset >= 0)
                    ordered.Add(archive.Files[i]);
            ordered.Sort(delegate(AsarEntry a, AsarEntry b)
            {
                int c = a.Offset.CompareTo(b.Offset);
                return c != 0 ? c : a.Size.CompareTo(b.Size);
            });

            List<List<AsarEntry>> groups = new List<List<AsarEntry>>();
            for (int i = 0; i < ordered.Count; i++)
            {
                AsarEntry e = ordered[i];
                if (groups.Count > 0)
                {
                    AsarEntry last = groups[groups.Count - 1][0];
                    if (last.Offset == e.Offset && last.Size == e.Size)
                    {
                        groups[groups.Count - 1].Add(e);
                        continue;
                    }
                }
                List<AsarEntry> g = new List<AsarEntry>();
                g.Add(e);
                groups.Add(g);
            }

            target.Node.Set("size", JNode.Num(newContent.Length));
            target.Size = newContent.Length;
            UpdateIntegrity(target.Node, newContent);

            for (int i = 0; i < groups.Count; i++)
                for (int j = 0; j < groups[i].Count; j++)
                    groups[i][j].OldOffset = groups[i][j].Offset;

            long position = 0;
            for (int g = 0; g < groups.Count; g++)
            {
                long size = 0;
                for (int i = 0; i < groups[g].Count; i++)
                {
                    AsarEntry e = groups[g][i];
                    e.Offset = position;
                    e.Node.Set("offset", JNode.Str(position.ToString()));
                    size = e.Size;
                }
                position += size;
            }

            byte[] json = Encoding.UTF8.GetBytes(Json2.Serialize(archive.Root));
            int pad = (4 - (json.Length % 4)) % 4;
            int payloadSize = 4 + json.Length + pad;
            int pickleSize = 4 + payloadSize;

            byte[] head = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes(4), 0, head, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(pickleSize), 0, head, 4, 4);

            byte[] inner = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes(payloadSize), 0, inner, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes(json.Length), 0, inner, 4, 4);

            string tmp = archive.Path + ".tmp";
            if (File.Exists(tmp)) File.Delete(tmp);

            try
            {
                using (FileStream src = new FileStream(archive.Path, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (FileStream dst = new FileStream(tmp, FileMode.Create, FileAccess.Write))
                {
                    long oldContentStart = archive.ContentStart;
                    dst.Write(head, 0, head.Length);
                    dst.Write(inner, 0, inner.Length);
                    dst.Write(json, 0, json.Length);
                    for (int i = 0; i < pad; i++) dst.WriteByte(0);

                    for (int g = 0; g < groups.Count; g++)
                    {
                        AsarEntry first = groups[g][0];
                        if (first == target)
                        {
                            dst.Write(newContent, 0, newContent.Length);
                            continue;
                        }
                        if (first.Size <= 0) continue;

                        src.Position = oldContentStart + first.OldOffset;
                        long left = first.Size;
                        byte[] buffer = new byte[256 * 1024];
                        while (left > 0)
                        {
                            int want = (int)Math.Min((long)buffer.Length, left);
                            int read = Core.ReadExact(src, buffer, 0, want);
                            if (read <= 0) throw new InvalidDataException("Исходный asar обрезан при копировании.");
                            dst.Write(buffer, 0, read);
                            left -= read;
                        }
                    }
                }

                if (File.Exists(archive.Path)) File.Replace(tmp, archive.Path, null);
                else File.Move(tmp, archive.Path);
            }
            finally
            {
                if (File.Exists(tmp))
                {
                    try { File.Delete(tmp); }
                    catch (IOException) { }
                }
            }
        }

        static void UpdateIntegrity(JNode node, byte[] content)
        {
            JNode integrity = node.Get("integrity");
            if (integrity == null) return;

            JNode algorithm = integrity.Get("algorithm");
            if (algorithm != null) algorithm.Text = "SHA256";

            JNode blockSizeNode = integrity.Get("blockSize");
            int blockSize = 0;
            if (blockSizeNode != null) int.TryParse(blockSizeNode.Text, out blockSize);

            JNode hash = integrity.Get("hash");
            if (hash != null) hash.Text = Core.Sha256Hex(content);

            JNode blocks = integrity.Get("blocks");
            if (blocks != null && blockSize > 0)
            {
                blocks.Items.Clear();
                for (int offset = 0; offset < content.Length; offset += blockSize)
                {
                    int len = Math.Min(blockSize, content.Length - offset);
                    byte[] chunk = new byte[len];
                    Buffer.BlockCopy(content, offset, chunk, 0, len);
                    blocks.Items.Add(JNode.Str(Core.Sha256Hex(chunk)));
                }
            }
        }
    }

    sealed class FolderMatch
    {
        public string Path;
        public int Position;
        public int LineStart;
        public int LineEnd;
        public int LineNumber;
        public string LineText;
        public string Snippet;
        public int ContextStart;
        public int ContextEnd;
    }

    sealed class FolderSearchResult
    {
        public List<FolderMatch> Matches = new List<FolderMatch>();
        public int FilesScanned;
        public int SkippedBig;
        public int SkippedBinary;
        public int SkippedByExt;
        public int SkippedUnreadable;
        public bool Truncated;

        public string SkipNote()
        {
            List<string> parts = new List<string>();
            if (SkippedBig > 0) parts.Add("больших файлов " + SkippedBig);
            if (SkippedBinary > 0) parts.Add("двоичных " + SkippedBinary);
            if (SkippedUnreadable > 0) parts.Add("нечитаемых " + SkippedUnreadable);
            if (SkippedByExt > 0) parts.Add("не по расширению " + SkippedByExt);
            return parts.Count == 0 ? "" : "пропущено: " + string.Join(", ", parts.ToArray());
        }
    }

    static class FolderSearch
    {
        static readonly string[] Extensions = new string[]
        {
            ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx",
            ".json", ".md", ".txt", ".yml", ".yaml", ".html", ".css"
        };

        public static bool IsTextCandidate(string path)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            for (int i = 0; i < Extensions.Length; i++)
                if (Extensions[i] == ext) return true;
            return false;
        }

        public static FolderSearchResult Find(string root, string query, bool caseSensitive,
                                              bool includeNodeModules, int maxMatches, int maxPerFile)
        {
            FolderSearchResult result = new FolderSearchResult();
            if (string.IsNullOrEmpty(query) || string.IsNullOrEmpty(root) || !Directory.Exists(root))
                return result;

            foreach (string file in Enumerate(root, includeNodeModules))
            {
                if (result.Matches.Count >= maxMatches) { result.Truncated = true; break; }
                if (!IsTextCandidate(file)) { result.SkippedByExt++; continue; }

                long length;
                try { length = new FileInfo(file).Length; }
                catch (Exception) { result.SkippedUnreadable++; continue; }
                if (length > AsarEditor.MaxFileSize) { result.SkippedBig++; continue; }

                byte[] data;
                try { data = File.ReadAllBytes(file); }
                catch (Exception) { result.SkippedUnreadable++; continue; }
                if (data.Length == 0) continue;
                if (AsarEditor.LooksBinary(data)) { result.SkippedBinary++; continue; }

                result.FilesScanned++;

                List<MatchHit> hits = AsarEditor.FindMatchesInData(data, query, caseSensitive, maxPerFile);
                for (int i = 0; i < hits.Count && result.Matches.Count < maxMatches; i++)
                {
                    FolderMatch match = new FolderMatch();
                    match.Path = file;
                    match.Position = hits[i].Position;
                    match.LineStart = hits[i].LineStart;
                    match.LineEnd = hits[i].LineEnd;
                    match.LineNumber = hits[i].LineNumber;
                    match.LineText = hits[i].LineText;
                    match.Snippet = hits[i].Snippet;
                    result.Matches.Add(match);
                }
            }
            return result;
        }

        public static void ReplaceRange(string path, int start, int end, string newText)
        {
            byte[] data = File.ReadAllBytes(path);
            if (start < 0 || end < start || end > data.Length)
                throw new InvalidDataException("Диапазон вышел за пределы файла, повторите поиск.");

            byte[] replacement = Encoding.UTF8.GetBytes(newText);
            byte[] updated = new byte[data.Length - (end - start) + replacement.Length];
            Buffer.BlockCopy(data, 0, updated, 0, start);
            Buffer.BlockCopy(replacement, 0, updated, start, replacement.Length);
            Buffer.BlockCopy(data, end, updated, start + replacement.Length, data.Length - end);

            File.WriteAllBytes(path, updated);
        }

        static IEnumerable<string> Enumerate(string root, bool includeNodeModules)
        {
            Stack<string> stack = new Stack<string>();
            stack.Push(root);

            while (stack.Count > 0)
            {
                string dir = stack.Pop();

                string[] files;
                try { files = Directory.GetFiles(dir); }
                catch (Exception) { continue; }
                for (int i = 0; i < files.Length; i++) yield return files[i];

                string[] dirs;
                try { dirs = Directory.GetDirectories(dir); }
                catch (Exception) { continue; }

                for (int i = 0; i < dirs.Length; i++)
                {
                    DirectoryInfo info;
                    try { info = new DirectoryInfo(dirs[i]); }
                    catch (Exception) { continue; }

                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;

                    string name = info.Name;
                    if (!includeNodeModules && string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase)) continue;
                    if (string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase)) continue;

                    stack.Push(dirs[i]);
                }
            }
        }
    }

    static class PeResource
    {
        public const string TypeName = "INTEGRITY";
        public const string ResName = "ELECTRONASAR";

        const uint LoadLibraryAsDatafile = 0x00000002;
        const uint LoadLibraryAsImageResource = 0x00000020;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryEx(string fileName, IntPtr file, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindResource(IntPtr module, string name, string type);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr LoadResource(IntPtr module, IntPtr resInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr LockResource(IntPtr resData);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint SizeofResource(IntPtr module, IntPtr resInfo);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool EnumResourceLanguages(IntPtr module, string type, string name, LangProc proc, IntPtr param);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FreeLibrary(IntPtr module);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr BeginUpdateResource(string fileName, bool deleteExisting);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool UpdateResource(IntPtr update, string type, string name, ushort language, byte[] data, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool EndUpdateResource(IntPtr update, bool discard);

        delegate bool LangProc(IntPtr module, IntPtr type, IntPtr name, ushort language, IntPtr param);

        public static byte[] Read(string exePath, out ushort language)
        {
            language = 0;
            IntPtr module = LoadLibraryEx(exePath, IntPtr.Zero, LoadLibraryAsDatafile | LoadLibraryAsImageResource);
            if (module == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Не удалось открыть PE-файл как ресурсный модуль");

            try
            {
                IntPtr info = FindResource(module, ResName, TypeName);
                if (info == IntPtr.Zero) return null;

                uint size = SizeofResource(module, info);
                IntPtr data = LoadResource(module, info);
                if (data == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "LoadResource не сработал");
                IntPtr ptr = LockResource(data);
                if (ptr == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "LockResource не сработал");

                byte[] bytes = new byte[size];
                Marshal.Copy(ptr, bytes, 0, (int)size);

                ushort found = 0;
                EnumResourceLanguages(module, TypeName, ResName, delegate(IntPtr m, IntPtr t, IntPtr n, ushort lang, IntPtr p)
                {
                    found = lang;
                    return false;
                }, IntPtr.Zero);
                language = found;
                return bytes;
            }
            finally
            {
                FreeLibrary(module);
            }
        }

        public static void Write(string exePath, byte[] data, ushort language)
        {
            IntPtr update = BeginUpdateResource(exePath, false);
            if (update == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "BeginUpdateResource не сработал");

            bool committed = false;
            try
            {
                if (!UpdateResource(update, TypeName, ResName, language, data, (uint)data.Length))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateResource не сработал");
                if (!EndUpdateResource(update, false))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "EndUpdateResource не сработал");
                committed = true;
            }
            finally
            {
                if (!committed) EndUpdateResource(update, true);
            }
        }
    }

    static class Program
    {
        [DllImport("kernel32.dll")]
        static extern bool AttachConsole(int processId);

        static string DescribeFuses(ElectronBinary bin)
        {
            if (bin.Wires.Count == 0)
                return "Сигнатура не найдена: это не Electron 12+ или не исполняемый файл.";

            StringBuilder sb = new StringBuilder();
            FuseWire w = bin.Wires[0];
            string wire = "";
            for (int i = 0; i < w.States.Length; i++) wire += (char)w.States[i];
            sb.AppendLine("  сигнатур: " + bin.Wires.Count +
                          ", offset: 0x" + w.SentinelPos.ToString("X") +
                          ", версия: " + Fuses.Version1 +
                          ", предохранителей: " + w.States.Length);
            sb.AppendLine("  wire: " + wire);
            for (int i = 0; i < w.States.Length && i < Fuses.Names.Length; i++)
                sb.AppendLine("  " + i + "  " + Fuses.Names[i].PadRight(42) + Fuses.StateText(w.States[i]));
            return sb.ToString();
        }

        static void Dump(string exePath, string asarPath, TextWriter w)
        {
            try
            {
                w.WriteLine("Файл: " + exePath);
                w.WriteLine("Размер: " + new FileInfo(exePath).Length + " байт");
                w.WriteLine();
                w.WriteLine("FUSES");
                ElectronBinary bin = Core.Open(exePath);
                w.WriteLine(DescribeFuses(bin));

                w.WriteLine("ASAR INTEGRITY (ресурс INTEGRITY/" + PeResource.ResName + ")");
                ushort lang;
                byte[] raw = PeResource.Read(exePath, out lang);
                if (raw == null)
                {
                    w.WriteLine("  ресурс не найден");
                }
                else
                {
                    string json = Encoding.UTF8.GetString(raw);
                    w.WriteLine("  язык: " + lang + ", размер: " + raw.Length + " байт");
                    w.WriteLine("  json: " + json);
                    List<IntegrityEntry> entries = IntegrityJson.Parse(json);
                    for (int i = 0; i < entries.Count; i++)
                    {
                        w.WriteLine("  [" + i + "] file=" + entries[i].File +
                                    " alg=" + entries[i].Alg +
                                    " value=" + entries[i].Value);
                    }
                }

                if (asarPath == null) asarPath = Core.DefaultAsarPath(exePath);
                w.WriteLine();
                w.WriteLine("ASAR: " + asarPath);
                if (!File.Exists(asarPath))
                {
                    w.WriteLine("  файл не найден");
                }
                else
                {
                    AsarHeader h = Core.ReadAsar(asarPath);
                    w.WriteLine("  размер файла: " + h.FileSize);
                    w.WriteLine("  размер заголовка: " + h.HeaderPickleSize);
                    w.WriteLine("  sha256 заголовка: " + h.Sha256Hex);
                    if (raw != null)
                    {
                        List<IntegrityEntry> entries = IntegrityJson.Parse(Encoding.UTF8.GetString(raw));
                        bool matched = false;
                        for (int i = 0; i < entries.Count; i++)
                        {
                            if (string.Equals(entries[i].Value, h.Sha256Hex, StringComparison.OrdinalIgnoreCase))
                            {
                                matched = true;
                                break;
                            }
                        }
                        w.WriteLine("  сверка с ресурсом: " + (matched ? "СОВПАДАЕТ" : "НЕ СОВПАДАЕТ"));
                    }
                }
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
            finally
            {
                w.Flush();
            }
        }

        static string WireString(ElectronBinary bin)
        {
            if (bin.Wires.Count == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < bin.WireLength; i++) sb.Append((char)bin.Wires[0].States[i]);
            return sb.ToString();
        }

        static void SetAsar(string exePath, string asarPath, TextWriter w)
        {
            try
            {
                AsarHeader h = Core.ReadAsar(asarPath);
                w.WriteLine("Новый хэш: " + h.Sha256Hex);

                ushort lang;
                byte[] raw = PeResource.Read(exePath, out lang);
                List<IntegrityEntry> entries = raw == null
                    ? new List<IntegrityEntry>()
                    : IntegrityJson.Parse(Encoding.UTF8.GetString(raw));

                string target = entries.Count > 0 ? entries[0].File : "resources\\app.asar";
                IntegrityEntry entry = null;
                for (int i = 0; i < entries.Count; i++)
                    if (string.Equals(entries[i].File, target, StringComparison.OrdinalIgnoreCase)) entry = entries[i];

                if (entry == null)
                {
                    entry = new IntegrityEntry();
                    entry.File = target;
                    entry.Alg = "SHA256";
                    entries.Add(entry);
                }
                if (entry.Alg == null || entry.Alg.Trim().Length == 0) entry.Alg = "SHA256";
                entry.Value = h.Sha256Hex;

                if (lang == 0) lang = 1033;
                byte[] data = Encoding.UTF8.GetBytes(IntegrityJson.Build(entries));
                w.WriteLine("Запись: " + data.Length + " байт, язык " + lang);
                PeResource.Write(exePath, data, lang);

                ushort checkLang;
                byte[] check = PeResource.Read(exePath, out checkLang);
                w.WriteLine("Перечитано: " + (check == null ? "ресурса нет" : Encoding.UTF8.GetString(check)));
                w.WriteLine("Статус: записано");
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
        }

        static void SetFuses(string exePath, string wire, TextWriter w)
        {
            try
            {
                ElectronBinary bin = Core.Open(exePath);
                if (bin.Wires.Count == 0)
                {
                    w.WriteLine("Сигнатура не найдена: это не Electron 12+ или не исполняемый файл.");
                    return;
                }
                if (wire.Length != bin.WireLength)
                {
                    w.WriteLine("Длина wire не совпадает: в файле " + bin.WireLength + " предохранителей, передано " + wire.Length);
                    return;
                }

                byte[] desired = new byte[wire.Length];
                for (int i = 0; i < wire.Length; i++)
                {
                    if (wire[i] != '0' && wire[i] != '1')
                    {
                        w.WriteLine("Wire должен состоять только из 0 и 1.");
                        return;
                    }
                    desired[i] = wire[i] == '1' ? Fuses.Enable : Fuses.Disable;
                }

                w.WriteLine("До:    " + WireString(bin) + "   (offset 0x" + bin.Wires[0].SentinelPos.ToString("X") + ")");
                Core.ApplyFuses(exePath, bin, desired);
                ElectronBinary after = Core.Open(exePath);
                w.WriteLine("После: " + WireString(after) + "   (offset 0x" + after.Wires[0].SentinelPos.ToString("X") + ")");
                w.WriteLine("Статус: " + (WireString(after) == wire ? "записано и перечитано" : "НЕ СОВПАЛО"));
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
        }

        static void AsarSearch(string asarPath, string query, TextWriter w)
        {
            try
            {
                AsarArchive archive = AsarArchive.Open(asarPath);
                AsarSearchResult found = AsarEditor.Find(archive, query, false, 50, 10);
                List<AsarMatch> matches = found.Matches;
                w.WriteLine("Файлов в архиве: " + archive.Files.Count +
                            ", заголовок: " + archive.HeaderPickleSize + " байт" +
                            ", содержимое с offset " + archive.ContentStart);
                w.WriteLine("Просмотрено файлов: " + found.FilesScanned +
                            (found.SkipNote().Length > 0 ? ", " + found.SkipNote() : ""));
                w.WriteLine("Совпадений: " + matches.Count);
                for (int i = 0; i < matches.Count; i++)
                    w.WriteLine("  " + matches[i].Entry.Path + ":" + matches[i].LineNumber +
                                "  " + matches[i].Snippet);
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
        }

        static void AsarCat(string asarPath, string entryPath, TextWriter w)
        {
            try
            {
                AsarArchive archive = AsarArchive.Open(asarPath);
                AsarEntry entry = archive.Find(entryPath);
                if (entry == null)
                {
                    w.WriteLine("Файл не найден в архиве: " + entryPath);
                    return;
                }
                byte[] data = archive.ReadEntry(entry);
                w.WriteLine("size=" + data.Length + " sha256=" + Core.Sha256Hex(data));
                w.Write(Encoding.UTF8.GetString(data));
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
        }

        static void AsarSet(string asarPath, string query, string newText, TextWriter w)
        {
            try
            {
                AsarArchive archive = AsarArchive.Open(asarPath);
                AsarSearchResult found = AsarEditor.Find(archive, query, false, 1, 1);
                List<AsarMatch> matches = found.Matches;
                if (matches.Count == 0)
                {
                    w.WriteLine("Ничего не найдено по запросу «" + query + "»");
                    return;
                }

                AsarMatch match = matches[0];
                w.WriteLine("Файл:  " + match.Entry.Path + " : строка " + match.LineNumber);
                w.WriteLine("Было:  " + match.LineText);
                w.WriteLine("Стало: " + newText);

                AsarEditor.ReplaceRange(archive, match.Entry, match.LineStart, match.LineEnd, newText);

                AsarArchive after = AsarArchive.Open(asarPath);
                AsarEntry entry = after.Find(match.Entry.Path);
                byte[] data = after.ReadEntry(entry);
                string text = Encoding.UTF8.GetString(data);
                w.WriteLine("Проверка: правка " + (text.IndexOf(newText, StringComparison.Ordinal) >= 0 ? "на месте" : "НЕ найдена") +
                            ", файл " + data.Length + " байт, архив " + new FileInfo(asarPath).Length + " байт");
                w.WriteLine("Статус: сохранено");
            }
            catch (Exception ex)
            {
                w.WriteLine("ОШИБКА: " + ex.Message);
            }
        }

        static void AsarSetFile(string asarPath, string query, string textFile, TextWriter w)
        {
            string text;
            try { text = File.ReadAllText(textFile, Encoding.UTF8); }
            catch (Exception ex) { w.WriteLine("ОШИБКА чтения текста: " + ex.Message); return; }
            text = text.TrimEnd('\r', '\n');
            AsarSet(asarPath, query, text, w);
        }

        static void Dispatch(string[] args, TextWriter w)
        {
            if (args[0] == "--dump" && args.Length >= 2)
            {
                Dump(args[1], args.Length >= 3 ? args[2] : null, w);
                return;
            }
            if (args[0] == "--set-asar" && args.Length >= 3)
            {
                SetAsar(args[1], args[2], w);
                return;
            }
            if (args[0] == "--set-fuses" && args.Length >= 3)
            {
                SetFuses(args[1], args[2], w);
                return;
            }
            if (args[0] == "--asar-search" && args.Length >= 3)
            {
                AsarSearch(args[1], args[2], w);
                return;
            }
            if (args[0] == "--asar-cat" && args.Length >= 3)
            {
                AsarCat(args[1], args[2], w);
                return;
            }
            if (args[0] == "--asar-set" && args.Length >= 4)
            {
                AsarSet(args[1], args[2], args[3], w);
                return;
            }
            if (args[0] == "--asar-set-file" && args.Length >= 4)
            {
                AsarSetFile(args[1], args[2], args[3], w);
                return;
            }
            w.WriteLine("Использование:");
            w.WriteLine("  --dump <exe> [asar]        показать fuses, ресурс и хэш");
            w.WriteLine("  --set-asar <exe> <asar>    посчитать хэш asar и записать в exe");
            w.WriteLine("  --set-fuses <exe> <wire>   записать строку предохранителей, например 100011001");
            w.WriteLine("  --asar-search <asar> <q>   найти параметр внутри архива");
            w.WriteLine("  --asar-cat <asar> <path>   вывести файл из архива");
            w.WriteLine("  --asar-set <asar> <q> <t>  заменить строку первого совпадения");
            w.WriteLine("  --asar-set-file <asar> <q> <file>  то же, текст берётся из файла");
        }

        static void RunCli(string[] args)
        {
            AttachConsole(-1);
            if (Console.IsOutputRedirected)
            {
                using (StreamWriter sw = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)))
                {
                    sw.AutoFlush = true;
                    Dispatch(args, sw);
                }
            }
            else
            {
                try { Console.OutputEncoding = new UTF8Encoding(false); }
                catch (IOException) { }
                Dispatch(args, Console.Out);
            }
        }

        [STAThread]
        static void Main(string[] args)
        {
            int port = 0;
            List<string> rest = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--serve" && i + 1 < args.Length)
                {
                    int.TryParse(args[i + 1], out port);
                    i++;
                    continue;
                }
                rest.Add(args[i]);
            }

            string[] pass = rest.ToArray();
            if (pass.Length >= 2 && pass[0].StartsWith("--", StringComparison.Ordinal))
            {
                RunCli(pass);
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            MainForm form = new MainForm(pass.Length >= 1 ? pass[0] : null, port > 0);
            if (port > 0)
            {
                form.Shown += delegate
                {
                    DebugServer server = new DebugServer(form, port);
                    server.Start();
                };
            }
            Application.Run(form);
        }
    }

    sealed class MainForm : Form
    {
        readonly TextBox pathBox;
        readonly Label fusesHeader;
        readonly Panel fusesScroll;
        readonly TableLayoutPanel fusesTable;
        readonly CheckBox[] fuseChecks;
        readonly Label[] fuseStates;
        readonly Button applyFuses;
        readonly Label resStatus;
        readonly Label resFile;
        readonly Label resAlg;
        readonly Label resValue;
        readonly Label asarNear;
        readonly Label asarNearHash;
        readonly Label compareLabel;
        readonly Label chosenPath;
        readonly Label chosenHash;
        readonly Button chooseAsar;
        readonly Button writeHash;
        readonly TextBox log;
        readonly Label status;

        readonly TextBox searchAsarPath;
        readonly TextBox searchQuery;
        readonly CheckBox searchCase;
        readonly Label searchInfo;
        readonly ListView searchList;
        readonly Label editTarget;
        readonly TextBox editBox;
        readonly NumericUpDown contextLines;
        readonly CheckBox autoBlock;
        readonly Button saveEdit;
        readonly Label editStatus;
        readonly TabPage searchPage;

        readonly TabPage folderPage;
        readonly TextBox folderRoot;
        readonly TextBox folderQuery;
        readonly CheckBox folderCase;
        readonly CheckBox folderNodeModules;
        readonly Label folderInfo;
        readonly ListView folderList;
        readonly Label fEditTarget;
        readonly TextBox fEditBox;
        readonly CheckBox fAuto;
        readonly NumericUpDown fContext;
        readonly Button fSave;
        readonly Label fStatus;

        FolderMatch fCurrent;
        string fCachedPath;
        byte[] fCachedData;
        string fOriginalText;

        ElectronBinary bin;
        string asarForWrite;
        string asarForWriteHash;
        ushort integrityLang;
        AsarArchive searchArchive;
        AsarMatch currentMatch;
        AsarEntry cachedEntry;
        byte[] cachedData;
        string originalEditText;
        bool asarCrlf;
        bool folderCrlf;
        readonly bool debugMode;

        public MainForm(string initialPath, bool debug)
        {
            debugMode = debug;
            Text = "Electron Fuses + ASAR Integrity";
            Font = new Font("Segoe UI", 9F);
            ClientSize = new Size(980, 820);
            MinimumSize = new Size(840, 700);
            StartPosition = FormStartPosition.CenterScreen;

            fuseChecks = new CheckBox[Fuses.Names.Length];
            fuseStates = new Label[Fuses.Names.Length];

            TableLayoutPanel top = new TableLayoutPanel();
            top.Dock = DockStyle.Top;
            top.AutoSize = false;
            top.Height = 46;
            top.ColumnCount = 3;
            top.RowCount = 1;
            top.Padding = new Padding(12, 12, 12, 6);
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 108F));
            top.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 104F));
            top.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));

            pathBox = new TextBox();
            pathBox.ReadOnly = true;
            pathBox.Dock = DockStyle.Fill;
            pathBox.Margin = new Padding(0, 0, 8, 0);
            pathBox.Font = new Font("Consolas", 9F);

            Button browse = new Button();
            browse.Text = "Обзор…";
            browse.Dock = DockStyle.Fill;
            browse.Margin = new Padding(0, 0, 8, 0);
            browse.Click += delegate { PickExe(); };

            Button refresh = new Button();
            refresh.Text = "Обновить";
            refresh.Dock = DockStyle.Fill;
            refresh.Click += delegate { Reload(); };

            top.Controls.Add(pathBox, 0, 0);
            top.Controls.Add(browse, 1, 0);
            top.Controls.Add(refresh, 2, 0);

            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Padding = new Point(14, 5);

            TabPage fusePage = new TabPage("Fuses");
            fusePage.Padding = new Padding(10);

            fusesHeader = new Label();
            fusesHeader.Dock = DockStyle.Top;
            fusesHeader.Height = 44;
            fusesHeader.Text = "Файл не выбран.";
            fusesHeader.Font = new Font("Consolas", 9F);

            fusesScroll = new Panel();
            fusesScroll.Dock = DockStyle.Fill;
            fusesScroll.AutoScroll = true;

            fusesTable = new TableLayoutPanel();
            fusesTable.Dock = DockStyle.Top;
            fusesTable.AutoSize = true;
            fusesTable.ColumnCount = 3;
            fusesTable.RowCount = Fuses.Names.Length;
            fusesTable.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 322));
            fusesTable.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 112));
            fusesTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

            for (int i = 0; i < Fuses.Names.Length; i++)
            {
                fusesTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));

                CheckBox cb = new CheckBox();
                cb.Text = Fuses.Names[i];
                cb.AutoSize = false;
                cb.Width = 314;
                cb.Height = 24;
                cb.Dock = DockStyle.Fill;
                cb.TextAlign = ContentAlignment.MiddleLeft;
                cb.Font = new Font("Consolas", 9F);
                cb.Tag = i;
                cb.CheckedChanged += OnFuseToggled;
                fuseChecks[i] = cb;
                fusesTable.Controls.Add(cb, 0, i);

                Label state = new Label();
                state.Text = "—";
                state.Dock = DockStyle.Fill;
                state.TextAlign = ContentAlignment.MiddleLeft;
                state.ForeColor = SystemColors.GrayText;
                fuseStates[i] = state;
                fusesTable.Controls.Add(state, 1, i);

                Label desc = new Label();
                desc.Text = Fuses.Descriptions[i];
                desc.Dock = DockStyle.Fill;
                desc.TextAlign = ContentAlignment.MiddleLeft;
                desc.ForeColor = SystemColors.GrayText;
                fusesTable.Controls.Add(desc, 2, i);
            }

            fusesScroll.Controls.Add(fusesTable);

            Panel fuseButtons = new Panel();
            fuseButtons.Dock = DockStyle.Bottom;
            fuseButtons.Height = 46;

            applyFuses = new Button();
            applyFuses.Text = "Применить fuses";
            applyFuses.Width = 170;
            applyFuses.Height = 32;
            applyFuses.Left = 0;
            applyFuses.Top = 8;
            applyFuses.Enabled = false;
            applyFuses.Click += delegate { ApplyFuses(); };

            Label hint = new Label();
            hint.Text = "Пишутся только изменённые байты; размер файла не меняется.";
            hint.AutoSize = true;
            hint.Left = 186;
            hint.Top = 16;
            hint.ForeColor = SystemColors.GrayText;

            fuseButtons.Controls.Add(applyFuses);
            fuseButtons.Controls.Add(hint);

            fusePage.Controls.Add(fusesScroll);
            fusePage.Controls.Add(fuseButtons);
            fusePage.Controls.Add(fusesHeader);
            fusePage.Controls.Add(MakeHint(
                "Fuses — предохранители Electron. Включённые проверки (целостность asar, запрет загрузки из папки, " +
                "запрет NODE_OPTIONS и отладочных аргументов) делают приложение устойчивее к подмене кода; " +
                "RunAsNode наоборот позволяет исполнить произвольный JS. Меняются только байты состояний — размер exe не меняется."));

            TabPage asarPage = new TabPage("ASAR integrity");
            asarPage.Padding = new Padding(14);

            TableLayoutPanel grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Top;
            grid.Height = 9 * 28;
            grid.ColumnCount = 2;
            grid.AutoSize = false;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 210));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

            resStatus = AddRow(grid, "Ресурс INTEGRITY", "—");
            resFile = AddRow(grid, "Запись в ресурсе", "—");
            resAlg = AddRow(grid, "Алгоритм", "—");
            resValue = AddRow(grid, "Хэш в exe", "—");
            asarNear = AddRow(grid, "app.asar рядом с exe", "—");
            asarNearHash = AddRow(grid, "Хэш файла", "—");
            compareLabel = AddRow(grid, "Сверка", "—");
            chosenPath = AddRow(grid, "Выбранный asar", "—");
            chosenHash = AddRow(grid, "Его хэш", "—");

            resValue.Font = new Font("Consolas", 9F);
            asarNearHash.Font = new Font("Consolas", 9F);
            chosenHash.Font = new Font("Consolas", 9F);
            asarNear.Font = new Font("Consolas", 9F);
            chosenPath.Font = new Font("Consolas", 9F);

            FlowLayoutPanel asarButtons = new FlowLayoutPanel();
            asarButtons.AutoSize = true;
            asarButtons.Dock = DockStyle.Bottom;
            asarButtons.Padding = new Padding(0, 10, 0, 0);

            chooseAsar = new Button();
            chooseAsar.Text = "Выбрать asar и посчитать хэш…";
            chooseAsar.Width = 250;
            chooseAsar.Height = 32;
            chooseAsar.Click += delegate { ChooseAsar(); };

            writeHash = new Button();
            writeHash.Text = "Записать хэш в .exe";
            writeHash.Width = 190;
            writeHash.Height = 32;
            writeHash.Enabled = false;
            writeHash.Margin = new Padding(8, 3, 3, 3);
            writeHash.Click += delegate { WriteHash(); };

            asarButtons.Controls.Add(chooseAsar);
            asarButtons.Controls.Add(writeHash);

            Label asarNote = new Label();
            asarNote.Text = "Хэшируется только JSON-заголовок asar (SHA-256, hex). Проверка работает при включённом предохранителе EnableEmbeddedAsarIntegrityValidation.";
            asarNote.Dock = DockStyle.Bottom;
            asarNote.Height = 40;
            asarNote.ForeColor = SystemColors.GrayText;

            asarPage.Controls.Add(grid);
            asarPage.Controls.Add(asarNote);
            asarPage.Controls.Add(asarButtons);
            asarPage.Controls.Add(MakeHint(
                "Хэш SHA-256 от заголовка app.asar, записанный в exe в ресурс INTEGRITY/ELECTRONASAR. " +
                "Electron сверяет его при старте, если включён fuse EnableEmbeddedAsarIntegrityValidation: при несовпадении " +
                "приложение не запустится. Можно посчитать хэш другого asar и записать его в exe."));

            searchPage = new TabPage("Поиск в asar");
            searchPage.Padding = new Padding(10);
            TableLayoutPanel searchGrid = new TableLayoutPanel();
            searchGrid.Dock = DockStyle.Top;
            searchGrid.Height = 110;
            searchGrid.ColumnCount = 4;
            searchGrid.RowCount = 3;
            searchGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 84));
            searchGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            searchGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 186));
            searchGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 104));
            searchGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92));
            searchGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            searchGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            searchGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));

            Label asarCaption = new Label();
            asarCaption.Text = "asar:";
            asarCaption.Dock = DockStyle.Fill;
            asarCaption.TextAlign = ContentAlignment.MiddleLeft;

            searchAsarPath = new TextBox();
            searchAsarPath.ReadOnly = true;
            searchAsarPath.Dock = DockStyle.Fill;
            searchAsarPath.Margin = new Padding(0, 4, 8, 4);
            searchAsarPath.Font = new Font("Consolas", 9F);

            Button chooseSearchAsar = new Button();
            chooseSearchAsar.Text = "Выбрать asar…";
            chooseSearchAsar.Dock = DockStyle.Fill;
            chooseSearchAsar.Margin = new Padding(0, 2, 0, 2);
            chooseSearchAsar.Click += delegate { PickSearchAsar(); };

            searchGrid.Controls.Add(asarCaption, 0, 0);
            searchGrid.Controls.Add(searchAsarPath, 1, 0);
            searchGrid.Controls.Add(chooseSearchAsar, 2, 0);
            searchGrid.SetColumnSpan(chooseSearchAsar, 2);

            Label queryCaption = new Label();
            queryCaption.Text = "параметр:";
            queryCaption.Dock = DockStyle.Fill;
            queryCaption.TextAlign = ContentAlignment.MiddleLeft;

            searchQuery = new TextBox();
            searchQuery.Dock = DockStyle.Fill;
            searchQuery.Margin = new Padding(0, 4, 8, 4);
            searchQuery.Font = new Font("Consolas", 9F);
            searchQuery.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; RunSearch(); }
            };

            searchCase = new CheckBox();
            searchCase.Text = "учитывать регистр";
            searchCase.Dock = DockStyle.Fill;
            searchCase.Margin = new Padding(4, 2, 4, 2);

            Button findButton = new Button();
            findButton.Text = "Найти";
            findButton.Dock = DockStyle.Fill;
            findButton.Margin = new Padding(0, 2, 0, 2);
            findButton.Click += delegate { RunSearch(); };

            searchGrid.Controls.Add(queryCaption, 0, 1);
            searchGrid.Controls.Add(searchQuery, 1, 1);
            searchGrid.Controls.Add(searchCase, 2, 1);
            searchGrid.Controls.Add(findButton, 3, 1);

            Button filesButton = new Button();
            filesButton.Text = "Файлы";
            filesButton.Dock = DockStyle.Fill;
            filesButton.Margin = new Padding(4, 2, 0, 2);
            filesButton.Click += delegate { ShowFileList(); };
            searchGrid.Controls.Add(filesButton, 4, 1);

            Button extractButton = new Button();
            extractButton.Text = "Извлечь в папку app";
            extractButton.Dock = DockStyle.Fill;
            extractButton.Margin = new Padding(0, 2, 0, 2);
            extractButton.Click += delegate { ExtractAsarToApp(); };
            searchGrid.Controls.Add(extractButton, 2, 2);
            searchGrid.SetColumnSpan(extractButton, 2);

            Panel listPanel = new Panel();
            listPanel.Dock = DockStyle.Fill;
            listPanel.Padding = new Padding(0, 6, 0, 6);

            searchInfo = new Label();
            searchInfo.Dock = DockStyle.Top;
            searchInfo.Height = 24;
            searchInfo.TextAlign = ContentAlignment.MiddleLeft;
            searchInfo.Text = "Файл asar не выбран.";
            searchInfo.ForeColor = SystemColors.GrayText;

            searchList = new ListView();
            searchList.Dock = DockStyle.Fill;
            searchList.View = View.Details;
            searchList.FullRowSelect = true;
            searchList.MultiSelect = false;
            searchList.HideSelection = false;
            searchList.Columns.Add("Файл", 250);
            searchList.Columns.Add("Строка", 66);
            searchList.Columns.Add("Фрагмент", 520);
            searchList.SelectedIndexChanged += delegate { OnMatchSelected(); };

            listPanel.Controls.Add(searchList);
            listPanel.Controls.Add(searchInfo);

            Panel editPanel = new Panel();
            editPanel.Dock = DockStyle.Bottom;
            editPanel.Height = 182;

            TableLayoutPanel editHeader = new TableLayoutPanel();
            editHeader.Dock = DockStyle.Top;
            editHeader.Height = 26;
            editHeader.ColumnCount = 5;
            editHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            editHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 58F));
            editHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 20F));
            editHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 52F));
            editHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 52F));

            editTarget = new Label();
            editTarget.Dock = DockStyle.Fill;
            editTarget.TextAlign = ContentAlignment.MiddleLeft;
            editTarget.Text = "Строка не выбрана — выберите совпадение в списке.";
            editTarget.ForeColor = SystemColors.GrayText;

            autoBlock = new CheckBox();
            autoBlock.Text = "авто";
            autoBlock.Checked = true;
            autoBlock.Dock = DockStyle.Fill;
            autoBlock.Margin = new Padding(0, 2, 4, 2);
            autoBlock.CheckedChanged += delegate
            {
                contextLines.Enabled = !autoBlock.Checked;
                if (currentMatch != null) OnMatchSelected();
            };

            Label plusMinus = new Label();
            plusMinus.Text = "±";
            plusMinus.Dock = DockStyle.Fill;
            plusMinus.TextAlign = ContentAlignment.MiddleLeft;

            contextLines = new NumericUpDown();
            contextLines.Minimum = 0;
            contextLines.Maximum = 300;
            contextLines.Value = 6;
            contextLines.Dock = DockStyle.Fill;
            contextLines.Margin = new Padding(0, 4, 0, 4);
            contextLines.TextAlign = HorizontalAlignment.Center;
            contextLines.Enabled = false;
            contextLines.ValueChanged += delegate { OnMatchSelected(); };

            Label contextCaption = new Label();
            contextCaption.Text = "строк";
            contextCaption.Dock = DockStyle.Fill;
            contextCaption.TextAlign = ContentAlignment.MiddleLeft;

            editHeader.Controls.Add(editTarget, 0, 0);
            editHeader.Controls.Add(autoBlock, 1, 0);
            editHeader.Controls.Add(plusMinus, 2, 0);
            editHeader.Controls.Add(contextLines, 3, 0);
            editHeader.Controls.Add(contextCaption, 4, 0);

            editBox = new TextBox();
            editBox.Dock = DockStyle.Fill;
            editBox.Multiline = true;
            editBox.ScrollBars = ScrollBars.Both;
            editBox.WordWrap = false;
            editBox.Font = new Font("Consolas", 9F);
            editBox.Enabled = false;

            Panel editButtons = new Panel();
            editButtons.Dock = DockStyle.Bottom;
            editButtons.Height = 44;

            saveEdit = new Button();
            saveEdit.Text = "Сохранить в asar";
            saveEdit.Width = 180;
            saveEdit.Height = 32;
            saveEdit.Top = 8;
            saveEdit.Left = 0;
            saveEdit.Enabled = false;
            saveEdit.Click += delegate { SaveEdit(true); };

            editStatus = new Label();
            editStatus.AutoSize = true;
            editStatus.Left = 196;
            editStatus.Top = 16;
            editStatus.ForeColor = SystemColors.GrayText;

            editButtons.Controls.Add(saveEdit);
            editButtons.Controls.Add(editStatus);

            editPanel.Controls.Add(editBox);
            editPanel.Controls.Add(editButtons);
            editPanel.Controls.Add(editHeader);

            searchPage.Controls.Add(listPanel);
            searchPage.Controls.Add(editPanel);
            searchPage.Controls.Add(searchGrid);
            searchPage.Controls.Add(MakeHint(
                "Поиск текста внутри app.asar и правка без распаковки. Клик по совпадению выделяет блок — " +
                "шаблонную строку или {…} — и его можно править целиком. Сохранение пересобирает архив: " +
                "оффсеты и хэши файлов пересчитываются, поэтому после правки обновите хэш в exe."));

            tabs.TabPages.Add(fusePage);
            tabs.TabPages.Add(asarPage);
            tabs.TabPages.Add(searchPage);

            folderPage = new TabPage("Поиск в папке");
            folderPage.Padding = new Padding(10);

            TableLayoutPanel folderGrid = new TableLayoutPanel();
            folderGrid.Dock = DockStyle.Top;
            folderGrid.Height = 74;
            folderGrid.ColumnCount = 5;
            folderGrid.RowCount = 2;
            folderGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 84));
            folderGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            folderGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 152));
            folderGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 160));
            folderGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 104));
            folderGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            folderGrid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));

            Label folderCaption = new Label();
            folderCaption.Text = "папка:";
            folderCaption.Dock = DockStyle.Fill;
            folderCaption.TextAlign = ContentAlignment.MiddleLeft;

            folderRoot = new TextBox();
            folderRoot.ReadOnly = true;
            folderRoot.Dock = DockStyle.Fill;
            folderRoot.Margin = new Padding(0, 4, 8, 4);
            folderRoot.Font = new Font("Consolas", 9F);

            Button chooseFolder = new Button();
            chooseFolder.Text = "Выбрать папку…";
            chooseFolder.Dock = DockStyle.Fill;
            chooseFolder.Margin = new Padding(0, 2, 0, 2);
            chooseFolder.Click += delegate { PickFolder(); };

            folderGrid.Controls.Add(folderCaption, 0, 0);
            folderGrid.Controls.Add(folderRoot, 1, 0);
            folderGrid.Controls.Add(chooseFolder, 2, 0);
            folderGrid.SetColumnSpan(chooseFolder, 3);

            Label folderQueryCaption = new Label();
            folderQueryCaption.Text = "параметр:";
            folderQueryCaption.Dock = DockStyle.Fill;
            folderQueryCaption.TextAlign = ContentAlignment.MiddleLeft;

            folderQuery = new TextBox();
            folderQuery.Dock = DockStyle.Fill;
            folderQuery.Margin = new Padding(0, 4, 8, 4);
            folderQuery.Font = new Font("Consolas", 9F);
            folderQuery.Text = "Jurisdiction and legal compliance";
            folderQuery.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; RunFolderSearch(); }
            };

            folderNodeModules = new CheckBox();
            folderNodeModules.Text = "node_modules";
            folderNodeModules.Dock = DockStyle.Fill;
            folderNodeModules.Margin = new Padding(4, 2, 4, 2);

            folderCase = new CheckBox();
            folderCase.Text = "учитывать регистр";
            folderCase.Dock = DockStyle.Fill;
            folderCase.Margin = new Padding(4, 2, 4, 2);

            Button folderFind = new Button();
            folderFind.Text = "Найти";
            folderFind.Dock = DockStyle.Fill;
            folderFind.Margin = new Padding(0, 2, 0, 2);
            folderFind.Click += delegate { RunFolderSearch(); };

            folderGrid.Controls.Add(folderQueryCaption, 0, 1);
            folderGrid.Controls.Add(folderQuery, 1, 1);
            folderGrid.Controls.Add(folderNodeModules, 2, 1);
            folderGrid.Controls.Add(folderCase, 3, 1);
            folderGrid.Controls.Add(folderFind, 4, 1);

            Panel folderListPanel = new Panel();
            folderListPanel.Dock = DockStyle.Fill;
            folderListPanel.Padding = new Padding(0, 6, 0, 6);

            folderInfo = new Label();
            folderInfo.Dock = DockStyle.Top;
            folderInfo.Height = 24;
            folderInfo.TextAlign = ContentAlignment.MiddleLeft;
            folderInfo.Text = "Папка не выбрана.";
            folderInfo.ForeColor = SystemColors.GrayText;

            folderList = new ListView();
            folderList.Dock = DockStyle.Fill;
            folderList.View = View.Details;
            folderList.FullRowSelect = true;
            folderList.MultiSelect = false;
            folderList.HideSelection = false;
            folderList.Columns.Add("Файл", 280);
            folderList.Columns.Add("Строка", 66);
            folderList.Columns.Add("Фрагмент", 490);
            folderList.SelectedIndexChanged += delegate { OnFolderMatchSelected(); };

            folderListPanel.Controls.Add(folderList);
            folderListPanel.Controls.Add(folderInfo);

            Panel fEditPanel = new Panel();
            fEditPanel.Dock = DockStyle.Bottom;
            fEditPanel.Height = 182;

            TableLayoutPanel fHeader = new TableLayoutPanel();
            fHeader.Dock = DockStyle.Top;
            fHeader.Height = 26;
            fHeader.ColumnCount = 5;
            fHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            fHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 58F));
            fHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 20F));
            fHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 52F));
            fHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 52F));

            fEditTarget = new Label();
            fEditTarget.Dock = DockStyle.Fill;
            fEditTarget.TextAlign = ContentAlignment.MiddleLeft;
            fEditTarget.Text = "Строка не выбрана — выберите совпадение в списке.";
            fEditTarget.ForeColor = SystemColors.GrayText;

            fAuto = new CheckBox();
            fAuto.Text = "авто";
            fAuto.Checked = true;
            fAuto.Dock = DockStyle.Fill;
            fAuto.Margin = new Padding(0, 2, 4, 2);
            fAuto.CheckedChanged += delegate
            {
                fContext.Enabled = !fAuto.Checked;
                if (fCurrent != null) OnFolderMatchSelected();
            };

            Label fPlusMinus = new Label();
            fPlusMinus.Text = "±";
            fPlusMinus.Dock = DockStyle.Fill;
            fPlusMinus.TextAlign = ContentAlignment.MiddleLeft;

            fContext = new NumericUpDown();
            fContext.Minimum = 0;
            fContext.Maximum = 300;
            fContext.Value = 6;
            fContext.Dock = DockStyle.Fill;
            fContext.Margin = new Padding(0, 4, 0, 4);
            fContext.TextAlign = HorizontalAlignment.Center;
            fContext.Enabled = false;
            fContext.ValueChanged += delegate { OnFolderMatchSelected(); };

            Label fContextCaption = new Label();
            fContextCaption.Text = "строк";
            fContextCaption.Dock = DockStyle.Fill;
            fContextCaption.TextAlign = ContentAlignment.MiddleLeft;

            fHeader.Controls.Add(fEditTarget, 0, 0);
            fHeader.Controls.Add(fAuto, 1, 0);
            fHeader.Controls.Add(fPlusMinus, 2, 0);
            fHeader.Controls.Add(fContext, 3, 0);
            fHeader.Controls.Add(fContextCaption, 4, 0);

            fEditBox = new TextBox();
            fEditBox.Dock = DockStyle.Fill;
            fEditBox.Multiline = true;
            fEditBox.ScrollBars = ScrollBars.Both;
            fEditBox.WordWrap = false;
            fEditBox.Font = new Font("Consolas", 9F);
            fEditBox.Enabled = false;

            Panel fButtons = new Panel();
            fButtons.Dock = DockStyle.Bottom;
            fButtons.Height = 44;

            fSave = new Button();
            fSave.Text = "Сохранить в файл";
            fSave.Width = 180;
            fSave.Height = 32;
            fSave.Top = 8;
            fSave.Left = 0;
            fSave.Enabled = false;
            fSave.Click += delegate { SaveFolderEdit(true); };

            fStatus = new Label();
            fStatus.AutoSize = true;
            fStatus.Left = 196;
            fStatus.Top = 16;
            fStatus.ForeColor = SystemColors.GrayText;

            fButtons.Controls.Add(fSave);
            fButtons.Controls.Add(fStatus);

            fEditPanel.Controls.Add(fEditBox);
            fEditPanel.Controls.Add(fButtons);
            fEditPanel.Controls.Add(fHeader);

            folderPage.Controls.Add(folderListPanel);
            folderPage.Controls.Add(fEditPanel);
            folderPage.Controls.Add(folderGrid);
            folderPage.Controls.Add(MakeHint(
                "То же для распакованных копий: resources\\app, backup\\app, app.asar.unpacked. Полезно, когда приложение " +
                "грузится из папки или нужно поправить копию рядом с архивом. Файл перезаписывается напрямую, архив не трогается."));

            tabs.TabPages.Add(folderPage);

            status = new Label();
            status.Dock = DockStyle.Bottom;
            status.Height = 24;
            status.TextAlign = ContentAlignment.MiddleLeft;
            status.Padding = new Padding(12, 0, 0, 0);
            status.Text = "Выберите Electron .exe";

            log = new TextBox();
            log.Dock = DockStyle.Bottom;
            log.Height = 130;
            log.Multiline = true;
            log.ReadOnly = true;
            log.ScrollBars = ScrollBars.Vertical;
            log.Font = new Font("Consolas", 8.5F);
            log.BackColor = Color.FromArgb(250, 250, 250);

            Controls.Add(tabs);
            Controls.Add(top);
            Controls.Add(log);
            Controls.Add(status);

            if (!string.IsNullOrEmpty(initialPath)) LoadExe(initialPath);
        }

        static Label MakeHint(string text)
        {
            Label hint = new Label();
            hint.Dock = DockStyle.Top;
            hint.Height = 62;
            hint.Padding = new Padding(2, 4, 2, 6);
            hint.ForeColor = Color.FromArgb(88, 96, 106);
            hint.Text = text;
            return hint;
        }

        static Label AddRow(TableLayoutPanel grid, string caption, string value)        {
            Label cap = new Label();
            cap.Text = caption;
            cap.Dock = DockStyle.Fill;
            cap.TextAlign = ContentAlignment.MiddleLeft;
            cap.Height = 26;
            cap.ForeColor = SystemColors.GrayText;

            Label val = new Label();
            val.Text = value;
            val.Dock = DockStyle.Fill;
            val.TextAlign = ContentAlignment.MiddleLeft;
            val.AutoEllipsis = true;
            val.Height = 26;

            int row = grid.RowCount;
            grid.RowCount = row + 1;
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
            grid.Controls.Add(cap, 0, row);
            grid.Controls.Add(val, 1, row);
            return val;
        }

        void Write(string text)
        {
            log.AppendText(DateTime.Now.ToString("HH:mm:ss") + "  " + text + Environment.NewLine);
        }

        void SetStatus(string text, Color color)
        {
            status.Text = text;
            status.ForeColor = color;
        }

        void PickExe()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "Выберите Electron .exe";
                dlg.Filter = "Исполняемые файлы (*.exe)|*.exe|Все файлы (*.*)|*.*";
                if (dlg.ShowDialog(this) == DialogResult.OK) LoadExe(dlg.FileName);
            }
        }

        void Reload()
        {
            if (bin != null) LoadExe(bin.Path);
        }

        void LoadExe(string path)
        {
            try
            {
                bin = Core.Open(path);
                integrityLang = 0;
                asarForWrite = null;
                asarForWriteHash = null;
                chosenPath.Text = "—";
                chosenHash.Text = "—";
                writeHash.Enabled = false;

                pathBox.Text = path;

                byte[] states = bin.CurrentStates;
                for (int i = 0; i < fuseChecks.Length; i++)
                {
                    bool available = i < bin.WireLength;
                    fuseChecks[i].Checked = available && states[i] == Fuses.Enable;
                    fuseChecks[i].Enabled = available &&
                                           states[i] != Fuses.Removed &&
                                           states[i] != Fuses.Inherit;
                    fuseStates[i].Text = available ? Fuses.StateText(states[i]) : "нет в этой версии";
                    fuseStates[i].ForeColor = available && states[i] == Fuses.Enable
                        ? Color.FromArgb(0, 120, 60)
                        : SystemColors.GrayText;
                }

                if (bin.Wires.Count == 0)
                {
                    fusesHeader.Text = "Сигнатура не найдена — это не Electron 12+ или не исполняемый файл.";
                    applyFuses.Enabled = false;
                    Write("Fuses: сигнатура не найдена в " + Path.GetFileName(path));
                }
                else
                {
                    string wire = "";
                    for (int i = 0; i < bin.WireLength; i++) wire += (char)states[i];
                    fusesHeader.Text = string.Format(
                        "сигнатур: {0}   offset: 0x{1:X}   версия: {2}   предохранителей: {3}   wire: {4}",
                        bin.Wires.Count, bin.Wires[0].SentinelPos, Fuses.Version1, bin.WireLength, wire);
                    applyFuses.Enabled = false;
                    Write("Fuses: " + bin.WireLength + " шт., wire " + wire);
                }

                LoadIntegrity();
                if (searchArchive == null)
                {
                    string nearAsar = Core.DefaultAsarPath(path);
                    if (File.Exists(nearAsar)) OpenSearchArchive(nearAsar);
                }
                if (string.IsNullOrEmpty(folderRoot.Text))
                {
                    string resources = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path)), "resources");
                    if (Directory.Exists(resources))
                    {
                        folderRoot.Text = resources;
                        folderInfo.Text = "Папка: " + resources;
                        folderInfo.ForeColor = SystemColors.ControlText;
                    }
                }
                SetStatus("Файл загружен", SystemColors.ControlText);
            }
            catch (Exception ex)
            {
                bin = null;
                applyFuses.Enabled = false;
                fusesHeader.Text = "Ошибка: " + ex.Message;
                SetStatus("Ошибка чтения файла", Color.Firebrick);
                Write("Ошибка: " + ex.Message);
            }
        }

        void LoadIntegrity()
        {
            resStatus.Text = "—";
            resFile.Text = "—";
            resAlg.Text = "—";
            resValue.Text = "—";
            asarNear.Text = "—";
            asarNearHash.Text = "—";
            compareLabel.Text = "—";
            compareLabel.ForeColor = SystemColors.ControlText;

            if (bin == null) return;

            byte[] raw = null;
            try
            {
                raw = PeResource.Read(bin.Path, out integrityLang);
            }
            catch (Exception ex)
            {
                resStatus.Text = "ошибка чтения ресурсов: " + ex.Message;
                resStatus.ForeColor = Color.Firebrick;
                return;
            }

            List<IntegrityEntry> entries = new List<IntegrityEntry>();
            if (raw == null)
            {
                resStatus.Text = "не найден";
                resStatus.ForeColor = Color.FromArgb(180, 110, 0);
                Write("ASAR: ресурс INTEGRITY/ELECTRONASAR отсутствует");
            }
            else
            {
                try
                {
                    string json = Encoding.UTF8.GetString(raw);
                    entries = IntegrityJson.Parse(json);
                    resStatus.Text = "найден, язык " + integrityLang + ", " + raw.Length + " байт";
                    resStatus.ForeColor = Color.FromArgb(0, 120, 60);
                    if (entries.Count > 0)
                    {
                        resFile.Text = entries[0].File;
                        resAlg.Text = entries[0].Alg;
                        resValue.Text = entries[0].Value;
                    }
                    if (entries.Count > 1)
                        Write("ASAR: в ресурсе " + entries.Count + " записей, показана первая");
                }
                catch (Exception ex)
                {
                    resStatus.Text = "ресурс есть, JSON не разобран: " + ex.Message;
                    resStatus.ForeColor = Color.Firebrick;
                }
            }

            string near = Core.DefaultAsarPath(bin.Path);
            if (!File.Exists(near))
            {
                asarNear.Text = near + " (нет)";
                compareLabel.Text = "asar рядом не найден";
                compareLabel.ForeColor = SystemColors.GrayText;
                return;
            }

            asarNear.Text = near;
            try
            {
                AsarHeader h = Core.ReadAsar(near);
                asarNearHash.Text = h.Sha256Hex;
                if (raw != null && entries.Count > 0)
                {
                    string stored = entries[0].Value == null ? "" : entries[0].Value.Trim();
                    bool match = string.Equals(stored, h.Sha256Hex, StringComparison.OrdinalIgnoreCase);
                    compareLabel.Text = match ? "совпадает" : "НЕ совпадает";
                    compareLabel.ForeColor = match ? Color.FromArgb(0, 120, 60) : Color.Firebrick;
                    Write("ASAR: хэш файла " + h.Sha256Hex.Substring(0, 16) + "…, " + (match ? "совпадает с ресурсом" : "не совпадает с ресурсом"));
                }
                else
                {
                    compareLabel.Text = "в exe нет хэша для сверки";
                    compareLabel.ForeColor = SystemColors.GrayText;
                }
            }
            catch (Exception ex)
            {
                asarNearHash.Text = "ошибка: " + ex.Message;
                compareLabel.Text = "—";
            }

            if (raw == null && bin.WireLength > 4 && bin.CurrentStates[4] == Fuses.Enable)
            {
                compareLabel.Text = "fuse включён, а хэша нет — старт упадёт";
                compareLabel.ForeColor = Color.Firebrick;
                Write("ASAR: EnableEmbeddedAsarIntegrityValidation включён без ресурса — Electron завершит запуск");
            }
        }

        void PickSearchAsar()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "Выберите app.asar";
                dlg.Filter = "ASAR (*.asar)|*.asar|Все файлы (*.*)|*.*";
                if (bin != null)
                {
                    string near = Core.DefaultAsarPath(bin.Path);
                    if (File.Exists(near)) dlg.InitialDirectory = Path.GetDirectoryName(near);
                }
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                OpenSearchArchive(dlg.FileName);
            }
        }

        void OpenSearchArchive(string path)
        {
            try
            {
                searchArchive = AsarArchive.Open(path);
                searchAsarPath.Text = path;

                int packed = 0;
                long bytes = 0;
                for (int i = 0; i < searchArchive.Files.Count; i++)
                {
                    if (searchArchive.Files[i].Unpacked) continue;
                    packed++;
                    bytes += searchArchive.Files[i].Size;
                }

                searchInfo.Text = string.Format("{0} файлов внутри, {1:N0} КБ содержимого, заголовок {2:N0} байт",
                    packed, bytes / 1024, searchArchive.HeaderPickleSize);
                searchInfo.ForeColor = SystemColors.ControlText;
                searchList.Items.Clear();
                ResetEditor();
                Write("ASAR: открыт " + Path.GetFileName(path) + ", файлов " + packed);
            }
            catch (Exception ex)
            {
                searchArchive = null;
                searchInfo.Text = "Не удалось открыть asar: " + ex.Message;
                searchInfo.ForeColor = Color.Firebrick;
                searchList.Items.Clear();
                ResetEditor();
                Write("ASAR: ошибка открытия — " + ex.Message);
            }
        }

        void ResetEditor()
        {
            currentMatch = null;
            editTarget.Text = "Строка не выбрана — выберите совпадение в списке.";
            editTarget.ForeColor = SystemColors.GrayText;
            editBox.Text = "";
            editBox.Enabled = false;
            saveEdit.Enabled = false;
            editStatus.Text = "";
        }

        void RunSearch()
        {
            if (searchArchive == null)
            {
                MessageBox.Show(this, "Сначала выберите asar.", "Поиск",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string query = searchQuery.Text.Trim();
            if (query.Length == 0) return;

            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                AsarSearchResult found = AsarEditor.Find(searchArchive, query, searchCase.Checked, 3000, 400);
                List<AsarMatch> matches = found.Matches;
                cachedEntry = null;
                cachedData = null;

                searchList.BeginUpdate();
                searchList.Items.Clear();
                searchList.Columns[1].Text = "Строка";
                searchList.Columns[2].Text = "Фрагмент";
                for (int i = 0; i < matches.Count; i++)
                {
                    AsarMatch m = matches[i];
                    ListViewItem item = new ListViewItem(m.Entry.Path);
                    item.SubItems.Add(m.LineNumber.ToString());
                    item.SubItems.Add(m.Snippet);
                    item.Tag = m;
                    searchList.Items.Add(item);
                }
                searchList.EndUpdate();

                string note = found.SkipNote();
                searchInfo.Text = (matches.Count == 0
                    ? "Ничего не найдено по запросу «" + query + "»."
                    : "Найдено совпадений: " + matches.Count +
                      (found.Truncated ? " (показаны первые 3000)" : "")) +
                    (note.Length > 0 ? "   " + note + "." : "");
                searchInfo.ForeColor = matches.Count == 0 ? Color.FromArgb(180, 80, 0) : SystemColors.ControlText;
                ResetEditor();
                Write("ASAR: поиск «" + query + "» — " + matches.Count + " совпадений" +
                      (note.Length > 0 ? ", " + note : ""));
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Ошибка поиска: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor = previous;
            }
        }

        void ShowFileList()
        {
            if (searchArchive == null)
            {
                MessageBox.Show(this, "Сначала выберите asar.", "Файлы архива",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            List<AsarEntry> entries = new List<AsarEntry>(searchArchive.Files);
            entries.Sort(delegate(AsarEntry a, AsarEntry b)
            {
                return string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
            });

            searchList.BeginUpdate();
            searchList.Items.Clear();
            searchList.Columns[1].Text = "Размер";
            searchList.Columns[2].Text = "Примечание";
            for (int i = 0; i < entries.Count; i++)
            {
                AsarEntry e = entries[i];
                ListViewItem item = new ListViewItem(e.Path);
                item.SubItems.Add(e.Unpacked ? "—" : (e.Size / 1024) + " КБ");
                item.SubItems.Add(e.Unpacked
                    ? "unpacked: файл на диске"
                    : (e.Size > AsarEditor.MaxFileSize ? "слишком большой для правки" : ""));
                item.Tag = e;
                searchList.Items.Add(item);
            }
            searchList.EndUpdate();

            ResetEditor();
            searchInfo.Text = "Файлов в архиве: " + entries.Count +
                              " (правятся файлы до " + (AsarEditor.MaxFileSize / (1024 * 1024)) + " МБ)";
            searchInfo.ForeColor = SystemColors.ControlText;
        }

        void ExtractAsarToApp()
        {
            if (searchArchive == null)
            {
                MessageBox.Show(this, "Сначала выберите asar.", "Извлечение",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string destDir = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(searchArchive.Path)), "app");

            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                int unpackedMissing;
                int written = searchArchive.ExtractTo(destDir, out unpackedMissing);

                string note = "Извлечено файлов: " + written + " → " + destDir;
                if (unpackedMissing > 0)
                    note += ". Не найдено на диске unpacked-файлов: " + unpackedMissing;
                searchInfo.Text = note;
                searchInfo.ForeColor = SystemColors.ControlText;
                Write("ASAR: извлечено " + written + " файлов в " + destDir +
                      (unpackedMissing > 0 ? ", пропущено unpacked " + unpackedMissing : ""));
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Ошибка извлечения: " + ex.Message, "Извлечение",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                Write("ASAR: ошибка извлечения — " + ex.Message);
            }
            finally
            {
                Cursor = previous;
            }
        }

        void OnMatchSelected()
        {
            if (searchList.SelectedItems.Count == 0)
            {
                ResetEditor();
                return;
            }

            object tag = searchList.SelectedItems[0].Tag;
            AsarMatch m = tag as AsarMatch;
            if (m == null)
            {
                AsarEntry file = tag as AsarEntry;
                if (file == null)
                {
                    ResetEditor();
                    return;
                }
                currentMatch = null;
                editTarget.Text = file.Path + (file.Unpacked
                    ? "   (unpacked)"
                    : "   " + (file.Size / 1024) + " КБ");
                editTarget.ForeColor = SystemColors.ControlText;
                editBox.Text = "";
                editBox.Enabled = false;
                saveEdit.Enabled = false;
                editStatus.Text = "Это список файлов архива. Чтобы править — найдите текст запросом выше.";
                editStatus.ForeColor = SystemColors.GrayText;
                return;
            }


            byte[] data;
            try
            {
                data = ReadEntryCached(m.Entry);
            }
            catch (Exception ex)
            {
                currentMatch = null;
                editBox.Enabled = false;
                saveEdit.Enabled = false;
                editStatus.Text = "Файл не читается: " + ex.Message;
                editStatus.ForeColor = Color.Firebrick;
                return;
            }

            int ctxStart, ctxEnd;
            string kind;
            int lines;

            if (autoBlock.Checked)
            {
                BlockInfo block = AsarEditor.DetectBlock(data, (int)m.Position, m.LineStart, m.LineEnd);
                ctxStart = block.Start;
                ctxEnd = block.End;
                kind = block.Kind;
                lines = block.Lines;
            }
            else
            {
                int context = (int)contextLines.Value;
                AsarEditor.ContextBounds(data, m.LineStart, m.LineEnd, context, out ctxStart, out ctxEnd);
                lines = 1;
                for (int k = ctxStart; k < ctxEnd && k < data.Length; k++)
                    if (data[k] == (byte)'\n') lines++;
                kind = "фрагмент ±" + context;
            }

            currentMatch = m;
            m.ContextStart = ctxStart;
            m.ContextEnd = ctxEnd;

            editTarget.Text = m.Entry.Path + " : строка " + m.LineNumber +
                              (m.Entry.Unpacked ? "   (unpacked — правится файл на диске)" : "");
            editTarget.ForeColor = SystemColors.ControlText;

            originalEditText = Encoding.UTF8.GetString(data, ctxStart, Math.Max(0, ctxEnd - ctxStart));
            asarCrlf = AsarEditor.UsesCrLf(originalEditText);
            originalEditText = AsarEditor.ForEditor(originalEditText, asarCrlf);
            editBox.Text = originalEditText;
            editBox.Enabled = true;
            saveEdit.Enabled = true;
            editStatus.Text = "Блок: " + kind + ", строк " + lines + " — правится весь фрагмент.";
            editStatus.ForeColor = SystemColors.GrayText;
        }

        byte[] ReadEntryCached(AsarEntry entry)
        {
            if (cachedEntry == entry && cachedData != null) return cachedData;
            byte[] data = searchArchive.ReadEntry(entry);
            cachedEntry = entry;
            cachedData = data;
            return data;
        }

        string SaveEdit(bool interactive)
        {
            if (searchArchive == null || currentMatch == null) return "нет выбранного совпадения";

            string newText = AsarEditor.FromEditor(editBox.Text, asarCrlf);
            if (editBox.Text == originalEditText)
            {
                editStatus.Text = "Текст не изменился.";
                return "не изменилось";
            }

            if (interactive)
            {
                string where = currentMatch.Entry.Path + " : строка " + currentMatch.LineNumber;
                DialogResult answer = MessageBox.Show(this,
                    "Сохранить правку?\n\n" + where + "\n" + editStatus.Text + "\n\n" +
                    (currentMatch.Entry.Unpacked
                        ? "Файл лежит в app.asar.unpacked и будет перезаписан на диске."
                        : "Архив будет пересобран: сдвинутся оффсеты, пересчитаются размеры и хэши.") +
                    "\n\nПосле этого хэш заголовка в exe перестанет совпадать.",
                    "Сохранение в asar", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning);
                if (answer != DialogResult.OK) return "отменено";
            }

            saveEdit.Enabled = false;
            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                string entryPath = currentMatch.Entry.Path;
                int line = currentMatch.LineNumber;
                AsarEditor.ReplaceRange(searchArchive, currentMatch.Entry,
                                        currentMatch.ContextStart, currentMatch.ContextEnd, newText);
                cachedEntry = null;
                cachedData = null;
                Write("ASAR: изменён " + entryPath + ", строка " + line +
                      (currentMatch.Entry.Unpacked ? " (unpacked)" : ""));

                string archivePath = searchArchive.Path;
                searchArchive = AsarArchive.Open(archivePath);
                RunSearch();

                editTarget.Text = "Сохранено: " + entryPath + " : строка " + line;
                editTarget.ForeColor = Color.FromArgb(0, 120, 60);
                editStatus.Text = "Записано";
                editStatus.ForeColor = Color.FromArgb(0, 120, 60);
                SetStatus("Изменения сохранены в asar", Color.FromArgb(0, 120, 60));

                UpdateExeHashAfterAsarEdit(archivePath);
                return "OK: " + entryPath + " : строка " + line;
            }
            catch (Exception ex)
            {
                saveEdit.Enabled = true;
                editStatus.Text = "Ошибка записи";
                editStatus.ForeColor = Color.Firebrick;
                Write("ASAR: ошибка записи — " + ex.Message);
                if (interactive)
                {
                    MessageBox.Show(this, "Не удалось сохранить: " + ex.Message +
                        "\n\nЕсли приложение запущено — закройте его и повторите.", "Ошибка",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return "ошибка: " + ex.Message;
            }
            finally
            {
                Cursor = previous;
            }
        }

        void UpdateExeHashAfterAsarEdit(string asarPath)
        {
            if (bin == null) return;
            if (debugMode)
            {
                Write("ASAR: хэш в exe не обновлялся (режим отладки)");
                return;
            }

            string near = Core.DefaultAsarPath(bin.Path);
            if (!string.Equals(Path.GetFullPath(near), Path.GetFullPath(asarPath), StringComparison.OrdinalIgnoreCase))
            {
                Write("ASAR: это не архив из exe — хэш в exe не менялся");
                return;
            }

            DialogResult answer = MessageBox.Show(this,
                "Заголовок asar изменился, хэш в exe больше не совпадает.\n\n" +
                "Обновить ресурс INTEGRITY/" + PeResource.ResName + " в " + Path.GetFileName(bin.Path) + "?",
                "Хэш asar", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer != DialogResult.Yes) return;

            try
            {
                string hash = Core.ReadAsar(asarPath).Sha256Hex;
                ushort lang;
                byte[] raw = PeResource.Read(bin.Path, out lang);
                List<IntegrityEntry> entries = raw == null
                    ? new List<IntegrityEntry>()
                    : IntegrityJson.Parse(Encoding.UTF8.GetString(raw));

                string target = entries.Count > 0 ? entries[0].File : "resources\\app.asar";
                IntegrityEntry entry = null;
                for (int i = 0; i < entries.Count; i++)
                    if (string.Equals(entries[i].File, target, StringComparison.OrdinalIgnoreCase)) entry = entries[i];

                if (entry == null)
                {
                    entry = new IntegrityEntry();
                    entry.File = target;
                    entry.Alg = "SHA256";
                    entries.Add(entry);
                }
                if (entry.Alg == null || entry.Alg.Trim().Length == 0) entry.Alg = "SHA256";
                entry.Value = hash;
                if (lang == 0) lang = 1033;

                PeResource.Write(bin.Path, Encoding.UTF8.GetBytes(IntegrityJson.Build(entries)), lang);
                Write("ASAR: хэш в exe обновлён — " + hash.Substring(0, 16) + "…");
                LoadExe(bin.Path);
                SetStatus("Хэш в exe обновлён", Color.FromArgb(0, 120, 60));
            }
            catch (Exception ex)
            {
                Write("ASAR: не удалось обновить хэш в exe — " + ex.Message);
                MessageBox.Show(this, "Не удалось обновить хэш: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void OnFuseToggled(object sender, EventArgs e)
        {
            if (bin == null || bin.Wires.Count == 0) return;

            CheckBox cb = (CheckBox)sender;
            int index = (int)cb.Tag;
            byte cur = bin.CurrentStates[index];
            byte wanted = cb.Checked ? Fuses.Enable : Fuses.Disable;

            fuseStates[index].Text = wanted == Fuses.Enable ? "будет включён" : "будет выключен";
            fuseStates[index].ForeColor = wanted == Fuses.Enable
                ? Color.FromArgb(0, 120, 60)
                : Color.FromArgb(180, 80, 0);

            applyFuses.Enabled = HasChanges();
        }

        bool HasChanges()
        {
            if (bin == null || bin.Wires.Count == 0) return false;
            byte[] cur = bin.CurrentStates;
            for (int i = 0; i < bin.WireLength; i++)
            {
                if (cur[i] == Fuses.Removed || cur[i] == Fuses.Inherit) continue;
                byte wanted = fuseChecks[i].Checked ? Fuses.Enable : Fuses.Disable;
                if (wanted != cur[i]) return true;
            }
            return false;
        }

        void ApplyFuses()
        {
            if (bin == null || bin.Wires.Count == 0) return;

            byte[] desired = new byte[bin.WireLength];
            for (int i = 0; i < desired.Length; i++)
                desired[i] = fuseChecks[i].Checked ? Fuses.Enable : Fuses.Disable;

            DialogResult answer = MessageBox.Show(this,
                "Записать предохранители в файл?\n\n" + bin.Path +
                "\n\nПодпись Authenticode после правки станет недействительной.",
                "Подтверждение", MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
            if (answer != DialogResult.OK) return;

            try
            {
                Core.ApplyFuses(bin.Path, bin, desired);
                Write("Fuses: записано " + bin.Wires.Count + " копий wire");
                LoadExe(bin.Path);
                SetStatus("Fuses записаны", Color.FromArgb(0, 120, 60));
            }
            catch (Exception ex)
            {
                SetStatus("Не удалось записать fuses", Color.Firebrick);
                Write("Ошибка записи fuses: " + ex.Message);
                MessageBox.Show(this, "Не удалось записать: " + ex.Message +
                    "\n\nЕсли приложение запущено — закройте его.", "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void ChooseAsar()
        {
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Title = "Выберите app.asar";
                dlg.Filter = "ASAR (*.asar)|*.asar|Все файлы (*.*)|*.*";
                string near = bin == null ? null : Core.DefaultAsarPath(bin.Path);
                if (near != null && File.Exists(near)) dlg.InitialDirectory = Path.GetDirectoryName(near);
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                try
                {
                    AsarHeader h = Core.ReadAsar(dlg.FileName);
                    asarForWrite = dlg.FileName;
                    asarForWriteHash = h.Sha256Hex;
                    chosenPath.Text = dlg.FileName;
                    chosenHash.Text = h.Sha256Hex;
                    writeHash.Enabled = bin != null;
                    Write("ASAR: выбран " + Path.GetFileName(dlg.FileName) +
                          ", заголовок " + h.JsonBytes.Length + " байт, хэш " + h.Sha256Hex.Substring(0, 16) + "…");
                    SetStatus("Хэш посчитан", SystemColors.ControlText);
                }
                catch (Exception ex)
                {
                    asarForWrite = null;
                    asarForWriteHash = null;
                    writeHash.Enabled = false;
                    MessageBox.Show(this, "Не удалось прочитать asar: " + ex.Message, "Ошибка",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        void WriteHash()
        {
            if (bin == null || asarForWriteHash == null) return;

            byte[] raw;
            List<IntegrityEntry> entries;
            ushort lang = integrityLang;
            try
            {
                raw = PeResource.Read(bin.Path, out lang);
                if (raw == null)
                {
                    entries = new List<IntegrityEntry>();
                }
                else
                {
                    entries = IntegrityJson.Parse(Encoding.UTF8.GetString(raw));
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Не удалось прочитать текущий ресурс: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            string target = "resources\\app.asar";
            if (entries.Count > 0) target = entries[0].File;

            IntegrityEntry entry = null;
            for (int i = 0; i < entries.Count; i++)
            {
                if (string.Equals(entries[i].File, target, StringComparison.OrdinalIgnoreCase))
                {
                    entry = entries[i];
                    break;
                }
            }
            if (entry == null)
            {
                entry = new IntegrityEntry();
                entry.File = target;
                entry.Alg = "SHA256";
                entries.Add(entry);
            }
            if (entry.Alg == null || entry.Alg.Trim().Length == 0) entry.Alg = "SHA256";
            entry.Value = asarForWriteHash;

            if (lang == 0) lang = 1033;

            DialogResult answer = MessageBox.Show(this,
                "Записать хэш в ресурс INTEGRITY/" + PeResource.ResName + "?\n\n" +
                "Файл: " + bin.Path + "\n" +
                "Запись: " + entry.File + "\n" +
                "Хэш: " + asarForWriteHash + "\n\n" +
                "PE-файл будет перезаписан, размер может измениться, подпись станет недействительной.\n" +
                "Fuses после этого перечитываются — их смещения могут сдвинуться.",
                "Подтверждение", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning);
            if (answer != DialogResult.OK) return;

            try
            {
                byte[] data = Encoding.UTF8.GetBytes(IntegrityJson.Build(entries));
                PeResource.Write(bin.Path, data, lang);
                Write("ASAR: хэш записан, язык " + lang + ", " + data.Length + " байт");

                byte[] check = PeResource.Read(bin.Path, out integrityLang);
                bool ok = false;
                if (check != null)
                {
                    List<IntegrityEntry> verify = IntegrityJson.Parse(Encoding.UTF8.GetString(check));
                    for (int i = 0; i < verify.Count; i++)
                        if (string.Equals(verify[i].Value, asarForWriteHash, StringComparison.OrdinalIgnoreCase))
                            ok = true;
                }

                string keep = asarForWrite;
                string keepHash = asarForWriteHash;
                LoadExe(bin.Path);
                asarForWrite = keep;
                asarForWriteHash = keepHash;
                chosenPath.Text = keep;
                chosenHash.Text = keepHash;
                writeHash.Enabled = true;

                Write(ok ? "ASAR: перечитано с диска — хэш на месте" : "ASAR: перечитано, но хэш не совпал");
                SetStatus(ok ? "Хэш записан" : "Запись не подтвердилась", ok ? Color.FromArgb(0, 120, 60) : Color.Firebrick);
            }
            catch (Exception ex)
            {
                Write("Ошибка записи хэша: " + ex.Message);
                MessageBox.Show(this, "Не удалось записать ресурс: " + ex.Message +
                    "\n\nПроверьте, что приложение закрыто и файл доступен для записи.", "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        void PickFolder()
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Выберите папку с распакованным приложением";
                dlg.ShowNewFolderButton = false;
                if (Directory.Exists(folderRoot.Text)) dlg.SelectedPath = folderRoot.Text;
                else if (bin != null)
                {
                    string resources = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(bin.Path)), "resources");
                    if (Directory.Exists(resources)) dlg.SelectedPath = resources;
                }
                if (dlg.ShowDialog(this) != DialogResult.OK) return;

                folderRoot.Text = dlg.SelectedPath;
                folderInfo.Text = "Папка: " + dlg.SelectedPath;
                folderInfo.ForeColor = SystemColors.ControlText;
                ResetFolderEditor();
            }
        }

        void ResetFolderEditor()
        {
            fCurrent = null;
            fEditTarget.Text = "Строка не выбрана — выберите совпадение в списке.";
            fEditTarget.ForeColor = SystemColors.GrayText;
            fEditBox.Text = "";
            fEditBox.Enabled = false;
            fSave.Enabled = false;
            fStatus.Text = "";
        }

        byte[] ReadFolderCached(string path)
        {
            if (string.Equals(fCachedPath, path, StringComparison.OrdinalIgnoreCase) && fCachedData != null)
                return fCachedData;

            byte[] data = File.ReadAllBytes(path);
            fCachedPath = path;
            fCachedData = data;
            return data;
        }

        void RunFolderSearch()
        {
            string root = folderRoot.Text;
            string query = folderQuery.Text.Trim();

            if (string.IsNullOrEmpty(root) || !Directory.Exists(root))
            {
                MessageBox.Show(this, "Сначала выберите папку.", "Поиск",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (query.Length == 0) return;

            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                DateTime started = DateTime.Now;
                FolderSearchResult found = FolderSearch.Find(root, query, folderCase.Checked,
                                                              folderNodeModules.Checked, 3000, 400);

                folderList.BeginUpdate();
                folderList.Items.Clear();
                for (int i = 0; i < found.Matches.Count; i++)
                {
                    FolderMatch m = found.Matches[i];
                    string shown = m.Path;
                    if (shown.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                        shown = shown.Substring(root.Length).TrimStart('\\', '/');

                    ListViewItem item = new ListViewItem(shown);
                    item.SubItems.Add(m.LineNumber.ToString());
                    item.SubItems.Add(m.Snippet);
                    item.Tag = m;
                    folderList.Items.Add(item);
                }
                folderList.EndUpdate();

                string note = found.SkipNote();
                folderInfo.Text = (found.Matches.Count == 0
                    ? "Ничего не найдено по запросу «" + query + "»."
                    : "Найдено: " + found.Matches.Count +
                      (found.Truncated ? " (показаны первые 3000)" : "")) +
                    (note.Length > 0 ? "   " + note + "." : "") +
                    "   просмотрено файлов: " + found.FilesScanned +
                    ", " + Math.Round((DateTime.Now - started).TotalSeconds, 1) + " c";
                folderInfo.ForeColor = found.Matches.Count == 0
                    ? Color.FromArgb(180, 80, 0)
                    : SystemColors.ControlText;

                fCachedPath = null;
                fCachedData = null;
                ResetFolderEditor();

                Write("Папка: поиск «" + query + "» — " + found.Matches.Count + " совпадений" +
                      (note.Length > 0 ? ", " + note : ""));
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Ошибка поиска: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                Cursor = previous;
            }
        }

        void OnFolderMatchSelected()
        {
            if (folderList.SelectedItems.Count == 0)
            {
                ResetFolderEditor();
                return;
            }

            FolderMatch m = (FolderMatch)folderList.SelectedItems[0].Tag;

            byte[] data;
            try { data = ReadFolderCached(m.Path); }
            catch (Exception ex)
            {
                fCurrent = null;
                fEditBox.Enabled = false;
                fSave.Enabled = false;
                fStatus.Text = "Файл не читается: " + ex.Message;
                fStatus.ForeColor = Color.Firebrick;
                return;
            }

            BlockInfo block = AsarEditor.ComputeBlock(data, m.Position, m.LineStart, m.LineEnd,
                                                     fAuto.Checked, (int)fContext.Value);
            fCurrent = m;
            m.ContextStart = block.Start;
            m.ContextEnd = block.End;

            fEditTarget.Text = m.Path + " : строка " + m.LineNumber;
            fEditTarget.ForeColor = SystemColors.ControlText;

            fOriginalText = Encoding.UTF8.GetString(data, block.Start, Math.Max(0, block.End - block.Start));
            folderCrlf = AsarEditor.UsesCrLf(fOriginalText);
            fOriginalText = AsarEditor.ForEditor(fOriginalText, folderCrlf);
            fEditBox.Text = fOriginalText;
            fEditBox.Enabled = true;
            fSave.Enabled = true;
            fStatus.Text = "Блок: " + block.Kind + ", строк " + block.Lines + " — правится весь фрагмент.";
            fStatus.ForeColor = SystemColors.GrayText;
        }

        string SaveFolderEdit(bool interactive)
        {
            if (fCurrent == null) return "нет выбранного совпадения";
            if (fEditBox.Text == fOriginalText)
            {
                fStatus.Text = "Текст не изменился.";
                return "не изменилось";
            }

            if (interactive)
            {
                DialogResult answer = MessageBox.Show(this,
                    "Сохранить правку в файл?\n\n" + fCurrent.Path +
                    " : строка " + fCurrent.LineNumber + "\n" + fStatus.Text + "\n\n" +
                    "Файл будет перезаписан на диске. Если приложение загружает код из app.asar, " +
                    "эта копия может им не использоваться.",
                    "Сохранение в файл", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning);
                if (answer != DialogResult.OK) return "отменено";
            }

            fSave.Enabled = false;
            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                string path = fCurrent.Path;
                FolderSearch.ReplaceRange(path, fCurrent.ContextStart, fCurrent.ContextEnd,
                                          AsarEditor.FromEditor(fEditBox.Text, folderCrlf));

                fCachedPath = null;
                fCachedData = null;
                fOriginalText = fEditBox.Text;
                fStatus.Text = "Записано: " + path;
                fStatus.ForeColor = Color.FromArgb(0, 120, 60);
                SetStatus("Файл сохранён", Color.FromArgb(0, 120, 60));
                Write("Папка: изменён " + path);

                RunFolderSearch();
                return "OK: " + path;
            }
            catch (Exception ex)
            {
                fSave.Enabled = true;
                fStatus.Text = "Ошибка записи";
                fStatus.ForeColor = Color.Firebrick;
                Write("Папка: ошибка записи — " + ex.Message);
                if (interactive)
                {
                    MessageBox.Show(this, "Не удалось сохранить: " + ex.Message +
                        "\n\nПроверьте, что файл не занят и доступен для записи.", "Ошибка",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return "ошибка: " + ex.Message;
            }
            finally
            {
                Cursor = previous;
            }
        }

        string WireText()
        {
            if (bin == null || bin.Wires.Count == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < bin.WireLength; i++) sb.Append((char)bin.Wires[0].States[i]);
            return sb.ToString();
        }

        string SafeArchiveHash()
        {
            if (searchArchive == null) return "";
            try { return Core.ReadAsar(searchArchive.Path).Sha256Hex; }
            catch (Exception ex) { return "ошибка: " + ex.Message; }
        }

        string DebugState()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("exe=" + (bin == null ? "" : bin.Path));
            sb.AppendLine("fuses=" + WireText());
            sb.AppendLine("fuseLength=" + (bin == null ? 0 : bin.WireLength));
            sb.AppendLine("asar=" + (searchArchive == null ? "" : searchArchive.Path));
            sb.AppendLine("archiveHash=" + SafeArchiveHash());
            sb.AppendLine("query=" + searchQuery.Text);
            sb.AppendLine("matches=" + searchList.Items.Count);
            sb.AppendLine("match=" + (currentMatch == null
                ? "-"
                : currentMatch.Entry.Path + ":" + currentMatch.LineNumber));
            sb.AppendLine("block=" + editStatus.Text);
            sb.AppendLine("range=" + (currentMatch == null
                ? "-"
                : currentMatch.ContextStart + "-" + currentMatch.ContextEnd));
            sb.AppendLine("editorLen=" + editBox.Text.Length);
            sb.AppendLine("editorLines=" + (editBox.Text.Length == 0 ? 0 : editBox.Lines.Length));
            return sb.ToString();
        }

        void EnsureSearchTab()
        {
            TabControl tabs = searchPage.Parent as TabControl;
            if (tabs != null && tabs.SelectedTab != searchPage) tabs.SelectedTab = searchPage;
        }

        void EnsureFolderTab()
        {
            TabControl tabs = folderPage.Parent as TabControl;
            if (tabs != null && tabs.SelectedTab != folderPage) tabs.SelectedTab = folderPage;
        }

        string SelectIndex(int index)
        {
            EnsureSearchTab();
            if (index < 0 || index >= searchList.Items.Count) return "нет индекса " + index;
            searchList.Items[index].Selected = true;
            searchList.Items[index].Focused = true;
            OnMatchSelected();
            if (currentMatch == null) return "не выбрано";
            return "entry=" + currentMatch.Entry.Path +
                   "\nline=" + currentMatch.LineNumber +
                   "\nblock=" + editStatus.Text +
                   "\nstart=" + currentMatch.ContextStart +
                   "\nend=" + currentMatch.ContextEnd +
                   "\neditorLen=" + editBox.Text.Length +
                   "\neditorLines=" + (editBox.Text.Length == 0 ? 0 : editBox.Lines.Length);
        }

        static string GetParam(string query, string name)
        {
            if (string.IsNullOrEmpty(query)) return "";
            string[] parts = query.Split('&');
            for (int i = 0; i < parts.Length; i++)
            {
                int eq = parts[i].IndexOf('=');
                if (eq <= 0) continue;
                if (!string.Equals(parts[i].Substring(0, eq), name, StringComparison.OrdinalIgnoreCase)) continue;
                try { return Uri.UnescapeDataString(parts[i].Substring(eq + 1).Replace("+", " ")); }
                catch (Exception) { return parts[i].Substring(eq + 1); }
            }
            return "";
        }

        public string DispatchDebug(string command, string query, string body)
        {
            if (InvokeRequired)
                return (string)Invoke(new Func<string>(delegate { return DispatchDebug(command, query, body); }));

            switch (command)
            {
                case "state":
                    return DebugState();
                case "search":
                    searchQuery.Text = GetParam(query, "q");
                    searchCase.Checked = GetParam(query, "case") == "1";
                    RunSearch();
                    return searchInfo.Text + "\nmatches=" + searchList.Items.Count;
                case "files":
                    ShowFileList();
                    return searchInfo.Text;
                case "openasar":
                    OpenSearchArchive(GetParam(query, "path"));
                    return searchInfo.Text;
                case "select":
                    {
                        int index;
                        if (!int.TryParse(GetParam(query, "i"), out index)) index = 0;
                        return SelectIndex(index);
                    }
                case "text":
                    return editBox.Text;
                case "settext":
                    editBox.Text = body == null ? "" : body;
                    return "editorLen=" + editBox.Text.Length;
                case "save":
                    return SaveEdit(false);
                case "openfolder":
                    EnsureFolderTab();
                    folderRoot.Text = GetParam(query, "path");
                    folderInfo.Text = "Папка: " + folderRoot.Text;
                    folderInfo.ForeColor = SystemColors.ControlText;
                    ResetFolderEditor();
                    return folderInfo.Text;
                case "fsearch":
                    EnsureFolderTab();
                    if (GetParam(query, "path").Length > 0) folderRoot.Text = GetParam(query, "path");
                    folderQuery.Text = GetParam(query, "q");
                    folderCase.Checked = GetParam(query, "case") == "1";
                    folderNodeModules.Checked = GetParam(query, "nm") == "1";
                    RunFolderSearch();
                    return folderInfo.Text + "\nmatches=" + folderList.Items.Count;
                case "fselect":
                    {
                        EnsureFolderTab();
                        int index;
                        if (!int.TryParse(GetParam(query, "i"), out index)) index = 0;
                        if (index < 0 || index >= folderList.Items.Count) return "нет индекса " + index;
                        folderList.Items[index].Selected = true;
                        OnFolderMatchSelected();
                        if (fCurrent == null) return "не выбрано";
                        return "file=" + fCurrent.Path +
                               "\nline=" + fCurrent.LineNumber +
                               "\nblock=" + fStatus.Text +
                               "\nstart=" + fCurrent.ContextStart +
                               "\nend=" + fCurrent.ContextEnd +
                               "\neditorLen=" + fEditBox.Text.Length;
                    }
                case "ftext":
                    return fEditBox.Text;
                case "fsettext":
                    fEditBox.Text = body == null ? "" : body;
                    return "editorLen=" + fEditBox.Text.Length;
                case "fsave":
                    return SaveFolderEdit(false);
                case "quit":
                    Application.Exit();
                    return "bye";
                default:
                    return "unknown command: " + command;
            }
        }
    }

    sealed class DebugServer
    {
        readonly TcpListener listener;
        readonly MainForm form;

        public DebugServer(MainForm form, int port)
        {
            this.form = form;
            listener = new TcpListener(System.Net.IPAddress.Loopback, port);
        }

        public void Start()
        {
            listener.Start();
            Thread thread = new Thread(Loop);
            thread.IsBackground = true;
            thread.Start();
        }

        void Loop()
        {
            while (true)
            {
                TcpClient client;
                try { client = listener.AcceptTcpClient(); }
                catch (Exception) { break; }
                ThreadPool.QueueUserWorkItem(delegate(object state) { Serve((TcpClient)state); }, client);
            }
        }

        static int FindHeaderEnd(byte[] data, int length)
        {
            for (int i = 0; i + 3 < length; i++)
            {
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10) return i;
            }
            return -1;
        }

        void Serve(TcpClient client)
        {
            try
            {
                using (client)
                using (NetworkStream stream = client.GetStream())
                {
                    List<byte> header = new List<byte>();
                    byte[] buffer = new byte[8192];
                    int headerEnd = -1;

                    while (headerEnd < 0)
                    {
                        int read = stream.Read(buffer, 0, buffer.Length);
                        if (read <= 0) return;
                        for (int i = 0; i < read; i++) header.Add(buffer[i]);
                        headerEnd = FindHeaderEnd(header.ToArray(), header.Count);
                        if (header.Count > 1024 * 1024) return;
                    }

                    byte[] all = header.ToArray();
                    string head = Encoding.ASCII.GetString(all, 0, headerEnd);
                    string[] lines = head.Split('\n');
                    string requestLine = lines.Length > 0 ? lines[0].Trim() : "";
                    string[] tokens = requestLine.Split(' ');
                    string method = tokens.Length > 0 ? tokens[0] : "GET";
                    string target = tokens.Length > 1 ? tokens[1] : "/";

                    int contentLength = 0;
                    for (int i = 1; i < lines.Length; i++)
                    {
                        string line = lines[i].Trim();
                        if (line.Length == 0) continue;
                        int colon = line.IndexOf(':');
                        if (colon <= 0) continue;
                        if (string.Equals(line.Substring(0, colon), "Content-Length", StringComparison.OrdinalIgnoreCase))
                        {
                            int.TryParse(line.Substring(colon + 1).Trim(), out contentLength);
                        }
                    }

                    string path = target;
                    string query = "";
                    int question = target.IndexOf('?');
                    if (question >= 0)
                    {
                        path = target.Substring(0, question);
                        query = target.Substring(question + 1);
                    }
                    path = Uri.UnescapeDataString(path).Trim('/').ToLowerInvariant();

                    byte[] bodyBytes = new byte[Math.Max(contentLength, 0)];
                    int have = all.Length - (headerEnd + 4);
                    if (have > 0)
                    {
                        int copy = Math.Min(have, bodyBytes.Length);
                        Buffer.BlockCopy(all, headerEnd + 4, bodyBytes, 0, copy);
                    }
                    while (have < contentLength)
                    {
                        int read = stream.Read(bodyBytes, have, contentLength - have);
                        if (read <= 0) break;
                        have += read;
                    }

                    string body = contentLength > 0
                        ? Encoding.UTF8.GetString(bodyBytes, 0, Math.Min(have, bodyBytes.Length))
                        : null;

                    string result;
                    try
                    {
                        result = form.DispatchDebug(path, query, body);
                    }
                    catch (Exception ex)
                    {
                        result = "ERROR: " + ex.Message;
                    }

                    byte[] payload = Encoding.UTF8.GetBytes(result == null ? "" : result);
                    string responseHead = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n" +
                                          "Content-Length: " + payload.Length + "\r\nConnection: close\r\n\r\n";
                    byte[] headBytes = Encoding.ASCII.GetBytes(responseHead);
                    stream.Write(headBytes, 0, headBytes.Length);
                    stream.Write(payload, 0, payload.Length);
                    stream.Flush();
                }
            }
            catch (Exception)
            {
            }
        }
    }
}

