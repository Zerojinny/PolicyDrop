using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace PolicyDrop
{
    // 그룹 정책 레지스트리 항목 하나 (Registry.pol의 [키;값이름;형식;크기;데이터])
    //   Kind: dword / qword / sz / expand / multi / del (값 지우기, Name = 지울 값) / delvals (키의 값 모두 지우기, Name 없음)
    class RegEntry
    {
        public string Key, Name, Kind, Value;   // multi는 줄바꿈으로 나눔

        [System.Web.Script.Serialization.ScriptIgnore]
        public string Id { get { return (Key ?? "").ToLowerInvariant() + "|" + (Kind == "delvals" ? "**delvals." : (Name ?? "").ToLowerInvariant()); } }

        public bool SameAs(RegEntry o)
        {
            return o != null && Id == o.Id && Kind == o.Kind && (Value ?? "") == (o.Value ?? "");
        }

        public override string ToString()
        {
            return Key + "\\" + (Kind == "delvals" ? "**delvals." : Kind == "del" ? "**del." + Name : Name) + " = " + Kind + ":" + Value;
        }
    }

    // 그룹 정책이 넣은 항목에 대한 소유 기록 (정책에서 빠지면 Prev로 되돌림. Prev = null이면 원래 없던 항목)
    class OwnedPol
    {
        public string Id;
        public RegEntry Prev;
    }

    // Registry.pol 파일 형식 ("PReg" 1, UTF-16LE)
    static class PolFile
    {
        const uint Signature = 0x67655250;   // "PReg"
        const int REG_SZ = 1, REG_EXPAND_SZ = 2, REG_DWORD = 4, REG_MULTI_SZ = 7, REG_QWORD = 11;

        public static List<RegEntry> Parse(byte[] b)
        {
            var list = new List<RegEntry>();
            if (b == null || b.Length < 8) return list;
            if (BitConverter.ToUInt32(b, 0) != Signature || BitConverter.ToUInt32(b, 4) != 1) throw new InvalidDataException("not a Registry.pol file");
            int i = 8;
            while (i + 2 <= b.Length)
            {
                if (Ch(b, i) != '[') throw new InvalidDataException("bad entry at " + i);
                i += 2;
                string key = ReadStr(b, ref i); Expect(b, ref i, ';');
                string name = ReadStr(b, ref i); Expect(b, ref i, ';');
                int type = BitConverter.ToInt32(b, i); i += 4; Expect(b, ref i, ';');
                int size = BitConverter.ToInt32(b, i); i += 4; Expect(b, ref i, ';');
                if (size < 0 || i + size > b.Length) throw new InvalidDataException("bad size at " + i);
                byte[] data = new byte[size];
                Buffer.BlockCopy(b, i, data, 0, size); i += size;
                Expect(b, ref i, ']');
                list.Add(FromRaw(key, name, type, data));
            }
            return list;
        }

        public static byte[] Build(List<RegEntry> list)
        {
            var ms = new MemoryStream();
            var w = new BinaryWriter(ms);
            w.Write(Signature);
            w.Write((uint)1);
            foreach (RegEntry e in list)
            {
                string name; int type; byte[] data;
                ToRaw(e, out name, out type, out data);
                W(w, "["); W(w, e.Key ?? ""); w.Write((short)0); W(w, ";");
                W(w, name); w.Write((short)0); W(w, ";");
                w.Write(type); W(w, ";");
                w.Write(data.Length); W(w, ";");
                w.Write(data); W(w, "]");
            }
            w.Flush();
            return ms.ToArray();
        }

        static void W(BinaryWriter w, string s) { w.Write(Encoding.Unicode.GetBytes(s)); }
        static char Ch(byte[] b, int i) { return (char)BitConverter.ToUInt16(b, i); }

        static void Expect(byte[] b, ref int i, char c)
        {
            if (i + 2 > b.Length || Ch(b, i) != c) throw new InvalidDataException("expected '" + c + "' at " + i);
            i += 2;
        }

        static string ReadStr(byte[] b, ref int i)
        {
            var sb = new StringBuilder();
            while (i + 2 <= b.Length)
            {
                char c = Ch(b, i);
                if (c == '\0') { i += 2; return sb.ToString(); }
                if (c == ';') return sb.ToString();   // 끝 null이 없는 파일도 받아 줌
                sb.Append(c);
                i += 2;
            }
            throw new InvalidDataException("unterminated string");
        }

        static string Sz(byte[] d) { return Encoding.Unicode.GetString(d).TrimEnd('\0'); }

        static RegEntry FromRaw(string key, string name, int type, byte[] data)
        {
            var e = new RegEntry { Key = key };
            if (name.Equals("**delvals.", StringComparison.OrdinalIgnoreCase)) { e.Kind = "delvals"; e.Name = ""; return e; }
            if (name.StartsWith("**del.", StringComparison.OrdinalIgnoreCase)) { e.Kind = "del"; e.Name = name.Substring(6); return e; }
            e.Name = name;
            switch (type)
            {
                case REG_DWORD: e.Kind = "dword"; e.Value = data.Length >= 4 ? BitConverter.ToUInt32(data, 0).ToString() : "0"; break;
                case REG_QWORD: e.Kind = "qword"; e.Value = data.Length >= 8 ? BitConverter.ToUInt64(data, 0).ToString() : "0"; break;
                case REG_EXPAND_SZ: e.Kind = "expand"; e.Value = Sz(data); break;
                case REG_MULTI_SZ:
                    {
                        string all = Encoding.Unicode.GetString(data);
                        var parts = new List<string>(all.Split('\0'));
                        while (parts.Count > 0 && parts[parts.Count - 1].Length == 0) parts.RemoveAt(parts.Count - 1);
                        e.Kind = "multi"; e.Value = string.Join("\n", parts.ToArray());
                        break;
                    }
                case REG_SZ: e.Kind = "sz"; e.Value = Sz(data); break;
                default: e.Kind = "raw" + type; e.Value = Convert.ToBase64String(data); break;   // 모르는 형식은 그대로 보존
            }
            return e;
        }

        static void ToRaw(RegEntry e, out string name, out int type, out byte[] data)
        {
            name = e.Name ?? "";
            switch (e.Kind)
            {
                case "delvals": name = "**delvals."; type = REG_SZ; data = Encoding.Unicode.GetBytes(" \0"); return;
                case "del": name = "**del." + name; type = REG_SZ; data = Encoding.Unicode.GetBytes(" \0"); return;
                case "dword": type = REG_DWORD; data = BitConverter.GetBytes(uint.Parse(e.Value ?? "0")); return;
                case "qword": type = REG_QWORD; data = BitConverter.GetBytes(ulong.Parse(e.Value ?? "0")); return;
                case "expand": type = REG_EXPAND_SZ; data = Encoding.Unicode.GetBytes((e.Value ?? "") + "\0"); return;
                case "multi": type = REG_MULTI_SZ; data = Encoding.Unicode.GetBytes((e.Value ?? "").Replace("\r", "").Replace('\n', '\0') + "\0\0"); return;
                case "sz": type = REG_SZ; data = Encoding.Unicode.GetBytes((e.Value ?? "") + "\0"); return;
            }
            if (e.Kind != null && e.Kind.StartsWith("raw")) { type = int.Parse(e.Kind.Substring(3)); data = Convert.FromBase64String(e.Value ?? ""); return; }
            throw new InvalidDataException("unknown kind " + e.Kind);
        }
    }

    // 로컬 그룹 정책 파일에 PolicyDrop 정책 항목을 합침. 다른 곳(gpedit 등)에서 넣은 항목은 그대로 둠
    static class PolPlan
    {
        // 정책의 항목들 → 같은 항목(키+값)은 뒤의 것이 이김
        public static List<RegEntry> Desired(IEnumerable<List<RegEntry>> groups)
        {
            var r = new List<RegEntry>();
            foreach (List<RegEntry> g in groups)
                if (g != null)
                    foreach (RegEntry e in g)
                    {
                        if (e == null || string.IsNullOrEmpty(e.Key)) continue;
                        r.RemoveAll(x => x.Id == e.Id);
                        r.Add(e);
                    }
            return r;
        }

        // file: 지금 파일 항목, desired: 넣어야 할 항목, owned: 지금까지 PolicyDrop이 넣은 항목(+원래 항목)
        //   → 새 파일 항목. newOwned에 새 소유 기록
        public static List<RegEntry> Apply(List<RegEntry> file, List<RegEntry> desired, List<OwnedPol> owned, out List<OwnedPol> newOwned)
        {
            var wanted = new Dictionary<string, RegEntry>();
            foreach (RegEntry d in desired) wanted[d.Id] = d;
            var ownedMap = new Dictionary<string, OwnedPol>();
            foreach (OwnedPol o in owned) ownedMap[o.Id] = o;

            var result = new List<RegEntry>();
            newOwned = new List<OwnedPol>();
            // 1) 원래 항목 중 우리가 관리하지 않는 것은 그대로, 관리하는 것은 뺌 (뒤에서 다시 넣음)
            var current = new Dictionary<string, RegEntry>();
            foreach (RegEntry e in file)
            {
                current[e.Id] = e;
                if (!wanted.ContainsKey(e.Id) && !ownedMap.ContainsKey(e.Id)) result.Add(e);
            }
            // 2) 정책에서 빠진 항목 → 원래 값으로 (원래 없었으면 없앰)
            foreach (OwnedPol o in owned)
                if (!wanted.ContainsKey(o.Id) && o.Prev != null) result.Add(o.Prev);
            // 3) 정책 항목 (처음 넣는 항목이면 원래 값을 기억)
            foreach (RegEntry d in desired)
            {
                OwnedPol o;
                if (!ownedMap.TryGetValue(d.Id, out o))
                {
                    RegEntry prev;
                    current.TryGetValue(d.Id, out prev);
                    o = new OwnedPol { Id = d.Id, Prev = prev };
                }
                newOwned.Add(o);
                result.Add(d);
            }
            // "**delvals."는 같은 키의 값보다 앞에 와야 함
            return SortDelvals(result);
        }

        static List<RegEntry> SortDelvals(List<RegEntry> list)
        {
            var r = new List<RegEntry>();
            var placed = new HashSet<RegEntry>();
            foreach (RegEntry e in list)
            {
                if (placed.Contains(e)) continue;
                if (e.Kind != "delvals")
                {
                    RegEntry dv = list.Find(x => x.Kind == "delvals" && !placed.Contains(x) && string.Equals(x.Key, e.Key, StringComparison.OrdinalIgnoreCase));
                    if (dv != null) { r.Add(dv); placed.Add(dv); }
                }
                r.Add(e);
                placed.Add(e);
            }
            return r;
        }

        public static bool SameList(List<RegEntry> a, List<RegEntry> b)
        {
            if (a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++) if (!a[i].SameAs(b[i])) return false;
            return true;
        }
    }
}
