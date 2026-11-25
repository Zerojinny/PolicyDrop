using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PolicyDrop.Agent
{
    // 이 PC의 로컬 그룹 정책 (gpedit.msc의 컴퓨터 구성)
    //   %windir%\System32\GroupPolicy\Machine\Registry.pol 에 항목을 쓰고, gpt.ini 버전을 올린 뒤 gpupdate로 적용
    static class LocalGpo
    {
        // 레지스트리 정책 CSE와 gpedit 관리 템플릿 도구 (gpt.ini의 gPCMachineExtensionNames에 있어야 적용됨)
        public const string RegistryCse = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}";
        public const string AdminTool = "{D02B1F72-3407-48AE-BA88-E8213C6761F1}";

        static string Sys32
        {
            get
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                // 32비트로 돌면 System32가 SysWOW64로 바뀌므로 Sysnative로
                return Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess ? Path.Combine(win, "Sysnative") : Path.Combine(win, "System32");
            }
        }

        public static string Root { get { return Path.Combine(Sys32, "GroupPolicy"); } }
        public static string PolPath { get { return Path.Combine(Root, @"Machine\Registry.pol"); } }
        static string GptPath { get { return Path.Combine(Root, "gpt.ini"); } }

        public static List<RegEntry> Read()
        {
            return File.Exists(PolPath) ? PolFile.Parse(File.ReadAllBytes(PolPath)) : new List<RegEntry>();
        }

        public static void Write(List<RegEntry> list)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(PolPath));
            Files.WriteAtomicBytes(PolPath, PolFile.Build(list));
            string ini = File.Exists(GptPath) ? File.ReadAllText(GptPath, Encoding.Default) : null;
            File.WriteAllText(GptPath, GptIni.Update(ini), Encoding.Default);
        }

        // gpupdate /target:computer /force. 실패하면 이유, 성공하면 null
        public static string Refresh()
        {
            try
            {
                string o;
                int rc = Shell.Run(Path.Combine(Sys32, "gpupdate.exe"), "/target:computer /force /wait:120", out o);
                if (rc == 0) return null;
                o = (o ?? "").Trim();
                return "gpupdate " + rc + (o.Length > 0 ? ": " + (o.Length > 200 ? o.Substring(o.Length - 200) : o) : "");
            }
            catch (Exception ex) { return "gpupdate: " + ex.Message; }
        }

        // 적용된 값 확인 (HKLM, 64비트 보기). 항목과 같으면 null, 다르면 지금 값(없으면 "(none)")
        public static string Differs(RegEntry e)
        {
            if (e.Kind == "delvals") return null;
            try
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey k = hklm.OpenSubKey(e.Key))
                {
                    object v = k == null ? null : k.GetValue(e.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (e.Kind == "del") return v == null ? null : "(present)";
                    if (v == null) return "(none)";
                    string cur;
                    if (v is int) cur = ((uint)(int)v).ToString(CultureInfo.InvariantCulture);
                    else if (v is long) cur = ((ulong)(long)v).ToString(CultureInfo.InvariantCulture);
                    else if (v is string[]) cur = string.Join("\n", (string[])v);
                    else cur = Convert.ToString(v, CultureInfo.InvariantCulture);
                    return cur == (e.Value ?? "") ? null : cur;
                }
            }
            catch { return null; }   // 읽을 수 없으면 판단하지 않음
        }
    }

    // gpt.ini: 컴퓨터 정책 버전(낮은 16비트)을 올리고, 레지스트리 정책 확장이 목록에 있게 함
    static class GptIni
    {
        public static string Update(string text)
        {
            var lines = new List<string>((text ?? "[General]").Replace("\r", "").Split('\n'));
            while (lines.Count > 0 && lines[lines.Count - 1].Length == 0) lines.RemoveAt(lines.Count - 1);
            int gen = lines.FindIndex(l => l.Trim().Equals("[General]", StringComparison.OrdinalIgnoreCase));
            if (gen < 0) { lines.Insert(0, "[General]"); gen = 0; }
            int end = lines.FindIndex(gen + 1, l => l.TrimStart().StartsWith("["));
            if (end < 0) end = lines.Count;

            Func<string, int> find = name => lines.FindIndex(gen + 1, end - gen - 1, l => l.TrimStart().StartsWith(name + "=", StringComparison.OrdinalIgnoreCase));

            int vi = find("Version");
            long ver = 0;
            if (vi >= 0) long.TryParse(lines[vi].Substring(lines[vi].IndexOf('=') + 1).Trim(), out ver);
            long user = (ver >> 16) & 0xFFFF, machine = ver & 0xFFFF;
            machine = machine >= 0xFFFF ? 1 : machine + 1;
            string vline = "Version=" + ((user << 16) | machine);
            if (vi >= 0) lines[vi] = vline; else { lines.Insert(gen + 1, vline); end++; }

            int ei = find("gPCMachineExtensionNames");
            string ext = ei >= 0 ? lines[ei].Substring(lines[ei].IndexOf('=') + 1).Trim() : "";
            string eline = "gPCMachineExtensionNames=" + AddExtension(ext, LocalGpo.RegistryCse, LocalGpo.AdminTool);
            if (ei >= 0) lines[ei] = eline; else lines.Insert(gen + 1, eline);
            return string.Join("\r\n", lines.ToArray()) + "\r\n";
        }

        // "[{CSE}{도구}…][…]" 형식. 같은 CSE 묶음이 있으면 도구를 더하고, 없으면 묶음을 더해 CSE 순서로 정렬
        public static string AddExtension(string ext, string cse, string tool)
        {
            var groups = new List<List<string>>();
            foreach (Match m in Regex.Matches(ext ?? "", @"\[([^\]]*)\]"))
            {
                var ids = new List<string>();
                foreach (Match g in Regex.Matches(m.Groups[1].Value, @"\{[0-9A-Fa-f\-]+\}")) ids.Add(g.Value.ToUpperInvariant());
                if (ids.Count > 0) groups.Add(ids);
            }
            List<string> mine = groups.Find(g => g[0] == cse.ToUpperInvariant());
            if (mine == null) { mine = new List<string> { cse.ToUpperInvariant() }; groups.Add(mine); }
            if (!mine.Contains(tool.ToUpperInvariant()))
            {
                mine.Add(tool.ToUpperInvariant());
                var tools = mine.GetRange(1, mine.Count - 1);
                tools.Sort(StringComparer.Ordinal);
                mine.RemoveRange(1, mine.Count - 1);
                mine.AddRange(tools);
            }
            groups.Sort((a, b) => string.CompareOrdinal(a[0], b[0]));
            var sb = new StringBuilder();
            foreach (List<string> g in groups) sb.Append('[').Append(string.Join("", g.ToArray())).Append(']');
            return sb.ToString();
        }
    }
}
