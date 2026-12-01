using System;
using System.Collections.Generic;

namespace PolicyDrop.Agent
{
    // 화면·WMI 없이 시험할 수 있는 판단 로직

    // 정책의 제외 목록 ↔ 지금 Defender의 제외 목록
    class ExclusionPlan
    {
        public List<OwnedExclusion> Add = new List<OwnedExclusion>();
        public List<OwnedExclusion> Remove = new List<OwnedExclusion>();
        public List<OwnedExclusion> KeepOwned = new List<OwnedExclusion>();   // 계속 정책 소유로 둘 항목
    }

    static class PolicyPlan
    {
        public static readonly string[] Kinds = { "Paths", "Processes", "Extensions" };

        public static bool ValidKind(string k) { return Array.IndexOf(Kinds, k) >= 0; }

        static string Norm(string v) { return (v ?? "").Trim().TrimEnd('\\'); }

        public static bool Same(string kindA, string valueA, string kindB, string valueB)
        {
            return string.Equals(kindA, kindB, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(Norm(valueA), Norm(valueB), StringComparison.OrdinalIgnoreCase);
        }

        static bool Contains(List<OwnedExclusion> list, string kind, string value)
        {
            foreach (OwnedExclusion o in list) if (Same(o.Kind, o.Value, kind, value)) return true;
            return false;
        }

        static bool InCurrent(Dictionary<string, string[]> current, string kind, string value)
        {
            string[] arr;
            if (!current.TryGetValue(kind, out arr) || arr == null) return false;
            foreach (string v in arr) if (Same(kind, v, kind, value)) return true;
            return false;
        }

        // 정책 → Defender에 등록할 값 목록 (잘못된 항목·중복은 뺌)
        public static List<OwnedExclusion> Desired(Policy p)
        {
            var r = new List<OwnedExclusion>();
            if (p == null || p.Exclusions == null) return r;
            foreach (PolicyExclusion e in p.Exclusions)
            {
                if (e == null || !ValidKind(e.Kind) || string.IsNullOrEmpty((e.Value ?? "").Trim())) continue;
                string v = ExclusionScope.Effective(e.Kind, e.Value, e.RealtimeOnly);
                if (!Contains(r, e.Kind, v)) r.Add(new OwnedExclusion { Kind = e.Kind, Value = v });
            }
            return r;
        }

        // current = null 이면 제외 목록을 읽을 수 없는 경우 (조직 정책이 숨김) → 소유 기록만으로 판단
        //   추가: 정책에 있는데 Defender에 없는 항목 (목록을 못 읽으면 아직 소유하지 않은 항목)
        //   삭제: 이 에이전트가 정책 때문에 넣었는데 정책에서 빠진 항목
        //   원래 있던 항목(로컬 관리자가 넣은 것)은 소유하지 않으므로, 정책에서 빠져도 지우지 않음
        public static ExclusionPlan Diff(List<OwnedExclusion> desired, Dictionary<string, string[]> current, List<OwnedExclusion> owned)
        {
            var plan = new ExclusionPlan();
            foreach (OwnedExclusion d in desired)
            {
                bool isOwned = Contains(owned, d.Kind, d.Value);
                bool present = current != null ? InCurrent(current, d.Kind, d.Value) : isOwned;
                if (!present) plan.Add.Add(d);
                else if (isOwned) plan.KeepOwned.Add(d);
            }
            foreach (OwnedExclusion o in owned)
            {
                if (Contains(desired, o.Kind, o.Value)) continue;
                if (current == null || InCurrent(current, o.Kind, o.Value)) plan.Remove.Add(o);
            }
            return plan;
        }

        // 정책 때문에 실시간 보호를 다시 켜야 하는지
        public static bool ShouldEnforceRtp(Policy p, string rtp, long? timedOffUntil, bool offIndefinite, long now)
        {
            if (p == null || !p.EnforceRealtime || rtp != "off") return false;
            if (offIndefinite) return false;
            if (timedOffUntil.HasValue && timedOffUntil.Value > now) return false;
            return true;
        }

        public static bool TimedOffDue(long? until, long now) { return until.HasValue && now >= until.Value; }

        public static bool SigStale(int maxAgeDays, int? ageDays, long? updated, long now)
        {
            if (maxAgeDays <= 0) return false;
            int? days = ageDays;
            if (!days.HasValue && updated.HasValue) days = (int)((now - updated.Value) / 86400000L);
            return days.HasValue && days.Value >= maxAgeDays;
        }
    }

    // ===== 보호 설정 (PUA, 랜섬웨어 보호, 네트워크 보호, CPU 한도, 이동식 드라이브) =====
    class PrefOriginal
    {
        public string Name;
        public long? Value;     // 정책이 처음 바꾸기 전 값 (null = 읽지 못함 → 되돌리지 않음)
    }

    class PrefAction
    {
        public string Name;
        public long Value;
        public bool Restore;    // 정책에서 빠져 원래 값으로 되돌림 (성공하면 원래 값 기록을 지움)
    }

    static class PrefPlan
    {
        public static readonly string[] Names = { "PUAProtection", "EnableControlledFolderAccess", "EnableNetworkProtection", "ScanAvgCPULoadFactor", "DisableRemovableDriveScanning" };

        public static bool IsBool(string name) { return name == "DisableRemovableDriveScanning"; }

        // 정책 → 설정 이름별 원하는 값 (null = 관리 안 함)
        public static Dictionary<string, long?> Desired(Policy p)
        {
            var d = new Dictionary<string, long?>();
            foreach (string n in Names) d[n] = null;
            if (p == null) return d;
            if (p.Pua.HasValue) d["PUAProtection"] = p.Pua.Value;
            if (p.Cfa.HasValue) d["EnableControlledFolderAccess"] = p.Cfa.Value;
            if (p.NetProtect.HasValue) d["EnableNetworkProtection"] = p.NetProtect.Value;
            if (p.CpuLoad.HasValue) d["ScanAvgCPULoadFactor"] = p.CpuLoad.Value;
            if (p.RemovableScan.HasValue) d["DisableRemovableDriveScanning"] = p.RemovableScan.Value ? 0 : 1;
            return d;
        }

        static long? Get(Dictionary<string, long?> d, string n)
        {
            long? v;
            return d != null && d.TryGetValue(n, out v) ? v : null;
        }

        public static PrefOriginal Find(List<PrefOriginal> list, string name)
        {
            foreach (PrefOriginal o in list) if (o.Name == name) return o;
            return null;
        }

        // 할 일을 정하고 originals(원래 값 기록)를 고침.
        //   관리 시작: 원래 값을 기록, 다르면 바꿈
        //   관리 끝: 원래 값과 다르면 되돌림 (Restore), 같으면 기록만 지움
        public static List<PrefAction> Plan(Dictionary<string, long?> desired, Dictionary<string, long?> current, List<PrefOriginal> originals)
        {
            var acts = new List<PrefAction>();
            foreach (string n in Names)
            {
                long? want = Get(desired, n), cur = Get(current, n);
                PrefOriginal o = Find(originals, n);
                if (want.HasValue)
                {
                    if (o == null) originals.Add(new PrefOriginal { Name = n, Value = cur });
                    if (cur != want) acts.Add(new PrefAction { Name = n, Value = want.Value });
                }
                else if (o != null)
                {
                    if (o.Value.HasValue && cur != o.Value) acts.Add(new PrefAction { Name = n, Value = o.Value.Value, Restore = true });
                    else originals.Remove(o);
                }
            }
            return acts;
        }
    }

    // ===== ASR 규칙 =====
    class OwnedAsr
    {
        public string Id;
        public int? Prev;       // 정책이 처음 바꾸기 전 동작 (null = 규칙이 없었음)
    }

    class AsrAction
    {
        public string Id;
        public int? Action;     // null = 규칙 지움
        public bool Release;    // 정책에서 빠져 되돌림 (성공하면 소유 기록을 지움)
    }

    // DefenderTray SmartScreen.cs와 같은 값. gpedit "Windows Defender SmartScreen 구성"(파일 탐색기), Edge "SmartScreen 구성"
    static class SmartScreenPlan
    {
        public const string SysKey = @"Software\Policies\Microsoft\Windows\System";
        public const string EdgeKey = @"Software\Policies\Microsoft\Edge";
        public const string VirusUiKey = @"Software\Policies\Microsoft\Windows Defender Security Center\Virus and threat protection";

        public static bool IsVirusUi(RegEntry e)
        {
            return string.Equals(e.Key, VirusUiKey, StringComparison.OrdinalIgnoreCase) && string.Equals(e.Name, "UILockdown", StringComparison.OrdinalIgnoreCase);
        }

        // 트레이에서 SmartScreen 바꾸기: 그 값의 항목을 지우고 (value != null이면) 새로 넣은 Registry.pol 목록
        public static List<RegEntry> WithSmartScreen(List<RegEntry> file, bool edge, int? value)
        {
            string key = edge ? EdgeKey : SysKey;
            string[] names = edge ? new[] { "SmartScreenEnabled" } : new[] { "EnableSmartScreen", "ShellSmartScreenLevel" };
            var next = file.FindAll(e => !(string.Equals(e.Key, key, StringComparison.OrdinalIgnoreCase) &&
                                           Array.Exists(names, n => string.Equals(n, e.Name, StringComparison.OrdinalIgnoreCase))));
            if (value.HasValue) next.AddRange(Entries(edge ? new Policy { EdgeSmartScreen = value } : new Policy { SmartScreen = value }));
            return next;
        }

        public static List<RegEntry> Entries(Policy p)
        {
            var l = new List<RegEntry>();
            if (p == null) return l;
            if (p.SmartScreen.HasValue)
            {
                bool on = p.SmartScreen.Value != 0;
                l.Add(new RegEntry { Key = SysKey, Name = "EnableSmartScreen", Kind = "dword", Value = on ? "1" : "0" });
                l.Add(on ? new RegEntry { Key = SysKey, Name = "ShellSmartScreenLevel", Kind = "sz", Value = "Warn" }
                         : new RegEntry { Key = SysKey, Name = "ShellSmartScreenLevel", Kind = "del" });
            }
            if (p.EdgeSmartScreen.HasValue)
                l.Add(new RegEntry { Key = EdgeKey, Name = "SmartScreenEnabled", Kind = "dword", Value = p.EdgeSmartScreen.Value != 0 ? "1" : "0" });
            if (p.HideVirusUi) l.Add(new RegEntry { Key = VirusUiKey, Name = "UILockdown", Kind = "dword", Value = "1" });
            return l;
        }
    }

    // 다른 백신을 쓰면 디펜더는 수동 모드/꺼짐으로 내려가고, ASR 규칙은 쓰기부터 "일반 오류"로 실패함
    static class DefenderActive
    {
        // AMRunningMode가 있으면 그것으로 ("Normal"만 주 백신). 못 읽으면 켜진 다른 백신이 있는지로
        public static bool Inactive(string runningMode, List<string> otherAv)
        {
            if (!string.IsNullOrEmpty(runningMode)) return !string.Equals(runningMode.Trim(), "Normal", StringComparison.OrdinalIgnoreCase);
            return otherAv != null && otherAv.Count > 0;
        }

        // SecurityCenter2 productState: 12~15비트가 1이면 켜짐 (예: 0x61100 켜짐, 0x60100 꺼짐)
        public static bool ProductOn(uint state)
        {
            return ((state >> 12) & 0xF) == 1;
        }

        public static bool IsDefender(string name, string exe)
        {
            return (exe ?? "").IndexOf(@"\Windows Defender\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   (name ?? "").Trim().Equals("Windows Defender", StringComparison.OrdinalIgnoreCase) ||
                   (name ?? "").Trim().StartsWith("Microsoft Defender", StringComparison.OrdinalIgnoreCase);
        }
    }

    static class AsrPlan
    {
        public static Dictionary<string, int> Desired(Policy p)
        {
            var d = new Dictionary<string, int>();
            if (p == null || p.Asr == null) return d;
            foreach (AsrRule r in p.Asr)
            {
                if (r == null) continue;
                string id = AsrRule.Norm(r.Id);
                if (AsrRule.ValidId(id) && AsrRule.ValidAction(r.Action)) d[id] = r.Action;
            }
            return d;
        }

        public static List<AsrAction> Plan(Dictionary<string, int> desired, Dictionary<string, int> current, List<OwnedAsr> owned)
        {
            var acts = new List<AsrAction>();
            foreach (var kv in desired)
            {
                int cur;
                bool has = current.TryGetValue(kv.Key, out cur);
                if (owned.Find(o => o.Id == kv.Key) == null) owned.Add(new OwnedAsr { Id = kv.Key, Prev = has ? (int?)cur : null });
                if (!has || cur != kv.Value) acts.Add(new AsrAction { Id = kv.Key, Action = kv.Value });
            }
            foreach (OwnedAsr o in owned.ToArray())
            {
                if (desired.ContainsKey(o.Id)) continue;
                int cur;
                bool has = current.TryGetValue(o.Id, out cur);
                bool same = o.Prev.HasValue ? has && cur == o.Prev.Value : !has;
                if (same) owned.Remove(o);
                else acts.Add(new AsrAction { Id = o.Id, Action = o.Prev, Release = true });
            }
            return acts;
        }
    }

    // ===== 의심스러운 제외·감염 흔적 =====
    static class ExclusionRisk
    {
        // 바이러스가 자기를 숨기려고 흔히 제외하는 프로세스(시스템 도구)와 실행 가능한 확장자
        static readonly string[] RiskyProcs = { "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                                                "regsvr32.exe", "msiexec.exe", "explorer.exe", "svchost.exe", "printui.exe", "conhost.exe", "schtasks.exe" };
        static readonly string[] RiskyExts = { "exe", "dll", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "ps1", "lnk", "hta", "msi", "sys" };

        // 경로 조각 끝에 공백·점 (예: "C:\Windows \System32" — 진짜 시스템 폴더처럼 보이게 만든 가짜 폴더)
        public static bool HasMockSegment(string path)
        {
            foreach (string seg in (path ?? "").Split('\\', '/'))
                if (IsMockName(seg)) return true;
            return false;
        }

        public static bool IsMockName(string name)
        {
            if (string.IsNullOrEmpty(name) || name == "." || name == "..") return false;
            if (name.Length == 2 && name[1] == ':') return false;
            char c = name[name.Length - 1];
            return c == ' ' || c == '.';
        }

        static string DriveOf(string p)
        {
            return p.Length >= 2 && p[1] == ':' && char.IsLetter(p[0]) ? char.ToUpperInvariant(p[0]) + ":" : null;
        }

        static bool Under(string p, string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            dir = dir.TrimEnd('\\');
            return p.Equals(dir, StringComparison.OrdinalIgnoreCase) || p.StartsWith(dir + "\\", StringComparison.OrdinalIgnoreCase);
        }

        // 의심 이유 (없으면 null). removableDrives = "E:" 같은 이동식 드라이브, windir = C:\Windows
        public static string Check(string kind, string value, ICollection<string> removableDrives, string windir)
        {
            string v = value ?? "";
            if (kind == "Extensions")
            {
                string e = v.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
                return Array.IndexOf(RiskyExts, e) >= 0 ? "ext" : null;
            }
            string p = kind == "Paths" ? ExclusionScope.BasePath(v) ?? "" : v;
            if (HasMockSegment(p)) return "space";
            string t = p.Trim();
            string drive = DriveOf(t);
            if (drive != null && removableDrives != null && removableDrives.Contains(drive)) return "usb";
            if (kind == "Processes")
            {
                int s = t.LastIndexOf('\\');
                string name = (s >= 0 ? t.Substring(s + 1) : t).ToLowerInvariant();
                return Array.IndexOf(RiskyProcs, name) >= 0 ? "lolbin" : null;
            }
            if (t == "*" || t.Length <= 3 && drive != null) return "root";                 // 드라이브 전체
            if (t.IndexOf('*') >= 0 || t.IndexOf('?') >= 0) return "wild";
            if (Under(t, windir)) return "system";
            return null;
        }
    }

    // 정책 밖 제외 자동 제거: 지금 있는 제외 중 허용 목록(정책·시간 제한·대시보드·조직 정책)에 없는 것
    static class ExclusionGuard
    {
        public static List<OwnedExclusion> Unauthorized(Dictionary<string, string[]> current, IEnumerable<OwnedExclusion> allowed)
        {
            var allow = new List<OwnedExclusion>(allowed);
            var r = new List<OwnedExclusion>();
            if (current == null) return r;
            foreach (var kv in current)
            {
                if (!PolicyPlan.ValidKind(kv.Key) || kv.Value == null) continue;
                foreach (string v in kv.Value)
                {
                    if (string.IsNullOrEmpty(v)) continue;
                    bool ok = false;
                    // 끝 공백 경로("C:\Windows ")는 비교할 때 공백이 잘려 "C:\Windows"와 같아 보이므로, 글자 그대로 같을 때만 허용
                    bool mock = ExclusionRisk.HasMockSegment(v);
                    foreach (OwnedExclusion a in allow)
                        if (PolicyPlan.Same(a.Kind, a.Value, kv.Key, v) &&
                            (!mock || string.Equals((a.Value ?? "").TrimEnd('\\'), v.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))) { ok = true; break; }
                    if (!ok) r.Add(new OwnedExclusion { Kind = kv.Key, Value = v });
                }
            }
            return r;
        }
    }

    // ===== 트레이 관리자 로그인 =====
    static class MaintPlan
    {
        // 트레이에서 바꿀 수 있는 값인지 (보호 설정 이름 → 허용 범위)
        public static bool ValidPref(string name, long v)
        {
            switch (name)
            {
                case "PUAProtection":
                case "EnableControlledFolderAccess":
                case "EnableNetworkProtection": return v >= 0 && v <= 2;
                case "DisableRemovableDriveScanning": return v == 0 || v == 1;
                default: return false;
            }
        }

        public static bool ValidAsr(string id, string action)
        {
            Guid g;
            if (!Guid.TryParse(id ?? "", out g)) return false;
            return string.IsNullOrEmpty(action) || action == "0" || action == "1" || action == "2" || action == "6";
        }

        // 로그인할 때 저장한 ASR 규칙으로 되돌릴 것: id → 원래 동작 (null = 규칙 지움)
        public static Dictionary<string, int?> RestoreAsr(Dictionary<string, int> saved, Dictionary<string, int> current)
        {
            var r = new Dictionary<string, int?>(StringComparer.OrdinalIgnoreCase);
            if (saved == null || current == null) return r;
            var s = new Dictionary<string, int>(saved, StringComparer.OrdinalIgnoreCase);
            foreach (var kv in current)
            {
                int was;
                if (!s.TryGetValue(kv.Key, out was)) r[kv.Key] = null;
                else if (was != kv.Value) r[kv.Key] = was;
            }
            foreach (var kv in s)
                if (!current.ContainsKey(kv.Key) && !ContainsIgnoreCase(current, kv.Key)) r[kv.Key] = kv.Value;
            return r;
        }

        static bool ContainsIgnoreCase(Dictionary<string, int> d, string k)
        {
            foreach (string x in d.Keys) if (string.Equals(x, k, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public const int Minutes = 30;              // 로그인 유지 시간
        public const long HeartbeatMs = 60000;      // 트레이가 이만큼 묻지 않으면(종료·강제 종료) 잠금

        // 틀린 횟수 → 다음 시도까지 기다릴 시간. 4번까지는 바로, 5번째부터 1분·2분·4분… 최대 1시간
        public static long WaitMs(int fails)
        {
            if (fails < 5) return 0;
            return Math.Min(3600000L, 60000L << Math.Min(6, fails - 5));
        }

        // 로그인할 때 저장한 제외 목록으로 되돌릴 차이 (값은 글자 그대로 비교: Defender에 있는 그대로 지우고 넣음)
        //   shortcut: 로그인 중에 대시보드가 넣고 뺀 제외도 되돌림, 드문 일이라 그대로 둠
        public static ExclusionPlan Restore(Dictionary<string, List<string>> saved, Dictionary<string, string[]> current)
        {
            var p = new ExclusionPlan();
            if (saved == null || current == null) return p;
            foreach (var kv in saved)
            {
                string[] now;
                if (kv.Value == null || !current.TryGetValue(kv.Key, out now)) continue;
                foreach (string v in now)
                    if (!kv.Value.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase))) p.Remove.Add(new OwnedExclusion { Kind = kv.Key, Value = v });
                foreach (string v in kv.Value)
                    if (Array.FindIndex(now, x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase)) < 0) p.Add.Add(new OwnedExclusion { Kind = kv.Key, Value = v });
            }
            return p;
        }
    }

    // ===== 시간 제한 제외 =====
    static class TimedPlan
    {
        public static List<TimedExclusion> Due(List<TimedExclusion> list, long now)
        {
            return list.FindAll(t => now >= t.Until);
        }

        // 같은 항목이면 기존 기록을 늦춤, 없으면 추가
        public static void Put(List<TimedExclusion> list, string kind, string value, long until)
        {
            foreach (TimedExclusion t in list)
                if (PolicyPlan.Same(t.Kind, t.Value, kind, value)) { t.Until = Math.Max(t.Until, until); return; }
            list.Add(new TimedExclusion { Kind = kind, Value = value, Until = until });
        }

        public static void Drop(List<TimedExclusion> list, string kind, string value)
        {
            list.RemoveAll(t => PolicyPlan.Same(t.Kind, t.Value, kind, value));
        }
    }

    // 에이전트가 직접 한 변경. Defender 이벤트 로그에 같은 변경이 2분 안에 보이면 외부 변경으로 보지 않음
    class SelfLog
    {
        class Entry { public long Time; public string Op, Kind, Value; }
        readonly List<Entry> list = new List<Entry>();
        const long WindowMs = 2 * 60 * 1000;

        public void Record(string op, string kind, string value, long now)
        {
            lock (list)
            {
                list.RemoveAll(e => now - e.Time > 10 * 60 * 1000);
                list.Add(new Entry { Time = now, Op = op, Kind = kind ?? "", Value = value ?? "" });
            }
        }

        public bool IsMine(string op, string kind, string value, long eventTime)
        {
            lock (list)
            {
                foreach (Entry e in list)
                {
                    if (e.Op != op || Math.Abs(eventTime - e.Time) > WindowMs) continue;
                    if (kind == null || PolicyPlan.Same(e.Kind, e.Value, kind, value)) return true;
                }
            }
            return false;
        }
    }

    // 정책으로 되돌리기 반복 제한: 10분 안에 3번 넘게 되돌려야 하면 멈춤 (다른 프로그램과 서로 바꾸기를 막음)
    class RevertGuard
    {
        readonly List<long> times = new List<long>();
        public const int Max = 3;
        public const long WindowMs = 10 * 60 * 1000;

        public bool Allow(long now)
        {
            times.RemoveAll(t => now - t > WindowMs);
            if (times.Count >= Max) return false;
            times.Add(now);
            return true;
        }
    }

    // 이미지 모드: 이미지를 만든 PC(설치할 때의 컴퓨터 이름)에서는 등록하지 않음.
    //   이미지로 복제한 PC는 이름이 바뀌므로 그때 등록 → 복제본끼리 같은 키를 나눠 갖지 않음
    //   이름은 복제본끼리 같을 수 있으므로 하드웨어(SMBIOS UUID → 메인보드 랜 카드 MAC)로 먼저 판단하고, 둘 다 없을 때만 이름으로
    static class ImageMode
    {
        public static bool Waiting(string imageHost, string machineName)
        {
            return !string.IsNullOrEmpty(imageHost) && string.Equals(imageHost, machineName, StringComparison.OrdinalIgnoreCase);
        }

        public static bool Waiting(string imageHost, string imageUuid, List<string> imageMacs, string machineName, string uuid, List<string> macs)
        {
            if (string.IsNullOrEmpty(imageHost) && string.IsNullOrEmpty(imageUuid) && (imageMacs == null || imageMacs.Count == 0)) return false;
            if (!string.IsNullOrEmpty(imageUuid) && !string.IsNullOrEmpty(uuid)) return string.Equals(imageUuid, uuid, StringComparison.OrdinalIgnoreCase);
            if (imageMacs != null && imageMacs.Count > 0 && macs != null && macs.Count > 0)
            {
                foreach (string m in macs) if (imageMacs.Exists(x => string.Equals(x, m, StringComparison.OrdinalIgnoreCase))) return true;
                return false;
            }
            return Waiting(imageHost, machineName);
        }
    }

    // 서버 주소 "호스트", "호스트:포트", "[IPv6]:포트" → http://…
    static class ServerAddr
    {
        // 서버가 알려 준 주소 목록에서 쓸 수 있는 것만 (잘못된 값·중복 제외, 최대 Proto.MaxServers)
        public static List<string> Clean(List<string> list)
        {
            var r = new List<string>();
            if (list == null) return r;
            foreach (string s in list)
            {
                string v = Normalize(s);
                if (Proto.ValidServerAddr(v) && !r.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase)) && r.Count < Proto.MaxServers) r.Add(v);
            }
            return r;
        }

        // 다시 찾을 때 시도할 순서: 설치할 때 정한 주소 → 서버가 알려 준 주소 → LAN 검색 (지금 주소는 뺌)
        public static List<string> Candidates(string configured, List<string> known, List<string> discovered, string current)
        {
            var r = new List<string>();
            Action<string> add = s =>
            {
                if (string.IsNullOrEmpty(s) || string.Equals(s, "auto", StringComparison.OrdinalIgnoreCase)) return;
                string v = Normalize(s);
                if (string.Equals(v, current, StringComparison.OrdinalIgnoreCase)) return;
                if (!r.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase))) r.Add(v);
            };
            add(configured);
            if (known != null) foreach (string k in known) add(k);
            if (discovered != null) foreach (string d in discovered) add(d);
            return r;
        }

        public static string Normalize(string s)
        {
            s = (s ?? "").Trim();
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(7);
            s = s.TrimEnd('/');
            if (s.Length == 0) return s;
            bool hasPort = s.StartsWith("[") ? s.IndexOf("]:", StringComparison.Ordinal) > 0 : s.IndexOf(':') > 0;
            return hasPort ? s : s + ":" + Proto.DefaultPort;
        }

        public static string Url(string server, string path) { return "http://" + Normalize(server) + path; }
    }

    // Defender 이벤트 로그 5007의 레지스트리 값 해석 (DefenderTray DefenderWatch.Parse 와 같음)
    // "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\Y:\ = 0x0" → kind=Paths, value=Y:\
    static class EventParse
    {
        public static bool ParseExclusion(string reg, out string kind, out string value, out bool policy)
        {
            kind = value = null;
            policy = false;
            if (reg == null) return false;
            const string marker = @"\Exclusions\";
            int i = reg.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (i < 0) return false;
            int pol = reg.IndexOf(@"\Policies\", StringComparison.OrdinalIgnoreCase);
            policy = pol >= 0 && pol < i;
            string rest = reg.Substring(i + marker.Length);
            int slash = rest.IndexOf('\\');
            if (slash <= 0) return false;
            kind = rest.Substring(0, slash);
            string v = rest.Substring(slash + 1);
            int eq = v.LastIndexOf(" = ", StringComparison.Ordinal);
            if (eq >= 0) v = v.Substring(0, eq);
            value = v;
            return v.Length > 0 && PolicyPlan.ValidKind(kind);
        }

        // 1001 "Scan Parameters" → quick / full / custom
        public static string ScanKind(string scanParameters)
        {
            string s = (scanParameters ?? "").ToLowerInvariant();
            if (s.Contains("quick") || s.Contains("빠른")) return "quick";
            if (s.Contains("full") || s.Contains("전체")) return "full";
            if (s.Contains("custom") || s.Contains("사용자")) return "custom";
            return "other";
        }
    }
}
