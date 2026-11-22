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

    // 서버 주소 "호스트", "호스트:포트", "[IPv6]:포트" → http://…
    static class ServerAddr
    {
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
