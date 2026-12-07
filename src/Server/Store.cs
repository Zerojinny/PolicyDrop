using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace PolicyDrop.Server
{
    class AgentRecord
    {
        public string Id, Name, Hostname, MachineId, AgentVersion, Ip;
        public string HardwareId;                     // "uuid:…" / "mac:…" (1.6.1 이상 에이전트)
        public List<string> Macs;
        public string EncKey, MacKey;
        public string PolicyId;                       // 직접 지정한 정책 (null = 그룹에서 물려받음, "-" = 정책 없음)
        public string GroupId;                        // 속한 그룹 (null = 미분류)
        public string HaveServersTag;                 // 에이전트가 가진 서버 주소 목록의 표식
        public bool UpdateRequested;                  // 대시보드에서 이 PC의 에이전트 업데이트를 요청함 (새 버전이 되면 지움)
        public bool Pending;                          // 관리자 승인 대기 (승인 필요 코드로 등록함)
        public string CodeNote;                       // 등록에 쓴 코드의 메모 (승인할 때 참고)
        public string HavePolicyId;                   // 에이전트가 지금 가진 정책 (마지막 요청 기준)
        public int HavePolicyVersion;
        public long Enrolled, LastSeen, LastTs, StatusTime;
        public AgentStatus Status;
    }

    class EnrollCode
    {
        public string Code;     // 정리된 12자 (구분자 없음)
        public long Created, Expires;
        public int MaxUses, Uses;
        public string Note;
        public bool RequireApproval;   // 이 코드로 등록한 PC는 관리자가 승인해야 쓰임 (이미지 배포용)
        public string GroupId;         // 이 코드로 등록한 PC가 들어갈 그룹 (null = 미분류)
    }

    class ServerConfig
    {
        public int Port = Proto.DefaultPort;
        public int DiscoveryPort = Proto.DefaultDiscoveryPort;
        public bool Discovery = true;
        public string PasswordHash;
        public bool AllowRemoteDashboard;
        public List<EnrollCode> Codes = new List<EnrollCode>();
        public List<string> ExtraAddrs = new List<string>();   // 에이전트에 알릴 추가 주소 (서버 IP를 바꾸기 전에 새 IP를 넣어 둠)
        public bool AutoAddrs = true;                           // 이 PC 이름과 지금 IP도 알림
        public string AgentIp;                                  // 에이전트와 통신할 IP 하나 (null = 모든 IP)
        public string LocalAdminHash;                           // PC 관리 비밀번호 (트레이 관리자 로그인). 모든 에이전트에 해시로 내려감
        public bool AutoUpdate;                                 // 에이전트 자동 업데이트 (기본 꺼짐)
        public int EventRetentionDays = 90;                     // 기록 보관 일수 (지난 날의 파일을 지움)
        public int EventMaxGB = 10;                             // 기록 최대 용량 (넘으면 오래된 날부터 지움, 0 = 제한 없음)
    }

    class CommandRecord : AgentCommand
    {
        public string AgentId;
        public string State;     // pending / sent / done / failed / expired
        public string Error, Info, By;
        public long Sent, Finished;
    }

    class StoredEvent : AgentEvent
    {
        public string AgentId;
        public long Received;
    }

    class AuditEntry
    {
        public long Time;
        public string Ip, Action, Detail;
    }

    // 서버 데이터. %ProgramData%\PolicyDrop\Server (관리자·SYSTEM만 접근)
    //   config.json, agents.json, policies.json, commands.json : 바뀌면 2초 안에 저장
    //   events\yyyy-MM-dd.jsonl : PC 기록. 받은 날(이 PC 시간대)별 파일, 보관 일수가 지나면 파일째 지움
    //   audit.jsonl : 관리 기록. 줄 단위로 덧붙임 (10MB 넘으면 .old)
    class Store
    {
        public static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"PolicyDrop\Server"); }
        }

        public readonly object Gate = new object();
        public ServerConfig Config;
        public Dictionary<string, AgentRecord> Agents = new Dictionary<string, AgentRecord>();
        public Dictionary<string, Policy> Policies = new Dictionary<string, Policy>();
        public Dictionary<string, GroupRecord> Groups = new Dictionary<string, GroupRecord>();
        public List<CommandRecord> Commands = new List<CommandRecord>();
        public List<AuditEntry> Audit = new List<AuditEntry>();
        readonly Dictionary<string, ReplayGuard> guards = new Dictionary<string, ReplayGuard>();

        public const int RecentPerAgent = 50;   // PC 자세히(3초마다 새로 고침)는 파일 대신 메모리에서
        readonly Dictionary<string, List<StoredEvent>> recent = new Dictionary<string, List<StoredEvent>>();
        internal Func<long> Clock = Time.NowMs;   // 시험에서 바꿈
        string purgedFor;
        long sizeCheckedAt = long.MinValue;
        int sizeCheckedFor = -1;
        internal long CapUnit = 1L << 30;   // GB. 시험에서 바꿈
        const int MaxCommands = 2000;
        bool dirty;
        Timer saveTimer;
        readonly string dir;

        public Store(string dir)
        {
            this.dir = dir;
        }

        string P(string name) { return Path.Combine(dir, name); }
        public string Folder { get { return dir; } }

        static T Load<T>(string path) where T : class
        {
            string from;
            bool damaged;
            T v = Files.ReadJson<T>(path, out from, out damaged);
            if (v != null && from != path) ServerProgram.Log(Path.GetFileName(path) + " was unreadable; restored from " + Path.GetFileName(from));
            // 망가졌는데 예비 파일도 없으면 빈 데이터로 덮어쓰지 않고 시작을 멈춤
            if (v == null && damaged) throw new Exception("Cannot read " + path + " (damaged, no readable backup)");
            return v;
        }

        public void Open()
        {
            Files.EnsureSecureDir(dir);
            Config = Load<ServerConfig>(P("config.json")) ?? new ServerConfig();
            if (Config.Codes == null) Config.Codes = new List<EnrollCode>();
            if (Config.ExtraAddrs == null) Config.ExtraAddrs = new List<string>();
            var agents = Load<List<AgentRecord>>(P("agents.json"));
            if (agents != null) foreach (AgentRecord a in agents) Agents[a.Id] = a;
            var pols = Load<List<Policy>>(P("policies.json"));
            if (pols != null) foreach (Policy p in pols) Policies[p.Id] = p;
            var groups = Load<List<GroupRecord>>(P("groups.json"));
            if (groups != null) foreach (GroupRecord g in groups) Groups[g.Id] = g;
            // 없어진 그룹을 가리키면 맨 위·미분류로
            foreach (GroupRecord g in Groups.Values) if (g.ParentId != null && !Groups.ContainsKey(g.ParentId)) g.ParentId = null;
            foreach (AgentRecord a in Agents.Values) if (a.GroupId != null && !Groups.ContainsKey(a.GroupId)) a.GroupId = null;
            Commands = Load<List<CommandRecord>>(P("commands.json")) ?? new List<CommandRecord>();
            Directory.CreateDirectory(EventsDir);
            MigrateLegacyEvents();
            PurgeEvents();
            LoadRecent();
            foreach (string line in Files.TailLines(P("audit.jsonl"), 1000))
            {
                try { Audit.Add(Json.Read<AuditEntry>(line)); } catch { }
            }
            SaveNow();
            saveTimer = new Timer(_ => { bool d; lock (Gate) d = dirty; if (d) SaveNow(); PurgeEvents(); }, null, 2000, 2000);
        }

        public void MarkDirty() { lock (Gate) dirty = true; }

        public void SaveNow()
        {
            string cfg, ag, po, co, gr;
            lock (Gate)
            {
                dirty = false;
                if (Commands.Count > MaxCommands) Commands.RemoveRange(0, Commands.Count - MaxCommands);
                foreach (AgentRecord a in Agents.Values)
                {
                    ReplayGuard g;
                    if (guards.TryGetValue(a.Id, out g)) a.LastTs = g.MaxTs;
                }
                cfg = Json.Write(Config);
                ag = Json.Write(Agents.Values.ToList());
                po = Json.Write(Policies.Values.ToList());
                co = Json.Write(Commands);
                gr = Json.Write(Groups.Values.ToList());
            }
            try
            {
                Files.WriteAtomic(P("config.json"), cfg);
                Files.WriteAtomic(P("agents.json"), ag);
                Files.WriteAtomic(P("policies.json"), po);
                Files.WriteAtomic(P("commands.json"), co);
                Files.WriteAtomic(P("groups.json"), gr);
            }
            catch (Exception ex)
            {
                lock (Gate) dirty = true;   // 타이머가 다시 저장하게
                ServerProgram.Log("save failed: " + ex.Message);
            }
        }

        internal bool Dirty { get { lock (Gate) return dirty; } }

        public void Close()
        {
            if (saveTimer != null) saveTimer.Dispose();
            SaveNow();
        }

        public ReplayGuard GuardFor(AgentRecord a)
        {
            lock (Gate)
            {
                ReplayGuard g;
                if (!guards.TryGetValue(a.Id, out g)) { g = new ReplayGuard(a.LastTs); guards[a.Id] = g; }
                return g;
            }
        }

        public void ForgetGuard(string id) { lock (Gate) { guards.Remove(id); recent.Remove(id); } }

        readonly object appendGate = new object();

        void AppendLine(string path, string line, bool rotate)
        {
            lock (appendGate)
            {
                try
                {
                    var fi = new FileInfo(path);
                    if (rotate && fi.Exists && fi.Length > 10 * 1024 * 1024)
                    {
                        string old = Path.ChangeExtension(path, ".old.jsonl");
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(path, old);
                    }
                    File.AppendAllText(path, line + "\n", new UTF8Encoding(false));
                }
                catch (Exception ex) { ServerProgram.Log("append " + Path.GetFileName(path) + " failed: " + ex.Message); }
            }
        }

        public void AddEvents(AgentRecord a, List<AgentEvent> evs)
        {
            if (evs == null || evs.Count == 0) return;
            long now = Clock();
            var sb = new StringBuilder();
            lock (Gate)
            {
                int n = 0;
                foreach (AgentEvent e in evs)
                {
                    if (e == null || string.IsNullOrEmpty(e.Type)) continue;
                    if (++n > 500) break;   // 한 번에 너무 많이 보내면 나머지는 버림
                    var se = new StoredEvent
                    {
                        AgentId = a.Id, Received = now,
                        Time = e.Time, Type = Clip(e.Type, 40), Kind = Clip(e.Kind, 200), Value = Clip(e.Value, 2000), Detail = Clip(e.Detail, 4000), By = Clip(e.By, 20),
                    };
                    Remember(se, false);
                    sb.Append(Json.Write(se)).Append('\n');
                }
            }
            if (sb.Length > 0) AppendLine(DayFile(DayKey(now)), sb.ToString().TrimEnd('\n'), false);
        }

        public void AddAudit(string ip, string action, string detail)
        {
            var e = new AuditEntry { Time = Time.NowMs(), Ip = ip, Action = action, Detail = detail };
            lock (Gate)
            {
                Audit.Add(e);
                if (Audit.Count > 1000) Audit.RemoveRange(0, Audit.Count - 1000);
            }
            AppendLine(P("audit.jsonl"), Json.Write(e), true);
            ServerProgram.Log("audit " + action + " " + (detail ?? "") + " (" + ip + ")");
        }

        // ===== PC 기록 =====
        string EventsDir { get { return P("events"); } }
        string DayFile(string day) { return Path.Combine(EventsDir, day + ".jsonl"); }
        public static string DayKey(long ms) { return Time.FromMs(ms).ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture); }
        public string Today { get { return DayKey(Clock()); } }

        static bool IsDay(string s)
        {
            DateTime d;
            return s != null && DateTime.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out d);
        }

        static string AddDays(string day, int n)
        {
            return DateTime.ParseExact(day, "yyyy-MM-dd", CultureInfo.InvariantCulture).AddDays(n).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        // 기록이 있는 날, 최근 날부터
        public List<string> EventDays()
        {
            var r = new List<string>();
            try
            {
                foreach (string f in Directory.GetFiles(EventsDir, "*.jsonl"))
                {
                    string d = Path.GetFileNameWithoutExtension(f);
                    if (IsDay(d)) r.Add(d);
                }
            }
            catch { }
            r.Sort(StringComparer.Ordinal);
            r.Reverse();
            return r;
        }

        public long EventBytes()
        {
            long n = 0;
            foreach (string d in EventDays()) try { n += new FileInfo(DayFile(d)).Length; } catch { }
            return n;
        }

        // 보관 일수가 지난 날의 파일을 지움. 날이 바뀌거나 보관 일수를 바꿨을 때만 실제로 살핌
        public void PurgeEvents()
        {
            int days, maxGb;
            lock (Gate) { days = Math.Max(1, Config.EventRetentionDays); maxGb = Config.EventMaxGB; }
            string today = Today, key = today + "|" + days;
            if (key != purgedFor)
            {
                string keepFrom = AddDays(today, -(days - 1));   // 오늘 포함 days일
                bool ok = true;
                foreach (string d in EventDays())
                {
                    if (string.CompareOrdinal(d, keepFrom) >= 0) continue;
                    try { File.Delete(DayFile(d)); }
                    catch (Exception ex) { ServerProgram.Log("purge " + d + " failed: " + ex.Message); ok = false; break; }   // 다음에 다시
                }
                if (ok) purgedFor = key;
            }
            PurgeOverCap(today, maxGb);
        }

        // 기록이 폭주해 디스크를 채우면 설정 저장까지 실패하므로 용량 상한. 1분마다 (상한을 바꾸면 바로)
        //   오래된 날부터 지우되 오늘(쓰는 중)은 지우지 않음
        void PurgeOverCap(string today, int maxGb)
        {
            long now = Clock();
            if (maxGb == sizeCheckedFor && now - sizeCheckedAt < 60000) return;
            sizeCheckedAt = now;
            sizeCheckedFor = maxGb;
            if (maxGb <= 0) return;
            long cap = maxGb * CapUnit, total = 0;
            List<string> ds = EventDays();
            var size = new Dictionary<string, long>();
            foreach (string d in ds) { long n = 0; try { n = new FileInfo(DayFile(d)).Length; } catch { } size[d] = n; total += n; }
            for (int i = ds.Count - 1; i >= 0 && total > cap; i--)
            {
                if (ds[i] == today) { ServerProgram.Log("events: today's log alone is over the " + maxGb + " GB cap"); break; }
                try { File.Delete(DayFile(ds[i])); }
                catch (Exception ex) { ServerProgram.Log("cap purge " + ds[i] + " failed: " + ex.Message); break; }
                total -= size[ds[i]];
                AddAudit("server", "events.cap", ds[i] + " (" + maxGb + " GB)");
            }
        }

        void Remember(StoredEvent e, bool oldest)
        {
            List<StoredEvent> l;
            if (!recent.TryGetValue(e.AgentId, out l)) recent[e.AgentId] = l = new List<StoredEvent>();
            if (oldest) { if (l.Count < RecentPerAgent) l.Insert(0, e); return; }
            l.Add(e);
            if (l.Count > RecentPerAgent) l.RemoveAt(0);
        }

        // 시작할 때 최근 이틀 치로 PC별 최근 기록을 채움 (서비스 시작이 늦어지지 않게 줄 수도 제한)
        void LoadRecent()
        {
            int lines = 0;
            foreach (string d in EventDays().Take(2))
                foreach (string line in Files.ReadLinesReverse(DayFile(d)))
                {
                    if (++lines > 100000) return;
                    StoredEvent e;
                    try { e = Json.Read<StoredEvent>(line); } catch { continue; }
                    if (e != null && e.AgentId != null) lock (Gate) Remember(e, true);
                }
        }

        // PC 자세히: 그 PC의 최근 기록, 최근 것부터
        public List<StoredEvent> RecentEvents(string agentId)
        {
            lock (Gate)
            {
                List<StoredEvent> l;
                if (!recent.TryGetValue(agentId, out l)) return new List<StoredEvent>();
                var r = new List<StoredEvent>(l);
                r.Reverse();
                return r;
            }
        }

        // toDay부터 days일 거슬러 올라가며 최근 것부터 limit건. 더 있을 수 있으면 truncated
        //   파일 줄을 JSON으로 읽기 전에 문자열로 먼저 걸러 빠르게 (Json.Write는 공백 없이 "이름":"값")
        public List<StoredEvent> QueryEvents(string agent, string type, string text, string toDay, int days, int limit, out bool truncated)
        {
            truncated = false;
            var result = new List<StoredEvent>();
            text = (text ?? "").Trim();
            if (string.IsNullOrEmpty(agent)) agent = null;
            if (string.IsNullOrEmpty(type)) type = null;
            if (!IsDay(toDay)) toDay = Today;
            string fromDay = AddDays(toDay, -(Math.Max(1, days) - 1));
            List<string> nameIds = new List<string>();
            if (text.Length > 0) lock (Gate) nameIds = Agents.Values.Where(a => Has(a.Name, text)).Select(a => a.Id).ToList();
            // JSON이 이스케이프하는 글자가 있거나 이름이 맞는 PC가 많으면 문자열로 거르지 않음
            bool textRaw = text.Length > 0 && text.IndexOfAny("\"\\<>&'".ToCharArray()) < 0 && !text.Any(char.IsControl) && nameIds.Count <= 50;
            string agentRaw = agent == null ? null : "\"AgentId\":\"" + agent + "\"";
            string typeRaw = type == null ? null : "\"Type\":\"" + type;
            foreach (string d in EventDays())
            {
                if (string.CompareOrdinal(d, toDay) > 0) continue;
                if (string.CompareOrdinal(d, fromDay) < 0) break;
                foreach (string line in Files.ReadLinesReverse(DayFile(d)))
                {
                    if (agentRaw != null && line.IndexOf(agentRaw, StringComparison.Ordinal) < 0) continue;
                    if (typeRaw != null && line.IndexOf(typeRaw, StringComparison.Ordinal) < 0) continue;
                    if (textRaw && !Has(line, text) && !nameIds.Any(id => line.IndexOf(id, StringComparison.Ordinal) >= 0)) continue;
                    StoredEvent x;
                    try { x = Json.Read<StoredEvent>(line); } catch { continue; }
                    if (x == null || x.Type == null) continue;
                    if (agent != null && x.AgentId != agent) continue;
                    if (type != null && x.Type != type && !x.Type.StartsWith(type + ".", StringComparison.Ordinal)) continue;
                    if (text.Length > 0 && !nameIds.Contains(x.AgentId) && !Has(x.Value, text) && !Has(x.Detail, text) && !Has(x.Kind, text) && !Has(x.Type, text)) continue;
                    result.Add(x);
                    if (result.Count >= limit) { truncated = true; return result; }
                }
            }
            return result;
        }

        static bool Has(string s, string q) { return s != null && s.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0; }   // 문화권 비교는 줄마다 몇 배 느림

        // 1.10 이전의 events.jsonl(.old)을 날짜별 파일로 한 번 옮김.
        //   shortcut: 옮기는 도중 꺼지면 다음 시작 때 일부가 두 번 들어감, 한 번뿐인 이전이라 그대로 둠
        void MigrateLegacyEvents()
        {
            foreach (string name in new[] { "events.old.jsonl", "events.jsonl" })
            {
                string path = P(name);
                if (!File.Exists(path)) continue;
                try
                {
                    var byDay = new SortedDictionary<string, StringBuilder>(StringComparer.Ordinal);
                    foreach (string line in File.ReadLines(path))
                    {
                        if (line.Length == 0) continue;
                        StoredEvent e;
                        try { e = Json.Read<StoredEvent>(line); } catch { continue; }
                        if (e == null) continue;
                        string day = DayKey(e.Received > 0 ? e.Received : e.Time);
                        StringBuilder sb;
                        if (!byDay.TryGetValue(day, out sb)) byDay[day] = sb = new StringBuilder();
                        sb.Append(line).Append('\n');
                    }
                    foreach (var kv in byDay) File.AppendAllText(DayFile(kv.Key), kv.Value.ToString(), new UTF8Encoding(false));
                    File.Delete(path);
                }
                catch (Exception ex) { ServerProgram.Log("migrate " + name + " failed: " + ex.Message); }
            }
        }

        public static string Clip(string s, int max)
        {
            if (s == null) return null;
            return s.Length <= max ? s : s.Substring(0, max);
        }

        public static string NewId() { return Crypto.Hex(Crypto.RandomBytes(8)); }
    }
}
