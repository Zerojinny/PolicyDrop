using System;
using System.Collections.Generic;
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
    //   events.jsonl, audit.jsonl : 줄 단위로 덧붙임 (10MB 넘으면 .old)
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
        public List<StoredEvent> Events = new List<StoredEvent>();     // 최근 것만 메모리에
        public List<AuditEntry> Audit = new List<AuditEntry>();
        readonly Dictionary<string, ReplayGuard> guards = new Dictionary<string, ReplayGuard>();

        const int MaxEventsInMemory = 5000;
        const int MaxCommands = 2000;
        bool dirty;
        Timer saveTimer;
        readonly string dir;

        public Store(string dir)
        {
            this.dir = dir;
        }

        string P(string name) { return Path.Combine(dir, name); }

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
            foreach (string line in Files.TailLines(P("events.jsonl"), MaxEventsInMemory))
            {
                try { Events.Add(Json.Read<StoredEvent>(line)); } catch { }
            }
            foreach (string line in Files.TailLines(P("audit.jsonl"), 1000))
            {
                try { Audit.Add(Json.Read<AuditEntry>(line)); } catch { }
            }
            SaveNow();
            saveTimer = new Timer(_ => { bool d; lock (Gate) d = dirty; if (d) SaveNow(); }, null, 2000, 2000);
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

        public void ForgetGuard(string id) { lock (Gate) guards.Remove(id); }

        readonly object appendGate = new object();

        void AppendLine(string file, string line)
        {
            lock (appendGate)
            {
                try
                {
                    string path = P(file);
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > 10 * 1024 * 1024)
                    {
                        string old = Path.ChangeExtension(path, ".old.jsonl");
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(path, old);
                    }
                    File.AppendAllText(path, line + "\n", new UTF8Encoding(false));
                }
                catch (Exception ex) { ServerProgram.Log("append " + file + " failed: " + ex.Message); }
            }
        }

        public void AddEvents(AgentRecord a, List<AgentEvent> evs)
        {
            if (evs == null || evs.Count == 0) return;
            long now = Time.NowMs();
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
                    Events.Add(se);
                    sb.Append(Json.Write(se)).Append('\n');
                }
                if (Events.Count > MaxEventsInMemory) Events.RemoveRange(0, Events.Count - MaxEventsInMemory);
            }
            if (sb.Length > 0) AppendLine("events.jsonl", sb.ToString().TrimEnd('\n'));
        }

        public void AddAudit(string ip, string action, string detail)
        {
            var e = new AuditEntry { Time = Time.NowMs(), Ip = ip, Action = action, Detail = detail };
            lock (Gate)
            {
                Audit.Add(e);
                if (Audit.Count > 1000) Audit.RemoveRange(0, Audit.Count - 1000);
            }
            AppendLine("audit.jsonl", Json.Write(e));
            ServerProgram.Log("audit " + action + " " + (detail ?? "") + " (" + ip + ")");
        }

        public static string Clip(string s, int max)
        {
            if (s == null) return null;
            return s.Length <= max ? s : s.Substring(0, max);
        }

        public static string NewId() { return Crypto.Hex(Crypto.RandomBytes(8)); }
    }
}
