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
        public string EncKey, MacKey;
        public string PolicyId;                       // 지정한 정책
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
    }

    class ServerConfig
    {
        public int Port = Proto.DefaultPort;
        public int DiscoveryPort = Proto.DefaultDiscoveryPort;
        public bool Discovery = true;
        public string PasswordHash;
        public bool AllowRemoteDashboard;
        public List<EnrollCode> Codes = new List<EnrollCode>();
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
            var agents = Load<List<AgentRecord>>(P("agents.json"));
            if (agents != null) foreach (AgentRecord a in agents) Agents[a.Id] = a;
            var pols = Load<List<Policy>>(P("policies.json"));
            if (pols != null) foreach (Policy p in pols) Policies[p.Id] = p;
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
            string cfg, ag, po, co;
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
            }
            try
            {
                Files.WriteAtomic(P("config.json"), cfg);
                Files.WriteAtomic(P("agents.json"), ag);
                Files.WriteAtomic(P("policies.json"), po);
                Files.WriteAtomic(P("commands.json"), co);
            }
            catch (Exception ex) { ServerProgram.Log("save failed: " + ex.Message); }
        }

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
                catch { }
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
