using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;

namespace PolicyDrop.Server
{
    // ----- 대시보드 요청 형태 -----
    class PasswordReq { public string Password, Old, New; }
    class CommandReq { public List<string> AgentIds; public AgentCommand Command; }
    class AssignReq { public List<string> AgentIds; public string PolicyId; }
    class AgentUpdateReq { public string Id, Name; }
    class AgentDeleteReq { public string Id, Mode; public List<string> Ids; }   // Mode: "unenroll" / "forget"
    class PolicySaveReq { public Policy Policy; public List<string> AgentIds; }
    class IdReq { public string Id; }
    class GroupSaveReq { public string Id, Name, ParentId, PolicyId; }      // PolicyId: "" = 물려받음, "-" = 정책 없음
    class GroupMoveReq { public List<string> AgentIds; public string GroupId; }   // GroupId: "" = 미분류
    class EnrollCreateReq { public int Hours, MaxUses; public string Note, GroupId; public bool RequireApproval; }   // Hours 0 = 폐기할 때까지
    class ApproveReq { public List<string> AgentIds; public string GroupId; }   // GroupId: null/"" = 그대로, "~" = 미분류
    class SettingsReq { public bool AllowRemoteDashboard, Discovery, AutoAddrs, AutoUpdate; public List<string> ExtraAddrs; public string AgentIp; public int EventRetentionDays; public int? EventMaxGB; }
    class AgentsReq { public List<string> AgentIds; }
    class BackupReq { public string Folder; }

    class Session
    {
        public string Token, Csrf, Ip;
        public long Created, LastUsed;
    }

    // 대시보드 (같은 포트)
    //   GET  /                 화면 (index.html, app.js, app.css — exe에 포함)
    //   GET  /download/PolicyDrop.Agent.exe  에이전트 받기 (서버 exe 옆에 있을 때)
    //   /api/ui/*              JSON API. 로그인 세션(쿠키) + POST는 X-PD-CSRF 헤더 필요
    // 기본으로 서버 PC(localhost)에서만 열림. 설정에서 LAN 접속을 허용할 수 있음
    class UiApi
    {
        readonly Store store;
        readonly AgentApi agents;
        readonly Dictionary<string, Session> sessions = new Dictionary<string, Session>();
        readonly Dictionary<string, List<long>> loginFails = new Dictionary<string, List<long>>();
        const string Cookie = "pd_session";
        const long SessionIdleMs = 4L * 3600 * 1000, SessionMaxMs = 12L * 3600 * 1000;

        public UiApi(Store store, AgentApi agents)
        {
            this.store = store;
            this.agents = agents;
        }

        static bool IsLoopback(HttpListenerContext ctx) { return IPAddress.IsLoopback(ctx.Request.RemoteEndPoint.Address); }
        static string Ip(HttpListenerContext ctx) { return ctx.Request.RemoteEndPoint.Address.ToString(); }

        // DNS 리바인딩 막기: Host 헤더가 이 PC를 가리키는 이름일 때만
        static bool HostAllowed(HttpListenerContext ctx)
        {
            return HostAllowed(ctx.Request.UserHostName, Environment.MachineName, Web.LocalIPv4());
        }

        public static bool HostAllowed(string hostHeader, string machineName, List<string> localIps)
        {
            string host = hostHeader ?? "";
            if (host.StartsWith("["))
            {
                int end = host.IndexOf(']');
                host = end > 0 ? host.Substring(1, end - 1) : host;
            }
            else
            {
                int colon = host.LastIndexOf(':');
                if (colon > 0) host = host.Substring(0, colon);
            }
            host = host.ToLowerInvariant();
            if (host.Length == 0) return false;
            if (host == "localhost" || host == "127.0.0.1" || host == "::1") return true;
            string mn = (machineName ?? "").ToLowerInvariant();
            if (mn.Length > 0 && (host == mn || host.StartsWith(mn + "."))) return true;
            return localIps.Contains(host);
        }

        static string Mime(string name)
        {
            if (name.EndsWith(".js")) return "text/javascript; charset=utf-8";
            if (name.EndsWith(".css")) return "text/css; charset=utf-8";
            if (name.EndsWith(".svg")) return "image/svg+xml";
            return "text/html; charset=utf-8";
        }

        public async Task Handle(HttpListenerContext ctx, string path)
        {
            if (!HostAllowed(ctx)) { Web.Status(ctx, 421, "Misdirected request"); return; }

            if (path.StartsWith("/download/", StringComparison.Ordinal)) { Download(ctx, path); return; }

            bool loopback = IsLoopback(ctx);
            bool remoteOk;
            lock (store.Gate) remoteOk = store.Config.AllowRemoteDashboard;
            if (!loopback && !remoteOk)
            {
                Web.Send(ctx, 403, "text/html; charset=utf-8", Encoding.UTF8.GetBytes(
                    "<!doctype html><meta charset=utf-8><title>PolicyDrop</title><p>PolicyDrop 대시보드는 서버 PC에서만 열 수 있습니다 (설정에서 LAN 접속을 허용할 수 있습니다).</p>" +
                    "<p>The PolicyDrop dashboard can only be opened on the server PC (LAN access can be allowed in Settings).</p>"));
                return;
            }

            if (!path.StartsWith("/api/ui/", StringComparison.Ordinal))
            {
                string name = path == "/" ? "index.html" : path.TrimStart('/');
                if (name.IndexOf('/') >= 0 || name.IndexOf("..", StringComparison.Ordinal) >= 0) { Web.Status(ctx, 404, "not found"); return; }
                byte[] res = Web.Resource("web." + name);
                if (res == null) { Web.Status(ctx, 404, "not found"); return; }
                Web.Send(ctx, 200, Mime(name), res);
                return;
            }

            string api = path.Substring("/api/ui/".Length);
            string method = ctx.Request.HttpMethod;
            byte[] body = null;
            if (method == "POST")
            {
                body = await Web.ReadBody(ctx, 1024 * 1024);
                if (body == null) return;
                // 다른 사이트에서 보낸 요청 막기
                string origin = ctx.Request.Headers["Origin"];
                if (!string.IsNullOrEmpty(origin))
                {
                    Uri o;
                    if (!Uri.TryCreate(origin, UriKind.Absolute, out o) || !string.Equals(o.Authority, ctx.Request.Url.Authority, StringComparison.OrdinalIgnoreCase))
                    { Web.Error(ctx, 403, "origin"); return; }
                }
            }
            else if (method != "GET") { Web.Status(ctx, 405, "method"); return; }

            Session s = GetSession(ctx);

            // 로그인 없이 쓰는 API
            switch (api)
            {
                case "session":
                    {
                        bool setup;
                        lock (store.Gate) setup = string.IsNullOrEmpty(store.Config.PasswordHash);
                        Web.SendJson(ctx, new { Setup = setup, SetupAllowed = loopback, LoggedIn = s != null, Csrf = s != null ? s.Csrf : null, Version = ServerProgram.Version, Host = Environment.MachineName });
                        return;
                    }
                case "setup": Setup(ctx, body, loopback); return;
                case "login": Login(ctx, body); return;
                case "logout":
                    if (s != null) lock (sessions) sessions.Remove(s.Token);
                    ctx.Response.Headers.Add("Set-Cookie", Cookie + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
                    Web.SendJson(ctx, new { Ok = true });
                    return;
            }

            if (s == null) { Web.Error(ctx, 401, "login"); return; }
            if (method == "POST" && ctx.Request.Headers["X-PD-CSRF"] != s.Csrf) { Web.Error(ctx, 403, "csrf"); return; }

            string json = body == null ? null : Encoding.UTF8.GetString(body);
            try
            {
                switch (method + " " + api)
                {
                    case "GET overview": Overview(ctx); return;
                    case "GET agent": AgentDetail(ctx, ctx.Request.QueryString["id"]); return;
                    case "POST command": Command(ctx, Json.Read<CommandReq>(json), Ip(ctx)); return;
                    case "POST assign": Assign(ctx, Json.Read<AssignReq>(json), Ip(ctx)); return;
                    case "POST agent/update": AgentUpdate(ctx, Json.Read<AgentUpdateReq>(json), Ip(ctx)); return;
                    case "POST agent/delete": AgentDelete(ctx, Json.Read<AgentDeleteReq>(json), Ip(ctx)); return;
                    case "POST agent/upgrade": AgentUpgrade(ctx, Json.Read<AgentsReq>(json), Ip(ctx)); return;
                    case "GET policies": lock (store.Gate) Web.SendJson(ctx, store.Policies.Values.OrderBy(p => p.Name).ToList()); return;
                    case "GET gpo/tree": GpoTree(ctx); return;
                    case "GET gpo/policy": GpoPolicy(ctx); return;
                    case "POST gpo/compile": GpoCompile(ctx, Json.Read<GpoSetting>(json)); return;
                    case "POST policy/save": PolicySave(ctx, Json.Read<PolicySaveReq>(json), Ip(ctx)); return;
                    case "POST policy/delete": PolicyDelete(ctx, Json.Read<IdReq>(json), Ip(ctx)); return;
                    case "POST group/save": GroupSave(ctx, Json.Read<GroupSaveReq>(json), Ip(ctx)); return;
                    case "POST group/delete": GroupDelete(ctx, Json.Read<IdReq>(json), Ip(ctx)); return;
                    case "POST group/move": GroupMove(ctx, Json.Read<GroupMoveReq>(json), Ip(ctx)); return;
                    case "GET events": Events(ctx); return;
                    case "GET enroll": EnrollInfo(ctx); return;
                    case "GET enroll/installer": Installer(ctx, Ip(ctx)); return;
                    case "POST enroll/create": EnrollCreate(ctx, Json.Read<EnrollCreateReq>(json), Ip(ctx)); return;
                    case "POST enroll/delete": EnrollDelete(ctx, Json.Read<IdReq>(json), Ip(ctx)); return;
                    case "POST enroll/approve": EnrollApprove(ctx, Json.Read<ApproveReq>(json), Ip(ctx)); return;
                    case "POST enroll/reject": EnrollReject(ctx, Json.Read<AgentsReq>(json), Ip(ctx)); return;
                    case "GET settings": Settings(ctx); return;
                    case "POST settings": SettingsSave(ctx, Json.Read<SettingsReq>(json), Ip(ctx)); return;
                    case "POST password": PasswordChange(ctx, Json.Read<PasswordReq>(json), s, Ip(ctx)); return;
                    case "POST localadmin": LocalAdmin(ctx, Json.Read<PasswordReq>(json), Ip(ctx)); return;
                    case "POST backup": BackupNow(ctx, Json.Read<BackupReq>(json), Ip(ctx)); return;
                    case "GET audit": lock (store.Gate) Web.SendJson(ctx, Enumerable.Reverse(store.Audit).Take(300).ToList()); return;
                }
            }
            catch (ArgumentException) { Web.Error(ctx, 400, "bad json"); return; }
            catch (InvalidOperationException) { Web.Error(ctx, 400, "bad json"); return; }
            Web.Error(ctx, 404, "not found");
        }

        // ===== 세션 =====
        Session GetSession(HttpListenerContext ctx)
        {
            Cookie c = ctx.Request.Cookies[Cookie];
            if (c == null || string.IsNullOrEmpty(c.Value)) return null;
            long now = Time.NowMs();
            lock (sessions)
            {
                Session s;
                if (!sessions.TryGetValue(c.Value, out s)) return null;
                if (now - s.LastUsed > SessionIdleMs || now - s.Created > SessionMaxMs) { sessions.Remove(s.Token); return null; }
                s.LastUsed = now;
                return s;
            }
        }

        void StartSession(HttpListenerContext ctx)
        {
            long now = Time.NowMs();
            var s = new Session { Token = Crypto.Hex(Crypto.RandomBytes(32)), Csrf = Crypto.Hex(Crypto.RandomBytes(16)), Ip = Ip(ctx), Created = now, LastUsed = now };
            lock (sessions)
            {
                foreach (var old in sessions.Values.Where(x => now - x.LastUsed > SessionIdleMs).ToList()) sessions.Remove(old.Token);
                sessions[s.Token] = s;
            }
            ctx.Response.Headers.Add("Set-Cookie", Cookie + "=" + s.Token + "; Path=/; HttpOnly; SameSite=Strict");
            Web.SendJson(ctx, new { Ok = true, Csrf = s.Csrf });
        }

        void EndAllSessions()
        {
            lock (sessions) sessions.Clear();
        }

        public static string CheckPassword(string pw)
        {
            if (pw == null || pw.Length < 8) return "pw.short";
            if (pw.Length > 200) return "pw.long";
            return null;
        }

        void Setup(HttpListenerContext ctx, byte[] body, bool loopback)
        {
            if (body == null) { Web.Error(ctx, 405, "method"); return; }
            if (!loopback) { Web.Error(ctx, 403, "setup.local"); return; }
            var r = Json.Read<PasswordReq>(Encoding.UTF8.GetString(body));
            string err = CheckPassword(r == null ? null : r.Password);
            if (err != null) { Web.Error(ctx, 400, err); return; }
            lock (store.Gate)
            {
                if (!string.IsNullOrEmpty(store.Config.PasswordHash)) { Web.Error(ctx, 409, "setup.done"); return; }
                store.Config.PasswordHash = Crypto.HashPassword(r.Password);
            }
            store.SaveNow();
            store.AddAudit(Ip(ctx), "setup", null);
            StartSession(ctx);
        }

        void Login(HttpListenerContext ctx, byte[] body)
        {
            if (body == null) { Web.Error(ctx, 405, "method"); return; }
            string ip = Ip(ctx);
            long now = Time.NowMs();
            lock (loginFails)
            {
                List<long> l;
                if (loginFails.TryGetValue(ip, out l))
                {
                    l.RemoveAll(t => now - t > 5 * 60 * 1000);
                    if (l.Count >= 5) { Web.Error(ctx, 429, "login.locked"); return; }
                }
            }
            var r = Json.Read<PasswordReq>(Encoding.UTF8.GetString(body));
            string hash;
            lock (store.Gate) hash = store.Config.PasswordHash;
            if (r == null || !Crypto.VerifyPassword(r.Password, hash))
            {
                lock (loginFails)
                {
                    List<long> l;
                    if (!loginFails.TryGetValue(ip, out l)) { l = new List<long>(); loginFails[ip] = l; }
                    l.Add(now);
                }
                store.AddAudit(ip, "login.failed", null);
                Web.Error(ctx, 403, "login.wrong");
                return;
            }
            lock (loginFails) loginFails.Remove(ip);
            store.AddAudit(ip, "login", null);
            StartSession(ctx);
        }

        // PC 관리 비밀번호: Password가 비었으면 지움 (트레이 로그인 불가). 해시는 다음 동기화 때 모든 에이전트로 감
        void LocalAdmin(HttpListenerContext ctx, PasswordReq r, string ip)
        {
            string pw = r == null ? null : r.Password;
            if (!string.IsNullOrEmpty(pw) && pw.Length < 8) { Web.Error(ctx, 400, "localadmin.short"); return; }
            string hash = string.IsNullOrEmpty(pw) ? null : Crypto.HashPassword(pw);
            lock (store.Gate) store.Config.LocalAdminHash = hash;
            store.SaveNow();
            agents.SignalAll();
            store.AddAudit(ip, hash == null ? "localadmin.clear" : "localadmin.set", null);
            Web.SendJson(ctx, new { Ok = true });
        }

        // 서버 PC의 폴더로 백업. 서버 키가 들어 있어 서버 PC에서 연 대시보드만, 잠글 수 있는 로컬 경로만
        void BackupNow(HttpListenerContext ctx, BackupReq r, string ip)
        {
            if (!IsLoopback(ctx)) { Web.Error(ctx, 403, "backup.local"); return; }
            string folder = r == null || r.Folder == null ? "" : r.Folder.Trim();
            if (!System.Text.RegularExpressions.Regex.IsMatch(folder, @"^[A-Za-z]:\\")) { Web.Error(ctx, 400, "backup.path"); return; }
            store.SaveNow();
            string to;
            try { to = ServerProgram.Backup(store.Folder, folder, true); }
            catch (Exception ex)
            {
                ServerProgram.Log("backup failed: " + ex.Message);
                Web.Error(ctx, 500, "backup.failed|" + ex.Message);
                return;
            }
            store.AddAudit(ip, "backup", to);
            Web.SendJson(ctx, new { Ok = true, Path = to });
        }

        void PasswordChange(HttpListenerContext ctx, PasswordReq r, Session s, string ip)
        {
            string hash;
            lock (store.Gate) hash = store.Config.PasswordHash;
            if (r == null || !Crypto.VerifyPassword(r.Old, hash)) { Web.Error(ctx, 403, "login.wrong"); return; }
            string err = CheckPassword(r.New);
            if (err != null) { Web.Error(ctx, 400, err); return; }
            lock (store.Gate) store.Config.PasswordHash = Crypto.HashPassword(r.New);
            store.SaveNow();
            store.AddAudit(ip, "password", null);
            EndAllSessions();
            StartSession(ctx);
        }

        // ===== PC =====
        // PolicyId·PolicyName = 최종 정책 (그룹에서 물려받은 것 포함). DirectPolicyId = PC에 직접 지정한 값 (null = 물려받음, "-" = 정책 없음)
        // 정책의 기능을 모르는 예전 에이전트 (조용히 건너뛰므로 알림)
        public static string NeedsAgent(Policy p, string agentVersion)
        {
            if (p == null) return null;
            string need = p.HideVirusUi ? "1.9.0" : p.UsbScan || p.SmartScreen.HasValue || p.EdgeSmartScreen.HasValue ? "1.6.4" : p.Gpo != null && p.Gpo.Count > 0 ? "1.5.0" : null;
            return need != null && Updates.IsNewer(need, agentVersion) ? need : null;
        }

        static object AgentView(AgentRecord a, Dictionary<string, Policy> pols, Dictionary<string, GroupRecord> groups, long now, bool autoUpdate)
        {
            AgentPackage pkg = AgentPackageCache.Get();
            string pkgVersion = pkg == null ? null : pkg.Version;
            Policy p = null;
            string from;
            string pid = Groups.Effective(a, groups, pols, out from);
            if (pid != null) pols.TryGetValue(pid, out p);
            return new
            {
                a.Id, a.Name, a.Hostname, a.Ip, a.AgentVersion, a.Enrolled, a.LastSeen, a.StatusTime,
                Online = AgentApi.IsOnline(a, now),
                PolicyId = pid,
                DirectPolicyId = a.PolicyId,
                PolicyFrom = from == null || from == "pc" ? from : "group",
                PolicyFromGroup = from == null || from == "pc" ? null : Groups.PathOf(groups, from),
                a.GroupId,
                GroupPath = Groups.PathOf(groups, a.GroupId),
                UpdateAvailable = pkgVersion != null && Updates.IsNewer(pkgVersion, a.AgentVersion),
                PolicyNeedsAgent = NeedsAgent(p, a.AgentVersion),
                a.UpdateRequested,
                // 다음 접속 때 새 버전을 받는지 (자동 업데이트 켜짐 또는 업데이트 요청됨)
                UpdateOnConnect = pkg != null && Updates.ShouldOffer(pkg.Version, a.AgentVersion, autoUpdate, a.UpdateRequested),
                UpdateVersion = pkgVersion,
                PolicyName = p == null ? null : p.Name,
                PolicyVersion = p == null ? 0 : p.Version,
                PolicySynced = p == null ? a.HavePolicyId == null : (a.HavePolicyId == p.Id && a.HavePolicyVersion == p.Version),
                a.Status,
            };
        }

        void Overview(HttpListenerContext ctx)
        {
            long now = Time.NowMs();
            lock (store.Gate)
            {
                var list = store.Agents.Values.Where(a => !a.Pending).OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase).Select(a => AgentView(a, store.Policies, store.Groups, now, store.Config.AutoUpdate)).ToList();
                int pendingApprovals = store.Agents.Values.Count(a => a.Pending);
                var pols = store.Policies.Values.OrderBy(p => p.Name).Select(p => new { p.Id, p.Name, p.Version }).ToList();
                var pending = store.Commands.Where(c => c.State == "pending" || c.State == "sent" || c.State == "running")
                    .GroupBy(c => c.AgentId).ToDictionary(g => g.Key, g => g.Select(c => c.Type).ToList());
                var groups = store.Groups.Values.OrderBy(g => g.Name, StringComparer.CurrentCultureIgnoreCase).Select(g =>
                {
                    string from;
                    string inh = Groups.Inherited(g.Id, store.Groups, store.Policies, out from);
                    return new { g.Id, g.Name, g.ParentId, g.PolicyId, InheritedPolicyId = inh, InheritedFrom = from == null ? null : Groups.PathOf(store.Groups, from) };
                }).ToList();
                Web.SendJson(ctx, new { Now = now, Agents = list, Policies = pols, Groups = groups, Pending = pending, PendingApprovals = pendingApprovals });
            }
        }

        void AgentDetail(HttpListenerContext ctx, string id)
        {
            long now = Time.NowMs();
            lock (store.Gate)
            {
                AgentRecord a;
                if (id == null || !store.Agents.TryGetValue(id, out a)) { Web.Error(ctx, 404, "agent"); return; }
                var events = store.RecentEvents(id);
                var cmds = Enumerable.Reverse(store.Commands).Where(c => c.AgentId == id).Take(100).ToList();
                Web.SendJson(ctx, new { Now = now, Agent = AgentView(a, store.Policies, store.Groups, now, store.Config.AutoUpdate), a.MachineId, Events = events, Commands = cmds });
            }
        }

        static readonly string[] CommandTypes = { "refresh", "rtp.on", "rtp.off", "excl.add", "excl.remove", "scan", "sigupdate", "threat.clean", "threat.restore", "scan.offline" };

        static bool BadText(string v, int max, bool allowQuote)
        {
            return v.Length > max || v.IndexOfAny(allowQuote ? new[] { '\r', '\n', '\0' } : new[] { '"', '\r', '\n', '\0' }) >= 0;
        }

        public static string ValidateCommand(AgentCommand c)
        {
            if (c == null || Array.IndexOf(CommandTypes, c.Type) < 0) return "cmd.type";
            if ((c.Type == "rtp.off" || c.Type == "excl.add") && (c.Minutes < 0 || c.Minutes > 7 * 24 * 60)) return "cmd.minutes";
            if (c.Type == "excl.add" || c.Type == "excl.remove")
            {
                if (c.Kind != "Paths" && c.Kind != "Processes" && c.Kind != "Extensions") return "cmd.kind";
                string v = (c.Value ?? "").Trim();
                if (v.Length == 0 || BadText(v, 1024, true)) return "cmd.value";
            }
            if (c.Type == "threat.restore")
            {
                // MpCmdRun 인자로 들어가므로 따옴표를 받지 않음
                string n = (c.Value ?? "").Trim(), p = (c.Path ?? "").Trim();
                if (n.Length == 0 && p.Length == 0) return "cmd.value";
                if (BadText(n, 260, false) || BadText(p, 1024, false)) return "cmd.value";
            }
            if (c.Type == "scan")
            {
                if (c.ScanType != "quick" && c.ScanType != "full" && c.ScanType != "custom") return "cmd.scantype";
                if (c.ScanType == "custom" && string.IsNullOrEmpty((c.Path ?? "").Trim())) return "cmd.path";
            }
            return null;
        }

        void Command(HttpListenerContext ctx, CommandReq r, string ip)
        {
            if (r == null || r.AgentIds == null || r.AgentIds.Count == 0) { Web.Error(ctx, 400, "cmd.agents"); return; }
            string err = ValidateCommand(r.Command);
            if (err != null) { Web.Error(ctx, 400, err); return; }
            var ids = new List<string>();
            lock (store.Gate) foreach (string id in r.AgentIds.Distinct()) { AgentRecord ag; if (store.Agents.TryGetValue(id, out ag) && !ag.Pending) ids.Add(id); }
            var created = new List<string>();
            foreach (string id in ids) created.Add(agents.Queue(id, r.Command, ip).Id);
            string names;
            lock (store.Gate) names = string.Join(", ", ids.Select(i => store.Agents[i].Name));
            store.AddAudit(ip, "command", r.Command.Type + Describe(r.Command) + " → " + names);
            Web.SendJson(ctx, new { Created = created });
        }

        static string Describe(AgentCommand c)
        {
            switch (c.Type)
            {
                case "rtp.off": return " " + c.Minutes + "min";
                case "excl.add": return " " + c.Kind + " " + c.Value + (c.RealtimeOnly ? " (realtime only)" : "") + (c.Minutes > 0 ? " for " + c.Minutes + "min" : "");
                case "threat.restore": return " " + c.Value + (string.IsNullOrEmpty(c.Path) ? "" : " " + c.Path);
                case "excl.remove": return " " + c.Kind + " " + c.Value;
                case "scan": return " " + c.ScanType + (c.ScanType == "custom" ? " " + c.Path : "");
                default: return "";
            }
        }

        void Assign(HttpListenerContext ctx, AssignReq r, string ip)
        {
            if (r == null || r.AgentIds == null) { Web.Error(ctx, 400, "bad"); return; }
            // "" / null = 그룹 정책 따르기, "-" = 정책 없음 (그룹 정책도 받지 않음), 그 밖 = 정책
            string pid = string.IsNullOrEmpty(r.PolicyId) ? null : r.PolicyId;
            var names = new List<string>();
            lock (store.Gate)
            {
                if (pid != null && pid != Groups.NoPolicy && !store.Policies.ContainsKey(pid)) { Web.Error(ctx, 404, "policy"); return; }
                foreach (string id in r.AgentIds)
                {
                    AgentRecord a;
                    if (!store.Agents.TryGetValue(id, out a)) continue;
                    a.PolicyId = pid;
                    names.Add(a.Name);
                }
            }
            store.MarkDirty();
            foreach (string id in r.AgentIds) agents.Signal(id);
            string pname;
            lock (store.Gate) pname = pid == null ? "(inherit)" : pid == Groups.NoPolicy ? "(none)" : store.Policies[pid].Name;
            store.AddAudit(ip, "assign", pname + " → " + string.Join(", ", names));
            Web.SendJson(ctx, new { Ok = true });
        }

        void AgentUpdate(HttpListenerContext ctx, AgentUpdateReq r, string ip)
        {
            string name = r == null ? null : (r.Name ?? "").Trim();
            if (string.IsNullOrEmpty(name) || name.Length > 64) { Web.Error(ctx, 400, "name"); return; }
            string old;
            lock (store.Gate)
            {
                AgentRecord a;
                if (!store.Agents.TryGetValue(r.Id ?? "", out a)) { Web.Error(ctx, 404, "agent"); return; }
                old = a.Name;
                a.Name = name;
            }
            store.MarkDirty();
            store.AddAudit(ip, "rename", old + " → " + name);
            Web.SendJson(ctx, new { Ok = true });
        }

        // Mode "unenroll": 에이전트에 해제 명령(되돌린 뒤 스스로 제거)을 보내고 목록에서 지움 — 온라인일 때
        // Mode "forget"  : 목록에서만 지움 (에이전트는 이후 거부당함)
        // Id 하나 또는 Ids 여러 개
        void AgentDelete(HttpListenerContext ctx, AgentDeleteReq r, string ip)
        {
            if (r == null || (r.Mode != "unenroll" && r.Mode != "forget")) { Web.Error(ctx, 400, "bad"); return; }
            var ids = r.Ids != null ? r.Ids.Distinct().ToList() : new List<string> { r.Id ?? "" };
            var targets = new List<AgentRecord>();
            lock (store.Gate)
                foreach (string id in ids)
                {
                    AgentRecord a;
                    if (store.Agents.TryGetValue(id ?? "", out a)) targets.Add(a);
                }
            if (targets.Count == 0) { Web.Error(ctx, 404, "agent"); return; }

            if (r.Mode == "unenroll")
            {
                string lastCmd = null;
                int queued = 0;
                foreach (AgentRecord a in targets)
                {
                    bool already;
                    lock (store.Gate) already = store.Commands.Exists(c => c.AgentId == a.Id && c.Type == "unenroll" && (c.State == "pending" || c.State == "sent" || c.State == "running"));
                    if (already) continue;   // 여러 번 눌러도 해제 명령은 하나만
                    lastCmd = agents.Queue(a.Id, new AgentCommand { Type = "unenroll" }, ip).Id;
                    queued++;
                }
                store.AddAudit(ip, "unenroll", string.Join(", ", targets.Select(a => a.Name)));
                // 결과(또는 만료)는 정리 작업이 확인해 목록에서 지움
                Web.SendJson(ctx, new { Ok = true, Count = queued, CommandId = lastCmd });
                return;
            }
            lock (store.Gate)
                foreach (AgentRecord a in targets)
                {
                    store.Agents.Remove(a.Id);
                    store.Commands.RemoveAll(c => c.AgentId == a.Id && (c.State == "pending" || c.State == "sent"));
                }
            foreach (AgentRecord a in targets) store.ForgetGuard(a.Id);
            store.MarkDirty();
            store.AddAudit(ip, "forget", string.Join(", ", targets.Select(a => a.Name)));
            Web.SendJson(ctx, new { Ok = true, Count = targets.Count });
        }

        // 해제 명령이 끝난 PC를 목록에서 지움 (서버 주기 작업에서 부름)
        public void CleanupUnenrolled()
        {
            var gone = new List<AgentRecord>();
            lock (store.Gate)
            {
                foreach (CommandRecord c in store.Commands.Where(c => c.Type == "unenroll" && c.State == "done").ToList())
                {
                    AgentRecord a;
                    if (store.Agents.TryGetValue(c.AgentId, out a)) { store.Agents.Remove(a.Id); gone.Add(a); }
                }
            }
            foreach (AgentRecord a in gone)
            {
                store.ForgetGuard(a.Id);
                store.AddAudit("-", "removed", a.Name);
            }
            if (gone.Count > 0) store.MarkDirty();
        }

        // ===== 정책 =====
        public static string ValidatePolicy(Policy p)
        {
            if (p == null) return "bad";
            p.Name = (p.Name ?? "").Trim();
            if (p.Name.Length == 0 || p.Name.Length > 80) return "pol.name";
            if (p.Exclusions == null) p.Exclusions = new List<PolicyExclusion>();
            if (p.Exclusions.Count > 500) return "pol.toomany";
            foreach (PolicyExclusion e in p.Exclusions)
            {
                if (e == null || (e.Kind != "Paths" && e.Kind != "Processes" && e.Kind != "Extensions")) return "cmd.kind";
                e.Value = (e.Value ?? "").Trim();
                if (e.Value.Length == 0 || e.Value.Length > 1024 || e.Value.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0) return "cmd.value";
                if (e.Kind != "Paths") e.RealtimeOnly = false;
            }
            if (p.Schedule != null)
            {
                if (p.Schedule.Day < 0 || p.Schedule.Day > 8) return "pol.day";
                if (p.Schedule.TimeMinutes < 0 || p.Schedule.TimeMinutes >= 1440) return "pol.time";
                if (p.Schedule.ScanType != 1 && p.Schedule.ScanType != 2) return "cmd.scantype";
            }
            if (p.SigMaxAgeDays < 0 || p.SigMaxAgeDays > 60) return "pol.sig";

            if (p.Pua.HasValue && (p.Pua < 0 || p.Pua > 2)) return "pol.pua";
            if (p.Cfa.HasValue && (p.Cfa < 0 || p.Cfa > 2)) return "pol.cfa";
            if (p.NetProtect.HasValue && (p.NetProtect < 0 || p.NetProtect > 2)) return "pol.net";
            if (p.CpuLoad.HasValue && (p.CpuLoad < 5 || p.CpuLoad > 100)) return "pol.cpu";
            if ((p.SmartScreen.HasValue && p.SmartScreen != 0 && p.SmartScreen != 1) || (p.EdgeSmartScreen.HasValue && p.EdgeSmartScreen != 0 && p.EdgeSmartScreen != 1)) return "pol.ss";

            if (p.CfaApps != null)
            {
                var apps = new List<string>();
                foreach (string a in p.CfaApps)
                {
                    string v = (a ?? "").Trim();
                    if (v.Length == 0) continue;
                    if (BadText(v, 1024, true)) return "pol.app";
                    if (!apps.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase))) apps.Add(v);
                }
                if (apps.Count > 100) return "pol.toomany";
                p.CfaApps = apps.Count > 0 ? apps : null;
            }

            if (p.Asr != null)
            {
                var rules = new List<AsrRule>();
                foreach (AsrRule r in p.Asr)
                {
                    if (r == null) continue;
                    string id = AsrRule.Norm(r.Id);
                    if (!AsrRule.ValidId(id) || !AsrRule.ValidAction(r.Action)) return "pol.asr";
                    rules.RemoveAll(x => x.Id == id);
                    rules.Add(new AsrRule { Id = id, Action = r.Action });
                }
                if (rules.Count > 50) return "pol.toomany";
                p.Asr = rules.Count > 0 ? rules : null;
            }
            return null;
        }

        // ===== 그룹 정책 (관리 템플릿) =====
        // 정책의 그룹 정책 설정마다 서버의 ADMX로 레지스트리 항목을 다시 만듦 (대시보드가 보낸 항목은 믿지 않음)
        public static string CompileGpo(Policy p, AdmxCatalog cat)
        {
            if (p.Gpo == null || p.Gpo.Count == 0) { p.Gpo = null; return null; }
            if (cat == null) return "gpo.catalog";
            if (p.Gpo.Count > 300) return "pol.toomany";
            var list = new List<GpoSetting>();
            int total = 0;
            foreach (GpoSetting g in p.Gpo)
            {
                if (g == null || g.Id == null) continue;
                AdmxPolicy ap;
                if (!cat.Policies.TryGetValue(g.Id, out ap)) return "gpo.unknown|" + Store.Clip(g.Id, 200);
                var vals = new Dictionary<string, string>();
                if (g.Values != null)
                {
                    if (g.Values.Count > 100) return "gpo.text|" + g.Id;
                    foreach (var kv in g.Values) vals[Store.Clip(kv.Key ?? "", 200)] = Store.Clip(kv.Value, 100000);
                }
                List<RegEntry> entries;
                string err = Admx.Compile(ap, g.State, vals, out entries);
                if (err != null) return err + "|" + g.Id;
                total += entries.Count;
                if (total > 5000) return "pol.toomany";
                list.RemoveAll(x => x.Id == g.Id);   // 같은 정책은 뒤의 것이 이김
                list.Add(new GpoSetting
                {
                    Id = g.Id, State = g.State, Values = vals, Entries = entries,
                    Name = Store.Clip(string.IsNullOrEmpty(g.Name) ? ap.Name : g.Name, 300),
                    Category = Store.Clip(g.Category, 500),
                    Summary = Store.Clip(g.Summary, 1000),
                });
            }
            p.Gpo = list.Count > 0 ? list : null;
            return null;
        }

        static string UiLang(HttpListenerContext ctx) { return Admx.LangOf(ctx.Request.QueryString["lang"]); }

        // 분류 나무와 정책 이름 (컴퓨터 구성만)
        void GpoTree(HttpListenerContext ctx)
        {
            AdmxCatalog c = Admx.Get(UiLang(ctx));
            Web.SendJson(ctx, new
            {
                Categories = c.Categories.Values.Select(x => new { x.Id, x.Name, x.Parent }).ToList(),
                Policies = c.Policies.Values.Select(x => new { x.Id, x.Name, Cat = x.Category }).ToList(),
                Errors = c.Errors.Count,
            });
        }

        void GpoPolicy(HttpListenerContext ctx)
        {
            AdmxCatalog c = Admx.Get(UiLang(ctx));
            AdmxPolicy p;
            if (!c.Policies.TryGetValue(ctx.Request.QueryString["id"] ?? "", out p)) { Web.Error(ctx, 404, "gpo.unknown"); return; }
            // 분류 경로
            var path = new List<string>();
            AdmxCategory cat;
            for (string id = p.Category; id != null && path.Count < 20 && c.Categories.TryGetValue(id, out cat); id = cat.Parent) path.Insert(0, cat.Name);
            Web.SendJson(ctx, new
            {
                p.Id, p.Name, p.Explain, p.SupportedOn, p.Key, p.ValueName, Path = path,
                Elements = p.Elements.Select(e => new { e.Id, e.Type, e.Required, e.Min, e.Max, e.MaxLength, e.ExplicitValue, Items = e.Items.Select(i => i.Name).ToList() }).ToList(),
                Presentation = p.Presentation,
            });
        }

        void GpoCompile(HttpListenerContext ctx, GpoSetting g)
        {
            AdmxCatalog c = Admx.Get("en-US");
            AdmxPolicy p;
            if (g == null || !c.Policies.TryGetValue(g.Id ?? "", out p)) { Web.Error(ctx, 404, "gpo.unknown"); return; }
            List<RegEntry> entries;
            string err = Admx.Compile(p, g.State, g.Values, out entries);
            if (err != null) { Web.Error(ctx, 400, err); return; }
            Web.SendJson(ctx, new { Entries = entries });
        }

        void PolicySave(HttpListenerContext ctx, PolicySaveReq r, string ip)
        {
            Policy p = r == null ? null : r.Policy;
            string err = ValidatePolicy(p);
            if (err == null) err = CompileGpo(p, p.Gpo == null || p.Gpo.Count == 0 ? null : Admx.Get("en-US"));
            if (err != null) { Web.Error(ctx, 400, err); return; }
            bool created;
            lock (store.Gate)
            {
                Policy old = null;
                if (!string.IsNullOrEmpty(p.Id)) store.Policies.TryGetValue(p.Id, out old);
                created = old == null;
                if (created) { p.Id = Store.NewId(); p.Version = 1; }
                else p.Version = old.Version + 1;
                p.Updated = Time.NowMs();
                store.Policies[p.Id] = p;
                if (r.AgentIds != null)
                {
                    var want = new HashSet<string>(r.AgentIds);
                    foreach (AgentRecord a in store.Agents.Values)
                    {
                        if (want.Contains(a.Id)) a.PolicyId = p.Id;
                        else if (a.PolicyId == p.Id) a.PolicyId = null;
                    }
                }
            }
            store.MarkDirty();
            agents.SignalAll();
            store.AddAudit(ip, created ? "policy.create" : "policy.update", p.Name + " v" + p.Version);
            Web.SendJson(ctx, p);
        }

        void PolicyDelete(HttpListenerContext ctx, IdReq r, string ip)
        {
            Policy p;
            lock (store.Gate)
            {
                if (r == null || r.Id == null || !store.Policies.TryGetValue(r.Id, out p)) { Web.Error(ctx, 404, "policy"); return; }
                store.Policies.Remove(p.Id);
                // 지운 정책을 쓰던 PC·그룹은 위 그룹 정책을 물려받음
                foreach (AgentRecord a in store.Agents.Values) if (a.PolicyId == p.Id) a.PolicyId = null;
                foreach (GroupRecord g in store.Groups.Values) if (g.PolicyId == p.Id) g.PolicyId = null;
            }
            store.MarkDirty();
            agents.SignalAll();
            store.AddAudit(ip, "policy.delete", p.Name);
            Web.SendJson(ctx, new { Ok = true });
        }

        // ===== 그룹 =====
        void GroupSave(HttpListenerContext ctx, GroupSaveReq r, string ip)
        {
            if (r == null) { Web.Error(ctx, 400, "bad"); return; }
            string id = string.IsNullOrEmpty(r.Id) ? null : r.Id;
            string parent = string.IsNullOrEmpty(r.ParentId) ? null : r.ParentId;
            string pid = string.IsNullOrEmpty(r.PolicyId) ? null : r.PolicyId;
            string name = (r.Name ?? "").Trim();
            bool created;
            lock (store.Gate)
            {
                if (id != null && !store.Groups.ContainsKey(id)) { Web.Error(ctx, 404, "group"); return; }
                string err = Groups.Validate(store.Groups, store.Policies, id, name, parent, pid);
                if (err != null) { Web.Error(ctx, 400, err); return; }
                created = id == null;
                GroupRecord g = created ? new GroupRecord { Id = Store.NewId() } : store.Groups[id];
                g.Name = name;
                g.ParentId = parent;
                g.PolicyId = pid;
                store.Groups[g.Id] = g;
                id = g.Id;
            }
            store.MarkDirty();
            agents.SignalAll();   // 물려받는 정책이 바뀌었을 수 있음
            string path;
            lock (store.Gate) path = Groups.PathOf(store.Groups, id);
            store.AddAudit(ip, created ? "group.create" : "group.update", path + " (policy: " + (pid ?? "inherit") + ")");
            Web.SendJson(ctx, new { Id = id });
        }

        // 지우면 그 안의 하위 그룹과 PC는 위 그룹으로 올라감 (PC를 잃지 않게)
        void GroupDelete(HttpListenerContext ctx, IdReq r, string ip)
        {
            GroupRecord g;
            string path;
            lock (store.Gate)
            {
                if (r == null || r.Id == null || !store.Groups.TryGetValue(r.Id, out g)) { Web.Error(ctx, 404, "group"); return; }
                path = Groups.PathOf(store.Groups, g.Id);
                foreach (GroupRecord c in store.Groups.Values) if (c.ParentId == g.Id) c.ParentId = g.ParentId;
                foreach (AgentRecord a in store.Agents.Values) if (a.GroupId == g.Id) a.GroupId = g.ParentId;
                store.Groups.Remove(g.Id);
            }
            store.MarkDirty();
            agents.SignalAll();
            store.AddAudit(ip, "group.delete", path);
            Web.SendJson(ctx, new { Ok = true });
        }

        void GroupMove(HttpListenerContext ctx, GroupMoveReq r, string ip)
        {
            if (r == null || r.AgentIds == null) { Web.Error(ctx, 400, "bad"); return; }
            string gid = string.IsNullOrEmpty(r.GroupId) ? null : r.GroupId;
            var names = new List<string>();
            string path;
            lock (store.Gate)
            {
                if (gid != null && !store.Groups.ContainsKey(gid)) { Web.Error(ctx, 404, "group"); return; }
                foreach (string id in r.AgentIds.Distinct())
                {
                    AgentRecord a;
                    if (!store.Agents.TryGetValue(id, out a)) continue;
                    a.GroupId = gid;
                    names.Add(a.Name);
                }
                path = gid == null ? "(ungrouped)" : Groups.PathOf(store.Groups, gid);
            }
            store.MarkDirty();
            foreach (string id in r.AgentIds) agents.Signal(id);
            store.AddAudit(ip, "group.move", string.Join(", ", names) + " → " + path);
            Web.SendJson(ctx, new { Ok = true });
        }

        // ===== 기록 =====
        void Events(HttpListenerContext ctx)
        {
            // day = 끝 날(yyyy-MM-dd, 기본 오늘), days = 거슬러 올라갈 일수 (보관 일수까지)
            var q = ctx.Request.QueryString;
            int limit, days, keep;
            if (!int.TryParse(q["limit"], out limit) || limit <= 0 || limit > 2000) limit = 500;
            lock (store.Gate) keep = store.Config.EventRetentionDays;
            if (!int.TryParse(q["days"], out days) || days <= 0 || days > keep) days = Math.Min(1, keep);
            if (q["days"] == "all") days = keep;
            bool truncated;
            List<StoredEvent> list = store.QueryEvents(q["agent"], q["type"], q["q"], q["day"], days, limit, out truncated);
            List<string> have = store.EventDays();
            Web.SendJson(ctx, new { Events = list, Truncated = truncated, Today = store.Today, Oldest = have.Count > 0 ? have[have.Count - 1] : null, RetentionDays = keep });
        }

        // ===== 등록 코드 =====
        void EnrollInfo(HttpListenerContext ctx)
        {
            long now = Time.NowMs();
            int port;
            lock (store.Gate)
            {
                store.Config.Codes.RemoveAll(c => c.Expires < now - 7L * 86400000);
                port = store.Config.Port;
            }
            string agentExe = ServerProgram.AgentExePath();
            string sha = null;
            if (agentExe != null)
            {
                try { sha = Crypto.Hex(Crypto.Sha256(File.ReadAllBytes(agentExe))); } catch { }
            }
            lock (store.Gate)
            {
                Web.SendJson(ctx, new
                {
                    Now = now,
                    Codes = store.Config.Codes.OrderByDescending(c => c.Created).Select(c => new
                    {
                        Code = Crypto.FormatCode(c.Code), c.Created, Expires = c.Expires == long.MaxValue ? 0 : c.Expires, Never = c.Expires == long.MaxValue,
                        c.MaxUses, c.Uses, c.Note, c.RequireApproval,
                        Group = c.GroupId == null ? null : Groups.PathOf(store.Groups, c.GroupId),
                        Active = c.Expires > now && (c.MaxUses == 0 || c.Uses < c.MaxUses),
                    }).ToList(),
                    // 승인 대기 PC
                    Approvals = store.Agents.Values.Where(a => a.Pending).OrderBy(a => a.Enrolled).Select(a => new
                    {
                        a.Id, a.Name, a.Hostname, a.Ip, a.MachineId, a.HardwareId, a.Macs, a.AgentVersion, a.Enrolled, a.LastSeen, a.CodeNote,
                        Online = AgentApi.IsOnline(a, now),
                        OsName = a.Status == null ? null : a.Status.OsName,
                        User = a.Status == null ? null : a.Status.User,
                        a.GroupId, GroupPath = Groups.PathOf(store.Groups, a.GroupId),
                    }).ToList(),
                    Addresses = (string.IsNullOrEmpty(store.Config.AgentIp) ? Web.LocalIPv4() : new List<string> { store.Config.AgentIp }).Select(ip => ip + ":" + port).ToList(),
                    Port = port,
                    DiscoveryPort = store.Config.DiscoveryPort,
                    Discovery = store.Config.Discovery,
                    AgentDownload = agentExe != null,
                    AgentSha256 = sha,
                });
            }
        }

        void EnrollCreate(HttpListenerContext ctx, EnrollCreateReq r, string ip)
        {
            int hours = r == null ? 24 : r.Hours;
            if (hours < 0 || hours > 24 * 365) { Web.Error(ctx, 400, "enroll.hours"); return; }
            int uses = r == null ? 0 : Math.Max(0, Math.Min(1000, r.MaxUses));
            string gid = r == null || string.IsNullOrEmpty(r.GroupId) ? null : r.GroupId;
            long now = Time.NowMs();
            var c = new EnrollCode
            {
                Code = Crypto.NormCode(Crypto.NewCode()),
                Created = now,
                Expires = hours == 0 ? long.MaxValue : now + hours * 3600000L,   // 0 = 폐기할 때까지 (이미지에 넣는 코드)
                MaxUses = uses,
                Note = Store.Clip(r == null ? null : (r.Note ?? "").Trim(), 80),
                RequireApproval = r != null && r.RequireApproval,
                GroupId = gid,
            };
            lock (store.Gate)
            {
                if (gid != null && !store.Groups.ContainsKey(gid)) { Web.Error(ctx, 404, "group"); return; }
                store.Config.Codes.Add(c);
            }
            store.SaveNow();
            store.AddAudit(ip, "enroll.code", (hours == 0 ? "until revoked" : hours + "h") + ", uses " + (uses == 0 ? "unlimited" : uses.ToString()) +
                (c.RequireApproval ? ", approval" : "") + (string.IsNullOrEmpty(c.Note) ? "" : ", " + c.Note));
            Web.SendJson(ctx, new { Code = Crypto.FormatCode(c.Code) });
        }

        // 승인: 명령·정책을 받기 시작. GroupId: null/"" = 그대로, "~" = 미분류, 그 밖 = 그 그룹으로
        void EnrollApprove(HttpListenerContext ctx, ApproveReq r, string ip)
        {
            if (r == null || r.AgentIds == null) { Web.Error(ctx, 400, "bad"); return; }
            var names = new List<string>();
            lock (store.Gate)
            {
                string gid = string.IsNullOrEmpty(r.GroupId) ? null : r.GroupId;
                if (gid != null && gid != "~" && !store.Groups.ContainsKey(gid)) { Web.Error(ctx, 404, "group"); return; }
                foreach (string id in r.AgentIds.Distinct())
                {
                    AgentRecord a;
                    if (!store.Agents.TryGetValue(id, out a) || !a.Pending) continue;
                    a.Pending = false;
                    if (gid == "~") a.GroupId = null; else if (gid != null) a.GroupId = gid;
                    names.Add(a.Name);
                }
            }
            store.MarkDirty();
            foreach (string id in r.AgentIds) agents.Signal(id);   // 기다리던 에이전트가 바로 정책을 받게
            if (names.Count > 0) store.AddAudit(ip, "enroll.approve", string.Join(", ", names));
            Web.SendJson(ctx, new { Count = names.Count });
        }

        // 거부: 목록에서 지움. 그 에이전트는 이후 거부됨 (그 PC에서 --uninstall 로 지움)
        void EnrollReject(HttpListenerContext ctx, AgentsReq r, string ip)
        {
            if (r == null || r.AgentIds == null) { Web.Error(ctx, 400, "bad"); return; }
            var gone = new List<AgentRecord>();
            lock (store.Gate)
                foreach (string id in r.AgentIds.Distinct())
                {
                    AgentRecord a;
                    if (store.Agents.TryGetValue(id, out a) && a.Pending) { store.Agents.Remove(id); gone.Add(a); }
                }
            foreach (AgentRecord a in gone) store.ForgetGuard(a.Id);
            store.MarkDirty();
            if (gone.Count > 0) store.AddAudit(ip, "enroll.reject", string.Join(", ", gone.Select(a => a.Name)));
            Web.SendJson(ctx, new { Count = gone.Count });
        }

        // 등록 코드·서버 주소를 넣은 에이전트 설치 파일. 받은 사람은 누구나 이 코드로 등록할 수 있음 (그래서 로그인 필요, 감사 기록)
        void Installer(HttpListenerContext ctx, string ip)
        {
            var q = ctx.Request.QueryString;
            string code = Crypto.NormCode(q["code"]);
            string server = (q["server"] ?? "auto").Trim();
            bool image = q["image"] == "1";
            if (server != "auto" && !ValidServer(server)) { Web.Error(ctx, 400, "bad"); return; }
            long now = Time.NowMs();
            bool ok;
            lock (store.Gate) ok = store.Config.Codes.Exists(c => c.Code == code && c.Expires > now && (c.MaxUses == 0 || c.Uses < c.MaxUses));
            if (!ok) { Web.Error(ctx, 404, "enroll.code"); return; }
            string exe = ServerProgram.AgentExePath();
            if (exe == null) { Web.Error(ctx, 404, "agent"); return; }
            byte[] file = SetupBundle.Make(File.ReadAllBytes(exe), new SetupConfig { Server = server, Code = Crypto.FormatCode(code), Image = image });
            store.AddAudit(ip, "enroll.installer", Crypto.FormatCode(code) + ", " + server + (image ? ", image" : ""));
            ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"PolicyDrop.Agent-Setup-" + code.Substring(0, 4) + (image ? "-image" : "") + ".exe\"";
            Web.Send(ctx, 200, "application/octet-stream", file);
        }

        // 호스트 이름·IPv4 [:포트]
        public static bool ValidServer(string s)
        {
            return s.Length <= 260 && System.Text.RegularExpressions.Regex.IsMatch(s, @"^[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?(?::\d{1,5})?$");
        }

        void EnrollDelete(HttpListenerContext ctx, IdReq r, string ip)
        {
            string code = Crypto.NormCode(r == null ? null : r.Id);
            int n;
            lock (store.Gate) n = store.Config.Codes.RemoveAll(c => c.Code == code);
            store.SaveNow();
            if (n > 0) store.AddAudit(ip, "enroll.revoke", Crypto.FormatCode(code));
            Web.SendJson(ctx, new { Ok = n > 0 });
        }

        void Download(HttpListenerContext ctx, string path)
        {
            if (path != "/download/PolicyDrop.Agent.exe") { Web.Status(ctx, 404, "not found"); return; }
            string exe = ServerProgram.AgentExePath();
            if (exe == null) { Web.Status(ctx, 404, "agent not found next to the server"); return; }
            ctx.Response.Headers["Content-Disposition"] = "attachment; filename=\"PolicyDrop.Agent.exe\"";
            Web.Send(ctx, 200, "application/octet-stream", File.ReadAllBytes(exe));
        }

        // ===== 설정 =====
        void Settings(HttpListenerContext ctx)
        {
            lock (store.Gate)
            {
                List<string> adv = agents.Advertised();
                string tag = Proto.ServersTag(adv);
                AgentPackage pkg = AgentPackageCache.Get();
                Web.SendJson(ctx, new
                {
                    store.Config.Port, store.Config.DiscoveryPort, store.Config.Discovery, store.Config.AllowRemoteDashboard,
                    DataDir = Store.Dir,
                    store.Config.EventRetentionDays, store.Config.EventMaxGB,
                    EventBytes = store.EventBytes(),
                    Local = IsLoopback(ctx),   // 서버 PC에서 열었으면 백업 가능
                    Version = ServerProgram.Version,
                    Addresses = Web.LocalIPv4(),
                    Host = Environment.MachineName,
                    // 서버 주소 알리기
                    store.Config.ExtraAddrs, store.Config.AutoAddrs, store.Config.AgentIp,
                    LocalAdminSet = !string.IsNullOrEmpty(store.Config.LocalAdminHash),
                    Advertised = adv,
                    AgentsTotal = store.Agents.Count,
                    AgentsWithAddrs = store.Agents.Values.Count(a => a.HaveServersTag == tag),
                    // 자동 업데이트
                    store.Config.AutoUpdate,
                    Package = pkg,
                    AgentsUpToDate = pkg == null ? 0 : store.Agents.Values.Count(a => !Updates.IsNewer(pkg.Version, a.AgentVersion)),
                });
            }
        }

        public static string ValidateAddrs(List<string> addrs, out List<string> clean)
        {
            clean = new List<string>();
            if (addrs == null) return null;
            foreach (string a in addrs)
            {
                string v = (a ?? "").Trim();
                if (v.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) v = v.Substring(7);
                v = v.TrimEnd('/');
                if (v.Length == 0) continue;
                if (!Proto.ValidServerAddr(v)) return "set.addr";
                if (!clean.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase))) clean.Add(v);
            }
            if (clean.Count > 10) return "set.addr.many";
            return null;
        }

        void SettingsSave(HttpListenerContext ctx, SettingsReq r, string ip)
        {
            if (r == null) { Web.Error(ctx, 400, "bad"); return; }
            if (r.EventRetentionDays != 0 && (r.EventRetentionDays < 1 || r.EventRetentionDays > 3650)) { Web.Error(ctx, 400, "set.keep"); return; }
            if (r.EventMaxGB.HasValue && (r.EventMaxGB < 0 || r.EventMaxGB > 100000)) { Web.Error(ctx, 400, "set.cap"); return; }
            List<string> extra;
            string err = ValidateAddrs(r.ExtraAddrs, out extra);
            if (err != null) { Web.Error(ctx, 400, err); return; }
            string agentIp = string.IsNullOrWhiteSpace(r.AgentIp) ? null : r.AgentIp.Trim();
            System.Net.IPAddress parsed;
            if (agentIp != null && (!System.Net.IPAddress.TryParse(agentIp, out parsed) || parsed.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || parsed.ToString() != agentIp))
            { Web.Error(ctx, 400, "set.agentip"); return; }
            bool discChanged, addrsChanged, ipChanged;
            lock (store.Gate)
            {
                discChanged = store.Config.Discovery != r.Discovery || store.Config.AgentIp != agentIp;
                ipChanged = store.Config.AgentIp != agentIp;
                store.Config.AgentIp = agentIp;
                addrsChanged = r.ExtraAddrs != null && (string.Join("\n", extra.ToArray()) != string.Join("\n", store.Config.ExtraAddrs.ToArray()) || store.Config.AutoAddrs != r.AutoAddrs);
                store.Config.AllowRemoteDashboard = r.AllowRemoteDashboard;
                store.Config.Discovery = r.Discovery;
                if (r.ExtraAddrs != null) { store.Config.ExtraAddrs = extra; store.Config.AutoAddrs = r.AutoAddrs; }
                store.Config.AutoUpdate = r.AutoUpdate;
                if (r.EventRetentionDays != 0) store.Config.EventRetentionDays = r.EventRetentionDays;   // 0 = 예전 화면 (바꾸지 않음)
                if (r.EventMaxGB.HasValue) store.Config.EventMaxGB = r.EventMaxGB.Value;
            }
            store.SaveNow();
            if (discChanged && ServerProgram.Core != null) ServerProgram.Core.ApplyDiscovery();
            agents.SignalAll();   // 새 주소 목록·업데이트를 바로 전달
            store.AddAudit(ip, "settings", "remote dashboard " + (r.AllowRemoteDashboard ? "on" : "off") + ", discovery " + (r.Discovery ? "on" : "off") +
                ", auto update " + (r.AutoUpdate ? "on" : "off") + (r.EventRetentionDays != 0 ? ", keep logs " + r.EventRetentionDays + " days" : "") + (r.EventMaxGB.HasValue ? ", log cap " + r.EventMaxGB + " GB" : "") + (ipChanged ? ", agent IP " + (agentIp ?? "all") : "") + (addrsChanged ? ", addresses: " + string.Join(" ", extra.ToArray()) + (r.AutoAddrs ? " +auto" : "") : ""));
            Web.SendJson(ctx, new { Ok = true });
        }

        // 고른 PC의 에이전트를 서버에 있는 새 버전으로 (자동 업데이트가 꺼져 있어도)
        void AgentUpgrade(HttpListenerContext ctx, AgentsReq r, string ip)
        {
            if (r == null || r.AgentIds == null) { Web.Error(ctx, 400, "bad"); return; }
            AgentPackage pkg = AgentPackageCache.Get();
            if (pkg == null) { Web.Error(ctx, 404, "package"); return; }
            var names = new List<string>();
            lock (store.Gate)
            {
                foreach (string id in r.AgentIds.Distinct())
                {
                    AgentRecord a;
                    if (!store.Agents.TryGetValue(id, out a) || !Updates.IsNewer(pkg.Version, a.AgentVersion)) continue;
                    a.UpdateRequested = true;
                    names.Add(a.Name);
                }
            }
            store.MarkDirty();
            foreach (string id in r.AgentIds) agents.Signal(id);
            if (names.Count > 0) store.AddAudit(ip, "agent.upgrade", pkg.Version + " → " + string.Join(", ", names));
            Web.SendJson(ctx, new { Requested = names.Count });
        }
    }
}
