using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PolicyDrop.Server
{
    // 에이전트 쪽 API
    //   POST /api/agent/enroll : 등록 (평문 JSON, 등록 코드로 서로 확인)
    //   POST /api/agent/sync   : 봉인된 SyncRequest → 봉인된 SyncResponse (롱 폴링)
    class AgentApi
    {
        readonly Store store;
        readonly Dictionary<string, TaskCompletionSource<bool>> waiters = new Dictionary<string, TaskCompletionSource<bool>>();
        readonly Dictionary<string, List<long>> enrollTries = new Dictionary<string, List<long>>();
        public static readonly TimeSpan CommandTtl = TimeSpan.FromMinutes(15);   // 이 안에 전달하지 못하면 만료

        public AgentApi(Store store) { this.store = store; }

        public static bool IsOnline(AgentRecord a, long now) { return now - a.LastSeen < 70 * 1000; }

        // 명령이 생겼음을 기다리는 동기화 요청에 알림
        public void Signal(string agentId)
        {
            TaskCompletionSource<bool> t;
            lock (waiters)
            {
                if (!waiters.TryGetValue(agentId, out t)) return;
                waiters.Remove(agentId);
            }
            t.TrySetResult(true);
        }

        public void SignalAll()
        {
            List<TaskCompletionSource<bool>> all;
            lock (waiters) { all = waiters.Values.ToList(); waiters.Clear(); }
            foreach (var t in all) t.TrySetResult(true);
        }

        public async Task Handle(HttpListenerContext ctx, string path)
        {
            if (ctx.Request.HttpMethod != "POST") { Web.Status(ctx, 405, "POST only"); return; }
            // 고른 IP가 아닌 주소로 들어온 연결은 거절. 401/403이 아닌 421이라 에이전트는 인증 실패로 보지 않고 다음 주소로 넘어감
            string only;
            lock (store.Gate) only = store.Config.AgentIp;
            if (!Web.AgentIpAllowed(only, ctx.Request.LocalEndPoint.Address)) { Web.Status(ctx, 421, "use " + only); return; }
            if (path == Proto.EnrollPath) { await Enroll(ctx); return; }
            if (path == Proto.SyncPath) { await Sync(ctx); return; }
            Web.Status(ctx, 404, "not found");
        }

        // ===== 등록 =====
        bool EnrollAllowed(string ip)
        {
            long now = Time.NowMs();
            lock (enrollTries)
            {
                List<long> l;
                if (!enrollTries.TryGetValue(ip, out l)) { l = new List<long>(); enrollTries[ip] = l; }
                l.RemoveAll(t => now - t > 60000);
                if (l.Count >= 10) return false;
                l.Add(now);
                return true;
            }
        }

        // 같은 PC인지: 양쪽에 하드웨어 ID(SMBIOS UUID 또는 메인보드 랜 카드 MAC)가 있으면 그것으로만 판단
        //   (이미지로 복제하면 MachineGuid가 같고, 이름도 같을 수 있음)
        public static bool SamePc(AgentRecord old, string hostname, string machineId, string hardwareId)
        {
            if (old == null) return false;
            if (!string.IsNullOrEmpty(hardwareId) && !string.IsNullOrEmpty(old.HardwareId)) return old.HardwareId == hardwareId;
            return SamePc(old, hostname, machineId);
        }

        // 예전 에이전트(하드웨어 ID 없음): MachineGuid와 컴퓨터 이름이 모두 같아야 같은 PC
        public static bool SamePc(AgentRecord old, string hostname, string machineId)
        {
            if (old == null || string.IsNullOrEmpty(machineId) || old.MachineId != machineId) return false;
            return string.Equals(old.Hostname, hostname, StringComparison.OrdinalIgnoreCase);
        }

        async Task Enroll(HttpListenerContext ctx)
        {
            string ip = ctx.Request.RemoteEndPoint.Address.ToString();
            byte[] body = await Web.ReadBody(ctx, 64 * 1024);
            if (body == null) return;
            if (!EnrollAllowed(ip)) { WriteEnroll(ctx, 429, new EnrollResponse { Error = "too many attempts" }); return; }

            EnrollRequest req;
            byte[] pub, nonceA, mac;
            try
            {
                req = Json.Read<EnrollRequest>(Encoding.UTF8.GetString(body));
                pub = Convert.FromBase64String(req.AgentPub);
                nonceA = Convert.FromBase64String(req.NonceA);
                mac = Convert.FromBase64String(req.Mac);
                if (!EcdhKey.IsP256Blob(pub) || nonceA.Length != 16 || string.IsNullOrEmpty(req.Hostname) || req.Hostname.Length > 64 || (req.MachineId ?? "").Length > 100 ||
                    (req.HardwareId ?? "").Length > 80 || (req.Macs != null && (req.Macs.Count > 16 || req.Macs.Exists(m => m == null || m.Length > 17))))
                    throw new Exception("bad request");
            }
            catch { WriteEnroll(ctx, 400, new EnrollResponse { Error = "bad request" }); return; }

            long now = Time.NowMs();
            EnrollCode code = null;
            lock (store.Gate)
            {
                foreach (EnrollCode c in store.Config.Codes)
                {
                    if (c.Expires < now || (c.MaxUses > 0 && c.Uses >= c.MaxUses)) continue;
                    if (Crypto.FixedEq(mac, Crypto.EnrollRequestMac(c.Code, pub, nonceA, req.Hostname, req.MachineId, req.HardwareId))) { code = c; break; }
                }
                if (code != null) code.Uses++;
            }
            if (code == null)
            {
                store.AddAudit(ip, "enroll.rejected", req.Hostname);
                WriteEnroll(ctx, 403, new EnrollResponse { Error = "invalid or expired code" });
                return;
            }

            string agentId = Store.NewId() + Store.NewId();
            byte[] nonceS = Crypto.RandomBytes(16);
            byte[] serverPub, enc, macKey;
            using (var ecdh = new EcdhKey())
            {
                serverPub = ecdh.PublicBlob;
                byte[] shared = ecdh.Agree(pub);
                Crypto.DeriveSession(shared, code.Code, nonceA, nonceS, agentId, out enc, out macKey);
            }

            var rec = new AgentRecord
            {
                Id = agentId,
                Name = req.Hostname,
                Hostname = req.Hostname,
                MachineId = req.MachineId,
                HardwareId = string.IsNullOrEmpty(req.HardwareId) ? null : req.HardwareId,
                Macs = req.Macs,
                AgentVersion = Store.Clip(req.AgentVersion, 20),
                Ip = ip,
                EncKey = Convert.ToBase64String(enc),
                MacKey = Convert.ToBase64String(macKey),
                Enrolled = now,
                LastSeen = now,
                // 승인이 필요한 코드: 관리자가 승인할 때까지 명령·정책 없이 대기
                Pending = code.RequireApproval,
                CodeNote = code.Note,
            };
            string replaced = null;
            lock (store.Gate)
            {
                // 같은 PC를 다시 등록하면 이름·정책을 이어받고 이전 항목을 지움
                foreach (AgentRecord old in store.Agents.Values.ToList())
                {
                    if (SamePc(old, req.Hostname, req.MachineId, req.HardwareId))
                    {
                        rec.Name = old.Name;
                        rec.PolicyId = old.PolicyId;
                        rec.GroupId = old.GroupId;
                        // 승인이 필요 없는 코드로 다시 설치하면 승인 상태를 이어받음 (승인 필요 코드면 다시 승인)
                        if (!code.RequireApproval) rec.Pending = old.Pending;
                        store.Agents.Remove(old.Id);
                        store.ForgetGuard(old.Id);
                        replaced = old.Id;
                    }
                }
                // 처음 등록이면 코드에서 정한 그룹으로
                if (replaced == null && code.GroupId != null && store.Groups.ContainsKey(code.GroupId)) rec.GroupId = code.GroupId;
                store.Agents[agentId] = rec;
            }
            store.MarkDirty();
            store.AddAudit(ip, "enroll", req.Hostname + (replaced != null ? " (re-enrolled)" : "") + (rec.Pending ? " (awaiting approval)" : ""));

            WriteEnroll(ctx, 200, new EnrollResponse
            {
                AgentId = agentId,
                ServerPub = Convert.ToBase64String(serverPub),
                NonceS = Convert.ToBase64String(nonceS),
                Mac = Convert.ToBase64String(Crypto.EnrollResponseMac(code.Code, pub, serverPub, nonceA, nonceS, agentId)),
                Pending = rec.Pending,
            });
        }

        static void WriteEnroll(HttpListenerContext ctx, int status, EnrollResponse r)
        {
            Web.Send(ctx, status, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(Json.Write(r)));
        }

        // ===== 동기화 =====
        async Task Sync(HttpListenerContext ctx)
        {
            string id = ctx.Request.Headers[Proto.AgentHeader];
            AgentRecord a;
            lock (store.Gate) store.Agents.TryGetValue(id ?? "", out a);
            byte[] body = await Web.ReadBody(ctx, 8 * 1024 * 1024);
            if (body == null) return;
            if (a == null) { Web.Status(ctx, 401, "unknown agent"); return; }

            byte[] enc = Convert.FromBase64String(a.EncKey), mac = Convert.FromBase64String(a.MacKey);
            long ts;
            byte[] nonce, plain;
            try { plain = Crypto.Open(enc, mac, "req", Crypto.U(a.Id + "|" + Proto.SyncPath), body, out ts, out nonce); }
            catch (CryptographicException) { Web.Status(ctx, 401, "bad signature"); return; }
            if (!store.GuardFor(a).Accept(ts, nonce)) { Web.Status(ctx, 401, "replay"); return; }

            SyncRequest req;
            try { req = Json.Read<SyncRequest>(Encoding.UTF8.GetString(plain)) ?? new SyncRequest(); }
            catch { Web.Status(ctx, 400, "bad json"); return; }

            string ip = ctx.Request.RemoteEndPoint.Address.ToString();
            long now = Time.NowMs();
            bool wasOffline;
            lock (store.Gate)
            {
                wasOffline = !IsOnline(a, now);
                a.LastSeen = now;
                a.HavePolicyId = req.PolicyId;
                a.HavePolicyVersion = req.PolicyVersion;
                a.HaveServersTag = req.ServersTag;
                a.Ip = ip;
                if (req.Status != null)
                {
                    a.Status = req.Status;
                    a.StatusTime = now;
                    if (!string.IsNullOrEmpty(req.Status.AgentVersion)) a.AgentVersion = Store.Clip(req.Status.AgentVersion, 20);
                    // 요청한 업데이트가 끝났으면 (새 버전이 되었으면) 요청을 지움
                    if (a.UpdateRequested)
                    {
                        AgentPackage pkg = AgentPackageCache.Get();
                        if (pkg == null || !Updates.IsNewer(pkg.Version, a.AgentVersion)) a.UpdateRequested = false;
                    }
                    if (!string.IsNullOrEmpty(req.Status.Hostname)) a.Hostname = Store.Clip(req.Status.Hostname, 64);
                    if (req.Status.Macs != null && req.Status.Macs.Count <= 16) a.Macs = req.Status.Macs;
                    // 예전 에이전트가 업데이트되면 하드웨어 ID를 채움 (이후 같은 PC 판단에 씀)
                    if (a.HardwareId == null && !string.IsNullOrEmpty(req.Status.HardwareId) && req.Status.HardwareId.Length <= 80) a.HardwareId = req.Status.HardwareId;
                }
                if (req.Results != null && !a.Pending)
                {
                    foreach (CommandResult r in req.Results)
                    {
                        if (r == null) continue;
                        CommandRecord c = store.Commands.FirstOrDefault(x => x.Id == r.Id && x.AgentId == a.Id);
                        if (c == null || c.State == "done" || c.State == "failed") continue;
                        c.State = r.Ok ? "done" : "failed";
                        c.Error = Store.Clip(r.Error, 2000);
                        c.Info = Store.Clip(r.Info, 500);
                        c.Finished = now;
                    }
                }
                if (req.Acks != null && !a.Pending)
                {
                    foreach (string ack in req.Acks)
                    {
                        CommandRecord c = store.Commands.FirstOrDefault(x => x.Id == ack && x.AgentId == a.Id);
                        if (c != null && (c.State == "pending" || c.State == "sent")) { c.State = "running"; c.Sent = c.Sent == 0 ? now : c.Sent; }
                    }
                }
            }
            if (wasOffline) ServerProgram.Log("agent online: " + a.Name + " (" + ip + ")");
            if (!a.Pending) store.AddEvents(a, req.Events);   // 승인 전 기록은 남기지 않음
            store.MarkDirty();

            // 보낼 명령이 없으면 기다림 (먼저 대기를 등록한 뒤 확인 → 그 사이에 온 신호를 놓치지 않음)
            if (req.Wait)
            {
                var tcs = new TaskCompletionSource<bool>();
                TaskCompletionSource<bool> prev;
                lock (waiters)
                {
                    waiters.TryGetValue(a.Id, out prev);
                    waiters[a.Id] = tcs;
                }
                if (prev != null) prev.TrySetResult(false);
                if (!HasWork(a, now)) await Task.WhenAny(tcs.Task, Task.Delay(Proto.WaitSeconds * 1000));
                lock (waiters)
                {
                    TaskCompletionSource<bool> cur;
                    if (waiters.TryGetValue(a.Id, out cur) && cur == tcs) waiters.Remove(a.Id);
                }
                lock (store.Gate) a.LastSeen = Time.NowMs();
            }

            SyncResponse resp = BuildResponse(a);
            byte[] outPlain = Encoding.UTF8.GetBytes(Json.Write(resp));
            byte[] sealedResp = Crypto.Seal(enc, mac, "resp", nonce, outPlain, Time.NowMs(), Crypto.RandomBytes(16));
            Web.Send(ctx, 200, "application/octet-stream", sealedResp);
        }

        // 전달할 명령이 있거나 정책이 바뀌었으면 true
        bool HasWork(AgentRecord a, long now)
        {
            lock (store.Gate)
            {
                if (a.Pending) return false;
                ExpireLocked(now);
                if (store.Commands.Any(c => c.AgentId == a.Id && (c.State == "pending" || c.State == "sent"))) return true;
                return PolicyStateLocked(a) != "same";
            }
        }

        string PolicyStateLocked(AgentRecord a)
        {
            // 최종 정책 = PC 직접 지정 → 그룹 → 위 그룹 (Groups.Effective)
            Policy p = null;
            string pid = Groups.Effective(a, store.Groups, store.Policies);
            if (pid != null) store.Policies.TryGetValue(pid, out p);
            if (p == null) return a.HavePolicyId == null ? "same" : "none";
            return a.HavePolicyId == p.Id && a.HavePolicyVersion == p.Version ? "same" : "set";
        }

        // 전달·확인되지 않은 명령은 15분 뒤 만료 (오래 꺼져 있던 PC가 나중에 켜져 늦게 실행하지 않도록).
        // 실행 중으로 남은 명령(에이전트가 결과를 못 보냄)은 12시간 뒤 만료
        void ExpireLocked(long now)
        {
            foreach (CommandRecord c in store.Commands)
            {
                bool undelivered = (c.State == "pending" || c.State == "sent") && now - c.Created > (long)CommandTtl.TotalMilliseconds;
                bool stuck = c.State == "running" && now - c.Created > 12L * 3600 * 1000;
                if (!undelivered && !stuck) continue;
                c.State = "expired";
                c.Finished = now;
                store.MarkDirty();
            }
        }

        SyncResponse BuildResponse(AgentRecord a)
        {
            long now = Time.NowMs();
            var r = new SyncResponse { ServerTime = now, Commands = new List<AgentCommand>() };
            lock (store.Gate)
            {
                r.LocalAdmin = store.Config.LocalAdminHash;
                // 승인 대기: 명령·정책·업데이트 없이 대기만 (정책은 지금 것 그대로 두라고 "same")
                if (a.Pending)
                {
                    r.Pending = true;
                    r.PolicyState = "same";
                    List<string> sv = AdvertisedLocked();
                    r.ServersTag = Proto.ServersTag(sv);
                    if (a.HaveServersTag != r.ServersTag) r.Servers = sv;
                    return r;
                }
                ExpireLocked(now);
                foreach (CommandRecord c in store.Commands)
                {
                    if (c.AgentId != a.Id || (c.State != "pending" && c.State != "sent")) continue;
                    // 에이전트에는 명령 내용만 (기록용 필드는 빼고)
                    r.Commands.Add(new AgentCommand
                    {
                        Id = c.Id, Type = c.Type, Kind = c.Kind, Value = c.Value, RealtimeOnly = c.RealtimeOnly,
                        Minutes = c.Minutes, ScanType = c.ScanType, Path = c.Path, Created = c.Created,
                    });
                    if (c.State == "pending") { c.State = "sent"; c.Sent = now; }
                }
                r.PolicyState = PolicyStateLocked(a);
                if (r.PolicyState == "set") r.Policy = store.Policies[Groups.Effective(a, store.Groups, store.Policies)];

                // 서버 주소 목록: 에이전트가 가진 것과 다를 때만
                List<string> servers = AdvertisedLocked();
                r.ServersTag = Proto.ServersTag(servers);
                if (a.HaveServersTag != r.ServersTag) r.Servers = servers;

                // 새 에이전트
                AgentPackage pkg = AgentPackageCache.Get();
                if (pkg != null && Updates.ShouldOffer(pkg.Version, a.AgentVersion, store.Config.AutoUpdate, a.UpdateRequested)) r.Update = pkg;
            }
            return r;
        }

        // 이 PC의 IP 목록은 30초마다만 다시 읽음 (모든 동기화마다 읽지 않게)
        List<string> ipCache;
        long ipCacheAt;

        List<string> AdvertisedLocked()
        {
            long now = Time.NowMs();
            if (ipCache == null || now - ipCacheAt > 30000) { ipCache = Web.LocalIPv4(); ipCacheAt = now; }
            string only = store.Config.AgentIp;
            if (!string.IsNullOrEmpty(only))   // 고른 IP만 (PC 이름은 다른 IP로 풀릴 수 있어 뺌)
                return Updates.Advertised(store.Config.ExtraAddrs, store.Config.AutoAddrs, null, new List<string> { only }, store.Config.Port);
            return Updates.Advertised(store.Config.ExtraAddrs, store.Config.AutoAddrs, Environment.MachineName, ipCache, store.Config.Port);
        }

        public List<string> Advertised() { lock (store.Gate) return AdvertisedLocked(); }

        // 대시보드에서 명령 만들기
        public CommandRecord Queue(string agentId, AgentCommand cmd, string by)
        {
            var c = new CommandRecord
            {
                Id = Store.NewId(),
                AgentId = agentId,
                Type = cmd.Type,
                Kind = cmd.Kind,
                Value = cmd.Value,
                RealtimeOnly = cmd.RealtimeOnly,
                Minutes = cmd.Minutes,
                ScanType = cmd.ScanType,
                Path = cmd.Path,
                Created = Time.NowMs(),
                State = "pending",
                By = by,
            };
            lock (store.Gate) store.Commands.Add(c);
            store.MarkDirty();
            Signal(agentId);
            return c;
        }
    }
}
