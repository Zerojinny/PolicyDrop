using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Threading;

namespace PolicyDrop.Agent
{
    // 에이전트 본체. 서비스(또는 --run 콘솔)에서 Start/Stop.
    //   동기화 스레드: 서버와 롱 폴링으로 명령·상태·기록을 주고받음
    //   점검 스레드(10초): 시간 지정 끄기 복구, Defender 이벤트 읽기, 정책 적용(5분), 상태 수집
    //   명령: 빠른 명령은 작업 스레드 하나에서 차례로, 검사·업데이트는 따로
    class AgentCore
    {
        public const string Version = "1.10.0";
        public const string ServiceName = "PolicyDropAgent";

        readonly object gate = new object();
        readonly ManualResetEvent stopEv = new ManualResetEvent(false);
        readonly AutoResetEvent tickEv = new AutoResetEvent(false);
        readonly Transport tx = new Transport();
        readonly SelfLog self = new SelfLog();
        readonly RevertGuard rtpGuard = new RevertGuard();
        readonly FileLog log;
        AgentState st;
        Thread syncThread, tickThread, workThread;

        // 서버로 보낼 것
        readonly List<CommandResult> results = new List<CommandResult>();
        readonly List<string> acks = new List<string>();
        AgentStatus status;
        string statusJson;
        bool statusDirty = true;
        long statusSentAt;
        bool stateDirty;

        // 명령 실행
        readonly Queue<AgentCommand> work = new Queue<AgentCommand>();
        readonly AutoResetEvent workEv = new AutoResetEvent(false);
        readonly HashSet<string> inflight = new HashSet<string>();
        readonly HashSet<string> usbKnown = new HashSet<string>(StringComparer.OrdinalIgnoreCase);   // 이미 본(검사한) 이동식 드라이브
        string busy;                 // 진행 중인 긴 작업
        string unenrollAfter;        // 이 결과를 서버에 보낸 뒤 등록 해제
        string offlineAfter;         // 이 결과를 서버에 보낸 뒤 오프라인 검사 (다시 시작)

        bool policyDue = true;
        volatile bool eventsNow;     // Defender 이벤트가 새로 들어옴 → 다음 점검에서 바로 읽음
        System.Diagnostics.Eventing.Reader.EventLogWatcher watcher;
        bool unenrolled;
        long lastPolicyRun;
        long nextEventRead;

        // 트레이 관리자 로그인
        LocalServer local;
        readonly object maintGate = new object();   // 로그인 시작·끝을 한 번에 하나씩
        long maintBeat;                             // 로그인한 세션의 트레이가 마지막으로 물은 시각
        int pwFails;
        long pwWaitUntil;

        public AgentCore()
        {
            Files.EnsureSecureDir(AgentState.Dir);
            log = new FileLog(Path.Combine(AgentState.Dir, "agent.log"));
        }

        public void Start()
        {
            st = AgentState.Load();
            if (st.LoadNote != null) log.Write("state: " + st.LoadNote);
            log.Write("PolicyDrop Agent " + Version + " start. server=" + (st.Server ?? "?") + (st.Enrolled ? " id=" + st.AgentId : " (not enrolled)"));
            Emit("agent.start", null, Version, null, "agent");
            syncThread = new Thread(SyncLoop) { IsBackground = true, Name = "sync" };
            tickThread = new Thread(TickLoop) { IsBackground = true, Name = "tick" };
            workThread = new Thread(WorkLoop) { IsBackground = true, Name = "work" };
            // 관리자 로그인 중에 서비스가 멈췄으면(재부팅 등) 원래대로 돌림
            bool wasMaint;
            lock (gate) wasMaint = st.MaintUntil != null;
            if (wasMaint) EndMaint("restart");
            tickThread.Start();
            workThread.Start();
            syncThread.Start();
            StartWatcher();
            local = new LocalServer(HandleLocal, m => log.Write(m));
            local.Start();
            new Thread(StartTrays) { IsBackground = true, Name = "tray" }.Start();
        }

        // 로그온할 때 뜨도록 Run 키를 넣고, 30초마다 로그온한 세션에 트레이가 없으면 띄움
        // (자동 업데이트 뒤, 또는 사용자가 작업 관리자로 끈 경우. 설치 폴더의 exe로 서비스가 돌 때만 — --run 시험 실행에서는 하지 않음)
        void StartTrays()
        {
            if (stopEv.WaitOne(5000)) return;
            try
            {
                string self = System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName;
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(AgentInstaller.InstalledExe), StringComparison.OrdinalIgnoreCase)) return;
                AgentInstaller.SetTrayAutostart(true);
            }
            catch (Exception ex) { log.Write("tray autostart: " + ex.Message); }
            var logged = new HashSet<string>();   // 같은 실패는 한 번만 기록
            do
            {
                try
                {
                    HashSet<int> have = TraySessions();
                    int n = TrayLauncher.StartInSessions(AgentInstaller.InstalledExe, "--tray", have.Contains, m => { if (logged.Add(m)) log.Write(m); });
                    if (n > 0) log.Write("tray started in " + n + " session(s)");
                }
                catch (Exception ex) { if (logged.Add(ex.Message)) log.Write("tray start: " + ex.Message); }
            } while (!stopEv.WaitOne(30000));
        }

        // 트레이(이 exe 이름의 프로세스)가 떠 있는 사용자 세션
        static HashSet<int> TraySessions()
        {
            var r = new HashSet<int>();
            foreach (System.Diagnostics.Process p in System.Diagnostics.Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AgentInstaller.InstalledExe)))
            {
                try { if (p.SessionId != 0) r.Add(p.SessionId); }
                catch { }
                finally { p.Dispose(); }
            }
            return r;
        }

        // 제외 변경(5007)·위협(1116/1117)을 10초 점검을 기다리지 않고 바로 처리 (바이러스가 넣은 제외를 빨리 지우려고)
        void StartWatcher()
        {
            try
            {
                var q = new System.Diagnostics.Eventing.Reader.EventLogQuery("Microsoft-Windows-Windows Defender/Operational",
                    System.Diagnostics.Eventing.Reader.PathType.LogName, "*[System[(EventID=5007 or EventID=1116 or EventID=1117)]]");
                watcher = new System.Diagnostics.Eventing.Reader.EventLogWatcher(q);
                watcher.EventRecordWritten += (s, e) =>
                {
                    if (e.EventRecord != null) e.EventRecord.Dispose();
                    eventsNow = true;
                    tickEv.Set();
                };
                watcher.Enabled = true;
            }
            catch (Exception ex) { log.Write("event watcher unavailable (10 s polling only): " + ex.Message); }
        }

        public void Stop()
        {
            if (local != null) local.Stop();
            try { if (watcher != null) { watcher.Enabled = false; watcher.Dispose(); } } catch { }
            stopEv.Set();
            tx.AbortWait();
            if (syncThread != null) syncThread.Join(5000);
            if (tickThread != null) tickThread.Join(5000);
            lock (gate) if (!unenrolled) SaveLocked();
            log.Write("stop");
        }

        bool Stopping { get { return stopEv.WaitOne(0); } }

        // ===== 보낼 것 쌓기 =====
        void Emit(string type, string kind, string value, string detail, string by)
        {
            var e = new AgentEvent { Time = Time.NowMs(), Type = type, Kind = kind, Value = value, Detail = detail, By = by };
            lock (gate)
            {
                if (st != null) { st.PendingEvents.Add(e); stateDirty = true; }
            }
            log.Write("event " + type + (kind != null ? " [" + kind + "]" : "") + (value != null ? " " + value : "") + (detail != null ? " — " + detail : "") + (by != null ? " (by " + by + ")" : ""));
            Wake();
        }

        void AddResult(CommandResult r)
        {
            lock (gate)
            {
                results.Add(r);
                inflight.Remove(r.Id);
                st.DoneCommands.Add(r.Id);
                stateDirty = true;
            }
            log.Write("result " + r.Id + " " + (r.Ok ? "ok" : "fail: " + r.Error) + (r.Info != null ? " (" + r.Info + ")" : ""));
            Wake();
        }

        void Wake() { tx.AbortWait(); }

        void SaveLocked()
        {
            if (unenrolled) return;
            try { st.Save(); stateDirty = false; }
            catch (Exception ex) { log.Write("save failed: " + ex.Message); }
        }

        // ===== 동기화 =====
        void SyncLoop()
        {
            int fails = 0;
            while (!Stopping)
            {
                bool enrolled;
                lock (gate) enrolled = st.Enrolled;
                if (!enrolled)
                {
                    if (TryEnroll()) { fails = 0; continue; }
                    fails++;
                    stopEv.WaitOne(Backoff(fails));
                    continue;
                }

                SyncRequest req;
                int nEvents;
                List<CommandResult> sentResults;
                List<string> sentAcks;
                string sentStatusJson = null;
                lock (gate)
                {
                    nEvents = Math.Min(st.PendingEvents.Count, 200);
                    sentResults = new List<CommandResult>(results);
                    sentAcks = new List<string>(acks);
                    bool needStatus = status != null && (statusDirty || Time.NowMs() - statusSentAt > 5 * 60 * 1000);
                    req = new SyncRequest
                    {
                        Events = st.PendingEvents.GetRange(0, nEvents),
                        Results = sentResults,
                        Acks = sentAcks,
                        Status = needStatus ? status : null,
                        PolicyId = st.Policy == null ? null : st.Policy.Id,
                        // 다른(예전) 에이전트가 받은 정책이면 버전 0으로 보고 → 서버가 정책 전체를 다시 보냄
                        PolicyVersion = st.Policy == null || PolicyStale(st) ? 0 : st.Policy.Version,
                        ServersTag = st.ServersTag,
                    };
                    if (needStatus) sentStatusJson = statusJson;
                    req.Wait = nEvents == 0 && sentResults.Count == 0 && sentAcks.Count == 0 && !needStatus;
                }

                string server = CurrentServer();
                if (server == null)
                {
                    fails++;
                    stopEv.WaitOne(Backoff(fails));
                    continue;
                }
                try
                {
                    SyncResponse resp = tx.Sync(server, st, req);
                    if (resp == null) continue;   // 보낼 것이 생겨 기다림을 끊음
                    string doUnenroll = null;
                    bool doOffline = false;
                    lock (gate)
                    {
                        st.PendingEvents.RemoveRange(0, Math.Min(nEvents, st.PendingEvents.Count));
                        foreach (CommandResult r in sentResults)
                        {
                            results.Remove(r);
                            if (r.Id == unenrollAfter) doUnenroll = r.Id;
                            if (r.Id == offlineAfter) { doOffline = true; offlineAfter = null; }
                        }
                        foreach (string a in sentAcks) acks.Remove(a);
                        if (sentStatusJson != null)
                        {
                            statusSentAt = Time.NowMs();
                            if (sentStatusJson == statusJson) statusDirty = false;
                        }
                        if (st.LastGoodServer != server) { st.LastGoodServer = server; stateDirty = true; log.Write("connected to " + server); }
                        if (nEvents > 0) stateDirty = true;   // 보낸 기록을 지웠을 때만 저장 (매 동기화마다 쓰지 않게)
                    }
                    if (fails > 0) log.Write("server reachable again (" + server + ")");
                    fails = 0;
                    if (doUnenroll != null) { Unenroll(); return; }
                    if (doOffline) StartOfflineScan();
                    HandleResponse(resp, server);
                }
                catch (AuthException ex)
                {
                    fails++;
                    if (fails == 1 || fails % 20 == 0) log.Write("server rejected this agent: " + ex.Message + " — remove and reinstall the agent if it was deleted on the server");
                    TryRediscover(fails);
                    stopEv.WaitOne(Math.Min(300000, Backoff(fails) * 2));
                }
                catch (Exception ex)
                {
                    fails++;
                    if (fails == 1 || fails % 20 == 0) log.Write("sync failed (" + server + "): " + ex.Message);
                    TryRediscover(fails);
                    stopEv.WaitOne(Backoff(fails));
                }
            }
        }

        static int Backoff(int fails)
        {
            return Math.Min(60000, 2000 * (1 << Math.Min(fails, 5)));
        }

        string CurrentServer()
        {
            lock (gate)
            {
                if (!string.IsNullOrEmpty(st.LastGoodServer)) return st.LastGoodServer;
                if (!string.IsNullOrEmpty(st.Server) && !string.Equals(st.Server, "auto", StringComparison.OrdinalIgnoreCase)) return ServerAddr.Normalize(st.Server);
            }
            List<string> c = Transport.Discover(Proto.DefaultDiscoveryPort, 2000);
            return c.Count > 0 ? c[0] : null;
        }

        // 연결이 계속 안 되면 서버 주소가 바뀌었을 수 있음 →
        //   설치 때 정한 주소, 서버가 미리 알려 준 주소(새 IP·PC 이름), LAN 검색 순서로 시도해 서명 확인이 되는 곳으로
        //   (서명은 이 PC의 키로만 맞출 수 있으므로 가짜 서버로 옮겨 가지 않음)
        void TryRediscover(int fails)
        {
            if (fails < 3 || fails % 3 != 0) return;
            List<string> found = Transport.Discover(Proto.DefaultDiscoveryPort, 2000);
            List<string> cands;
            lock (gate) cands = ServerAddr.Candidates(st.Server, st.KnownServers, found, st.LastGoodServer);
            foreach (string c in cands)
            {
                if (Stopping) return;
                try
                {
                    SyncResponse r = tx.Sync(c, st, new SyncRequest { Wait = false });
                    if (r != null)
                    {
                        lock (gate) { st.LastGoodServer = c; stateDirty = true; }
                        log.Write("server found at " + c);
                        return;
                    }
                }
                catch { }
            }
        }

        bool imageLogged;

        bool TryEnroll()
        {
            string code, server, imageHost, imageUuid;
            List<string> imageMacs;
            lock (gate) { code = st.PendingCode; server = st.Server; imageHost = st.ImageHost; imageUuid = st.ImageUuid; imageMacs = st.ImageMacs; }
            if (string.IsNullOrEmpty(code)) { stopEv.WaitOne(60000); return false; }
            if (ImageMode.Waiting(imageHost, imageUuid, imageMacs, Environment.MachineName, HardwareInfo.Uuid, HardwareInfo.Macs))
            {
                if (!imageLogged) { log.Write("image mode: not enrolling on the PC the image was made on (" + (HardwareInfo.Id ?? imageHost) + "); PCs made from the image enroll on first start"); imageLogged = true; }
                stopEv.WaitOne(60000);
                return false;
            }

            var cands = new List<string>();
            if (!string.IsNullOrEmpty(server) && !string.Equals(server, "auto", StringComparison.OrdinalIgnoreCase)) cands.Add(ServerAddr.Normalize(server));
            else cands.AddRange(Transport.Discover(Proto.DefaultDiscoveryPort, 2000));
            if (cands.Count == 0) { log.Write("enroll: no server found on the LAN (UDP " + Proto.DefaultDiscoveryPort + ")"); return false; }

            foreach (string c in cands)
            {
                try
                {
                    lock (gate)
                    {
                        tx.Enroll(c, st);
                        SaveLocked();
                    }
                    log.Write("enrolled with " + c + " as " + st.AgentId + (st.ApprovalPending ? " (awaiting approval in the dashboard)" : ""));
                    Emit("agent.enrolled", null, Version, c, "agent");
                    return true;
                }
                catch (AuthException ex) { log.Write("enroll rejected by " + c + ": " + ex.Message); }
                catch (Exception ex) { log.Write("enroll failed (" + c + "): " + ex.Message); }
            }
            return false;
        }

        public static bool PolicyStale(AgentState s) { return s.Policy != null && s.PolicyAgentVersion != Version; }

        // ===== 자동 업데이트 =====
        //   1) 서명된 응답으로 받은 버전·크기·SHA-256 확인 → 2) 서버에서 exe를 내려받아 크기·해시·파일 버전 확인
        //   3) 관리자·SYSTEM만 쓸 수 있는 폴더(%ProgramData%\PolicyDrop\Agent\update)에 두고 "--self-update"로 실행
        //   4) 그 프로세스가 서비스를 멈추고 파일을 바꾼 뒤 다시 시작 (시작 못 하면 이전 파일로 되돌림 — ServiceTool.UpdateFiles)
        bool updating;

        public static bool AcceptUpdate(AgentPackage pkg, string myVersion)
        {
            if (pkg == null || pkg.Size <= 0 || pkg.Size > 32L * 1024 * 1024) return false;
            if (pkg.Sha256 == null || pkg.Sha256.Length != 64) return false;
            foreach (char c in pkg.Sha256) if (!Uri.IsHexDigit(c)) return false;
            Version v = Proto.ParseVersion(pkg.Version), mine = Proto.ParseVersion(myVersion);
            return v != null && mine != null && v > mine;   // 낮은 버전으로는 되돌리지 않음
        }

        void MaybeUpdate(AgentPackage pkg, string server)
        {
            if (!AcceptUpdate(pkg, Version)) return;
            if (Environment.UserInteractive || !ServiceTool.Exists(ServiceName)) return;   // --run 콘솔 시험 중에는 하지 않음
            long now = Time.NowMs();
            lock (gate)
            {
                if (updating) return;
                if (st.UpdateTriedVersion == pkg.Version && now - st.UpdateTriedAt < 3600 * 1000L) return;
                updating = true;
                st.UpdateTriedVersion = pkg.Version;
                st.UpdateTriedAt = now;
                stateDirty = true;
            }
            var t = new Thread(() => RunUpdate(pkg, server)) { IsBackground = true, Name = "update" };
            t.Start();
        }

        void RunUpdate(AgentPackage pkg, string server)
        {
            try
            {
                log.Write("update: downloading " + pkg.Version + " from " + server);
                byte[] data = Transport.Download(ServerAddr.Url(server, Proto.DownloadPath), 32L * 1024 * 1024);
                if (data.Length != pkg.Size) throw new Exception("size mismatch (" + data.Length + " != " + pkg.Size + ")");
                if (!string.Equals(Crypto.Hex(Crypto.Sha256(data)), pkg.Sha256, StringComparison.OrdinalIgnoreCase)) throw new Exception("SHA-256 mismatch");
                string dir = Path.Combine(AgentState.Dir, "update");
                Files.EnsureSecureDir(dir);
                string exe = Path.Combine(dir, "PolicyDrop.Agent.exe");
                File.WriteAllBytes(exe, data);
                Version fv = ServiceTool.ExeVersion(exe), want = Proto.ParseVersion(pkg.Version);
                if (fv == null || want == null || fv.ToString(3) != want.ToString(3)) throw new Exception("file version mismatch (" + (fv == null ? "?" : fv.ToString(3)) + ")");
                Emit("agent.update", null, pkg.Version, Version, "server");
                lock (gate) SaveLocked();
                log.Write("update: starting " + exe + " --self-update");
                Process.Start(new ProcessStartInfo(exe, "--self-update") { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = dir });
            }
            catch (Exception ex)
            {
                log.Write("update failed: " + ex.Message);
                Emit("agent.update.fail", null, pkg.Version, ex.Message, "server");
            }
            finally { lock (gate) updating = false; }
        }

        void HandleResponse(SyncResponse resp, string server)
        {
            // 관리자 승인 대기 → 승인됨
            lock (gate)
            {
                if (st.LocalAdminHash != resp.LocalAdmin)
                {
                    st.LocalAdminHash = resp.LocalAdmin;
                    stateDirty = true;
                    log.Write(resp.LocalAdmin == null ? "PC admin password cleared" : "PC admin password received");
                }
                if (st.ApprovalPending != resp.Pending)
                {
                    st.ApprovalPending = resp.Pending;
                    stateDirty = true;
                    log.Write(resp.Pending ? "awaiting approval in the dashboard" : "approved by the server");
                }
            }
            // 서버가 알려 준 주소 목록 (다음에 서버 IP가 바뀌면 이 주소로 다시 찾음)
            if (resp.Servers != null && resp.ServersTag != null)
            {
                List<string> list = ServerAddr.Clean(resp.Servers);
                lock (gate)
                {
                    if (st.ServersTag != resp.ServersTag)
                    {
                        st.KnownServers = list;
                        st.ServersTag = resp.ServersTag;
                        stateDirty = true;
                        log.Write("server addresses: " + string.Join(", ", list.ToArray()));
                    }
                }
            }

            if (resp.Update != null) MaybeUpdate(resp.Update, server);

            if (resp.Commands != null)
            {
                foreach (AgentCommand c in resp.Commands)
                {
                    if (c == null || string.IsNullOrEmpty(c.Id)) continue;
                    bool submit;
                    lock (gate)
                    {
                        if (!acks.Contains(c.Id)) acks.Add(c.Id);
                        submit = !st.DoneCommands.Contains(c.Id) && !inflight.Contains(c.Id);
                        if (submit) inflight.Add(c.Id);
                    }
                    if (submit) Submit(c);
                }
            }

            if (resp.PolicyState == "set" && resp.Policy != null)
            {
                lock (gate)
                {
                    if (st.Policy == null || st.Policy.Id != resp.Policy.Id || st.Policy.Version != resp.Policy.Version || PolicyStale(st))
                    {
                        log.Write("policy received: " + resp.Policy.Name + " v" + resp.Policy.Version);
                        st.Policy = resp.Policy;
                        st.PolicyAgentVersion = Version;
                        policyDue = true;
                        stateDirty = true;
                        tickEv.Set();
                    }
                }
            }
            else if (resp.PolicyState == "none")
            {
                bool had;
                lock (gate) had = st.Policy != null;
                if (had)
                {
                    lock (gate) { st.Policy = null; policyDue = true; stateDirty = true; }
                    log.Write("policy removed by server");
                    tickEv.Set();
                }
            }
        }

        // ===== 점검 =====
        void TickLoop()
        {
            while (!Stopping)
            {
                try { Tick(); }
                catch (Exception ex) { log.Write("tick error: " + ex.Message); }
                WaitHandle.WaitAny(new WaitHandle[] { stopEv, tickEv }, 10000);
            }
        }

        void Tick()
        {
            long now = Time.NowMs();

            // 0) 관리자 로그인: 시간이 지났거나 트레이가 1분 동안 묻지 않으면(트레이 종료) 잠금
            long? mu;
            long beat;
            lock (gate) { mu = st.MaintUntil; beat = maintBeat; }
            if (mu != null && (now >= mu.Value || now - beat > MaintPlan.HeartbeatMs)) EndMaint(now >= mu.Value ? "timeout" : "tray");

            // 1) 시간 지정 끄기가 끝났으면 다시 켬
            long? until;
            lock (gate) until = st.TimedOffUntil;
            if (PolicyPlan.TimedOffDue(until, now))
            {
                lock (gate) { st.TimedOffUntil = null; st.TimedOffMinutes = 0; stateDirty = true; }
                try
                {
                    self.Record("on", null, null, now);
                    Defender.SetRealtime(true);
                    Emit("rtp.on", null, null, null, "timer");
                }
                catch (Exception ex)
                {
                    // 켜지 못하면 1분 뒤 다시 시도 (계속 실패해도 오류가 10초마다 쏟아지지 않게)
                    lock (gate) { st.TimedOffUntil = now + 60000; stateDirty = true; }
                    Emit("agent.error", "rtp.on", null, ex.Message, "timer");
                }
            }

            // 1b) 시간 제한 제외가 끝났으면 지움
            List<TimedExclusion> dueExcl;
            lock (gate) dueExcl = TimedPlan.Due(st.TimedExcl, now);
            foreach (TimedExclusion te in dueExcl) ExpireTimed(te);

            // 2) Defender 이벤트 로그
            if (eventsNow || now >= nextEventRead)
            {
                eventsNow = false;
                nextEventRead = now + 10000;
                try
                {
                    long last;
                    lock (gate) last = st.LastEventRecord;
                    List<AgentEvent> evs = DefenderEvents.ReadNew(ref last, self);
                    lock (gate)
                    {
                        if (last != st.LastEventRecord) { st.LastEventRecord = last; stateDirty = true; }
                        st.PendingEvents.AddRange(evs);
                    }
                    foreach (AgentEvent e in evs) log.Write("defender " + e.Type + " " + (e.Kind ?? "") + " " + (e.Value ?? ""));
                    if (evs.Exists(e => e.Type.StartsWith("threat", StringComparison.Ordinal))) StatusCollector.ForceThreats = true;
                    // 정책 밖 제외 자동 제거: 밖에서 제외가 들어오면 5분을 기다리지 않고 이번 점검에서 정책을 돌림
                    if (evs.Exists(e => e.Type == "excl.add" && e.By == "external"))
                        lock (gate) if (st.Policy != null && st.Policy.StrictExclusions) policyDue = true;
                    if (evs.Count > 0) { statusDirty = true; Wake(); }
                }
                catch { nextEventRead = now + 60000; }
            }

            // 3) 정책 (받았을 때 바로, 그 뒤 5분마다)
            bool due;
            lock (gate) due = (policyDue || now - lastPolicyRun > 5 * 60 * 1000) && st.MaintUntil == null;   // 관리자 로그인 중에는 강제하지 않음
            if (due)
            {
                lock (gate) { policyDue = false; lastPolicyRun = now; }
                ApplyPolicy();
            }

            // 3b) USB를 꽂으면 그 드라이브 검사
            CheckUsb();

            // 4) 상태
            CollectStatus();

            lock (gate) if (stateDirty) SaveLocked();
        }

        // 새로 꽂힌 이동식 드라이브를 사용자 지정 검사. 다른 검사 중이면 다음 확인(10초) 때.
        //   서비스가 시작될 때 이미 꽂혀 있던 것도 한 번 검사함. 정책이 꺼져 있을 때 꽂힌 것은 검사하지 않음
        void CheckUsb()
        {
            List<string> drives = StatusCollector.ReadyRemovableDrives();
            usbKnown.RemoveWhere(d => !drives.Contains(d));
            bool on;
            lock (gate) on = st.Policy != null && st.Policy.UsbScan && !PolicyStale(st);
            if (!on) { usbKnown.UnionWith(drives); return; }
            foreach (string d in drives)
            {
                if (usbKnown.Contains(d)) continue;
                lock (gate) if (busy != null) return;
                usbKnown.Add(d);
                log.Write("usb: scanning " + d);
                Emit("usb.scan", null, d, null, "usb");
                Submit(new AgentCommand { Type = "scan", ScanType = "custom", Path = d + "\\" }, "usb");
            }
        }

        // 시간 제한 제외를 지움. 그 사이 정책에 들어간 항목이면 지우지 않고 정책 소유로 넘김
        void ExpireTimed(TimedExclusion te)
        {
            bool inPolicy = false;
            lock (gate)
                foreach (OwnedExclusion d in PolicyPlan.Desired(st.Policy))
                    if (PolicyPlan.Same(d.Kind, d.Value, te.Kind, te.Value)) inPolicy = true;
            if (inPolicy)
            {
                lock (gate)
                {
                    st.TimedExcl.Remove(te);
                    if (!st.Owned.Exists(o => PolicyPlan.Same(o.Kind, o.Value, te.Kind, te.Value))) st.Owned.Add(new OwnedExclusion { Kind = te.Kind, Value = te.Value });
                    stateDirty = true;
                }
                return;
            }
            try
            {
                self.Record("remove", te.Kind, te.Value, Time.NowMs());
                Defender.SetExclusion(te.Kind, te.Value, false);
                lock (gate) { st.TimedExcl.Remove(te); stateDirty = true; }
                Emit("excl.remove", te.Kind, te.Value, null, "timer");
            }
            catch (Exception ex)
            {
                lock (gate) { te.Until = Time.NowMs() + 10 * 60000L; stateDirty = true; }   // 10분 뒤 다시
                Emit("agent.error", "excl.remove", te.Value, ex.Message, "timer");
            }
        }

        void CollectStatus()
        {
            AgentStatus s;
            lock (gate) s = StatusCollector.Collect(st, busy, Version);
            string j = Json.Write(s);
            bool changed;
            lock (gate)
            {
                changed = j != statusJson;
                status = s;
                statusJson = j;
                if (changed) statusDirty = true;
            }
            if (changed) Wake();
        }

        // ===== 정책 적용 =====
        void ApplyPolicy()
        {
            Policy p;
            List<OwnedExclusion> owned;
            lock (gate) { p = st.Policy; owned = new List<OwnedExclusion>(st.Owned); }
            var issues = new List<string>();
            long now = Time.NowMs();

            // 제외
            List<OwnedExclusion> desired = PolicyPlan.Desired(p);
            Dictionary<string, string[]> current = ReadExclusions();
            ExclusionPlan plan = PolicyPlan.Diff(desired, current, owned);
            var newOwned = new List<OwnedExclusion>(plan.KeepOwned);
            bool tamper = false;
            if (plan.Add.Count + plan.Remove.Count > 0) tamper = Defender.IsTamperProtected();
            foreach (OwnedExclusion a in plan.Add)
            {
                try
                {
                    self.Record("add", a.Kind, a.Value, Time.NowMs());
                    Defender.SetExclusion(a.Kind, a.Value, true);
                    newOwned.Add(a);
                    Emit("excl.add", a.Kind, a.Value, null, "policy");
                }
                catch (Exception ex) { issues.Add("excl.fail|" + a.Kind + "|" + a.Value + "|" + (tamper ? "E_TAMPER" : ex.Message)); }
            }
            foreach (OwnedExclusion r in plan.Remove)
            {
                try
                {
                    self.Record("remove", r.Kind, r.Value, Time.NowMs());
                    Defender.SetExclusion(r.Kind, r.Value, false);
                    Emit("excl.remove", r.Kind, r.Value, null, "policy");
                }
                catch (Exception ex)
                {
                    newOwned.Add(r);   // 못 지웠으면 계속 소유로 두고 다음에 다시
                    issues.Add("excl.fail|" + r.Kind + "|" + r.Value + "|" + (tamper ? "E_TAMPER" : ex.Message));
                }
            }
            if (desired.Count > 0 && ManagedPolicy.LocalExclusionsIgnored()) issues.Add("excl.ignored");

            // 정책 밖 제외 자동 제거
            if (p != null && p.StrictExclusions)
            {
                if (current == null) issues.Add("guard.hidden");
                else
                {
                    var handled = new List<OwnedExclusion>(newOwned);
                    handled.AddRange(plan.Remove);   // 방금 정책이 지운 것 (current는 지우기 전 목록)
                    GuardExclusions(current, desired, handled, issues);
                }
            }

            // 보호 설정·ASR·랜섬웨어 보호 허용 앱 (정책이 없어도 돌림: 정책에서 빠진 것을 되돌리려고)
            ApplyProtection(p, issues);

            // 로컬 그룹 정책 (정책이 없어도 돌림: 넣었던 항목을 되돌리려고)
            ApplyGpo(p, issues);

            if (p != null)
            {
                // 실시간 보호
                long? until; bool indefinite;
                lock (gate) { until = st.TimedOffUntil; indefinite = st.OffIndefinite; }
                string rtp = Defender.GetRtp();
                if (PolicyPlan.ShouldEnforceRtp(p, rtp, until, indefinite, now))
                {
                    PolicyValue pol = ManagedPolicy.Get("DisableRealtimeMonitoring");
                    if (pol != null && pol.Value is bool && (bool)pol.Value) issues.Add("rtp.locked|" + pol.Source);
                    else if (!rtpGuard.Allow(now)) issues.Add("rtp.loop");
                    else
                    {
                        try
                        {
                            self.Record("on", null, null, now);
                            Defender.SetRealtime(true);
                            Emit("rtp.on", null, null, null, "policy");
                        }
                        catch (Exception ex) { issues.Add("rtp.fail|" + ex.Message); }
                    }
                }

                // 예약 검사
                if (p.Schedule != null) ApplySchedule(p.Schedule, issues);

                // 보호 업데이트
                if (p.SigMaxAgeDays > 0)
                {
                    var cs = Defender.ReadProps("MSFT_MpComputerStatus", "AntivirusSignatureAge", "AntivirusSignatureLastUpdated");
                    int? age = null;
                    object v;
                    if (cs.TryGetValue("AntivirusSignatureAge", out v) && v != null)
                    {
                        try { long a = Convert.ToInt64(v); if (a >= 0 && a < 65535) age = (int)a; } catch { }
                    }
                    long? updated = cs.TryGetValue("AntivirusSignatureLastUpdated", out v) ? Defender.WmiTime(v) : null;
                    if (PolicyPlan.SigStale(p.SigMaxAgeDays, age, updated, now))
                    {
                        issues.Add("sig.stale|" + (age.HasValue ? age.Value.ToString() : "?"));
                        bool start;
                        lock (gate)
                        {
                            start = busy == null && now - st.LastSigAttempt > 6 * 3600 * 1000L;
                            if (start) { st.LastSigAttempt = now; stateDirty = true; }
                        }
                        if (start) Submit(new AgentCommand { Id = "policy-sig-" + now, Type = "sigupdate" }, "policy");
                    }
                }
            }

            bool changed;
            lock (gate)
            {
                string before = Json.Write(st.PolicyIssues) + st.PolicyCompliant;
                st.Owned = newOwned;
                st.PolicyIssues = issues;
                st.PolicyCompliant = p == null ? (bool?)null : issues.Count == 0;
                st.PolicyApplied = p == null ? (long?)null : now;
                changed = before != Json.Write(st.PolicyIssues) + st.PolicyCompliant;
                stateDirty = true;
            }
            if (p != null && changed)
            {
                if (issues.Count == 0) Emit("policy.applied", null, p.Name, "v" + p.Version, "policy");
                else Emit("policy.issue", null, p.Name, string.Join("\n", issues.ToArray()), "policy");
            }
        }

        // 지금 Defender 제외 목록. 그룹 정책이 숨겨 읽을 수 없으면 null
        static Dictionary<string, string[]> ReadExclusions()
        {
            if (ManagedPolicy.ExclusionsHidden()) return null;
            var current = new Dictionary<string, string[]>();
            foreach (string k in PolicyPlan.Kinds)
            {
                string[] v = Defender.GetExclusions(k);
                if (v.Length == 1 && v[0].StartsWith("N/A", StringComparison.OrdinalIgnoreCase)) return null;
                current[k] = v;
            }
            return current;
        }

        // ===== 트레이 (LocalServer가 연결마다 부름) =====
        LocalReply HandleLocal(LocalReq q, int session, string user)
        {
            if (q == null) return new LocalReply { Error = "E_BAD" };
            string who = user ?? ("session " + session);
            long now = Time.NowMs();
            bool mine;
            lock (gate)
            {
                mine = st.MaintUntil != null && st.MaintSession == session;
                if (mine) maintBeat = now;
            }
            LocalReply r;
            switch (q.Op)
            {
                case "status": return LocalStatus(session);
                case "excl":
                    if (!mine) return LocalError(session, "E_LOCKED");
                    r = LocalStatus(session);
                    r.Exclusions = ReadExclusions();
                    return r;
                case "prot":
                    if (!mine) return LocalError(session, "E_LOCKED");
                    r = LocalStatus(session);
                    r.Prot = ReadProt();
                    return r;
                case "unlock": return Unlock(q.Password, session, who);
                case "lock":
                    if (mine) EndMaint("user");
                    return LocalStatus(session);
                case "cmd":
                    if (!mine) return LocalError(session, "E_LOCKED");
                    string err;
                    try { err = LocalCommand(q.Cmd); }
                    catch (Exception ex) { err = ex.Message; }
                    return err == null ? LocalStatus(session) : LocalError(session, err);
                default: return LocalError(session, "E_BAD");
            }
        }

        LocalReply LocalError(int session, string err)
        {
            LocalReply r = LocalStatus(session);
            r.Ok = false;
            r.Error = err;
            return r;
        }

        LocalReply LocalStatus(int session)
        {
            long now = Time.NowMs();
            var r = new LocalReply { Ok = true, Version = Version };
            lock (gate)
            {
                r.Enrolled = st.Enrolled;
                r.Policy = st.Policy == null ? null : st.Policy.Name;
                r.Compliant = st.PolicyCompliant;
                r.Server = st.LastGoodServer;
                r.Busy = busy;
                r.Rtp = status != null ? status.Rtp : null;
                r.PasswordSet = !string.IsNullOrEmpty(st.LocalAdminHash);
                r.Unlocked = st.MaintUntil != null && st.MaintSession == session;
                r.OtherSession = st.MaintUntil != null && !r.Unlocked;
                r.UnlockedUntil = r.Unlocked ? st.MaintUntil : null;
                r.WaitUntil = pwWaitUntil > now ? (long?)pwWaitUntil : null;
            }
            return r;
        }

        LocalReply Unlock(string password, int session, string who)
        {
            long now = Time.NowMs();
            string hash;
            lock (gate)
            {
                if (pwWaitUntil > now) return LocalError(session, "E_WAIT");
                if (st.MaintUntil != null && st.MaintSession != session) return LocalError(session, "E_OTHER");
                hash = st.LocalAdminHash;
            }
            if (string.IsNullOrEmpty(hash)) return LocalError(session, "E_NOPASSWORD");
            if (session <= 0) return LocalError(session, "E_SESSION");   // 세션 0(서비스)·알 수 없음
            if (!Crypto.VerifyPassword(password ?? "", hash))
            {
                int n;
                lock (gate) { n = ++pwFails; pwWaitUntil = Time.NowMs() + MaintPlan.WaitMs(n); }
                Emit("local.fail", null, who, n.ToString(), "local");
                return LocalError(session, "E_PASSWORD");
            }
            lock (gate) { pwFails = 0; pwWaitUntil = 0; }
            BeginMaint(session, who);
            return LocalStatus(session);
        }

        // 관리자 로그인 시작: 지금 실시간 보호·제외를 저장해 두고 (끝날 때 되돌림) 정책 강제를 멈춤. 이미 로그인 중이면 시간만 늘림
        void BeginMaint(int session, string who)
        {
            lock (maintGate)
            {
                bool already;
                lock (gate) already = st.MaintUntil != null;
                string rtp = null;
                Dictionary<string, List<string>> excl = null;
                Dictionary<string, long?> prefs = null;
                Dictionary<string, int> asr = null;
                List<RegEntry> pol = null;
                if (!already)
                {
                    rtp = Defender.GetRtp();
                    Dictionary<string, string[]> cur = ReadExclusions();
                    if (cur != null)
                    {
                        excl = new Dictionary<string, List<string>>();
                        foreach (var kv in cur) excl[kv.Key] = new List<string>(kv.Value);
                    }
                    prefs = ReadPrefValues();
                    string mode; List<string> other; bool off;
                    Defender.ActiveState(out mode, out other, out off);
                    if (!off) asr = Defender.GetAsr();
                    try { pol = LocalGpo.Read(); } catch (Exception ex) { log.Write("maint: Registry.pol unreadable: " + ex.Message); }
                }
                long now = Time.NowMs();
                lock (gate)
                {
                    if (!already) { st.MaintRtp = rtp; st.MaintExcl = excl; st.MaintPrefs = prefs; st.MaintAsr = asr; st.MaintPol = pol; }
                    st.MaintUntil = now + MaintPlan.Minutes * 60000L;
                    st.MaintSession = session;
                    st.MaintUser = who;
                    maintBeat = now;
                    stateDirty = true;
                    SaveLocked();   // 저장해 둔 값은 바로 기록 (곧 재부팅돼도 되돌리도록)
                }
                if (!already) Emit("local.unlock", null, who, MaintPlan.Minutes.ToString(), "local");

                // 정책이 Windows 보안의 바이러스 방지 화면을 숨겼으면 로그인 중에는 보이게 (잠글 때 Registry.pol을 되돌리며 다시 숨김)
                if (!already && pol != null && pol.Exists(SmartScreenPlan.IsVirusUi))
                    WritePol(pol.FindAll(e => !SmartScreenPlan.IsVirusUi(e)));
            }
        }

        // Registry.pol을 쓰고 gpupdate는 뒤에서 (오래 걸려 트레이 요청이 시간 초과되지 않게)
        void WritePol(List<RegEntry> list)
        {
            LocalGpo.Write(list);
            ThreadPool.QueueUserWorkItem(_ => { string err = LocalGpo.Refresh(); if (err != null) log.Write("gpupdate: " + err); });
        }

        static int? ReadPolicyDword(string key, string name)
        {
            try
            {
                using (var k = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).OpenSubKey(key))
                {
                    object v = k == null ? null : k.GetValue(name);
                    return v is int ? (int?)(int)v : null;
                }
            }
            catch { return null; }
        }

        static LocalProt ReadProt()
        {
            var r = new LocalProt { Prefs = ReadPrefValues() };
            string mode; List<string> other; bool off;
            Defender.ActiveState(out mode, out other, out off);
            r.DefenderInactive = off;
            r.Asr = off ? new Dictionary<string, int>() : Defender.GetAsr();
            r.SmartScreen = ReadPolicyDword(SmartScreenPlan.SysKey, "EnableSmartScreen");
            r.EdgeSmartScreen = ReadPolicyDword(SmartScreenPlan.EdgeKey, "SmartScreenEnabled");
            return r;
        }

        // 관리자 로그인 끝: 로그인 중에 바뀐 실시간 보호·제외를 로그인할 때 값으로 되돌리고, 정책을 다시 적용
        void EndMaint(string reason)
        {
            lock (maintGate)
            {
                string rtp, who;
                Dictionary<string, List<string>> saved;
                Dictionary<string, long?> prefs;
                Dictionary<string, int> asr;
                List<RegEntry> pol;
                lock (gate)
                {
                    if (st.MaintUntil == null) return;
                    rtp = st.MaintRtp; saved = st.MaintExcl; who = st.MaintUser;
                    prefs = st.MaintPrefs; asr = st.MaintAsr; pol = st.MaintPol;
                }
                try
                {
                    string nowRtp = Defender.GetRtp();
                    if ((rtp == "on" || rtp == "off") && (nowRtp == "on" || nowRtp == "off") && nowRtp != rtp)
                    {
                        self.Record(rtp, null, null, Time.NowMs());
                        Defender.SetRealtime(rtp == "on");
                        Emit("rtp." + rtp, null, null, null, "local");
                    }
                }
                catch (Exception ex) { Emit("agent.error", "rtp." + rtp, null, ex.Message, "local"); }

                ExclusionPlan plan = MaintPlan.Restore(saved, saved == null ? null : ReadExclusions());
                foreach (OwnedExclusion x in plan.Remove) RestoreExclusion(x, false);
                foreach (OwnedExclusion x in plan.Add) RestoreExclusion(x, true);

                // 보호 설정
                if (prefs != null)
                {
                    Dictionary<string, long?> now = ReadPrefValues();
                    foreach (var kv in prefs)
                    {
                        long? cur;
                        if (!kv.Value.HasValue || !now.TryGetValue(kv.Key, out cur) || cur == kv.Value) continue;
                        try
                        {
                            Defender.SetPreferences(new Dictionary<string, object> { { kv.Key, PrefValue(kv.Key, kv.Value.Value) } });
                            Emit("pref.set", kv.Key, kv.Value.Value.ToString(), "restore", "local");
                        }
                        catch (Exception ex) { Emit("agent.error", "pref.set", kv.Key, ex.Message, "local"); }
                    }
                }
                // ASR 규칙
                if (asr != null)
                {
                    foreach (var kv in MaintPlan.RestoreAsr(asr, Defender.GetAsr()))
                    {
                        try
                        {
                            Defender.SetAsr(kv.Key, kv.Value);
                            Emit("asr.set", kv.Key, kv.Value.HasValue ? kv.Value.Value.ToString() : null, "restore", "local");
                        }
                        catch (Exception ex) { Emit("agent.error", "asr.set", kv.Key, ex.Message, "local"); }
                    }
                }
                // 로컬 그룹 정책 (SmartScreen, 바이러스 방지 화면 숨기기)
                if (pol != null)
                {
                    try { if (!PolPlan.SameList(LocalGpo.Read(), pol)) WritePol(pol); }
                    catch (Exception ex) { Emit("agent.error", "gpo", null, ex.Message, "local"); }
                }

                lock (gate)
                {
                    st.MaintUntil = null; st.MaintSession = 0; st.MaintUser = null; st.MaintRtp = null; st.MaintExcl = null;
                    st.MaintPrefs = null; st.MaintAsr = null; st.MaintPol = null;
                    policyDue = true;
                    stateDirty = true;
                    SaveLocked();
                }
                Emit("local.lock", null, who, reason, "local");
                tickEv.Set();
            }
        }

        void RestoreExclusion(OwnedExclusion x, bool add)
        {
            try
            {
                self.Record(add ? "add" : "remove", x.Kind, x.Value, Time.NowMs());
                Defender.SetExclusion(x.Kind, x.Value, add);
                Emit(add ? "excl.add" : "excl.remove", x.Kind, x.Value, null, "local");
            }
            catch (Exception ex) { Emit("agent.error", add ? "excl.add" : "excl.remove", x.Value, ex.Message, "local"); }
        }

        // 서비스가 알려 준 세션 끝 (로그오프·화면 잠금·연결 끊김)
        public void SessionEnded(int session, string reason)
        {
            bool mine;
            lock (gate) mine = st != null && st.MaintUntil != null && st.MaintSession == session;
            if (mine) ThreadPool.QueueUserWorkItem(_ => { try { EndMaint(reason); } catch (Exception ex) { log.Write("lock error: " + ex.Message); } });
        }

        // 트레이에서 바꾸기 (관리자 로그인 중에만). 여기서 바꾼 실시간 보호·제외는 잠글 때 원래대로 돌아감. 성공이면 null
        string LocalCommand(AgentCommand c)
        {
            if (c == null) return "E_BAD";
            long now = Time.NowMs();
            switch (c.Type)
            {
                case "rtp.on":
                case "rtp.off":
                    {
                        bool on = c.Type == "rtp.on";
                        PolicyValue pol = ManagedPolicy.Get("DisableRealtimeMonitoring");
                        if (pol != null && pol.Value is bool && (bool)pol.Value == on) return "E_POLICY|" + pol.Source;
                        if (!on && Defender.IsTamperProtected()) return "E_TAMPER";
                        self.Record(on ? "on" : "off", null, null, now);
                        Defender.SetRealtime(on);
                        Emit(c.Type, null, null, null, "local");
                        break;
                    }
                case "excl.add":
                case "excl.remove":
                    {
                        string err = CheckValue(c);
                        if (err != null) return err;
                        bool add = c.Type == "excl.add";
                        string v = add ? ExclusionScope.Effective(c.Kind, c.Value.Trim(), false) : c.Value;   // 지울 때는 글자 그대로
                        try
                        {
                            self.Record(add ? "add" : "remove", c.Kind, v, now);
                            Defender.SetExclusion(c.Kind, v, add);
                        }
                        catch (Exception ex) { return Defender.IsTamperProtected() ? "E_TAMPER" : ex.Message; }
                        Emit(c.Type, c.Kind, v, null, "local");
                        break;
                    }
                case "pref.set":
                    {
                        long v;
                        if (!long.TryParse(c.Value, out v) || !MaintPlan.ValidPref(c.Kind, v)) return "E_VALUE";
                        object val = PrefValue(c.Kind, v);
                        PolicyValue block = ManagedPolicy.Blocks(c.Kind, val);
                        if (block != null) return "E_POLICY|" + block.Source;
                        Defender.SetPreferences(new Dictionary<string, object> { { c.Kind, val } });
                        Emit("pref.set", c.Kind, v.ToString(), null, "local");
                        break;
                    }
                case "asr.set":
                    {
                        if (!MaintPlan.ValidAsr(c.Kind, c.Value)) return "E_VALUE";
                        string lockedBy = ManagedPolicy.AsrLockedBy(c.Kind);
                        if (lockedBy != null) return "E_POLICY|" + lockedBy;
                        int? action = string.IsNullOrEmpty(c.Value) ? (int?)null : int.Parse(c.Value);
                        Defender.SetAsr(c.Kind.ToLowerInvariant(), action);
                        Emit("asr.set", c.Kind.ToLowerInvariant(), c.Value, null, "local");
                        break;
                    }
                case "ss.set":
                    {
                        if ((c.Kind != "win" && c.Kind != "edge") || (c.Value != null && c.Value != "" && c.Value != "0" && c.Value != "1")) return "E_VALUE";
                        int? v = string.IsNullOrEmpty(c.Value) ? (int?)null : int.Parse(c.Value);
                        WritePol(SmartScreenPlan.WithSmartScreen(LocalGpo.Read(), c.Kind == "edge", v));
                        Emit("ss.set", c.Kind, c.Value, null, "local");
                        break;
                    }
                case "scan":
                case "sigupdate":
                    lock (gate) if (busy != null) return "E_BUSY|" + busy;
                    Submit(new AgentCommand { Id = "local-" + now, Type = c.Type, ScanType = c.ScanType == "full" ? "full" : "quick" }, "local");
                    break;
                default: return "E_BAD";
            }
            CollectStatusSoon();
            return null;
        }

        // 허용: 정책 항목, 정책이 넣은 것, 시간 제한 제외, 대시보드에서 넣은 것, 조직 정책이 넣은 것
        void GuardExclusions(Dictionary<string, string[]> current, List<OwnedExclusion> desired, List<OwnedExclusion> owned, List<string> issues)
        {
            var allowed = new List<OwnedExclusion>(desired);
            allowed.AddRange(owned);
            lock (gate)
            {
                foreach (TimedExclusion te in st.TimedExcl) allowed.Add(new OwnedExclusion { Kind = te.Kind, Value = te.Value });
                allowed.AddRange(st.ServerExcl);
            }
            foreach (string k in PolicyPlan.Kinds)
                foreach (string v in ManagedPolicy.OrgExclusions(k)) allowed.Add(new OwnedExclusion { Kind = k, Value = v });

            List<string> usb = StatusCollector.RemovableDrives();
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (OwnedExclusion x in ExclusionGuard.Unauthorized(current, allowed))
            {
                try
                {
                    self.Record("remove", x.Kind, x.Value, Time.NowMs());
                    Defender.SetExclusion(x.Kind, x.Value, false);
                    Emit("excl.guard", x.Kind, x.Value, ExclusionRisk.Check(x.Kind, x.Value, usb, windir), "policy");
                }
                catch (Exception ex) { issues.Add("guard.fail|" + x.Kind + "|" + x.Value + "|" + ex.Message); }
            }
            StatusCollector.ForceThreats = true;   // 감염 흔적도 바로 다시 확인
        }

        // 정책의 그룹 정책 항목을 Registry.pol에 합치고, 바뀌었으면 gpupdate. 그 뒤 실제 레지스트리 값을 확인
        void ApplyGpo(Policy p, List<string> issues)
        {
            var groups = new List<List<RegEntry>>();
            if (p != null && p.Gpo != null) foreach (GpoSetting g in p.Gpo) if (g != null) groups.Add(g.Entries);
            groups.Add(SmartScreenPlan.Entries(p));
            List<RegEntry> desired = PolPlan.Desired(groups);
            List<OwnedPol> owned;
            lock (gate) owned = new List<OwnedPol>(st.OwnedPol);
            if (desired.Count == 0 && owned.Count == 0) return;

            List<RegEntry> file;
            try { file = LocalGpo.Read(); }
            catch (Exception ex) { issues.Add("gpo.read|" + ex.Message); return; }
            List<OwnedPol> newOwned;
            List<RegEntry> next = PolPlan.Apply(file, desired, owned, out newOwned);
            if (!PolPlan.SameList(file, next))
            {
                try
                {
                    LocalGpo.Write(next);
                    lock (gate) { st.OwnedPol = newOwned; stateDirty = true; SaveLocked(); }   // 되돌릴 기록은 바로 저장
                }
                catch (Exception ex) { issues.Add("gpo.write|" + ex.Message); return; }
                string err = LocalGpo.Refresh();
                if (err != null) issues.Add("gpo.refresh|" + err);
                Emit("gpo.applied", null, desired.Count.ToString(), null, "policy");
            }
            else lock (gate) { st.OwnedPol = newOwned; stateDirty = true; }

            // 도메인 그룹 정책 등이 같은 값을 덮어썼는지 (같은 값으로 바꾸지 못했을 때 알림)
            foreach (RegEntry e in desired)
            {
                string cur = LocalGpo.Differs(e);
                if (cur != null) issues.Add("gpo.differs|" + e.Key + "\\" + (e.Kind == "del" ? e.Name : e.Name) + "|" + cur);
            }
        }

        static object PrefValue(string name, long v)
        {
            return PrefPlan.IsBool(name) ? (object)(v != 0) : (object)(byte)Math.Max(0, Math.Min(255, v));
        }

        static Dictionary<string, long?> ReadPrefValues()
        {
            var raw = Defender.ReadProps("MSFT_MpPreference", PrefPlan.Names);
            var cur = new Dictionary<string, long?>();
            foreach (string n in PrefPlan.Names)
            {
                object v;
                cur[n] = raw.TryGetValue(n, out v) ? Defender.ToLong(v) : null;
            }
            return cur;
        }

        void ApplyProtection(Policy p, List<string> issues)
        {
            // 1) 보호 설정
            List<PrefOriginal> originals;
            lock (gate) originals = new List<PrefOriginal>(st.PrefOriginals);
            foreach (PrefAction a in PrefPlan.Plan(PrefPlan.Desired(p), ReadPrefValues(), originals))
            {
                object val = PrefValue(a.Name, a.Value);
                PolicyValue block = ManagedPolicy.Blocks(a.Name, val);
                if (block != null)
                {
                    // 조직 정책이 정한 값이면: 바꿀 수 없음 / 되돌릴 필요 없음
                    if (a.Restore) originals.Remove(PrefPlan.Find(originals, a.Name));
                    else issues.Add("locked|" + a.Name + "|" + block.Source);
                    continue;
                }
                try
                {
                    Defender.SetPreferences(new Dictionary<string, object> { { a.Name, val } });
                    object av;
                    Defender.ReadProps("MSFT_MpPreference", a.Name).TryGetValue(a.Name, out av);
                    if (Defender.ToLong(av) != a.Value)
                    {
                        if (!a.Restore) issues.Add("pref.nochange|" + a.Name);
                        continue;
                    }
                    if (a.Restore) originals.Remove(PrefPlan.Find(originals, a.Name));
                    Emit("pref.set", a.Name, a.Value.ToString(), a.Restore ? "restore" : null, "policy");
                }
                catch (Exception ex) { if (!a.Restore) issues.Add("pref.fail|" + a.Name + "|" + ex.Message); }
            }

            // 2) ASR 규칙
            List<OwnedAsr> ownedAsr;
            lock (gate) ownedAsr = new List<OwnedAsr>(st.OwnedAsr);
            Dictionary<string, int> wantAsr = AsrPlan.Desired(p);
            string defMode;
            List<string> otherAv;
            bool defOff;
            Defender.ActiveState(out defMode, out otherAv, out defOff);
            List<AsrAction> asrActs;
            if (defOff)
            {
                // 쓰기가 "일반 오류"로 실패하므로 시도하지 않음. 다른 백신을 지우면 다음 확인 때 적용
                asrActs = new List<AsrAction>();
                if (wantAsr.Count > 0) issues.Add("def.off.asr|" + (otherAv.Count > 0 ? string.Join(", ", otherAv.ToArray()) : (defMode ?? "")));
            }
            else asrActs = AsrPlan.Plan(wantAsr, Defender.GetAsr(), ownedAsr);
            foreach (AsrAction a in asrActs)
            {
                string lockedBy = ManagedPolicy.AsrLockedBy(a.Id);
                if (lockedBy != null)
                {
                    if (a.Release) ownedAsr.RemoveAll(o => o.Id == a.Id);
                    else issues.Add("asr.locked|" + a.Id + "|" + lockedBy);
                    continue;
                }
                try
                {
                    Defender.SetAsr(a.Id, a.Action);
                    if (a.Release) ownedAsr.RemoveAll(o => o.Id == a.Id);
                    Emit("asr.set", a.Id, a.Action.HasValue ? a.Action.Value.ToString() : null, a.Release ? "restore" : null, "policy");
                }
                catch (Exception ex) { if (!a.Release) issues.Add("asr.fail|" + a.Id + "|" + ex.Message); }
            }
            if (asrActs.Count > 0)
            {
                Dictionary<string, int> after = Defender.GetAsr();
                foreach (var kv in wantAsr)
                {
                    int cur;
                    if ((!after.TryGetValue(kv.Key, out cur) || cur != kv.Value) && !issues.Exists(i => i.StartsWith("asr.") && i.Contains(kv.Key)))
                        issues.Add("asr.nochange|" + kv.Key);
                }
            }

            // 3) 랜섬웨어 보호 허용 앱 (제외처럼 정책이 넣은 것만 관리)
            const string AppsParam = "ControlledFolderAccessAllowedApplications";
            var wantApps = new List<OwnedExclusion>();
            if (p != null && p.CfaApps != null)
                foreach (string app in p.CfaApps)
                {
                    string v = (app ?? "").Trim();
                    if (v.Length > 0 && !wantApps.Exists(o => PolicyPlan.Same(o.Kind, o.Value, "CfaApps", v))) wantApps.Add(new OwnedExclusion { Kind = "CfaApps", Value = v });
                }
            List<OwnedExclusion> ownedApps;
            lock (gate) ownedApps = new List<OwnedExclusion>(st.OwnedCfaApps);
            var curApps = new Dictionary<string, string[]> { { "CfaApps", Defender.GetList(AppsParam) } };
            ExclusionPlan ap = PolicyPlan.Diff(wantApps, curApps, ownedApps);
            var newApps = new List<OwnedExclusion>(ap.KeepOwned);
            foreach (OwnedExclusion a in ap.Add)
            {
                try { Defender.SetListItem(AppsParam, a.Value, true); newApps.Add(a); Emit("cfa.app.add", null, a.Value, null, "policy"); }
                catch (Exception ex) { issues.Add("cfa.fail|" + a.Value + "|" + ex.Message); }
            }
            foreach (OwnedExclusion r in ap.Remove)
            {
                try { Defender.SetListItem(AppsParam, r.Value, false); Emit("cfa.app.remove", null, r.Value, null, "policy"); }
                catch (Exception ex) { newApps.Add(r); issues.Add("cfa.fail|" + r.Value + "|" + ex.Message); }
            }

            lock (gate)
            {
                st.PrefOriginals = originals;
                st.OwnedAsr = ownedAsr;
                st.OwnedCfaApps = newApps;
                stateDirty = true;
            }
        }

        static TimeSpan? AsTime(object v)
        {
            if (v is TimeSpan) return (TimeSpan)v;
            string s = v as string;
            if (string.IsNullOrEmpty(s)) return null;
            try { return ManagementDateTimeConverter.ToTimeSpan(s); } catch { }
            try { return ManagementDateTimeConverter.ToDateTime(s).TimeOfDay; } catch { }
            return null;
        }

        void ApplySchedule(ScheduleSpec sc, List<string> issues)
        {
            var want = new Dictionary<string, object>
            {
                { "ScanScheduleDay", (byte)Math.Max(0, Math.Min(8, sc.Day)) },
                { "ScanScheduleTime", TimeSpan.FromMinutes(Math.Max(0, Math.Min(1439, sc.TimeMinutes))) },
                { "ScanParameters", (byte)(sc.ScanType == 2 ? 2 : 1) },
            };
            var cur = Defender.ReadProps("MSFT_MpPreference", "ScanScheduleDay", "ScanScheduleTime", "ScanParameters");
            var toSet = new Dictionary<string, object>();
            foreach (var kv in want)
            {
                object c;
                cur.TryGetValue(kv.Key, out c);
                object cmp = kv.Key == "ScanScheduleTime" ? (object)AsTime(c) : c;
                if (ManagedPolicy.SameValue(cmp, kv.Value)) continue;
                PolicyValue block = ManagedPolicy.Blocks(kv.Key, kv.Value);
                if (block != null) { issues.Add("locked|" + kv.Key + "|" + block.Source); continue; }
                toSet[kv.Key] = kv.Value;
            }
            if (toSet.Count == 0) return;
            try
            {
                Defender.SetPreferences(toSet);
                Emit("schedule.set", null, sc.Day + "|" + sc.TimeMinutes + "|" + sc.ScanType, null, "policy");
            }
            catch (Exception ex) { issues.Add("schedule.fail|" + ex.Message); }
        }

        // ===== 명령 =====
        static bool IsLong(string type) { return type == "scan" || type == "sigupdate" || type == "threat.clean"; }

        void Submit(AgentCommand c) { Submit(c, "server"); }

        void Submit(AgentCommand c, string by)
        {
            if (IsLong(c.Type))
            {
                lock (gate)
                {
                    if (busy != null)
                    {
                        if (by == "server") AddResultLater(new CommandResult { Id = c.Id, Ok = false, Error = "E_BUSY|" + busy, Finished = Time.NowMs() });
                        return;
                    }
                    busy = c.Type == "scan" ? "scan:" + (c.ScanType ?? "quick") : c.Type;
                }
                CollectStatusSoon();
                var t = new Thread(() =>
                {
                    CommandResult r = Execute(c, by);
                    lock (gate) busy = null;
                    if (by == "server") AddResult(r);
                    CollectStatusSoon();
                }) { IsBackground = true, Name = "long-" + c.Type };
                t.Start();
                return;
            }
            lock (gate) work.Enqueue(c);
            workEv.Set();
        }

        void AddResultLater(CommandResult r)
        {
            ThreadPool.QueueUserWorkItem(_ => AddResult(r));
        }

        void CollectStatusSoon() { tickEv.Set(); }

        void WorkLoop()
        {
            while (!Stopping)
            {
                AgentCommand c = null;
                lock (gate) if (work.Count > 0) c = work.Dequeue();
                if (c == null) { WaitHandle.WaitAny(new WaitHandle[] { stopEv, workEv }, 5000); continue; }
                CommandResult r = Execute(c, "server");
                AddResult(r);
                CollectStatusSoon();
            }
        }

        static CommandResult Ok(AgentCommand c, string info) { return new CommandResult { Id = c.Id, Ok = true, Info = info, Finished = Time.NowMs() }; }
        static CommandResult Fail(AgentCommand c, string err) { return new CommandResult { Id = c.Id, Ok = false, Error = err, Finished = Time.NowMs() }; }

        CommandResult Execute(AgentCommand c, string by)
        {
            log.Write("command " + c.Id + " " + c.Type + (c.Kind != null ? " " + c.Kind : "") + (c.Value != null ? " " + c.Value : "") + (c.Type == "rtp.off" ? " " + c.Minutes + "min" : ""));
            try
            {
                switch (c.Type)
                {
                    case "refresh": return Ok(c, null);
                    case "rtp.on": return RtpOn(c);
                    case "rtp.off": return RtpOff(c);
                    case "excl.add": return ExclAdd(c);
                    case "excl.remove": return ExclRemove(c);
                    case "scan": return Scan(c, by);
                    case "sigupdate": return SigUpdate(c, by);
                    case "threat.clean": return ThreatClean(c, by);
                    case "threat.restore": return ThreatRestore(c, by);
                    case "scan.offline":
                        // 결과를 서버에 보낸 뒤 시작 (곧 다시 시작되므로)
                        lock (gate) offlineAfter = c.Id;
                        return Ok(c, "W_REBOOT");
                    case "unenroll":
                        lock (gate) unenrollAfter = c.Id;
                        return Ok(c, null);
                    default: return Fail(c, "E_UNKNOWN|" + c.Type);
                }
            }
            catch (Exception ex) { return Fail(c, ex.Message); }
        }

        CommandResult RtpOn(AgentCommand c)
        {
            PolicyValue pol = ManagedPolicy.Get("DisableRealtimeMonitoring");
            if (pol != null && pol.Value is bool && (bool)pol.Value) return Fail(c, "E_POLICY|" + pol.Source);
            self.Record("on", null, null, Time.NowMs());
            Defender.SetRealtime(true);
            lock (gate) { st.TimedOffUntil = null; st.TimedOffMinutes = 0; st.OffIndefinite = false; stateDirty = true; }
            Thread.Sleep(800);
            if (Defender.GetRtp() == "off") return Fail(c, "E_NOCHANGE");
            Emit("rtp.on", null, null, null, "server");
            return Ok(c, null);
        }

        CommandResult RtpOff(AgentCommand c)
        {
            if (Defender.IsTamperProtected()) return Fail(c, "E_TAMPER");
            PolicyValue pol = ManagedPolicy.Get("DisableRealtimeMonitoring");
            if (pol != null && pol.Value is bool && !(bool)pol.Value) return Fail(c, "E_POLICY|" + pol.Source);
            int minutes = Math.Max(0, Math.Min(7 * 24 * 60, c.Minutes));
            long now = Time.NowMs();
            bool wasOff = Defender.GetRtp() == "off";
            if (!wasOff)
            {
                self.Record("off", null, null, now);
                Defender.SetRealtime(false);
            }
            lock (gate)
            {
                st.TimedOffUntil = minutes > 0 ? (long?)(now + minutes * 60000L) : null;
                st.TimedOffMinutes = minutes;
                st.OffIndefinite = minutes == 0;
                stateDirty = true;
                SaveLocked();   // 다시 켤 시각은 바로 저장 (곧 재부팅돼도 지키도록)
            }
            Thread.Sleep(800);
            if (Defender.GetRtp() != "off") return Fail(c, "E_NOCHANGE");
            Emit("rtp.off", null, null, minutes.ToString(), "server");
            return Ok(c, wasOff ? "already-off" : null);
        }

        static string CheckValue(AgentCommand c)
        {
            if (!PolicyPlan.ValidKind(c.Kind)) return "E_KIND";
            string v = (c.Value ?? "").Trim();
            if (v.Length == 0 || v.Length > 1024 || v.IndexOf('\n') >= 0 || v.IndexOf('\r') >= 0 || v.IndexOf('\0') >= 0) return "E_VALUE";
            return null;
        }

        CommandResult ExclAdd(AgentCommand c)
        {
            string err = CheckValue(c);
            if (err != null) return Fail(c, err);
            string v = ExclusionScope.Effective(c.Kind, c.Value, c.RealtimeOnly);
            int minutes = Math.Max(0, Math.Min(7 * 24 * 60, c.Minutes));
            long now = Time.NowMs();
            if (minutes > 0)
            {
                // 원래 있던 제외(직접 넣었거나 정책)는 시간이 지나도 지우면 안 되므로 시간 제한을 걸지 않음
                bool timed, existed;
                lock (gate)
                {
                    timed = st.TimedExcl.Exists(t => PolicyPlan.Same(t.Kind, t.Value, c.Kind, v));
                    existed = st.Owned.Exists(o => PolicyPlan.Same(o.Kind, o.Value, c.Kind, v));
                }
                if (!timed && !existed)
                    foreach (string e in Defender.GetExclusions(c.Kind))
                        if (PolicyPlan.Same(c.Kind, e, c.Kind, v)) existed = true;
                if (!timed && existed) return Ok(c, "W_EXISTS");
            }
            try
            {
                self.Record("add", c.Kind, v, now);
                Defender.SetExclusion(c.Kind, v, true);
            }
            catch (Exception ex) { return Fail(c, Defender.IsTamperProtected() ? "E_TAMPER" : ex.Message); }
            lock (gate)
            {
                if (minutes > 0) TimedPlan.Put(st.TimedExcl, c.Kind, v, now + minutes * 60000L);
                else
                {
                    TimedPlan.Drop(st.TimedExcl, c.Kind, v);   // 계속 두기로 바뀜
                    if (!st.ServerExcl.Exists(o => PolicyPlan.Same(o.Kind, o.Value, c.Kind, v))) st.ServerExcl.Add(new OwnedExclusion { Kind = c.Kind, Value = v });
                }
                stateDirty = true;
                SaveLocked();   // 지울 시각은 바로 저장
            }
            Emit("excl.add", c.Kind, v, minutes > 0 ? minutes.ToString() : null, "server");
            return Ok(c, ManagedPolicy.LocalExclusionsIgnored() ? "W_IGNORED" : null);
        }

        CommandResult ExclRemove(AgentCommand c)
        {
            string err = CheckValue(c);
            if (err != null) return Fail(c, err);
            // 앞뒤 공백을 자르지 않음: 바이러스가 넣은 "C:\Windows " 같은 값은 글자 그대로 지워야 함
            string v = c.Value;
            try
            {
                self.Record("remove", c.Kind, v, Time.NowMs());
                Defender.SetExclusion(c.Kind, v, false);
            }
            catch (Exception ex) { return Fail(c, Defender.IsTamperProtected() ? "E_TAMPER" : ex.Message); }
            lock (gate)
            {
                st.Owned.RemoveAll(o => PolicyPlan.Same(o.Kind, o.Value, c.Kind, v));
                st.ServerExcl.RemoveAll(o => PolicyPlan.Same(o.Kind, o.Value, c.Kind, v));
                TimedPlan.Drop(st.TimedExcl, c.Kind, v);
                stateDirty = true;
            }
            Emit("excl.remove", c.Kind, v, null, "server");
            bool inPolicy = false;
            lock (gate) foreach (OwnedExclusion d in PolicyPlan.Desired(st.Policy)) if (PolicyPlan.Same(d.Kind, d.Value, c.Kind, v)) inPolicy = true;
            return Ok(c, inPolicy ? "W_POLICY" : null);
        }

        CommandResult Scan(AgentCommand c, string by)
        {
            int type = c.ScanType == "full" ? 2 : c.ScanType == "custom" ? 3 : 1;
            string kind = type == 2 ? "full" : type == 3 ? "custom" : "quick";
            if (type == 3 && string.IsNullOrEmpty((c.Path ?? "").Trim())) return Fail(c, "E_VALUE");
            try
            {
                Defender.StartScan(type, type == 3 ? c.Path.Trim() : null);
                self.Record("scan", null, null, Time.NowMs());
            }
            catch (Exception ex)
            {
                Emit("scan.fail", kind, c.Path, ex.Message, by);
                return Fail(c, ex.Message);
            }
            return Ok(c, kind);
        }

        CommandResult SigUpdate(AgentCommand c, string by)
        {
            var before = Defender.ReadProps("MSFT_MpComputerStatus", "AntivirusSignatureVersion");
            object bv;
            before.TryGetValue("AntivirusSignatureVersion", out bv);
            try { Defender.UpdateSignatures(); }
            catch (Exception ex)
            {
                Emit("sig.fail", null, null, ex.Message, by);
                return Fail(c, ex.Message);
            }
            var after = Defender.ReadProps("MSFT_MpComputerStatus", "AntivirusSignatureVersion");
            object av;
            after.TryGetValue("AntivirusSignatureVersion", out av);
            string a = av as string, b = bv as string;
            Emit("sig.done", null, a, b, by);
            return Ok(c, a == b ? "uptodate" : a);
        }

        static bool BadText(string s)
        {
            return s.Length > 1024 || s.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0;
        }

        CommandResult ThreatClean(AgentCommand c, string by)
        {
            int before = Defender.CountActiveThreats();
            if (before == 0) return Ok(c, "T_NONE");
            try { Defender.RemoveActiveThreats(); }
            catch (Exception ex)
            {
                Emit("threat.clean", null, null, ex.Message, by);
                return Fail(c, ex.Message);
            }
            finally { StatusCollector.ForceThreats = true; }
            int after = Defender.CountActiveThreats();
            Emit("threat.clean", null, before + "|" + after, null, by);
            return Ok(c, "T_CLEAN|" + before + "|" + after);
        }

        CommandResult ThreatRestore(AgentCommand c, string by)
        {
            string name = (c.Value ?? "").Trim(), path = (c.Path ?? "").Trim();
            if ((name.Length == 0 && path.Length == 0) || BadText(name) || BadText(path)) return Fail(c, "E_VALUE");
            try { Defender.RestoreQuarantine(name, path); }
            finally { StatusCollector.ForceThreats = true; }
            Emit("threat.restore", null, name, path.Length > 0 ? path : null, by);
            return Ok(c, "W_RESTORED");
        }

        void StartOfflineScan()
        {
            Emit("scan.offline", null, null, null, "server");
            lock (gate) SaveLocked();
            var t = new Thread(() =>
            {
                try { log.Write("offline scan: starting (the PC restarts)"); Defender.StartOfflineScan(); }
                catch (Exception ex) { Emit("scan.fail", "offline", null, ex.Message, "server"); }
            }) { IsBackground = true, Name = "offline-scan" };
            t.Start();
        }

        // ===== 등록 해제 (서버에서 PC 삭제) =====
        // 이 에이전트가 바꾼 것을 되돌림: 끈 실시간 보호 켜기, 정책으로 넣은 제외 지우기,
        // 시간 제한 제외 지우기, 정책이 바꾼 보호 설정·ASR 규칙을 원래대로, 정책이 넣은 허용 앱 지우기
        public static void Revert(AgentState st, FileLog log)
        {
            RevertProtection(st, log);
            if (st.TimedOffUntil.HasValue || st.OffIndefinite)
            {
                try { Defender.SetRealtime(true); log.Write("revert: real-time protection on"); }
                catch (Exception ex) { log.Write("revert: rtp on failed: " + ex.Message); }
                st.TimedOffUntil = null;
                st.OffIndefinite = false;
            }
            foreach (OwnedExclusion o in st.Owned)
            {
                try { Defender.SetExclusion(o.Kind, o.Value, false); log.Write("revert: removed " + o.Kind + " " + o.Value); }
                catch (Exception ex) { log.Write("revert: remove " + o.Value + " failed: " + ex.Message); }
            }
            st.Owned.Clear();
        }

        static void RevertProtection(AgentState st, FileLog log)
        {
            foreach (TimedExclusion te in st.TimedExcl)
            {
                if (st.Owned.Exists(o => PolicyPlan.Same(o.Kind, o.Value, te.Kind, te.Value))) continue;   // 아래에서 지움
                try { Defender.SetExclusion(te.Kind, te.Value, false); log.Write("revert: removed timed " + te.Kind + " " + te.Value); }
                catch (Exception ex) { log.Write("revert: remove " + te.Value + " failed: " + ex.Message); }
            }
            st.TimedExcl.Clear();

            foreach (PrefAction a in PrefPlan.Plan(PrefPlan.Desired(null), ReadPrefValues(), st.PrefOriginals))
            {
                try { Defender.SetPreferences(new Dictionary<string, object> { { a.Name, PrefValue(a.Name, a.Value) } }); log.Write("revert: " + a.Name + " = " + a.Value); }
                catch (Exception ex) { log.Write("revert: " + a.Name + " failed: " + ex.Message); }
            }
            st.PrefOriginals.Clear();

            foreach (AsrAction a in AsrPlan.Plan(new Dictionary<string, int>(), Defender.GetAsr(), st.OwnedAsr))
            {
                try { Defender.SetAsr(a.Id, a.Action); log.Write("revert: ASR " + a.Id + " = " + (a.Action.HasValue ? a.Action.Value.ToString() : "removed")); }
                catch (Exception ex) { log.Write("revert: ASR " + a.Id + " failed: " + ex.Message); }
            }
            st.OwnedAsr.Clear();

            if (st.OwnedPol.Count > 0)
            {
                try
                {
                    List<OwnedPol> none;
                    List<RegEntry> file = LocalGpo.Read();
                    LocalGpo.Write(PolPlan.Apply(file, new List<RegEntry>(), st.OwnedPol, out none));
                    string err = LocalGpo.Refresh();
                    log.Write("revert: local group policy restored (" + st.OwnedPol.Count + " entries)" + (err != null ? " — " + err : ""));
                }
                catch (Exception ex) { log.Write("revert: local group policy failed: " + ex.Message); }
                st.OwnedPol.Clear();
            }

            foreach (OwnedExclusion o in st.OwnedCfaApps)
            {
                try { Defender.SetListItem("ControlledFolderAccessAllowedApplications", o.Value, false); log.Write("revert: removed allowed app " + o.Value); }
                catch (Exception ex) { log.Write("revert: remove allowed app " + o.Value + " failed: " + ex.Message); }
            }
            st.OwnedCfaApps.Clear();
        }

        void Unenroll()
        {
            log.Write("unenroll requested by server");
            lock (gate)
            {
                Revert(st, log);
                unenrolled = true;
                AgentState.Delete();
                st = new AgentState();
            }
            // 서비스로 설치된 경우: 서비스를 지우고 설치 폴더를 정리 (이 프로세스가 끝난 뒤)
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            if (!Environment.UserInteractive && exe.StartsWith(AgentInstaller.InstallDir, StringComparison.OrdinalIgnoreCase))
            {
                // 자기보호 잠금을 먼저 풂 (SYSTEM도 관리자 그룹이라 중지·삭제가 거부됨)
                string cmd = "/c ping -n 3 127.0.0.1 >nul & \"" + Shell.Sys("sc.exe") + "\" sdset " + ServiceName + " \"" + ServiceTool.SddlOpen + "\"" +
                             " & \"" + Shell.Sys("sc.exe") + "\" stop " + ServiceName +
                             " & ping -n 6 127.0.0.1 >nul & \"" + Shell.Sys("sc.exe") + "\" delete " + ServiceName +
                             " & rmdir /s /q \"" + AgentInstaller.InstallDir + "\"";
                Process.Start(new ProcessStartInfo(Shell.Sys("cmd.exe"), cmd) { UseShellExecute = false, CreateNoWindow = true });
            }
            stopEv.Set();
        }
    }
}
