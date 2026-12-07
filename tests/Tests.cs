using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;
using PolicyDrop.Agent;
using PolicyDrop.Server;

namespace PolicyDrop.Tests
{
    // 관리자 권한·Defender 없이 돌릴 수 있는 시험. 실행: test.bat (실패가 있으면 종료 코드 1)
    //   - 순수 로직: 암호화, 재전송 막기, 정책 차이 계산, 이벤트 해석, 입력 검사
    //   - 통합: localhost에 실제 서버를 띄워 에이전트 등록·동기화·명령·정책·해제와 대시보드 로그인·CSRF를 확인
    static class TestMain
    {
        static int passed, failed;

        static void Eq<T>(T expected, T actual, string what)
        {
            if (EqualityComparer<T>.Default.Equals(expected, actual)) { passed++; return; }
            failed++;
            Console.WriteLine("FAIL  " + what + "\n      expected: " + expected + "\n      actual:   " + actual);
        }

        static void True(bool cond, string what) { Eq(true, cond, what); }

        static void Throws<TEx>(Action a, string what) where TEx : Exception
        {
            try { a(); failed++; Console.WriteLine("FAIL  " + what + " (no exception)"); }
            catch (TEx) { passed++; }
            catch (Exception ex) { failed++; Console.WriteLine("FAIL  " + what + " (" + ex.GetType().Name + ": " + ex.Message + ")"); }
        }

        static int Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            Files.SecureAcl = false;
            Run("crypto", CryptoTests);
            Run("replay", ReplayTests);
            Run("policy plan", PolicyPlanTests);
            Run("self log / guard", SelfLogTests);
            Run("parsing", ParseTests);
            Run("protection plan", ProtectionTests);
            Run("group policy", GpoTests);
            Run("validation", ValidationTests);
            Run("json", JsonTests);
            Run("setup bundle", SetupBundleTests);
            Run("tray sign-in", MaintTests);
            Run("tray pipe", LocalPipeTests);
            Run("event log", EventLogTests);
            Run("integration", IntegrationTests);
            Console.WriteLine();
            Console.WriteLine(failed == 0 ? "ALL PASSED (" + passed + ")" : failed + " FAILED, " + passed + " passed");
            return failed == 0 ? 0 : 1;
        }

        static void EventLogTests()
        {
            string dir = Path.Combine(Path.GetTempPath(), "PolicyDropEv-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            ServerProgram.LogDir = dir;
            try
            {
                // 거꾸로 읽기: 블록 경계에 걸린 한글, 빈 줄, 끝 줄바꿈 없음
                string f = Path.Combine(dir, "r.txt");
                File.WriteAllText(f, "첫째 줄\n\n둘째 한글 줄\r\nthird", new UTF8Encoding(false));
                var rev = Files.ReadLinesReverse(f, 5).ToList();
                Eq("third|둘째 한글 줄|첫째 줄", string.Join("|", rev.ToArray()), "reverse lines across small blocks");
                Eq(0, Files.ReadLinesReverse(Path.Combine(dir, "none.txt")).Count(), "reverse lines: missing file");

                // 예전 events.jsonl → 날짜별 파일
                long day = 86400000L, t0 = Time.NowMs();
                var old = new StoredEvent { AgentId = "a1", Received = t0 - 2 * day, Time = t0 - 2 * day, Type = "scan.done", Detail = "옛 기록" };
                File.WriteAllText(Path.Combine(dir, "events.jsonl"), Json.Write(old) + "\n", new UTF8Encoding(false));

                var store = new Store(dir);
                long now = t0;
                store.Clock = () => now;
                store.Open();
                True(!File.Exists(Path.Combine(dir, "events.jsonl")), "legacy events.jsonl migrated");
                Eq(Store.DayKey(t0 - 2 * day), store.EventDays()[0], "migrated into its day file");
                Eq(1, store.RecentEvents("a1").Count, "recent cache filled from files");

                var a1 = new AgentRecord { Id = "a1", Name = "실습실-01" };
                var a2 = new AgentRecord { Id = "a2", Name = "교무실-PC" };
                lock (store.Gate) { store.Agents["a1"] = a1; store.Agents["a2"] = a2; }
                now = t0 - day;
                store.AddEvents(a2, new List<AgentEvent> { new AgentEvent { Time = now, Type = "threat.found", Value = @"C:\Windows \x.dll" } });
                now = t0;
                store.AddEvents(a1, new List<AgentEvent> { new AgentEvent { Time = now, Type = "rtp.off", Detail = "30" }, new AgentEvent { Time = now, Type = "rtp.on" } });
                Eq(3, store.EventDays().Count, "one file per day");

                bool more;
                Eq(2, store.QueryEvents(null, null, null, null, 1, 500, out more).Count, "today only by default");
                Eq("rtp.on", store.QueryEvents(null, null, null, null, 1, 500, out more)[0].Type, "newest first");
                Eq(4, store.QueryEvents(null, null, null, null, 3, 500, out more).Count, "three days");
                True(!more, "not truncated");
                Eq(1, store.QueryEvents(null, null, null, null, 3, 1, out more).Count, "limit");
                True(more, "truncated at limit");
                Eq(2, store.QueryEvents(null, "rtp", null, null, 3, 500, out more).Count, "type prefix");
                Eq(1, store.QueryEvents("a2", null, null, null, 3, 500, out more).Count, "agent filter");
                Eq(1, store.QueryEvents(null, null, "교무실", null, 3, 500, out more).Count, "search by PC name");
                Eq(1, store.QueryEvents(null, null, "옛 기록", null, 3, 500, out more).Count, "search Korean detail");
                Eq(1, store.QueryEvents(null, null, @"Windows \x", null, 3, 500, out more).Count, "search text JSON escapes");
                Eq(1, store.QueryEvents(null, null, null, Store.DayKey(t0 - day), 1, 500, out more).Count, "past day");
                Eq(3, store.RecentEvents("a1").Count, "recent cache gets new events");
                Eq("rtp.on", store.RecentEvents("a1")[0].Type, "recent newest first");

                // 용량 상한 (시험에서는 단위 = 바이트): 오래된 날부터, 오늘은 남김
                var daysNow = store.EventDays();
                long keepTwo = new FileInfo(Path.Combine(dir, "events", daysNow[0] + ".jsonl")).Length + new FileInfo(Path.Combine(dir, "events", daysNow[1] + ".jsonl")).Length;
                store.CapUnit = 1;
                lock (store.Gate) store.Config.EventMaxGB = (int)keepTwo;
                store.PurgeEvents();
                Eq(daysNow[1], store.EventDays().Last(), "cap deletes the oldest day first");
                lock (store.Gate) store.Config.EventMaxGB = 1;
                store.PurgeEvents();
                Eq(daysNow[0], string.Join(",", store.EventDays().ToArray()), "cap never deletes today");
                True(store.Audit.Exists(x => x.Action == "events.cap"), "cap deletion audited");
                lock (store.Gate) store.Config.EventMaxGB = 0;
                now = t0 - day;
                store.AddEvents(a2, new List<AgentEvent> { new AgentEvent { Time = now, Type = "scan.done" } });
                now = t0;

                // 보관 일수
                lock (store.Gate) store.Config.EventRetentionDays = 2;
                store.PurgeEvents();
                Eq(2, store.EventDays().Count, "purge keeps today and yesterday");
                now = t0 + 5 * day;
                store.PurgeEvents();
                Eq(0, store.EventDays().Count, "purge after days pass");
                store.ForgetGuard("a1");
                Eq(0, store.RecentEvents("a1").Count, "removed PC cache cleared");
                store.Close();
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }

        static void Run(string name, Action a)
        {
            int before = failed;
            try { a(); }
            catch (Exception ex) { failed++; Console.WriteLine("FAIL  " + name + " threw " + ex); }
            Console.WriteLine((failed == before ? "ok    " : "FAIL  ") + name);
        }

        // ----- 암호화 -----
        static void CryptoTests()
        {
            byte[] enc = Crypto.RandomBytes(32), mac = Crypto.RandomBytes(32), nonce = Crypto.RandomBytes(16);
            byte[] ctx = Crypto.U("agent|/api/agent/sync");
            byte[] plain = Encoding.UTF8.GetBytes("{\"hello\":\"세계\"}");
            byte[] sealedMsg = Crypto.Seal(enc, mac, "req", ctx, plain, 1234567890123L, nonce);
            long ts; byte[] n2;
            byte[] back = Crypto.Open(enc, mac, "req", ctx, sealedMsg, out ts, out n2);
            Eq(Encoding.UTF8.GetString(plain), Encoding.UTF8.GetString(back), "seal/open roundtrip");
            Eq(1234567890123L, ts, "timestamp kept");
            True(Crypto.FixedEq(nonce, n2), "nonce kept");

            byte[] tampered = (byte[])sealedMsg.Clone();
            tampered[45] ^= 1;
            Throws<CryptographicException>(() => Crypto.Open(enc, mac, "req", ctx, tampered, out ts, out n2), "tampered ciphertext rejected");
            Throws<CryptographicException>(() => Crypto.Open(enc, mac, "resp", ctx, sealedMsg, out ts, out n2), "wrong label rejected");
            Throws<CryptographicException>(() => Crypto.Open(enc, mac, "req", Crypto.U("other|/api/agent/sync"), sealedMsg, out ts, out n2), "wrong context rejected");
            Throws<CryptographicException>(() => Crypto.Open(enc, Crypto.RandomBytes(32), "req", ctx, sealedMsg, out ts, out n2), "wrong key rejected");
            Throws<CryptographicException>(() => Crypto.Open(enc, mac, "req", ctx, new byte[10], out ts, out n2), "short message rejected");

            // 등록 코드
            string code = Crypto.NewCode();
            Eq(14, code.Length, "code format XXXX-XXXX-XXXX");
            Eq(12, Crypto.NormCode(code).Length, "normalized length");
            Eq("01K7QM3XPA9F", Crypto.NormCode("oI-k7qm 3xpa-9f"), "normalize O→0, I→1, lowercase, separators");
            Eq("ABCD-EFGH-JKMN", Crypto.FormatCode("ABCDEFGHJKMN"), "format");

            // 등록 흐름 (양쪽이 같은 키를 얻는지, 다른 코드면 확인 실패)
            using (var agent = new EcdhKey())
            using (var server = new EcdhKey())
            {
                byte[] nA = Crypto.RandomBytes(16), nS = Crypto.RandomBytes(16);
                byte[] reqMac = Crypto.EnrollRequestMac("ABCD-EFGH-JKMN", agent.PublicBlob, nA, "PC1", "guid");
                True(Crypto.FixedEq(reqMac, Crypto.EnrollRequestMac("abcdefghjkmn", agent.PublicBlob, nA, "PC1", "guid")), "request mac uses normalized code");
                True(!Crypto.FixedEq(reqMac, Crypto.EnrollRequestMac("ABCD-EFGH-JKMP", agent.PublicBlob, nA, "PC1", "guid")), "other code → other mac");
                True(!Crypto.FixedEq(reqMac, Crypto.EnrollRequestMac("ABCD-EFGH-JKMN", agent.PublicBlob, nA, "PC2", "guid")), "hostname covered by mac");
                byte[] hwMac = Crypto.EnrollRequestMac("ABCD-EFGH-JKMN", agent.PublicBlob, nA, "PC1", "guid", "uuid:A");
                True(!Crypto.FixedEq(hwMac, reqMac), "hardware id covered by mac");
                True(!Crypto.FixedEq(hwMac, Crypto.EnrollRequestMac("ABCD-EFGH-JKMN", agent.PublicBlob, nA, "PC1", "guid", "uuid:B")), "other hardware id → other mac");
                True(Crypto.FixedEq(reqMac, Crypto.EnrollRequestMac("ABCD-EFGH-JKMN", agent.PublicBlob, nA, "PC1", "guid", null)), "no hardware id → old mac");
                byte[] e1, m1, e2, m2;
                Crypto.DeriveSession(agent.Agree(server.PublicBlob), "ABCD-EFGH-JKMN", nA, nS, "id1", out e1, out m1);
                Crypto.DeriveSession(server.Agree(agent.PublicBlob), "ABCD-EFGH-JKMN", nA, nS, "id1", out e2, out m2);
                True(Crypto.FixedEq(e1, e2) && Crypto.FixedEq(m1, m2), "both sides derive the same keys");
                True(!Crypto.FixedEq(e1, m1), "enc and mac keys differ");
                True(EcdhKey.IsP256Blob(agent.PublicBlob), "public blob is P-256");
                Throws<CryptographicException>(() => agent.Agree(new byte[72]), "bad public key rejected");
            }

            string h = Crypto.HashPassword("correct horse");
            True(Crypto.VerifyPassword("correct horse", h), "password verifies");
            True(!Crypto.VerifyPassword("correct horsE", h), "wrong password rejected");
            True(!Crypto.VerifyPassword("x", null), "no hash");
            True(!Crypto.VerifyPassword("x", "garbage"), "bad hash format");
        }

        static void ReplayTests()
        {
            var g = new ReplayGuard(0);
            byte[] a = Crypto.RandomBytes(16), b = Crypto.RandomBytes(16), c = Crypto.RandomBytes(16);
            long t = 1000000000L;
            True(g.Accept(t, a), "first accepted");
            True(!g.Accept(t, a), "same nonce rejected");
            True(g.Accept(t - 60000, b), "slightly older (concurrent) accepted");
            True(!g.Accept(t - ReplayGuard.WindowMs - 1, c), "too old rejected");
            var g2 = new ReplayGuard(t);
            True(!g2.Accept(t - ReplayGuard.WindowMs - 1, Crypto.RandomBytes(16)), "restored max ts still rejects old");
        }

        // ----- 정책 -----
        static Dictionary<string, string[]> Cur(string[] paths, string[] procs)
        {
            return new Dictionary<string, string[]> { { "Paths", paths }, { "Processes", procs }, { "Extensions", new string[0] } };
        }

        static void PolicyPlanTests()
        {
            var p = new Policy
            {
                Exclusions = new List<PolicyExclusion>
                {
                    new PolicyExclusion { Kind = "Paths", Value = @"D:\Backup", RealtimeOnly = true },
                    new PolicyExclusion { Kind = "Processes", Value = "robocopy.exe" },
                    new PolicyExclusion { Kind = "Processes", Value = "ROBOCOPY.EXE" },   // 중복
                    new PolicyExclusion { Kind = "Bogus", Value = "x" },
                    new PolicyExclusion { Kind = "Paths", Value = "  " },
                }
            };
            List<OwnedExclusion> want = PolicyPlan.Desired(p);
            Eq(2, want.Count, "desired dedups and drops invalid");
            Eq(@"D:\Backup\:{ScanTrigger:OnAccess}", want[0].Value, "realtime-only suffix");

            // 처음 적용: 둘 다 없음 → 둘 다 추가
            ExclusionPlan plan = PolicyPlan.Diff(want, Cur(new string[0], new string[0]), new List<OwnedExclusion>());
            Eq(2, plan.Add.Count, "add missing");
            Eq(0, plan.Remove.Count, "nothing to remove");

            // 프로세스는 원래 있던 것 → 추가도 소유도 안 함
            plan = PolicyPlan.Diff(want, Cur(new string[0], new[] { "robocopy.exe" }), new List<OwnedExclusion>());
            Eq(1, plan.Add.Count, "pre-existing not re-added");
            Eq(0, plan.KeepOwned.Count, "pre-existing not owned");

            // 정책에서 빠진 소유 항목 → 삭제. 소유하지 않은 항목은 그대로
            var owned = new List<OwnedExclusion> { new OwnedExclusion { Kind = "Paths", Value = @"E:\Old" }, want[0] };
            plan = PolicyPlan.Diff(want, Cur(new[] { @"E:\Old", @"D:\Backup\:{ScanTrigger:OnAccess}", @"C:\Mine" }, new[] { "robocopy.exe" }), owned);
            Eq(1, plan.Remove.Count, "remove owned item dropped from policy");
            Eq(@"E:\Old", plan.Remove[0].Value, "removed the right one");
            Eq(1, plan.KeepOwned.Count, "still-desired owned kept");
            Eq(0, plan.Add.Count, "nothing to add");

            // 누가 이미 지운 소유 항목 → 지울 것 없음
            plan = PolicyPlan.Diff(new List<OwnedExclusion>(), Cur(new string[0], new string[0]), owned);
            Eq(0, plan.Remove.Count, "owned but already gone");

            // 정책 해제 → 소유 항목 모두 삭제
            plan = PolicyPlan.Diff(PolicyPlan.Desired(null), Cur(new[] { @"E:\Old", @"D:\Backup\:{ScanTrigger:OnAccess}" }, new string[0]), owned);
            Eq(2, plan.Remove.Count, "policy cleared removes all owned");

            // 목록을 못 읽을 때 (조직 정책이 숨김) → 소유 기록으로 판단
            plan = PolicyPlan.Diff(want, null, owned);
            Eq(1, plan.Add.Count, "hidden: add only not-owned");
            Eq(1, plan.Remove.Count, "hidden: remove owned not desired");

            // 대소문자·끝 \ 무시
            True(PolicyPlan.Same("Paths", @"d:\backup\", "paths", @"D:\Backup"), "same ignores case and trailing slash");

            long now = 1000000;
            var enforce = new Policy { EnforceRealtime = true };
            True(PolicyPlan.ShouldEnforceRtp(enforce, "off", null, false, now), "enforce when off");
            True(!PolicyPlan.ShouldEnforceRtp(enforce, "on", null, false, now), "not when on");
            True(!PolicyPlan.ShouldEnforceRtp(enforce, "off", now + 1000, false, now), "not during timed off");
            True(PolicyPlan.ShouldEnforceRtp(enforce, "off", now - 1000, false, now), "after timed off ended");
            True(!PolicyPlan.ShouldEnforceRtp(enforce, "off", null, true, now), "not when off until turned on");
            True(!PolicyPlan.ShouldEnforceRtp(new Policy(), "off", null, false, now), "policy does not enforce");
            True(!PolicyPlan.ShouldEnforceRtp(null, "off", null, false, now), "no policy");
            True(!PolicyPlan.ShouldEnforceRtp(enforce, "unknown", null, false, now), "unknown state");

            True(PolicyPlan.TimedOffDue(now, now), "due at time");
            True(!PolicyPlan.TimedOffDue(now + 1, now), "not yet");
            True(!PolicyPlan.TimedOffDue(null, now), "no schedule");

            long day = 86400000L;
            True(PolicyPlan.SigStale(3, 4, null, now), "4 days stale at 3");
            True(!PolicyPlan.SigStale(3, 2, null, now), "2 days fine");
            True(!PolicyPlan.SigStale(0, 30, null, now), "not managed");
            True(PolicyPlan.SigStale(3, null, 10 * day - 5 * day, 10 * day), "age from date");
            True(!PolicyPlan.SigStale(3, null, null, now), "no info");
        }

        static void SelfLogTests()
        {
            var s = new SelfLog();
            long t = 50000000;
            s.Record("add", "Paths", @"D:\X", t);
            True(s.IsMine("add", "Paths", @"d:\x\", t + 30000), "own change within 2 min");
            True(!s.IsMine("add", "Paths", @"D:\X", t + 3 * 60000), "too late");
            True(!s.IsMine("remove", "Paths", @"D:\X", t), "different op");
            True(!s.IsMine("add", "Paths", @"D:\Y", t), "different value");
            s.Record("off", null, null, t);
            True(s.IsMine("off", null, null, t + 1000), "rtp op");

            var g = new RevertGuard();
            True(g.Allow(t) && g.Allow(t + 1) && g.Allow(t + 2), "three allowed");
            True(!g.Allow(t + 3), "fourth in 10 min blocked");
            True(g.Allow(t + RevertGuard.WindowMs + 10), "allowed after window");
        }

        static void ParseTests()
        {
            string kind, value; bool policy;
            True(EventParse.ParseExclusion(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\Y:\ = 0x0", out kind, out value, out policy), "parse path");
            Eq("Paths", kind, "kind");
            Eq(@"Y:\", value, "value");
            True(!policy, "not policy");
            True(EventParse.ParseExclusion(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes\a.exe = 0x0", out kind, out value, out policy), "parse policy");
            True(policy, "policy path");
            True(!EventParse.ParseExclusion(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\TemporaryPaths\C:\x = 0x0", out kind, out value, out policy), "temporary paths ignored");
            True(!EventParse.ParseExclusion(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1", out kind, out value, out policy), "non-exclusion ignored");
            True(!EventParse.ParseExclusion(null, out kind, out value, out policy), "null");

            Eq("quick", EventParse.ScanKind("Quick Scan"), "quick");
            Eq("full", EventParse.ScanKind("Full Scan"), "full");
            Eq("custom", EventParse.ScanKind("Custom Scan"), "custom");
            Eq("other", EventParse.ScanKind(""), "other");

            Eq("192.168.0.10:" + Proto.DefaultPort, ServerAddr.Normalize("192.168.0.10"), "default port");
            Eq("srv:9000", ServerAddr.Normalize("http://srv:9000/"), "scheme and slash stripped");
            Eq("[fe80::1]:8737", ServerAddr.Normalize("[fe80::1]:8737"), "ipv6 with port");
            Eq("http://srv:8737/api/agent/sync", ServerAddr.Url("srv", Proto.SyncPath), "url");

            Eq(@"D:\", PolicyDrop.Agent.ExclusionScope.BasePath(@"D:\:{ScanTrigger:OnAccess}"), "drive root base");
            True(PolicyDrop.Agent.ExclusionScope.IsRealtimeOnly(@"D:\A\:{ScanTrigger:OnAccess}"), "realtime only");
            Eq("robocopy.exe", PolicyDrop.Agent.ExclusionScope.Effective("Processes", " robocopy.exe ", true), "realtime flag ignored for processes");
        }

        static void ValidationTests()
        {
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "rtp.off", Minutes = 30 }), "rtp.off ok");
            Eq("cmd.minutes", UiApi.ValidateCommand(new AgentCommand { Type = "rtp.off", Minutes = -1 }), "negative minutes");
            Eq("cmd.minutes", UiApi.ValidateCommand(new AgentCommand { Type = "rtp.off", Minutes = 99999 }), "too long");
            Eq("cmd.type", UiApi.ValidateCommand(new AgentCommand { Type = "unenroll" }), "unenroll only via delete");
            Eq("cmd.type", UiApi.ValidateCommand(new AgentCommand { Type = "format c:" }), "unknown type");
            Eq("cmd.type", UiApi.ValidateCommand(null), "null");

            // 새 명령
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "Paths", Value = @"D:\b", Minutes = 120 }), "timed exclusion ok");
            Eq("cmd.minutes", UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "Paths", Value = @"D:\b", Minutes = -5 }), "timed exclusion negative");
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "threat.clean" }), "threat.clean ok");
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "scan.offline" }), "scan.offline ok");
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "threat.restore", Value = "Virus:DOS/EICAR_Test_File" }), "restore by name ok");
            Eq("cmd.value", UiApi.ValidateCommand(new AgentCommand { Type = "threat.restore" }), "restore needs name or path");
            Eq("cmd.value", UiApi.ValidateCommand(new AgentCommand { Type = "threat.restore", Value = "x\" -All & calc" }), "restore rejects quotes");
            Eq("cmd.value", UiApi.ValidateCommand(new AgentCommand { Type = "threat.restore", Value = "x", Path = "C:\\a\"b" }), "restore path rejects quotes");

            // 새 정책 항목
            Eq<string>(null, UiApi.ValidatePolicy(new Policy { Name = "p", Pua = 2, Cfa = 1, NetProtect = 0, CpuLoad = 30, RemovableScan = false }), "prot policy ok");
            Eq<string>(null, UiApi.ValidatePolicy(new Policy { Name = "p", SmartScreen = 1, EdgeSmartScreen = 0, UsbScan = true }), "smartscreen ok");
            Eq("pol.ss", UiApi.ValidatePolicy(new Policy { Name = "p", SmartScreen = 2 }), "smartscreen bad");
            Eq("pol.ss", UiApi.ValidatePolicy(new Policy { Name = "p", EdgeSmartScreen = -1 }), "edge smartscreen bad");
            Eq("1.6.4", UiApi.NeedsAgent(new Policy { UsbScan = true }, "1.6.3"), "needs agent: usb");
            Eq("1.9.0", UiApi.NeedsAgent(new Policy { HideVirusUi = true }, "1.8.1"), "needs agent: hide virus ui");
            Eq("1.6.4", UiApi.NeedsAgent(new Policy { SmartScreen = 0, Gpo = new List<GpoSetting> { new GpoSetting() } }, "1.4.0"), "needs agent: newest feature wins");
            Eq("1.5.0", UiApi.NeedsAgent(new Policy { Gpo = new List<GpoSetting> { new GpoSetting() } }, "1.4.0"), "needs agent: gpo");
            Eq<string>(null, UiApi.NeedsAgent(new Policy { UsbScan = true }, "1.6.4"), "needs agent: up to date");
            Eq<string>(null, UiApi.NeedsAgent(new Policy(), "1.0.0"), "needs agent: nothing new");
            Eq(0, SmartScreenPlan.Entries(new Policy()).Count, "ss: unmanaged → no entries");
            Eq(0, SmartScreenPlan.Entries(null).Count, "ss: no policy");
            List<RegEntry> ssOn = SmartScreenPlan.Entries(new Policy { SmartScreen = 1, EdgeSmartScreen = 0 });
            True(ssOn.Count == 3 && ssOn[0].Name == "EnableSmartScreen" && ssOn[0].Value == "1" && ssOn[1].Kind == "sz" && ssOn[1].Value == "Warn" && ssOn[2].Key == SmartScreenPlan.EdgeKey && ssOn[2].Value == "0", "ss: on + edge off");
            List<RegEntry> ssOff = SmartScreenPlan.Entries(new Policy { SmartScreen = 0 });
            True(ssOff.Count == 2 && ssOff[0].Value == "0" && ssOff[1].Kind == "del" && ssOff[1].Name == "ShellSmartScreenLevel", "ss: off deletes level");
            Eq("pol.pua", UiApi.ValidatePolicy(new Policy { Name = "p", Pua = 3 }), "pua range");
            Eq("pol.cfa", UiApi.ValidatePolicy(new Policy { Name = "p", Cfa = -1 }), "cfa range");
            Eq("pol.cpu", UiApi.ValidatePolicy(new Policy { Name = "p", CpuLoad = 4 }), "cpu range");
            Eq("pol.asr", UiApi.ValidatePolicy(new Policy { Name = "p", Asr = new List<AsrRule> { new AsrRule { Id = "nope", Action = 1 } } }), "asr bad id");
            Eq("pol.asr", UiApi.ValidatePolicy(new Policy { Name = "p", Asr = new List<AsrRule> { new AsrRule { Id = "d4f940ab-401b-4efc-aadc-ad5f3c50688a", Action = 3 } } }), "asr bad action");
            var pa = new Policy
            {
                Name = "p",
                Asr = new List<AsrRule> { new AsrRule { Id = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A", Action = 2 }, new AsrRule { Id = "d4f940ab-401b-4efc-aadc-ad5f3c50688a", Action = 1 } },
                CfaApps = new List<string> { @" C:\a.exe ", @"c:\A.exe", "", null },
            };
            Eq<string>(null, UiApi.ValidatePolicy(pa), "asr/apps normalize ok");
            Eq(1, pa.Asr.Count, "asr dedupe");
            Eq(1, pa.Asr[0].Action, "asr last wins");
            Eq("d4f940ab-401b-4efc-aadc-ad5f3c50688a", pa.Asr[0].Id, "asr id lowercased");
            Eq(1, pa.CfaApps.Count, "apps dedupe + empty dropped");
            Eq(@"C:\a.exe", pa.CfaApps[0], "apps trimmed");
            var pe = new Policy { Name = "p", CfaApps = new List<string> { " " }, Asr = new List<AsrRule>() };
            UiApi.ValidatePolicy(pe);
            True(pe.CfaApps == null && pe.Asr == null, "empty lists → not managed");

            // 그룹 트리
            var pols = new Dictionary<string, Policy> { { "pA", new Policy { Id = "pA" } }, { "pB", new Policy { Id = "pB" } } };
            var grs = new Dictionary<string, GroupRecord>
            {
                { "top", new GroupRecord { Id = "top", Name = "본관", PolicyId = "pA" } },
                { "lab", new GroupRecord { Id = "lab", Name = "컴퓨터실1", ParentId = "top" } },
                { "row", new GroupRecord { Id = "row", Name = "1열", ParentId = "lab" } },
                { "off", new GroupRecord { Id = "off", Name = "교무실", ParentId = "top", PolicyId = "-" } },
            };
            string from;
            Eq("pA", Groups.Effective(new AgentRecord { GroupId = "row" }, grs, pols, out from), "grp: inherits two levels up");
            Eq("top", from, "grp: from top");
            Eq<string>(null, Groups.Effective(new AgentRecord { GroupId = "off" }, grs, pols, out from), "grp: explicit none in group");
            Eq("off", from, "grp: none comes from that group");
            Eq("pB", Groups.Effective(new AgentRecord { GroupId = "row", PolicyId = "pB" }, grs, pols, out from), "grp: pc direct wins");
            Eq("pc", from, "grp: from pc");
            Eq<string>(null, Groups.Effective(new AgentRecord { GroupId = "row", PolicyId = "-" }, grs, pols), "grp: pc none wins");
            Eq<string>(null, Groups.Effective(new AgentRecord(), grs, pols, out from), "grp: ungrouped → none");
            True(from == null, "grp: ungrouped from nothing");
            Eq<string>(null, Groups.Effective(new AgentRecord { PolicyId = "gone" }, grs, pols), "grp: deleted policy → none");
            Eq("본관 / 컴퓨터실1 / 1열", Groups.PathOf(grs, "row"), "grp: path");
            Eq(2, Groups.Subtree(grs, "lab").Count, "grp: subtree of lab (lab + 1열)");
            Eq(4, Groups.Subtree(grs, "top").Count, "grp: subtree of top");
            Eq("grp.cycle", Groups.Validate(grs, pols, "top", "본관", "row", null), "grp: no move under own descendant");
            Eq("grp.cycle", Groups.Validate(grs, pols, "lab", "컴퓨터실1", "lab", null), "grp: no self parent");
            Eq("grp.dup", Groups.Validate(grs, pols, null, " 컴퓨터실1 ", "top", null), "grp: duplicate sibling name");
            Eq<string>(null, Groups.Validate(grs, pols, null, "컴퓨터실1", "off", null), "grp: same name elsewhere ok");
            Eq("grp.name", Groups.Validate(grs, pols, null, "a/b", null, null), "grp: slash not allowed");
            Eq("grp.parent", Groups.Validate(grs, pols, null, "x", "nope", null), "grp: unknown parent");
            Eq("policy", Groups.Validate(grs, pols, null, "x", null, "nope"), "grp: unknown policy");
            var deep = new Dictionary<string, GroupRecord>();
            for (int i = 0; i < Groups.MaxDepth; i++) deep["d" + i] = new GroupRecord { Id = "d" + i, Name = "d" + i, ParentId = i == 0 ? null : "d" + (i - 1) };
            Eq("grp.depth", Groups.Validate(deep, pols, null, "x", "d" + (Groups.MaxDepth - 1), null), "grp: depth limit");
            Eq<string>(null, Groups.Validate(deep, pols, null, "x", "d" + (Groups.MaxDepth - 2), null), "grp: max depth ok");

            // 서버 주소 알리기
            Eq("pd:8737", Updates.WithPort("pd", 8737), "addr: port added");
            Eq("10.0.0.5:9000", Updates.WithPort("http://10.0.0.5:9000/", 8737), "addr: scheme/slash stripped, port kept");
            Eq("[::1]:8737", Updates.WithPort("[::1]", 8737), "addr: ipv6 port added");
            List<string> adv = Updates.Advertised(new List<string> { "10.0.0.99", "bad addr", "10.0.0.99:8737" }, true, "SRV", new List<string> { "10.0.0.5", "10.0.0.6" }, 8737);
            Eq("10.0.0.99:8737|SRV:8737|10.0.0.5:8737|10.0.0.6:8737", string.Join("|", adv.ToArray()), "addr: extra first, then name and IPs, deduped, invalid dropped");
            Eq(1, Updates.Advertised(new List<string> { "a" }, false, "SRV", new List<string> { "10.0.0.5" }, 1).Count, "addr: auto off → extras only");
            var many = new List<string>();
            for (int i = 0; i < 30; i++) many.Add("10.0.1." + i);
            Eq(Proto.MaxServers, Updates.Advertised(many, false, null, null, 1).Count, "addr: capped");
            True(Proto.ValidServerAddr("pd-server.school.local:8737") && Proto.ValidServerAddr("[fe80::1]:8737"), "addr: valid forms");
            True(!Proto.ValidServerAddr("a b") && !Proto.ValidServerAddr("x/y") && !Proto.ValidServerAddr("evil\"host") && !Proto.ValidServerAddr("한글"), "addr: invalid forms");
            string tagA = Proto.ServersTag(new List<string> { "a:1", "b:1" });
            True(tagA.Length == 16 && tagA == Proto.ServersTag(new List<string> { "a:1", "b:1" }) && tagA != Proto.ServersTag(new List<string> { "b:1", "a:1" }), "addr: tag stable, order matters");
            Eq("", Proto.ServersTag(new List<string>()), "addr: empty tag");
            Eq(2, ServerAddr.Clean(new List<string> { "10.0.0.5", "10.0.0.5:8737", "x y", null, "pd" }).Count, "agent: clean list");
            Eq("10.0.0.1:8737|10.0.0.9:8737|pd:8737|10.0.0.7:8737",
               string.Join("|", ServerAddr.Candidates("10.0.0.1", new List<string> { "10.0.0.9:8737", "10.0.0.2:8737", "pd" }, new List<string> { "10.0.0.7:8737", "10.0.0.9:8737" }, "10.0.0.2:8737").ToArray()),
               "agent: candidates = configured, known, discovered; current skipped; deduped");
            Eq(0, ServerAddr.Candidates("auto", null, null, null).Count, "agent: auto is not an address");
            List<string> cleanAddrs;
            Eq<string>(null, UiApi.ValidateAddrs(new List<string> { " 10.0.0.9 ", "", "http://pd:8737/" }, out cleanAddrs), "settings: addresses ok");
            Eq("10.0.0.9|pd:8737", string.Join("|", cleanAddrs.ToArray()), "settings: addresses cleaned");
            Eq("set.addr", UiApi.ValidateAddrs(new List<string> { "a b" }, out cleanAddrs), "settings: bad address");

            // 자동 업데이트 판단
            True(Updates.ShouldOffer("1.4.0", "1.3.9", true, false), "upd: auto on, newer");
            True(Updates.ShouldOffer("1.10.0", "1.9.0", false, true), "upd: requested, numeric compare");
            True(!Updates.ShouldOffer("1.4.0", "1.3.9", false, false), "upd: off and not requested");
            True(!Updates.ShouldOffer("1.4.0", "1.4.0", true, true), "upd: same version");
            True(!Updates.ShouldOffer("1.3.0", "1.4.0", true, true), "upd: never downgrade");
            True(!Updates.ShouldOffer("1.4.0", null, true, true), "upd: unknown agent version");
            string sha = new string('a', 64);
            True(AgentCore.AcceptUpdate(new AgentPackage { Version = "9.0.0", Sha256 = sha, Size = 1000 }, "1.4.0"), "agent upd: accept newer");
            True(!AgentCore.AcceptUpdate(new AgentPackage { Version = "1.0.0", Sha256 = sha, Size = 1000 }, "1.4.0"), "agent upd: refuse downgrade");
            True(!AgentCore.AcceptUpdate(new AgentPackage { Version = "9.0.0", Sha256 = "zz" + sha.Substring(2), Size = 1000 }, "1.4.0"), "agent upd: bad hash text");
            True(!AgentCore.AcceptUpdate(new AgentPackage { Version = "9.0.0", Sha256 = sha, Size = 0 }, "1.4.0"), "agent upd: bad size");
            True(!AgentCore.AcceptUpdate(null, "1.4.0"), "agent upd: none");

            // 다른 백신 사용 → 디펜더 꺼짐
            True(!DefenderActive.Inactive("Normal", null), "def: normal");
            True(DefenderActive.Inactive("Passive Mode", null) && DefenderActive.Inactive("EDR Block Mode", null) && DefenderActive.Inactive("SxS Passive Mode", null), "def: passive modes");
            True(!DefenderActive.Inactive("Normal", new List<string> { "V3" }), "def: normal wins over list");
            True(DefenderActive.Inactive(null, new List<string> { "V3" }), "def: no mode, other AV on");
            True(!DefenderActive.Inactive(null, new List<string>()), "def: no mode, no other AV");
            True(DefenderActive.ProductOn(0x61100) && !DefenderActive.ProductOn(0x60100) && DefenderActive.ProductOn(397568), "def: productState");
            True(DefenderActive.IsDefender("Windows Defender", @"%ProgramFiles%\Windows Defender\MsMpeng.exe"), "def: defender entry");
            True(DefenderActive.IsDefender("Microsoft Defender Antivirus", null), "def: defender by name");
            True(!DefenderActive.IsDefender("AhnLab V3 Endpoint Security", @"C:\Program Files\AhnLab\V3ES\x.exe"), "def: other AV");

            // 이미지 모드: 이미지를 만든 PC 이름에서는 등록하지 않음
            True(ImageMode.Waiting("REF-PC", "ref-pc"), "image: same name (any case) waits");
            True(!ImageMode.Waiting("REF-PC", "COM12-101"), "image: new name enrolls");
            True(!ImageMode.Waiting(null, "REF-PC") && !ImageMode.Waiting("", "REF-PC"), "image: not image mode");
            // 하드웨어로 판단: 이름이 같아도 다른 PC면 등록, 이름이 바뀌어도 같은 PC면 대기
            var macA = new List<string> { "00:11:22:33:44:55" };
            var macB = new List<string> { "66:77:88:99:AA:BB" };
            True(!ImageMode.Waiting("REF-PC", "UUID-A", macA, "REF-PC", "UUID-B", macB), "image: same name, other uuid → enroll");
            True(ImageMode.Waiting("REF-PC", "UUID-A", macA, "NEW-NAME", "uuid-a", macB), "image: same uuid, renamed → still waits");
            True(!ImageMode.Waiting("REF-PC", null, macA, "REF-PC", null, macB), "image: no uuid, other mac → enroll");
            True(ImageMode.Waiting("REF-PC", null, macA, "X", null, new List<string> { "66:77:88:99:AA:BB", "00:11:22:33:44:55" }), "image: shared mac → waits");
            True(ImageMode.Waiting("REF-PC", null, null, "ref-pc", null, null), "image: no hardware → name");
            True(!ImageMode.Waiting("REF-PC", null, null, "OTHER", "UUID-B", macB), "image: old state (name only), renamed → enroll");
            True(!ImageMode.Waiting(null, null, null, "REF-PC", "UUID-A", macA), "image: not image mode (hw)");

            // 하드웨어 ID
            Eq("D9BE7927-69CA-C21A-A26A-2CF05DA582E0", HardwareInfo.NormUuid(" d9be7927-69ca-c21a-a26a-2cf05da582e0 "), "uuid: normalized");
            Eq<string>(null, HardwareInfo.NormUuid("00000000-0000-0000-0000-000000000000"), "uuid: zeros");
            Eq<string>(null, HardwareInfo.NormUuid("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"), "uuid: all F");
            Eq<string>(null, HardwareInfo.NormUuid("03000200-0400-0500-0006-000700080009"), "uuid: placeholder");
            Eq<string>(null, HardwareInfo.NormUuid("To be filled by O.E.M."), "uuid: junk");
            Eq<string>(null, HardwareInfo.NormUuid(null), "uuid: null");
            Eq("00:1A:2B:3C:4D:5E", HardwareInfo.NormMac("00-1a-2b-3c-4d-5e"), "mac: normalized");
            Eq<string>(null, HardwareInfo.NormMac("00:00:00:00:00:00"), "mac: zeros");
            Eq<string>(null, HardwareInfo.NormMac("00:1A:2B"), "mac: short");
            Eq<string>(null, HardwareInfo.NormMac("00:1A:2B:3C:4D:ZZ"), "mac: not hex");
            True(HardwareInfo.IsBoardNic(@"PCI\VEN_10EC&DEV_8168\01"), "nic: pci");
            True(!HardwareInfo.IsBoardNic(@"USB\VID_0BDA&PID_8153\1") && !HardwareInfo.IsBoardNic(@"ROOT\VMWARE\0000") && !HardwareInfo.IsBoardNic(@"BTH\MS_BTHPAN\1") && !HardwareInfo.IsBoardNic(null), "nic: usb/virtual/bt excluded");
            Eq("uuid:U", HardwareInfo.MakeId("U", macA), "hwid: uuid first");
            Eq("mac:00:11:22:33:44:55", HardwareInfo.MakeId(null, macA), "hwid: mac fallback");
            Eq<string>(null, HardwareInfo.MakeId(null, new List<string>()), "hwid: none");

            // --update 버전 확인
            Eq<string>(null, ServiceTool.CheckVersions(new Version(1, 1, 0), new Version(1, 2, 1), false), "update: newer ok");
            Eq("same", ServiceTool.CheckVersions(new Version(1, 2, 1), new Version(1, 2, 1), false), "update: same refused");
            Eq("older", ServiceTool.CheckVersions(new Version(1, 2, 1), new Version(1, 1, 0), false), "update: older refused");
            Eq<string>(null, ServiceTool.CheckVersions(new Version(1, 2, 1), new Version(1, 1, 0), true), "update: --force");
            Eq<string>(null, ServiceTool.CheckVersions(null, new Version(1, 2, 1), false), "update: unknown installed → go");
            True(ServiceTool.ExeVersion(@"Z:\nope\none.exe") == null, "exe version: missing file");

            var pc1 = new AgentRecord { Hostname = "LAB-01", MachineId = "guid-a" };
            True(AgentApi.SamePc(pc1, "lab-01", "guid-a"), "re-enroll: same guid + name (any case)");
            True(!AgentApi.SamePc(pc1, "LAB-02", "guid-a"), "cloned image: same guid, other name → new PC");
            True(!AgentApi.SamePc(pc1, "LAB-01", "guid-b"), "other guid → new PC");
            True(!AgentApi.SamePc(new AgentRecord { Hostname = "X" }, "X", ""), "no guid → never replace");
            var pc2 = new AgentRecord { Hostname = "LAB-01", MachineId = "guid-a", HardwareId = "uuid:A" };
            True(AgentApi.SamePc(pc2, "LAB-01", "guid-a", "uuid:A"), "hw: same hardware → same PC");
            True(AgentApi.SamePc(pc2, "RENAMED", "guid-new", "uuid:A"), "hw: same hardware, renamed/reinstalled → same PC");
            True(!AgentApi.SamePc(pc2, "LAB-01", "guid-a", "uuid:B"), "hw: clone with same name + guid, other hardware → new PC");
            True(AgentApi.SamePc(pc1, "LAB-01", "guid-a", "uuid:A"), "hw: old record without hardware → name + guid rule");
            True(!AgentApi.SamePc(pc2, "LAB-02", "guid-a", null), "hw: old agent → name + guid rule");
            True(!AgentApi.SamePc(null, "LAB-01", "guid-a", "uuid:A"), "hw: no old record");
            Eq("cmd.kind", UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "IpAddresses", Value = "1.2.3.4" }), "kind not offered");
            Eq("cmd.value", UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "Paths", Value = "a\nb" }), "newline");
            Eq("cmd.value", UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "Paths", Value = " " }), "blank");
            Eq<string>(null, UiApi.ValidateCommand(new AgentCommand { Type = "excl.add", Kind = "Paths", Value = @"D:\Backup" }), "path ok");
            Eq("cmd.scantype", UiApi.ValidateCommand(new AgentCommand { Type = "scan", ScanType = "deep" }), "scan type");
            Eq("cmd.path", UiApi.ValidateCommand(new AgentCommand { Type = "scan", ScanType = "custom" }), "custom needs path");

            var p = new Policy { Name = "  기본  ", Exclusions = new List<PolicyExclusion> { new PolicyExclusion { Kind = "Processes", Value = " a.exe ", RealtimeOnly = true } } };
            Eq<string>(null, UiApi.ValidatePolicy(p), "policy ok");
            Eq("기본", p.Name, "name trimmed");
            Eq("a.exe", p.Exclusions[0].Value, "value trimmed");
            True(!p.Exclusions[0].RealtimeOnly, "realtime flag cleared for processes");
            Eq("pol.name", UiApi.ValidatePolicy(new Policy { Name = "" }), "empty name");
            Eq("pol.day", UiApi.ValidatePolicy(new Policy { Name = "x", Schedule = new ScheduleSpec { Day = 9, ScanType = 1 } }), "bad day");
            Eq("pol.time", UiApi.ValidatePolicy(new Policy { Name = "x", Schedule = new ScheduleSpec { Day = 0, TimeMinutes = 1440, ScanType = 1 } }), "bad time");
            Eq("cmd.scantype", UiApi.ValidatePolicy(new Policy { Name = "x", Schedule = new ScheduleSpec { Day = 0, ScanType = 3 } }), "bad scan type");
            Eq("pol.sig", UiApi.ValidatePolicy(new Policy { Name = "x", SigMaxAgeDays = -1 }), "bad sig days");

            var ips = new List<string> { "192.168.0.10" };
            True(UiApi.HostAllowed("localhost:8737", "SRV", ips), "host localhost");
            True(UiApi.HostAllowed("127.0.0.1:8737", "SRV", ips), "host loopback");
            True(UiApi.HostAllowed("[::1]:8737", "SRV", ips), "host ipv6 loopback");
            True(UiApi.HostAllowed("srv:8737", "SRV", ips), "host machine name");
            True(UiApi.HostAllowed("srv.corp.local", "SRV", ips), "host fqdn");
            True(UiApi.HostAllowed("192.168.0.10:8737", "SRV", ips), "host lan ip");
            True(!UiApi.HostAllowed("evil.example:8737", "SRV", ips), "foreign host rejected");
            True(!UiApi.HostAllowed("srvx:8737", "SRV", ips), "prefix of machine name rejected");
            True(!UiApi.HostAllowed("192.168.0.11", "SRV", ips), "other ip rejected");
            True(!UiApi.HostAllowed("", "SRV", ips), "empty host rejected");

            Eq("pw.short", UiApi.CheckPassword("1234567"), "short password");
            Eq<string>(null, UiApi.CheckPassword("12345678"), "8 chars ok");
        }

        // ----- 보호 설정·ASR·시간 제한 제외 -----
        static PrefAction FindAct(List<PrefAction> l, string name) { return l.Find(a => a.Name == name); }

        static void ProtectionTests()
        {
            // 보호 설정: 관리 시작 → 원래 값 기록 + 바꿈
            var originals = new List<PrefOriginal>();
            var pol = new Policy { Pua = 1, CpuLoad = 50, RemovableScan = true };
            var cur = new Dictionary<string, long?> { { "PUAProtection", 0 }, { "ScanAvgCPULoadFactor", 50 }, { "DisableRemovableDriveScanning", 1 }, { "EnableControlledFolderAccess", 0 } };
            List<PrefAction> acts = PrefPlan.Plan(PrefPlan.Desired(pol), cur, originals);
            Eq(2, acts.Count, "pref: two changes (cpu already 50)");
            Eq(1L, FindAct(acts, "PUAProtection").Value, "pref: pua → 1");
            Eq(0L, FindAct(acts, "DisableRemovableDriveScanning").Value, "pref: removable scan on → Disable=0");
            Eq(3, originals.Count, "pref: originals recorded for all managed (incl. unchanged)");
            Eq(0L, PrefPlan.Find(originals, "PUAProtection").Value.Value, "pref: original pua");
            True(PrefPlan.Find(originals, "EnableControlledFolderAccess") == null, "pref: unmanaged not recorded");

            // 다시 돌려도 원래 값은 처음 것 그대로
            cur["PUAProtection"] = 1; cur["DisableRemovableDriveScanning"] = 0;
            acts = PrefPlan.Plan(PrefPlan.Desired(pol), cur, originals);
            Eq(0, acts.Count, "pref: compliant → nothing");
            Eq(0L, PrefPlan.Find(originals, "PUAProtection").Value.Value, "pref: original kept");

            // 정책에서 뺌 → 되돌림 / 원래와 같으면 기록만 지움
            acts = PrefPlan.Plan(PrefPlan.Desired(new Policy { CpuLoad = 50 }), cur, originals);
            Eq(2, acts.Count, "pref: two restores");
            True(FindAct(acts, "PUAProtection").Restore && FindAct(acts, "PUAProtection").Value == 0, "pref: pua restored to 0");
            True(FindAct(acts, "DisableRemovableDriveScanning").Value == 1, "pref: removable restored");
            True(PrefPlan.Find(originals, "ScanAvgCPULoadFactor") != null, "pref: still-managed original kept");

            // 정책 해제 + 원래 값과 같음 → 할 일 없이 기록 지움
            var o2 = new List<PrefOriginal> { new PrefOriginal { Name = "ScanAvgCPULoadFactor", Value = 50 } };
            acts = PrefPlan.Plan(PrefPlan.Desired(null), new Dictionary<string, long?> { { "ScanAvgCPULoadFactor", 50 } }, o2);
            Eq(0, acts.Count, "pref: release when same → no action");
            Eq(0, o2.Count, "pref: release drops record");
            // 원래 값을 못 읽었으면 되돌리지 않음
            var o3 = new List<PrefOriginal> { new PrefOriginal { Name = "PUAProtection", Value = null } };
            Eq(0, PrefPlan.Plan(PrefPlan.Desired(null), new Dictionary<string, long?> { { "PUAProtection", 1 } }, o3).Count, "pref: unknown original → no restore");

            // ASR
            string r1 = "d4f940ab-401b-4efc-aadc-ad5f3c50688a", r2 = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
            var owned = new List<OwnedAsr>();
            var curAsr = new Dictionary<string, int> { { r2, 2 } };
            var pAsr = new Policy { Asr = new List<AsrRule> { new AsrRule { Id = r1.ToUpperInvariant(), Action = 1 }, new AsrRule { Id = r2, Action = 1 }, new AsrRule { Id = "bad", Action = 1 }, new AsrRule { Id = r1, Action = 5 } } };
            Dictionary<string, int> want = AsrPlan.Desired(pAsr);
            Eq(2, want.Count, "asr: invalid id/action dropped, id normalized");
            List<AsrAction> aa = AsrPlan.Plan(want, curAsr, owned);
            Eq(2, aa.Count, "asr: two set");
            True(owned.Find(o => o.Id == r1).Prev == null, "asr: absent rule → prev null");
            Eq(2, owned.Find(o => o.Id == r2).Prev.Value, "asr: prev action kept");
            curAsr[r1] = 1; curAsr[r2] = 1;
            Eq(0, AsrPlan.Plan(want, curAsr, owned).Count, "asr: compliant");
            aa = AsrPlan.Plan(new Dictionary<string, int>(), curAsr, owned);
            Eq(2, aa.Count, "asr: release both");
            True(aa.Find(a => a.Id == r1).Action == null && aa.Find(a => a.Id == r1).Release, "asr: added rule removed on release");
            Eq(2, aa.Find(a => a.Id == r2).Action.Value, "asr: changed rule restored");
            True(AsrRule.ValidId(r1) && !AsrRule.ValidId("d4f940ab-401b-4efc-aadc-ad5f3c50688") && !AsrRule.ValidId("d4f940ab_401b-4efc-aadc-ad5f3c50688a"), "asr: guid check");

            // 시간 제한 제외
            var timed = new List<TimedExclusion>();
            TimedPlan.Put(timed, "Paths", @"D:\Build\", 1000);
            TimedPlan.Put(timed, "Paths", @"d:\build", 5000);
            Eq(1, timed.Count, "timed: same path merged");
            Eq(5000L, timed[0].Until, "timed: extended");
            TimedPlan.Put(timed, "Paths", @"D:\Build", 2000);
            Eq(5000L, timed[0].Until, "timed: never shortened");
            Eq(0, TimedPlan.Due(timed, 4999).Count, "timed: not yet due");
            Eq(1, TimedPlan.Due(timed, 5000).Count, "timed: due");
            TimedPlan.Drop(timed, "Paths", @"D:\BUILD");
            Eq(0, timed.Count, "timed: dropped");

            // 조직 정책 감지: PUA (루트 키), ASR 규칙
            Func<string, string, object> saved = ManagedPolicy.Reader;
            try
            {
                var reg = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
                {
                    { ManagedPolicy.GpoRoot + "|PUAProtection", 1 },
                    { ManagedPolicy.AsrGpoKey + "|" + r1, "1" },
                };
                ManagedPolicy.Reader = (k, n) => { object v; return reg.TryGetValue(k + "|" + n, out v) ? v : null; };
                True(ManagedPolicy.Blocks("PUAProtection", (byte)0) != null, "gpo: pua 1 blocks 0");
                True(ManagedPolicy.Blocks("PUAProtection", (byte)1) == null, "gpo: pua 1 allows 1");
                True(ManagedPolicy.Get("EnableNetworkProtection") == null, "gpo: network protection not set");
                True(ManagedPolicy.AsrLockedBy(r1) != null, "gpo: asr rule locked");
                True(ManagedPolicy.AsrLockedBy(r2) == null, "gpo: other asr rule free");
            }
            finally { ManagedPolicy.Reader = saved; }

            // 의심스러운 제외 (교내 USB 바이러스가 넣던 값 포함)
            var usbDrives = new List<string> { "E:" };
            string win = @"C:\Windows";
            Eq("space", ExclusionRisk.Check("Paths", @"C:\Windows \System32", usbDrives, win), "risk: fake system folder (trailing space)");
            Eq("space", ExclusionRisk.Check("Paths", @"C:\Windows \System32\:{ScanTrigger:OnAccess}", usbDrives, win), "risk: fake folder, realtime-only form");
            Eq("usb", ExclusionRisk.Check("Paths", @"E:\sysvolume\", usbDrives, win), "risk: removable drive");
            Eq("root", ExclusionRisk.Check("Paths", @"C:\", usbDrives, win), "risk: whole drive");
            Eq("root", ExclusionRisk.Check("Paths", "*", usbDrives, win), "risk: star");
            Eq("system", ExclusionRisk.Check("Paths", @"c:\windows\temp", usbDrives, win), "risk: under Windows");
            Eq("wild", ExclusionRisk.Check("Paths", @"D:\*\cache", usbDrives, win), "risk: wildcard");
            Eq<string>(null, ExclusionRisk.Check("Paths", @"D:\Build", usbDrives, win), "risk: normal folder");
            Eq<string>(null, ExclusionRisk.Check("Paths", @"C:\WindowsApps", usbDrives, win), "risk: prefix is not 'under'");
            Eq("lolbin", ExclusionRisk.Check("Processes", "PowerShell.exe", usbDrives, win), "risk: system tool process");
            Eq("lolbin", ExclusionRisk.Check("Processes", @"C:\Windows\System32\printui.exe", usbDrives, win), "risk: printui by path");
            Eq<string>(null, ExclusionRisk.Check("Processes", @"C:\Tools\build.exe", usbDrives, win), "risk: normal process");
            Eq("ext", ExclusionRisk.Check("Extensions", ".VBS", usbDrives, win), "risk: script extension");
            Eq<string>(null, ExclusionRisk.Check("Extensions", "log", usbDrives, win), "risk: harmless extension");
            True(!StatusCollector.RemovableDrives().Contains((Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").ToUpperInvariant()), "system drive is never a USB drive");
            True(ExclusionRisk.IsMockName("Windows ") && ExclusionRisk.IsMockName("Program Files.") && !ExclusionRisk.IsMockName("Windows") &&
                 !ExclusionRisk.IsMockName(".") && !ExclusionRisk.IsMockName("..") && !ExclusionRisk.IsMockName("C:"), "mock folder names");

            // 정책 밖 제외 자동 제거
            var curEx = new Dictionary<string, string[]>
            {
                { "Paths", new[] { @"D:\Build", @"C:\Windows \System32", @"E:\sysvolume\", @"C:\Windows\System32" } },
                { "Processes", new[] { "build.exe" } },
                { "Extensions", new string[0] },
            };
            var allowedEx = new List<OwnedExclusion> { new OwnedExclusion { Kind = "Paths", Value = @"d:\build\" }, new OwnedExclusion { Kind = "Paths", Value = @"C:\Windows\System32" }, new OwnedExclusion { Kind = "Processes", Value = "BUILD.EXE" } };
            List<OwnedExclusion> bad = ExclusionGuard.Unauthorized(curEx, allowedEx);
            Eq(2, bad.Count, "guard: two outside exclusions");
            True(bad.Exists(b => b.Value == @"C:\Windows \System32"), "guard: fake folder not hidden by real System32 being allowed");
            True(bad.Exists(b => b.Value == @"E:\sysvolume\"), "guard: usb folder removed");
            Eq(0, ExclusionGuard.Unauthorized(null, allowedEx).Count, "guard: unreadable list → nothing");

            // 조직 정책이 넣은 제외 (지울 수 없으므로 허용)
            Func<string, string[]> savedNames = ManagedPolicy.NamesReader;
            Func<string, string, object> savedReader = ManagedPolicy.Reader;
            try
            {
                ManagedPolicy.NamesReader = k => k == ManagedPolicy.GpoRoot + @"\Exclusions\Paths" ? new[] { @"F:\Data" } : new string[0];
                ManagedPolicy.Reader = (k, n) => k == ManagedPolicy.MdmRoot && n == "ExcludedPaths" ? (object)@"G:\A|G:\B" : null;
                List<string> org = ManagedPolicy.OrgExclusions("Paths");
                Eq(3, org.Count, "org exclusions: gpo + mdm");
                True(org.Contains(@"G:\B"), "org exclusions: mdm split");
                Eq(0, ManagedPolicy.OrgExclusions("Processes").Count, "org exclusions: none for processes");
            }
            finally { ManagedPolicy.NamesReader = savedNames; ManagedPolicy.Reader = savedReader; }

            // 예전 에이전트가 받은 정책은 다시 받음 (모르는 항목을 버리고 저장했으므로)
            var ps = new AgentState { Policy = new Policy { Id = "p", Version = 2 } };
            True(AgentCore.PolicyStale(ps), "policy stale: saved by unknown (older) agent");
            ps.PolicyAgentVersion = "1.1.0";
            True(AgentCore.PolicyStale(ps), "policy stale: saved by 1.1.0");
            ps.PolicyAgentVersion = AgentCore.Version;
            True(!AgentCore.PolicyStale(ps), "policy fresh: saved by this version");
            True(!AgentCore.PolicyStale(new AgentState()), "no policy → not stale");

            // 되돌릴 것 판단
            var st = new AgentState();
            True(!st.HasChanges, "state: nothing to revert");
            st.OwnedAsr.Add(new OwnedAsr { Id = r1 });
            True(st.HasChanges, "state: asr counts as change");
            AgentState back = Json.Read<AgentState>(Json.Write(st));
            Eq(r1, back.OwnedAsr[0].Id, "state: owned asr round-trips");
            True(back.OwnedAsr[0].Prev == null, "state: null prev round-trips");
        }

        // ----- 로컬 그룹 정책 (Registry.pol·gpt.ini·ADMX) -----
        const string TestAdmx = @"<?xml version=""1.0"" encoding=""utf-8""?>
<policyDefinitions xmlns=""http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"" revision=""1.0"" schemaVersion=""1.0"">
  <policyNamespaces><target prefix=""t"" namespace=""Test.Policies"" /><using prefix=""windows"" namespace=""Microsoft.Policies.Windows"" /></policyNamespaces>
  <resources minRequiredRevision=""1.0"" />
  <supportedOn><definitions><definition name=""SUP"" displayName=""$(string.SUP)"" /></definitions></supportedOn>
  <categories>
    <category name=""Top"" displayName=""$(string.Top)""><parentCategory ref=""windows:WindowsComponents"" /></category>
    <category name=""Sub"" displayName=""$(string.Sub)""><parentCategory ref=""Top"" /></category>
  </categories>
  <policies>
    <policy name=""Simple"" class=""Machine"" displayName=""$(string.Simple)"" explainText=""$(string.Simple_Help)"" key=""Software\Policies\Test"" valueName=""Simple"">
      <parentCategory ref=""Sub"" /><supportedOn ref=""SUP"" />
    </policy>
    <policy name=""Opts"" class=""Both"" displayName=""$(string.Opts)"" presentation=""$(presentation.Opts)"" key=""Software\Policies\Test\Opts"">
      <parentCategory ref=""Top"" />
      <enabledList><item valueName=""On""><value><decimal value=""7"" /></value></item></enabledList>
      <elements>
        <enum id=""Mode"" valueName=""Mode"" required=""true""><item displayName=""$(string.A)""><value><decimal value=""1"" /></value></item><item displayName=""$(string.B)""><value><string>bee</string></value></item></enum>
        <boolean id=""Flag"" valueName=""Flag""><trueValue><decimal value=""5"" /></trueValue><falseValue><delete /></falseValue></boolean>
        <decimal id=""Num"" valueName=""Num"" minValue=""1"" maxValue=""10"" />
        <list id=""Pairs"" key=""Software\Policies\Test\Opts\Pairs"" explicitValue=""true"" />
      </elements>
    </policy>
    <policy name=""UserOnly"" class=""User"" displayName=""$(string.Simple)"" key=""Software\Policies\U"" valueName=""X""><parentCategory ref=""Top"" /></policy>
  </policies>
</policyDefinitions>";

        const string TestAdml = @"<?xml version=""1.0"" encoding=""utf-8""?>
<policyDefinitionResources xmlns=""http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"" revision=""1.0"" schemaVersion=""1.0"">
  <displayName /><description />
  <resources>
    <stringTable>
      <string id=""SUP"">Windows 10 이상</string><string id=""Top"">시험</string><string id=""Sub"">하위</string>
      <string id=""Simple"">간단한 정책</string><string id=""Simple_Help"">설명</string><string id=""Opts"">옵션 정책</string>
      <string id=""A"">가</string><string id=""B"">나</string>
    </stringTable>
    <presentationTable>
      <presentation id=""Opts""><dropdownList refId=""Mode"" defaultItem=""1"">모드</dropdownList><checkBox refId=""Flag"" defaultChecked=""true"">깃발</checkBox>
        <decimalTextBox refId=""Num"" defaultValue=""3"">숫자</decimalTextBox><listBox refId=""Pairs"">쌍</listBox><text>안내 문구</text></presentation>
    </presentationTable>
  </resources>
</policyDefinitionResources>";

        static string Show(List<RegEntry> l) { return string.Join(" ; ", l.ConvertAll(e => e.ToString()).ToArray()); }

        static void GpoTests()
        {
            // Registry.pol 쓰기·읽기
            var entries = new List<RegEntry>
            {
                new RegEntry { Key = @"Software\Policies\A", Kind = "delvals", Name = "" },
                new RegEntry { Key = @"Software\Policies\A", Name = "D", Kind = "dword", Value = "4294967295" },
                new RegEntry { Key = @"Software\Policies\A", Name = "Q", Kind = "qword", Value = "12345678901" },
                new RegEntry { Key = @"Software\Policies\A", Name = "S", Kind = "sz", Value = "한글 값" },
                new RegEntry { Key = @"Software\Policies\A", Name = "E", Kind = "expand", Value = @"%SystemRoot%\x" },
                new RegEntry { Key = @"Software\Policies\A", Name = "M", Kind = "multi", Value = "a\nb" },
                new RegEntry { Key = @"Software\Policies\A", Name = "Gone", Kind = "del" },
            };
            List<RegEntry> back = PolFile.Parse(PolFile.Build(entries));
            Eq(entries.Count, back.Count, "pol: entry count");
            True(PolPlan.SameList(entries, back), "pol: round-trip all kinds");
            Throws<InvalidDataException>(() => PolFile.Parse(new byte[] { 1, 2, 3, 4, 1, 0, 0, 0 }), "pol: bad signature");
            Eq(0, PolFile.Parse(new byte[0]).Count, "pol: empty file");

            // 합치기: 다른 항목은 그대로, 우리 항목은 원래 값을 기억했다가 되돌림
            var file = new List<RegEntry>
            {
                new RegEntry { Key = @"Software\Policies\Other", Name = "Keep", Kind = "dword", Value = "1" },
                new RegEntry { Key = @"Software\Policies\X", Name = "V", Kind = "dword", Value = "0" },
            };
            var want = new List<RegEntry>
            {
                new RegEntry { Key = @"Software\Policies\X", Name = "v", Kind = "dword", Value = "1" },
                new RegEntry { Key = @"Software\Policies\X", Name = "New", Kind = "sz", Value = "n" },
            };
            List<OwnedPol> owned;
            List<RegEntry> merged = PolPlan.Apply(file, want, new List<OwnedPol>(), out owned);
            Eq(3, merged.Count, "merge: other kept + 2 ours (same value name case-insensitive)");
            True(merged.Exists(e => e.Name == "Keep") && merged.Exists(e => e.Name == "v" && e.Value == "1"), "merge: values");
            Eq(2, owned.Count, "merge: owned");
            Eq("0", owned.Find(o => o.Id.EndsWith("|v")).Prev.Value, "merge: previous value remembered");
            True(owned.Find(o => o.Id.EndsWith("|new")).Prev == null, "merge: new entry had no previous");
            List<OwnedPol> owned2;
            List<RegEntry> again = PolPlan.Apply(merged, want, owned, out owned2);
            True(PolPlan.SameList(merged, again), "merge: idempotent");
            Eq("0", owned2.Find(o => o.Id.EndsWith("|v")).Prev.Value, "merge: first previous kept");
            List<OwnedPol> owned3;
            List<RegEntry> reverted = PolPlan.Apply(again, new List<RegEntry>(), owned2, out owned3);
            Eq(Show(file), Show(reverted), "merge: revert restores the original file");
            Eq(0, owned3.Count, "merge: nothing owned after revert");
            // "**delvals."는 같은 키의 값보다 앞에
            List<OwnedPol> o4;
            List<RegEntry> dv = PolPlan.Apply(new List<RegEntry>(), new List<RegEntry> { new RegEntry { Key = "K", Name = "a", Kind = "sz", Value = "1" }, new RegEntry { Key = "K", Kind = "delvals", Name = "" } }, new List<OwnedPol>(), out o4);
            Eq("delvals", dv[0].Kind, "merge: delvals first");
            Eq(2, PolPlan.Desired(new[] { want, new List<RegEntry> { new RegEntry { Key = @"Software\Policies\X", Name = "V", Kind = "dword", Value = "9" } } }).Count, "desired: later setting wins for same value");

            // gpt.ini
            string ini = GptIni.Update("[General]\r\ngPCMachineExtensionNames=[{F312195E-3D9D-447A-A3F5-08DFFA24735E}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]\r\nVersion=65664\r\ngPCUserExtensionNames=[{X}]\r\n");
            True(ini.Contains("Version=65665"), "gpt: machine version +1 (user part kept)");
            True(ini.Contains("gPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{F312195E-3D9D-447A-A3F5-08DFFA24735E}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"), "gpt: registry CSE added, sorted");
            True(ini.Contains("gPCUserExtensionNames=[{X}]"), "gpt: other lines kept");
            string ini0 = GptIni.Update(null);
            True(ini0.Contains("Version=1") && ini0.Contains("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"), "gpt: new file");
            Eq("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{AAA}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]", GptIni.AddExtension("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{AAA}]", LocalGpo.RegistryCse, LocalGpo.AdminTool), "gpt: tool added to existing CSE group");
            True(GptIni.Update("[General]\r\nVersion=65535\r\n").Contains("Version=1"), "gpt: machine version wraps");

            // ADMX → 목록·컴파일
            AdmxCatalog cat = Admx.Load(new List<string[]> { new[] { "test", TestAdmx, TestAdml, null } });
            Eq(0, cat.Errors.Count, "admx: no errors");
            True(cat.Policies.ContainsKey("Test.Policies:Simple") && cat.Policies.ContainsKey("Test.Policies:Opts"), "admx: machine and both-class policies");
            True(!cat.Policies.ContainsKey("Test.Policies:UserOnly"), "admx: user-only policy skipped");
            Eq("간단한 정책", cat.Policies["Test.Policies:Simple"].Name, "admx: localized name");
            Eq("Windows 10 이상", cat.Policies["Test.Policies:Simple"].SupportedOn, "admx: supported-on name");
            Eq("Test.Policies:Top", cat.Categories["Test.Policies:Sub"].Parent, "admx: unprefixed category ref");
            True(cat.Categories["Test.Policies:Top"].Parent == null, "admx: parent in another file missing → top level");
            List<RegEntry> c1;
            Eq<string>(null, Admx.Compile(cat.Policies["Test.Policies:Simple"], "enabled", null, out c1), "compile: simple enabled");
            Eq(@"Software\Policies\Test\Simple = dword:1", Show(c1), "compile: default enabled value 1");
            Admx.Compile(cat.Policies["Test.Policies:Simple"], "disabled", null, out c1);
            Eq(@"Software\Policies\Test\Simple = dword:0", Show(c1), "compile: default disabled value 0");
            AdmxPolicy opts = cat.Policies["Test.Policies:Opts"];
            Eq<string>(null, Admx.Compile(opts, "enabled", null, out c1), "compile: defaults from presentation");
            Eq(@"Software\Policies\Test\Opts\On = dword:7 ; Software\Policies\Test\Opts\Mode = sz:bee ; Software\Policies\Test\Opts\Flag = dword:5 ; Software\Policies\Test\Opts\Num = dword:3 ; Software\Policies\Test\Opts\Pairs\**delvals. = delvals:",
               Show(c1), "compile: enabledList, enum default item, boolean, decimal default, list");
            Admx.Compile(opts, "enabled", new Dictionary<string, string> { { "Mode", "0" }, { "Flag", "false" }, { "Num", "10" }, { "Pairs", "a=1\nb = two" } }, out c1);
            Eq(@"Software\Policies\Test\Opts\On = dword:7 ; Software\Policies\Test\Opts\Mode = dword:1 ; Software\Policies\Test\Opts\**del.Flag = del: ; Software\Policies\Test\Opts\Num = dword:10 ; Software\Policies\Test\Opts\Pairs\**delvals. = delvals: ; Software\Policies\Test\Opts\Pairs\a = sz:1 ; Software\Policies\Test\Opts\Pairs\b = sz:two",
               Show(c1), "compile: chosen values");
            Eq("gpo.range|Num", Admx.Compile(opts, "enabled", new Dictionary<string, string> { { "Num", "11" } }, out c1), "compile: range checked");
            Eq("gpo.choice|Mode", Admx.Compile(opts, "enabled", new Dictionary<string, string> { { "Mode", "9" } }, out c1), "compile: enum index checked");
            Eq("gpo.pair|Pairs", Admx.Compile(opts, "enabled", new Dictionary<string, string> { { "Pairs", "novalue" } }, out c1), "compile: name=value checked");
            Eq("gpo.state", Admx.Compile(opts, "maybe", null, out c1), "compile: state checked");
            Admx.Compile(opts, "disabled", null, out c1);
            Eq(@"Software\Policies\Test\Opts\**del.Mode = del: ; Software\Policies\Test\Opts\**del.Flag = del: ; Software\Policies\Test\Opts\**del.Num = del: ; Software\Policies\Test\Opts\Pairs\**delvals. = delvals:",
               Show(c1), "compile: disabled removes option values");

            // 서버가 정책을 저장할 때: 대시보드가 보낸 항목은 버리고 ADMX로 다시 만듦
            var pol = new Policy
            {
                Name = "p",
                Gpo = new List<GpoSetting>
                {
                    new GpoSetting { Id = "Test.Policies:Simple", State = "enabled", Entries = new List<RegEntry> { new RegEntry { Key = @"SYSTEM\CurrentControlSet\Services\WinDefend", Name = "Start", Kind = "dword", Value = "4" } } },
                },
            };
            Eq<string>(null, UiApi.CompileGpo(pol, cat), "save: compiled");
            Eq(@"Software\Policies\Test\Simple = dword:1", Show(pol.Gpo[0].Entries), "save: browser-sent entries replaced by ADMX result");
            Eq("간단한 정책", pol.Gpo[0].Name, "save: name from catalog");
            var bad = new Policy { Name = "p", Gpo = new List<GpoSetting> { new GpoSetting { Id = "Nope:X", State = "enabled" } } };
            True(UiApi.CompileGpo(bad, cat).StartsWith("gpo.unknown"), "save: unknown policy rejected");
            Eq("gpo.catalog", UiApi.CompileGpo(bad, null), "save: no catalog → rejected");
            var none = new Policy { Name = "p", Gpo = new List<GpoSetting>() };
            Eq<string>(null, UiApi.CompileGpo(none, null), "save: no group policy → no catalog needed");
            True(none.Gpo == null, "save: empty list → not managed");

            // 서버 PC의 실제 관리 템플릿 (있으면)
            AdmxCatalog real = Admx.Get("en-US");
            if (real.Policies.Count > 0)
            {
                True(real.Policies.Count > 1000, "real admx: many machine policies (" + real.Policies.Count + ")");
                AdmxPolicy ar;
                if (real.Policies.TryGetValue("Microsoft.Policies.AutoPlay:Autorun", out ar))
                {
                    List<RegEntry> rr;
                    Eq("gpo.required|Autorun_Box", Admx.Compile(ar, "enabled", null, out rr) ?? "gpo.required|Autorun_Box", "real admx: required dropdown needs a choice (or has a default)");
                    Eq<string>(null, Admx.Compile(ar, "enabled", new Dictionary<string, string> { { "Autorun_Box", "0" } }, out rr), "real admx: Turn off AutoPlay compiles with a choice");
                    True(rr.Exists(e => e.Name == "NoDriveTypeAutoRun" && e.Kind == "dword"), "real admx: writes NoDriveTypeAutoRun");
                }
            }
        }

        static void LocalPipeTests()
        {
            var srv = new LocalServer((q, session, user) => new LocalReply { Ok = q != null && q.Op == "status", Version = "t", Unlocked = session > 0 }, m => { });
            srv.Start();
            try
            {
                using (var c = new System.IO.Pipes.NamedPipeClientStream(".", LocalPipe.Name, System.IO.Pipes.PipeDirection.InOut))
                {
                    c.Connect(3000);
                    LocalPipe.WriteLine(c, Json.Write(new LocalReq { Op = "status" }));
                    LocalReply r = Json.Read<LocalReply>(LocalPipe.ReadLine(c, 65536));
                    Eq(true, r.Ok, "pipe: round trip");
                    Eq("t", r.Version, "pipe: reply");
                    Eq(true, r.Unlocked, "pipe: client session seen");
                }
                // 이 시험은 사용자 세션에서 도는 파이프 → 트레이는 서비스(세션 0)가 아니라 거부해야 함 (비밀번호 가로채기 방지)
                Eq(true, LocalPipe.Call(new LocalReq { Op = "status" }, 3000) == null, "pipe: tray refuses non-service server");
                Eq(Environment.UserDomainName + "\\" + Environment.UserName, LocalPipe.SessionUser(System.Diagnostics.Process.GetCurrentProcess().SessionId), "pipe: session user name (unicode)");
            }
            finally { srv.Stop(); }
        }

        static void MaintTests()
        {
            Eq(0L, MaintPlan.WaitMs(4), "wait: first four free");
            Eq(60000L, MaintPlan.WaitMs(5), "wait: 5th = 1 min");
            Eq(120000L, MaintPlan.WaitMs(6), "wait: doubles");
            Eq(3600000L, MaintPlan.WaitMs(40), "wait: capped at 1 h");
            var saved = new Dictionary<string, List<string>> { { "Paths", new List<string> { @"C:\A", @"C:\B" } }, { "Processes", new List<string>() } };
            var now = new Dictionary<string, string[]> { { "Paths", new[] { @"c:\a", @"C:\New" } }, { "Processes", new[] { "x.exe" } } };
            ExclusionPlan p = MaintPlan.Restore(saved, now);
            Eq(2, p.Remove.Count, "restore: removes added");
            Eq(@"C:\New", p.Remove[0].Value, "restore: added path");
            Eq("x.exe", p.Remove[1].Value, "restore: added process");
            Eq(1, p.Add.Count, "restore: re-adds removed");
            Eq(@"C:\B", p.Add[0].Value, "restore: removed path");
            Eq(0, MaintPlan.Restore(null, now).Add.Count + MaintPlan.Restore(null, now).Remove.Count, "restore: nothing saved = nothing");
            Eq(0, MaintPlan.Restore(saved, null).Remove.Count, "restore: unreadable now = nothing");

            var asrSaved = new Dictionary<string, int> { { "aaaa", 1 }, { "bbbb", 2 } };
            var asrNow = new Dictionary<string, int> { { "AAAA", 2 }, { "cccc", 1 } };
            Dictionary<string, int?> ra = MaintPlan.RestoreAsr(asrSaved, asrNow);
            Eq(3, ra.Count, "asr restore: three changes");
            Eq((int?)1, ra["aaaa"], "asr restore: action back (case-insensitive id)");
            Eq((int?)null, ra["cccc"], "asr restore: new rule removed");
            Eq((int?)2, ra["bbbb"], "asr restore: removed rule re-added");
            Eq(0, MaintPlan.RestoreAsr(asrSaved, new Dictionary<string, int>(asrSaved)).Count, "asr restore: unchanged = nothing");
            Eq(true, MaintPlan.ValidPref("PUAProtection", 2), "pref ok");
            Eq(false, MaintPlan.ValidPref("PUAProtection", 3), "pref range");
            Eq(false, MaintPlan.ValidPref("ScanAvgCPULoadFactor", 50), "pref not offered in tray");
            Eq(true, MaintPlan.ValidAsr("56a863a9-875e-4185-98a7-b882c64b5ce5", "6"), "asr ok");
            Eq(false, MaintPlan.ValidAsr("x", "1"), "asr bad id");
            Eq(false, MaintPlan.ValidAsr("56a863a9-875e-4185-98a7-b882c64b5ce5", "3"), "asr bad action");

            var pol = new List<RegEntry> { new RegEntry { Key = SmartScreenPlan.SysKey, Name = "EnableSmartScreen", Kind = "dword", Value = "1" },
                                           new RegEntry { Key = SmartScreenPlan.SysKey, Name = "ShellSmartScreenLevel", Kind = "sz", Value = "Warn" },
                                           new RegEntry { Key = @"Software\Other", Name = "X", Kind = "dword", Value = "1" } };
            List<RegEntry> off = SmartScreenPlan.WithSmartScreen(pol, false, 0);
            Eq(true, off.Exists(e => e.Name == "EnableSmartScreen" && e.Value == "0"), "ss off: value 0");
            Eq(true, off.Exists(e => e.Name == "ShellSmartScreenLevel" && e.Kind == "del"), "ss off: level deleted");
            Eq(true, off.Exists(e => e.Name == "X"), "ss: other entries kept");
            Eq(1, SmartScreenPlan.WithSmartScreen(pol, false, null).Count, "ss none: both removed");
            Eq(true, SmartScreenPlan.Entries(new Policy { HideVirusUi = true }).Exists(SmartScreenPlan.IsVirusUi), "hide virus ui entry");
        }

        static void SetupBundleTests()
        {
            byte[] exe = { 0x4D, 0x5A, 1, 2, 3, 4, 5 };
            int len;
            Eq(true, SetupBundle.Read(exe, out len) == null, "bundle: plain exe has none");
            Eq(exe.Length, len, "bundle: plain exe length");
            byte[] b = SetupBundle.Make(exe, new SetupConfig { Server = "10.0.0.5:8737", Code = "K7QM-3XPA-9F2B", Image = true });
            SetupConfig c = SetupBundle.Read(b, out len);
            Eq("10.0.0.5:8737", c.Server, "bundle: server");
            Eq("K7QM-3XPA-9F2B", c.Code, "bundle: code");
            Eq(true, c.Image, "bundle: image");
            Eq(exe.Length, len, "bundle: original length");
            byte[] b2 = SetupBundle.Make(b, new SetupConfig { Server = "auto", Code = "AAAA-BBBB-CCCC" });
            Eq("AAAA-BBBB-CCCC", SetupBundle.Read(b2, out len).Code, "bundle: remake replaces");
            Eq(exe.Length, len, "bundle: remake keeps exe");
            b2[b2.Length - 9] ^= 0x7F;   // 길이 바이트 훼손
            Eq(true, SetupBundle.Read(b2, out len) == null, "bundle: corrupt length rejected");
            var lan = System.Net.IPAddress.Parse("192.168.0.10");
            Eq(true, Web.AgentIpAllowed(null, lan), "agent ip: unset allows all");
            Eq(true, Web.AgentIpAllowed("192.168.0.10", lan), "agent ip: chosen");
            Eq(false, Web.AgentIpAllowed("192.168.0.10", System.Net.IPAddress.Parse("100.71.213.29")), "agent ip: other refused");
            Eq(true, Web.AgentIpAllowed("192.168.0.10", System.Net.IPAddress.Loopback), "agent ip: loopback ok");
            Eq(true, Web.AgentIpAllowed("192.168.0.10", lan.MapToIPv6()), "agent ip: v4-mapped");
            var m24 = System.Net.IPAddress.Parse("255.255.255.0");
            Eq(true, Web.SameSubnet(System.Net.IPAddress.Parse("192.168.0.77"), lan, m24), "subnet: same");
            Eq(false, Web.SameSubnet(System.Net.IPAddress.Parse("192.168.1.77"), lan, m24), "subnet: other");
            Eq(0, Web.AddrRank("192.168.0.10"), "addr rank: lan");
            Eq(0, Web.AddrRank("172.20.1.1"), "addr rank: 172.16/12");
            Eq(2, Web.AddrRank("100.71.213.29"), "addr rank: tailscale/cgnat after lan");
            Eq(1, Web.AddrRank("100.20.0.1"), "addr rank: 100.x outside cgnat");
            Eq(9, Web.AddrRank("169.254.3.4"), "addr rank: link-local dropped");
            Eq(true, UiApi.ValidServer("192.168.0.10:8737"), "server ok: ip:port");
            Eq(true, UiApi.ValidServer("pd-server"), "server ok: host");
            Eq(false, UiApi.ValidServer("a b"), "server bad: space");
            Eq(false, UiApi.ValidServer("x\"&y"), "server bad: quote");
        }

        static void JsonTests()
        {
            var p = new Policy { Id = "p1", Name = "정책", Version = 3, Schedule = new ScheduleSpec { Day = 2, TimeMinutes = 150, ScanType = 2 }, Exclusions = new List<PolicyExclusion> { new PolicyExclusion { Kind = "Paths", Value = @"D:\a", RealtimeOnly = true } } };
            Policy back = Json.Read<Policy>(Json.Write(p));
            Eq("정책", back.Name, "unicode name");
            Eq(150, back.Schedule.TimeMinutes, "nested");
            Eq(@"D:\a", back.Exclusions[0].Value, "backslash");
            Policy old = Json.Read<Policy>("{\"Id\":\"p\",\"Name\":\"old\",\"Version\":1}");
            True(old.Pua == null && old.Cfa == null && old.RemovableScan == null && old.Asr == null && old.CfaApps == null, "old policy → new settings not managed");
            Policy np = Json.Read<Policy>(Json.Write(new Policy { Name = "n", Pua = 0, RemovableScan = false, Asr = new List<AsrRule> { new AsrRule { Id = "x", Action = 6 } } }));
            True(np.Pua == 0 && np.RemovableScan == false && np.Asr[0].Action == 6, "new settings round-trip (0/false kept, not null)");

            // 전원이 갑자기 꺼져 본 파일이 0으로 찬 경우 → .bak에서 읽음
            string dir = Path.Combine(Path.GetTempPath(), "pd-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string f = Path.Combine(dir, "agent.json");
                Files.WriteAtomic(f, Json.Write(new AgentState { AgentId = "first", MacKey = "m" }));
                Files.WriteAtomic(f, Json.Write(new AgentState { AgentId = "second", MacKey = "m" }));
                True(File.Exists(f + ".bak") && !File.Exists(f + ".tmp"), "write: backup kept, no tmp left");
                string from; bool damaged;
                Eq("second", Files.ReadJson<AgentState>(f, out from, out damaged).AgentId, "read: main file");
                Eq(f, from, "read: from main");
                File.WriteAllBytes(f, new byte[4096]);   // 0으로 찬 파일
                AgentState got = Files.ReadJson<AgentState>(f, out from, out damaged);
                Eq("first", got == null ? null : got.AgentId, "read: zero-filled main → backup");
                Eq(f + ".bak", from, "read: from backup");
                File.WriteAllText(f + ".bak", "{\"AgentId\":\"tru");
                True(Files.ReadJson<AgentState>(f, out from, out damaged) == null && damaged, "read: all damaged → null + damaged");
                File.Delete(f); File.Delete(f + ".bak");
                True(Files.ReadJson<AgentState>(f, out from, out damaged) == null && !damaged, "read: no file → not damaged");
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
            var st = new AgentState { AgentId = "a", MacKey = "m", TimedOffUntil = 123 };
            string j = Json.Write(st);
            True(j.IndexOf("Enrolled", StringComparison.Ordinal) < 0, "computed property not saved");
            Eq(123L, Json.Read<AgentState>(j).TimedOffUntil.Value, "nullable long");
        }

        // ----- 통합 -----
        static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int p = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return p;
        }

        class Ui
        {
            readonly string baseUrl;
            readonly CookieContainer jar = new CookieContainer();
            public string Csrf;
            public Ui(string baseUrl) { this.baseUrl = baseUrl; }

            public int Call(string method, string path, string body, out string text, string host = null, bool csrf = true)
            {
                var req = (HttpWebRequest)WebRequest.Create(baseUrl + path);
                req.Method = method;
                req.Proxy = null;
                req.CookieContainer = jar;
                req.Timeout = 10000;
                if (host != null) req.Host = host;
                if (body != null)
                {
                    req.ContentType = "application/json";
                    if (csrf && Csrf != null) req.Headers["X-PD-CSRF"] = Csrf;
                    byte[] b = Encoding.UTF8.GetBytes(body);
                    using (Stream s = req.GetRequestStream()) s.Write(b, 0, b.Length);
                }
                HttpWebResponse resp;
                try { resp = (HttpWebResponse)req.GetResponse(); }
                catch (WebException ex) { resp = (HttpWebResponse)ex.Response; if (resp == null) throw; }
                using (resp)
                using (var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    text = sr.ReadToEnd();
                    return (int)resp.StatusCode;
                }
            }

            public Dictionary<string, object> Json(string method, string path, object body, out int status)
            {
                string text;
                status = Call(method, path, body == null ? (method == "POST" ? "{}" : null) : PolicyDrop.Json.Write(body), out text);
                try { return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text); } catch { return null; }
            }
        }

        static void IntegrationTests()
        {
            string dir = Path.Combine(Path.GetTempPath(), "PolicyDropTest-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            ServerProgram.LogDir = dir;
            int port = FreePort();
            string server = "localhost:" + port;
            var store = new Store(dir);
            store.Open();
            store.Config.Port = port;   // 알리는 주소에 붙는 포트
            var agents = new AgentApi(store);
            var ui = new UiApi(store, agents);
            var web = new WebHost(agents, ui);
            web.Start("http://localhost:" + port + "/");
            try
            {
                var u = new Ui("http://localhost:" + port);
                int status;
                string text;

                // 화면·Host 검사
                Eq(200, u.Call("GET", "/", null, out text), "index served");
                True(text.Contains("app.js"), "index has script");
                Eq(200, u.Call("GET", "/app.js", null, out text), "app.js served");
                Eq(404, u.Call("GET", "/../config.json", null, out text), "no path traversal");
                True(u.Call("GET", "/api/ui/session", null, out text, "evil.example") >= 400, "foreign Host rejected (DNS rebinding)");

                // 처음 설정 → 로그인
                var s = u.Json("GET", "/api/ui/session", null, out status);
                True((bool)s["Setup"], "setup needed first");
                Eq(401, u.Call("GET", "/api/ui/overview", null, out text), "api needs login");
                u.Json("POST", "/api/ui/setup", new { Password = "short" }, out status);
                Eq(400, status, "short password rejected");
                s = u.Json("POST", "/api/ui/setup", new { Password = "test-password-1" }, out status);
                Eq(200, status, "setup ok");
                u.Csrf = s["Csrf"] as string;
                u.Json("POST", "/api/ui/setup", new { Password = "another-pass" }, out status);
                Eq(409, status, "setup only once");
                Eq(200, u.Call("GET", "/api/ui/overview", null, out text), "logged in after setup");

                var u2 = new Ui("http://localhost:" + port);
                u2.Json("POST", "/api/ui/login", new { Password = "wrong-password" }, out status);
                Eq(403, status, "wrong password");
                s = u2.Json("POST", "/api/ui/login", new { Password = "test-password-1" }, out status);
                Eq(200, status, "login ok");
                u2.Csrf = s["Csrf"] as string;

                // CSRF
                string csrf = u.Csrf;
                u.Csrf = null;
                u.Json("POST", "/api/ui/enroll/create", new { Hours = 1, MaxUses = 0 }, out status);
                Eq(403, status, "POST without CSRF header rejected");
                u.Csrf = csrf;

                // 등록 코드 → 에이전트 등록
                s = u.Json("POST", "/api/ui/enroll/create", new { Hours = 1, MaxUses = 1, Note = "test" }, out status);
                Eq(200, status, "code created");
                string code = s["Code"] as string;

                var tx = new Transport();
                var bad = new AgentState { PendingCode = "0000-0000-0000" };
                Throws<AuthException>(() => tx.Enroll(server, bad), "wrong code rejected");

                var st = new AgentState { PendingCode = code };
                tx.Enroll(server, st);
                True(st.Enrolled, "agent enrolled");
                Eq<string>(null, st.PendingCode, "code cleared after enroll");
                var st2 = new AgentState { PendingCode = code };
                Throws<AuthException>(() => tx.Enroll(server, st2), "single-use code used up");

                // 첫 동기화: 상태 보내기
                SyncResponse r = tx.Sync(server, st, new SyncRequest
                {
                    Status = new AgentStatus { Hostname = "TESTPC", Rtp = "on", SigVersion = "1.2.3.4" },
                    Events = new List<AgentEvent> { new AgentEvent { Time = Time.NowMs(), Type = "agent.start", Value = "1.0.0", By = "agent" } },
                });
                True(r != null && r.Commands.Count == 0, "first sync, no commands");
                Eq("same", r.PolicyState, "no policy");
                var ov = u.Json("GET", "/api/ui/overview", null, out status);
                var list = (System.Collections.ArrayList)ov["Agents"];
                Eq(1, list.Count, "agent listed");
                var a0 = (Dictionary<string, object>)list[0];
                True((bool)a0["Online"], "agent online");
                string agentId = a0["Id"] as string;
                Eq(st.AgentId, agentId, "same id");

                // 기다리는 동기화가 명령을 바로 받는지
                var sw = Stopwatch.StartNew();
                var waitTask = System.Threading.Tasks.Task.Run(() => tx.Sync(server, st, new SyncRequest { Wait = true }));
                System.Threading.Thread.Sleep(500);
                s = u.Json("POST", "/api/ui/command", new { AgentIds = new[] { agentId }, Command = new { Type = "rtp.off", Minutes = 30 } }, out status);
                Eq(200, status, "command queued");
                r = waitTask.Result;
                True(sw.ElapsedMilliseconds < 5000, "long poll woke up on new command (" + sw.ElapsedMilliseconds + " ms)");
                Eq(1, r.Commands.Count, "command delivered");
                Eq("rtp.off", r.Commands[0].Type, "command type");
                Eq(30, r.Commands[0].Minutes, "command minutes");
                string cmdId = r.Commands[0].Id;

                // 확인 전에는 다시 보냄, 확인하면 안 보냄
                r = tx.Sync(server, st, new SyncRequest());
                Eq(1, r.Commands.Count, "redelivered until acked");
                r = tx.Sync(server, st, new SyncRequest { Acks = new List<string> { cmdId } });
                Eq(0, r.Commands.Count, "not resent after ack");
                tx.Sync(server, st, new SyncRequest { Results = new List<CommandResult> { new CommandResult { Id = cmdId, Ok = false, Error = "E_TAMPER" } } });
                var det = u.Json("GET", "/api/ui/agent?id=" + agentId, null, out status);
                var cmds = (System.Collections.ArrayList)det["Commands"];
                var c0 = (Dictionary<string, object>)cmds[0];
                Eq("failed", c0["State"] as string, "result recorded");
                Eq("E_TAMPER", c0["Error"] as string, "error recorded");
                Eq(1, ((System.Collections.ArrayList)det["Events"]).Count, "event stored");
                var evr = u.Json("GET", "/api/ui/events?agent=" + agentId + "&days=all", null, out status);
                Eq(1, ((System.Collections.ArrayList)evr["Events"]).Count, "events API reads day files");
                Eq(90, (int)evr["RetentionDays"], "default retention 90 days");

                u.Json("POST", "/api/ui/command", new { AgentIds = new[] { agentId }, Command = new { Type = "excl.add", Kind = "Paths", Value = "a\nb" } }, out status);
                Eq(400, status, "invalid command rejected by server");

                // 정책
                s = u.Json("POST", "/api/ui/policy/save", new
                {
                    Policy = new { Name = "기본", EnforceRealtime = true, Exclusions = new[] { new { Kind = "Paths", Value = @"D:\Backup", RealtimeOnly = true } }, SigMaxAgeDays = 3 },
                    AgentIds = new[] { agentId },
                }, out status);
                Eq(200, status, "policy saved");
                string pid = s["Id"] as string;
                Eq(1, (int)s["Version"], "version 1");
                r = tx.Sync(server, st, new SyncRequest());
                Eq("set", r.PolicyState, "policy sent");
                Eq("기본", r.Policy.Name, "policy content");
                r = tx.Sync(server, st, new SyncRequest { PolicyId = pid, PolicyVersion = 1 });
                Eq("same", r.PolicyState, "policy in sync");
                u.Json("POST", "/api/ui/assign", new { AgentIds = new[] { agentId }, PolicyId = (string)null }, out status);
                r = tx.Sync(server, st, new SyncRequest { PolicyId = pid, PolicyVersion = 1 });
                Eq("none", r.PolicyState, "policy removed");

                // 서버 주소 알리기: 처음엔 목록을 보내고, 같은 표식을 보내면 다시 보내지 않음
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, ExtraAddrs = new[] { "10.9.9.9", "pd-new" }, AutoAddrs = false, AutoUpdate = false }, out status);
                Eq(200, status, "settings with addresses saved");
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, ExtraAddrs = new[] { "a b" }, AutoAddrs = false, AutoUpdate = false }, out status);
                Eq(400, status, "bad address rejected");
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, AutoAddrs = false, AutoUpdate = false, EventRetentionDays = 5000 }, out status);
                Eq(400, status, "retention over 3650 rejected");
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, AutoAddrs = false, AutoUpdate = false, EventRetentionDays = 30 }, out status);
                Eq(30, (int)u.Json("GET", "/api/ui/settings", null, out status)["EventRetentionDays"], "retention saved");
                Eq(10, (int)u.Json("GET", "/api/ui/settings", null, out status)["EventMaxGB"], "default log cap 10 GB (kept when not sent)");
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, AutoAddrs = false, AutoUpdate = false, EventMaxGB = -1 }, out status);
                Eq(400, status, "negative log cap rejected");
                u.Json("POST", "/api/ui/settings", new { AllowRemoteDashboard = false, Discovery = false, AutoAddrs = false, AutoUpdate = false, EventMaxGB = 0 }, out status);
                Eq(0, (int)u.Json("GET", "/api/ui/settings", null, out status)["EventMaxGB"], "log cap 0 = no limit saved");
                r = tx.Sync(server, st, new SyncRequest());
                Eq("10.9.9.9:" + port + "|pd-new:" + port, r.Servers == null ? "(none)" : string.Join("|", r.Servers.ToArray()), "server list sent with configured port");
                string srvTag = r.ServersTag;
                r = tx.Sync(server, st, new SyncRequest { ServersTag = srvTag });
                True(r.Servers == null && r.ServersTag == srvTag, "same tag → list not resent");
                var setv = u.Json("GET", "/api/ui/settings", null, out status);
                Eq(1, (int)setv["AgentsWithAddrs"], "settings: agent has the list");

                // 업데이트 요청: 서버 옆 에이전트 exe(빌드 결과가 있으면 복사)의 버전·해시를 서명된 응답으로 받음
                string agentExe = Path.Combine(Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName), "PolicyDrop.Agent.exe");
                string built = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(agentExe), @"..\..\bin\PolicyDrop.Agent.exe"));
                if (File.Exists(built))
                {
                    File.Copy(built, agentExe, true);
                    r = tx.Sync(server, st, new SyncRequest { ServersTag = srvTag, Status = new AgentStatus { AgentVersion = "1.0.0", Hostname = "T" } });
                    True(r.Update == null, "no update offered unless requested or auto");
                    s = u.Json("POST", "/api/ui/agent/upgrade", new { AgentIds = new[] { agentId } }, out status);
                    Eq(1, (int)s["Requested"], "upgrade requested");
                    r = tx.Sync(server, st, new SyncRequest { ServersTag = srvTag });
                    True(r.Update != null, "update offered after request");
                    byte[] dl = Transport.Download(server.StartsWith("http") ? server + Proto.DownloadPath : "http://" + server + Proto.DownloadPath, 64L * 1024 * 1024);
                    Eq(r.Update.Size, (long)dl.Length, "download size matches");
                    Eq(r.Update.Sha256, Crypto.Hex(Crypto.Sha256(dl)).ToLowerInvariant(), "download hash matches signed hash");
                    True(AgentCore.AcceptUpdate(r.Update, "1.0.0"), "agent would accept it");
                    r = tx.Sync(server, st, new SyncRequest { ServersTag = srvTag, Status = new AgentStatus { AgentVersion = r.Update.Version, Hostname = "T" } });
                    True(r.Update == null, "request cleared once the agent reports the new version");
                    File.Delete(agentExe);
                }
                else Console.WriteLine("      (skipped update download test: build bin\\PolicyDrop.Agent.exe first)");

                // 로컬 그룹 정책: 서버 PC의 ADMX로 항목을 만들어 정책에 실음
                if (Admx.Get("en-US").Policies.ContainsKey("Microsoft.Policies.AutoPlay:Autorun"))
                {
                    s = u.Json("POST", "/api/ui/policy/save", new
                    {
                        Policy = new
                        {
                            Name = "GPO", EnforceRealtime = false,
                            Gpo = new[] { new { Id = "Microsoft.Policies.AutoPlay:Autorun", State = "enabled", Values = new Dictionary<string, string> { { "Autorun_Box", "0" } },
                                                Entries = new[] { new { Key = @"SYSTEM\Evil", Name = "X", Kind = "dword", Value = "1" } } } },
                        },
                    }, out status);
                    Eq(200, status, "policy with group policy saved");
                    string gpid = s["Id"] as string;
                    u.Json("POST", "/api/ui/assign", new { AgentIds = new[] { agentId }, PolicyId = gpid }, out status);
                    r = tx.Sync(server, st, new SyncRequest { ServersTag = srvTag });
                    Eq("set", r.PolicyState, "gpo policy sent");
                    List<RegEntry> ge = r.Policy.Gpo[0].Entries;
                    True(ge.Exists(e => e.Name == "NoDriveTypeAutoRun") && !ge.Exists(e => e.Key == @"SYSTEM\Evil"), "agent gets ADMX entries, not the browser-sent ones");
                    var gt = u.Json("GET", "/api/ui/gpo/policy?lang=ko&id=Microsoft.Policies.AutoPlay:Autorun", null, out status);
                    Eq(200, status, "gpo policy details");
                    u.Json("POST", "/api/ui/gpo/compile", new { Id = "Microsoft.Policies.AutoPlay:Autorun", State = "enabled", Values = new Dictionary<string, string> { { "Autorun_Box", "99" } } }, out status);
                    Eq(400, status, "gpo compile validates choices");
                    u.Json("POST", "/api/ui/assign", new { AgentIds = new[] { agentId }, PolicyId = "" }, out status);
                    u.Json("POST", "/api/ui/policy/delete", new { Id = gpid }, out status);
                }

                // 그룹: 위 그룹에 정책 → 하위 그룹의 PC가 물려받음
                s = u.Json("POST", "/api/ui/group/save", new { Name = "본관", ParentId = "", PolicyId = pid }, out status);
                Eq(200, status, "group created");
                string g1 = s["Id"] as string;
                s = u.Json("POST", "/api/ui/group/save", new { Name = "컴퓨터실1", ParentId = g1, PolicyId = "" }, out status);
                string g2 = s["Id"] as string;
                u.Json("POST", "/api/ui/group/save", new { Name = "컴퓨터실1", ParentId = g1, PolicyId = "" }, out status);
                Eq(400, status, "duplicate sibling name rejected");
                u.Json("POST", "/api/ui/group/save", new { Id = g1, Name = "본관", ParentId = g2, PolicyId = pid }, out status);
                Eq(400, status, "moving a group under its own child rejected");
                u.Json("POST", "/api/ui/group/move", new { AgentIds = new[] { agentId }, GroupId = g2 }, out status);
                Eq(200, status, "pc moved to group");
                r = tx.Sync(server, st, new SyncRequest());
                Eq("set", r.PolicyState, "inherited policy sent");
                Eq(pid, r.Policy.Id, "inherited from parent group");
                var ovg = u.Json("GET", "/api/ui/overview", null, out status);
                var ag0 = (Dictionary<string, object>)((System.Collections.ArrayList)ovg["Agents"])[0];
                Eq("group", ag0["PolicyFrom"] as string, "overview: policy from group");
                Eq("본관", ag0["PolicyFromGroup"] as string, "overview: from which group");
                Eq("본관 / 컴퓨터실1", ag0["GroupPath"] as string, "overview: group path");
                // PC에 "정책 없음"을 직접 지정하면 그룹 정책보다 우선
                u.Json("POST", "/api/ui/assign", new { AgentIds = new[] { agentId }, PolicyId = "-" }, out status);
                r = tx.Sync(server, st, new SyncRequest { PolicyId = pid, PolicyVersion = 1 });
                Eq("none", r.PolicyState, "explicit none overrides group");
                u.Json("POST", "/api/ui/assign", new { AgentIds = new[] { agentId }, PolicyId = "" }, out status);
                r = tx.Sync(server, st, new SyncRequest());
                Eq("set", r.PolicyState, "back to inheriting");
                // 그룹을 지우면 PC는 위 그룹으로 → 여전히 물려받음
                u.Json("POST", "/api/ui/group/delete", new { Id = g2 }, out status);
                Eq(200, status, "group deleted");
                r = tx.Sync(server, st, new SyncRequest { PolicyId = pid, PolicyVersion = 1 });
                Eq("same", r.PolicyState, "pc moved up, still inherits");
                u.Json("POST", "/api/ui/group/delete", new { Id = g1 }, out status);
                r = tx.Sync(server, st, new SyncRequest { PolicyId = pid, PolicyVersion = 1 });
                Eq("none", r.PolicyState, "no group left → no policy");

                // 재전송 공격: 같은 봉인 메시지를 두 번
                byte[] enc = Convert.FromBase64String(st.EncKey), mac = Convert.FromBase64String(st.MacKey);
                byte[] msg = Crypto.Seal(enc, mac, "req", Crypto.U(st.AgentId + "|" + Proto.SyncPath), Encoding.UTF8.GetBytes("{}"), Time.NowMs(), Crypto.RandomBytes(16));
                Eq(200, RawPost(server, st.AgentId, msg), "sealed request accepted once");
                Eq(401, RawPost(server, st.AgentId, msg), "replayed request rejected");
                byte[] forged = (byte[])msg.Clone();
                forged[forged.Length - 1] ^= 1;
                Eq(401, RawPost(server, st.AgentId, forged), "forged mac rejected");
                Eq(401, RawPost(server, "nobody", msg), "unknown agent rejected");

                // 응답 위조: 다른 키로 봉인된 응답은 에이전트가 거부 (키를 바꿔 확인)
                var wrong = new AgentState { AgentId = st.AgentId, EncKey = st.EncKey, MacKey = Convert.ToBase64String(Crypto.RandomBytes(32)) };
                Throws<AuthException>(() => tx.Sync(server, wrong, new SyncRequest()), "agent with wrong key rejected");

                // 해제: 명령 → 결과 → 목록에서 지워짐
                u.Json("POST", "/api/ui/agent/delete", new { Ids = new[] { agentId }, Mode = "wipe" }, out status);
                Eq(400, status, "unknown remove mode rejected");
                u.Json("POST", "/api/ui/agent/delete", new { Ids = new[] { "nope" }, Mode = "forget" }, out status);
                Eq(404, status, "remove: no matching PC");
                s = u.Json("POST", "/api/ui/agent/delete", new { Ids = new[] { agentId, "nope" }, Mode = "unenroll" }, out status);
                Eq(200, status, "unenroll queued (bulk form)");
                Eq(1, (int)s["Count"], "bulk: unknown ids ignored");
                s = u.Json("POST", "/api/ui/agent/delete", new { Id = agentId, Mode = "unenroll" }, out status);
                Eq(0, (int)s["Count"], "bulk: second unenroll not queued twice");
                r = tx.Sync(server, st, new SyncRequest());
                Eq(1, r.Commands.FindAll(c => c.Type == "unenroll").Count, "only one unenroll command");
                Eq("unenroll", r.Commands[0].Type, "unenroll delivered");
                tx.Sync(server, st, new SyncRequest { Acks = new List<string> { r.Commands[0].Id }, Results = new List<CommandResult> { new CommandResult { Id = r.Commands[0].Id, Ok = true } } });
                ui.CleanupUnenrolled();
                ov = u.Json("GET", "/api/ui/overview", null, out status);
                Eq(0, ((System.Collections.ArrayList)ov["Agents"]).Count, "agent removed after unenroll");
                Throws<AuthException>(() => tx.Sync(server, st, new SyncRequest()), "removed agent rejected");

                // 이미지 코드 + 승인 대기: 폐기할 때까지, 승인 필요, 들어갈 그룹
                s = u.Json("POST", "/api/ui/group/save", new { Name = "실습실", ParentId = "", PolicyId = "" }, out status);
                string labGroup = s["Id"] as string;
                s = u.Json("POST", "/api/ui/enroll/create", new { Hours = 0, MaxUses = 0, Note = "image", RequireApproval = true, GroupId = labGroup }, out status);
                Eq(200, status, "image code created");
                string imgCode = s["Code"] as string;
                var info = u.Json("GET", "/api/ui/enroll", null, out status);
                var code0 = (Dictionary<string, object>)((System.Collections.ArrayList)info["Codes"])[0];
                True((bool)code0["Never"] && (bool)code0["RequireApproval"] && (bool)code0["Active"], "image code: never expires, approval, active");
                Eq("실습실", code0["Group"] as string, "image code: group");
                var ast = new AgentState { Server = server, PendingCode = imgCode };
                tx.Enroll(server, ast);
                True(ast.Enrolled && ast.ApprovalPending, "enrolled but awaiting approval");
                r = tx.Sync(server, ast, new SyncRequest { Status = new AgentStatus { Hostname = "IMG-01", OsName = "Windows 11", AgentVersion = AgentCore.Version } });
                True(r.Pending && r.PolicyState == "same" && r.Commands.Count == 0 && r.Update == null, "pending agent gets nothing");
                ov = u.Json("GET", "/api/ui/overview", null, out status);
                Eq(0, ((System.Collections.ArrayList)ov["Agents"]).Count, "pending PC not in the PC list");
                Eq(1, (int)ov["PendingApprovals"], "pending count");
                info = u.Json("GET", "/api/ui/enroll", null, out status);
                var appr = (Dictionary<string, object>)((System.Collections.ArrayList)info["Approvals"])[0];
                string apprId = appr["Id"] as string;
                Eq("실습실", appr["GroupPath"] as string, "pending PC goes into the code's group");
                Eq("Windows 11", appr["OsName"] as string, "pending PC shows its status");
                s = u.Json("POST", "/api/ui/command", new { AgentIds = new[] { apprId }, Command = new { Type = "refresh" } }, out status);
                Eq(0, ((System.Collections.ArrayList)s["Created"]).Count, "no commands to a pending PC");
                s = u.Json("POST", "/api/ui/enroll/approve", new { AgentIds = new[] { apprId }, GroupId = "" }, out status);
                Eq(1, (int)s["Count"], "approved");
                r = tx.Sync(server, ast, new SyncRequest());
                True(!r.Pending, "approved agent is no longer pending");
                ov = u.Json("GET", "/api/ui/overview", null, out status);
                var apAgent = (Dictionary<string, object>)((System.Collections.ArrayList)ov["Agents"])[0];
                Eq(labGroup, apAgent["GroupId"] as string, "approved PC in the code's group");
                Eq(0, (int)ov["PendingApprovals"], "nothing pending after approval");
                // 거부: 목록에서 지워지고 그 에이전트는 거부됨 (같은 PC로 다시 등록 → 승인 필요 코드라 다시 대기)
                var bst = new AgentState { Server = server, PendingCode = imgCode };
                tx.Enroll(server, bst);
                True(bst.ApprovalPending, "re-enroll with an approval code waits again");
                info = u.Json("GET", "/api/ui/enroll", null, out status);
                string rejId = ((Dictionary<string, object>)((System.Collections.ArrayList)info["Approvals"])[0])["Id"] as string;
                s = u.Json("POST", "/api/ui/enroll/reject", new { AgentIds = new[] { rejId } }, out status);
                Eq(1, (int)s["Count"], "rejected");
                Throws<AuthException>(() => tx.Sync(server, bst, new SyncRequest()), "rejected agent refused");
                u.Json("POST", "/api/ui/enroll/approve", new { AgentIds = new[] { "nope" }, GroupId = "missing-group" }, out status);
                Eq(404, status, "approve into unknown group rejected");

                // 저장·다시 열기
                store.SaveNow();
                var again = new Store(dir);
                again.Open();
                True(again.Policies.ContainsKey(pid), "policy persisted");
                True(!string.IsNullOrEmpty(again.Config.PasswordHash), "password persisted");
                True(again.Audit.Count > 0, "audit persisted");
                again.Close();

                // 저장 실패 → 다시 저장하도록 dirty 유지
                using (new FileStream(Path.Combine(dir, "config.json.tmp"), FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    store.SaveNow();
                    True(store.Dirty, "failed save stays dirty");
                }
                store.SaveNow();
                True(!store.Dirty, "retry clears dirty");

                // 백업 (실행 중) → 다른 데이터 폴더로 되돌림, 이전 데이터는 따로 남음
                string bdir = dir + "-bk", target = dir + "-restore";
                try
                {
                    store.AddAudit("local", "before.backup", null);   // events/audit .jsonl이 있어야 복사 확인이 됨
                    string bk = ServerProgram.Backup(dir, bdir);
                    Eq(File.ReadAllText(Path.Combine(dir, "config.json")), File.ReadAllText(Path.Combine(bk, "config.json")), "backup has config");
                    True(File.Exists(Path.Combine(bk, "audit.jsonl")), "backup has audit");
                    Directory.CreateDirectory(target);
                    File.WriteAllText(Path.Combine(target, "config.json"), "{}");
                    string kept = ServerProgram.Restore(bk, target);
                    Eq("{}", File.ReadAllText(Path.Combine(kept, "config.json")), "old data kept aside");
                    var restored = new Store(target);
                    restored.Open();
                    True(restored.Policies.ContainsKey(pid), "restored policy loads");
                    restored.Close();
                    Throws<IOException>(() => ServerProgram.Restore(bdir, target), "non-backup folder refused");
                    True(File.Exists(Path.Combine(target, "config.json")), "refused restore leaves data");

                    // 대시보드 백업 (서버 PC = localhost)
                    True((bool)u.Json("GET", "/api/ui/settings", null, out status)["Local"], "settings: opened on server PC");
                    u.Json("POST", "/api/ui/backup", new { Folder = @"..\x" }, out status);
                    Eq(400, status, "dashboard backup: relative path refused");
                    u.Json("POST", "/api/ui/backup", new { Folder = @"\\nas\share" }, out status);
                    Eq(400, status, "dashboard backup: network path refused");
                    var bres = u.Json("POST", "/api/ui/backup", new { Folder = dir + "-web" }, out status);
                    Eq(200, status, "dashboard backup ok");
                    True(File.Exists(Path.Combine((string)bres["Path"], "config.json")), "dashboard backup has config");
                    True(store.Audit.Exists(a => a.Action == "backup"), "dashboard backup audited");
                }
                finally
                {
                    foreach (string d in Directory.GetDirectories(Path.GetDirectoryName(dir), Path.GetFileName(dir) + "-*"))
                        try { Directory.Delete(d, true); } catch { }
                }

                // 로그아웃
                u.Json("POST", "/api/ui/logout", null, out status);
                Eq(401, u.Call("GET", "/api/ui/overview", null, out text), "logged out");
            }
            finally
            {
                web.Stop();
                store.Close();
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        static int RawPost(string server, string agentId, byte[] body)
        {
            var req = (HttpWebRequest)WebRequest.Create(ServerAddr.Url(server, Proto.SyncPath));
            req.Method = "POST";
            req.Proxy = null;
            req.Headers[Proto.AgentHeader] = agentId;
            using (Stream s = req.GetRequestStream()) s.Write(body, 0, body.Length);
            try { using (var r = (HttpWebResponse)req.GetResponse()) return (int)r.StatusCode; }
            catch (WebException ex) { var r = ex.Response as HttpWebResponse; if (r == null) throw; using (r) return (int)r.StatusCode; }
        }
    }
}
