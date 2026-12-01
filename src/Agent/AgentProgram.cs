using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace PolicyDrop.Agent
{
    class AgentService : ServiceBase
    {
        AgentCore core;

        public AgentService()
        {
            ServiceName = AgentCore.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandleSessionChangeEvent = true;
        }

        // 로그오프·화면 잠금·원격 연결 끊김 → 그 세션의 관리자 로그인을 끝냄
        protected override void OnSessionChange(SessionChangeDescription d)
        {
            if (core == null) return;
            switch (d.Reason)
            {
                case SessionChangeReason.SessionLogoff: core.SessionEnded(d.SessionId, "logoff"); break;
                case SessionChangeReason.SessionLock: core.SessionEnded(d.SessionId, "screenlock"); break;
                case SessionChangeReason.ConsoleDisconnect:
                case SessionChangeReason.RemoteDisconnect: core.SessionEnded(d.SessionId, "disconnect"); break;
            }
        }

        protected override void OnStart(string[] args)
        {
            core = new AgentCore();
            core.Start();
            ThreadPool.QueueUserWorkItem(_ => { try { ServiceTool.Protect(ServiceName); } catch { } });   // 자기보호 (README)
        }

        protected override void OnStop() { if (core != null) core.Stop(); }
        protected override void OnShutdown() { if (core != null) core.Stop(); }
    }

    static class AgentInstaller
    {
        public static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PolicyDrop\Agent"); }
        }

        public static string InstalledExe { get { return Path.Combine(InstallDir, "PolicyDrop.Agent.exe"); } }

        const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", RunValue = "PolicyDrop Tray";

        // 모든 사용자가 로그온할 때 트레이 아이콘을 띄움
        public static void SetTrayAutostart(bool on)
        {
            using (var k = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64).CreateSubKey(RunKey))
            {
                if (on) k.SetValue(RunValue, "\"" + InstalledExe + "\" --tray");
                else k.DeleteValue(RunValue, false);
            }
        }

        // 실행 중인 트레이(설치 폴더의 exe·업데이트 전 .old)를 끝냄
        static void StopTrays()
        {
            ServiceTool.KillByPath(InstalledExe);
            ServiceTool.KillByPath(InstalledExe + ".old");
        }

        // 관리자 권한 폴더(Program Files)에 복사해 서비스로 등록. 일반 사용자가 실행 파일을 바꿔치기하지 못하게
        // image = true: 이미지를 만들 PC에서 실행. 이 PC 이름에서는 등록하지 않고, 복제한 PC(이름이 다름)에서 등록
        public static int Install(string server, string code, bool image)
        {
            string norm = Crypto.NormCode(code);
            if (norm.Length != 12)
            {
                Console.WriteLine(Tr.T("등록 코드가 올바르지 않습니다 (12자리, 예: K7QM-3XPA-9F2B).", "Invalid enrollment code (12 characters, e.g. K7QM-3XPA-9F2B)."));
                return 2;
            }
            if (string.IsNullOrEmpty(server)) server = "auto";

            if (ServiceTool.Exists(AgentCore.ServiceName))
            {
                Console.WriteLine(Tr.T("기존 에이전트를 멈추고 다시 설치합니다...", "Stopping the existing agent and reinstalling..."));
                ServiceTool.StopAndWait(AgentCore.ServiceName);
                ServiceTool.Delete(AgentCore.ServiceName);
                Thread.Sleep(1000);
            }

            string self = Process.GetCurrentProcess().MainModule.FileName;
            Directory.CreateDirectory(InstallDir);
            if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(InstalledExe), StringComparison.OrdinalIgnoreCase))
            {
                StopTrays();   // 실행 중인 트레이가 exe를 잡고 있으면 덮어쓸 수 없음
                // 설치 파일이면 붙은 설정(등록 코드)은 빼고 복사 → 설치된 exe는 서버의 에이전트와 같음
                byte[] exe = File.ReadAllBytes(self);
                int len;
                SetupBundle.Read(exe, out len);
                using (var f = new FileStream(InstalledExe, FileMode.Create, FileAccess.Write)) f.Write(exe, 0, len);
            }

            // 이전 상태는 정리하되, 이전 에이전트가 바꾼 것은 먼저 되돌림
            AgentState old = AgentState.Load();
            var log = new FileLog(Path.Combine(AgentState.Dir, "agent.log"));
            if (old.Enrolled || old.HasChanges) AgentCore.Revert(old, log);

            var st = new AgentState
            {
                Server = server, PendingCode = Crypto.FormatCode(norm), LastEventRecord = -1,
                ImageHost = image ? Environment.MachineName : null,
                ImageUuid = image ? HardwareInfo.Uuid : null,
                ImageMacs = image ? HardwareInfo.Macs : null,
            };
            st.Save();

            Firewall(InstalledExe);
            ServiceTool.Create(AgentCore.ServiceName, "PolicyDrop Agent",
                "PolicyDrop 에이전트 — LAN의 PolicyDrop 서버가 이 PC의 Microsoft Defender를 관리합니다. / Lets the PolicyDrop server on the LAN manage Microsoft Defender on this PC.",
                InstalledExe);
            ServiceTool.Start(AgentCore.ServiceName);
            Console.WriteLine(Tr.T("설치했습니다: ", "Installed: ") + InstalledExe);
            try
            {
                SetTrayAutostart(true);
                Process.Start(InstalledExe, "--tray");   // 지금 로그온한 사용자에게도 바로
            }
            catch (Exception ex) { Console.WriteLine(Tr.T("트레이 아이콘을 등록하지 못했습니다: ", "Could not register the tray icon: ") + ex.Message); }
            if (image)
            {
                Console.WriteLine(Tr.T("이미지 모드: 이 PC(" + Environment.MachineName + ")에서는 등록하지 않습니다.",
                                       "Image mode: this PC (" + Environment.MachineName + ") will not enroll."));
                Console.WriteLine(Tr.T("이 PC의 하드웨어: ", "This PC's hardware: ") + (HardwareInfo.Id ?? Tr.T("(읽을 수 없음 — 컴퓨터 이름으로 구분)", "(unreadable — falls back to the computer name)")));
                Console.WriteLine(Tr.T("이 이미지로 만든 PC는 처음 시작할 때 서버에 등록합니다 (컴퓨터 이름이 같아도 하드웨어가 다르면 등록).",
                                       "PCs made from this image enroll on first start (by hardware, even if the computer name is the same)."));
                return 0;
            }
            Console.WriteLine(Tr.T("서버에 등록하는 중...", "Enrolling with the server..."));

            for (int i = 0; i < 30; i++)
            {
                Thread.Sleep(1000);
                AgentState now = AgentState.Load();
                if (now.Enrolled)
                {
                    Console.WriteLine(Tr.T("등록했습니다. 서버: ", "Enrolled. Server: ") + now.LastGoodServer);
                    if (now.ApprovalPending)
                        Console.WriteLine(Tr.T("관리자 승인을 기다립니다. 대시보드 'PC 추가' 탭에서 승인하면 관리가 시작됩니다.",
                                               "Awaiting approval. Approve it on the dashboard's 'Add PCs' tab to start managing it."));
                    return 0;
                }
            }
            Console.WriteLine(Tr.T("아직 등록되지 않았습니다. 서버 주소·등록 코드·방화벽(TCP " + Proto.DefaultPort + ", UDP " + Proto.DefaultDiscoveryPort + ")을 확인하세요.",
                                   "Not enrolled yet. Check the server address, enrollment code and firewall (TCP " + Proto.DefaultPort + ", UDP " + Proto.DefaultDiscoveryPort + ")."));
            Console.WriteLine(Tr.T("기록: ", "Log: ") + Path.Combine(AgentState.Dir, "agent.log"));
            Console.WriteLine(Tr.T("에이전트는 계속 다시 시도합니다.", "The agent keeps retrying."));
            return 1;
        }

        const string FwOut = "PolicyDrop Agent (TCP out)", FwIn = "PolicyDrop Agent (UDP discovery reply)";

        // 에이전트 허용 규칙: 서버로 나가는 TCP, LAN 찾기 응답(서버의 UDP 포트에서 오는 것만). 나가는 연결을 막는 정책인 PC 대비
        static void Firewall(string exe)
        {
            FirewallRemove();
            string fw = Shell.Sys("netsh.exe");
            string o1, o2;
            int r1 = Shell.Run(fw, "advfirewall firewall add rule name=\"" + FwOut + "\" dir=out action=allow protocol=TCP program=\"" + exe + "\" profile=any", out o1);
            int r2 = Shell.Run(fw, "advfirewall firewall add rule name=\"" + FwIn + "\" dir=in action=allow protocol=UDP remoteport=" + Proto.DefaultDiscoveryPort + " program=\"" + exe + "\" profile=any", out o2);
            Console.WriteLine(r1 == 0 && r2 == 0 ? Tr.T("방화벽 규칙을 넣었습니다.", "Added firewall rules.")
                                                 : Tr.T("방화벽 규칙을 넣지 못했습니다: ", "Could not add firewall rules: ") + (r1 != 0 ? o1 : o2));
        }

        static void FirewallRemove()
        {
            string fw = Shell.Sys("netsh.exe");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"" + FwOut + "\"");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"" + FwIn + "\"");
        }

        // 이 exe에 붙은 설치 설정 (대시보드에서 받은 설치 파일). 없으면 null
        public static SetupConfig Embedded()
        {
            try
            {
                int len;
                return SetupBundle.Read(File.ReadAllBytes(Process.GetCurrentProcess().MainModule.FileName), out len);
            }
            catch { return null; }
        }

        // 설치 파일을 더블클릭했을 때: 관리자가 아니면 UAC로 다시 실행하고, 붙은 서버·코드로 설치
        public static int Setup(SetupConfig c, bool pause)
        {
            int rc;
            if (!Shell.IsAdmin())
            {
                try
                {
                    var psi = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "--setup --pause") { UseShellExecute = true, Verb = "runas" };
                    using (Process p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }   // 결과는 새 창에서 보여 줌
                }
                catch (Win32Exception)
                {
                    Console.WriteLine(Tr.T("관리자 권한이 필요합니다. 권한 요청을 허용해야 설치됩니다.", "Administrator rights are required. Allow the prompt to install."));
                    rc = 5;
                }
            }
            else
            {
                Console.WriteLine("PolicyDrop Agent " + AgentCore.Version + Tr.T(" 설치 — 서버: ", " setup — server: ") + (c.Server ?? "auto") + (c.Image ? Tr.T(" (이미지 모드)", " (image mode)") : ""));
                try { rc = Install(c.Server, c.Code, c.Image); }
                catch (Exception ex) { Console.WriteLine(Tr.T("실패: ", "Failed: ") + ex.Message); rc = 1; }
            }
            if (pause)
            {
                Console.WriteLine();
                Console.WriteLine(Tr.T("Enter를 누르면 닫습니다.", "Press Enter to close."));
                Console.ReadLine();
            }
            return rc;
        }

        // 설치된 에이전트를 이 exe로 바꿈. 등록·정책·끄기 예약은 agent.json에 그대로 남음
        public static int Update(bool force)
        {
            string self = Process.GetCurrentProcess().MainModule.FileName;
            string err = ServiceTool.UpdateFiles(AgentCore.ServiceName, InstallDir, new[] { self }, force, Console.WriteLine);
            if (err != null) { Console.WriteLine(Tr.T("업데이트 실패: ", "Update failed: ") + err); return 1; }
            Console.WriteLine(Tr.T("업데이트했습니다: PolicyDrop Agent ", "Updated: PolicyDrop Agent ") + AgentCore.Version);
            return 0;
        }

        // 자동 업데이트의 두 번째 단계. 내려받아 확인한 exe(%ProgramData%\PolicyDrop\Agent\update)에서 실행됨.
        // 서비스를 멈추고 설치 폴더의 exe를 바꾼 뒤 다시 시작. 실패하면 이전 파일로 되돌림 (기록: update.log)
        public static int SelfUpdate()
        {
            var log = new FileLog(Path.Combine(AgentState.Dir, "update.log"));
            try
            {
                if (!Shell.IsAdmin()) { log.Write("self-update: administrator rights required"); return 5; }
                string self = Process.GetCurrentProcess().MainModule.FileName;
                log.Write("self-update to " + AgentCore.Version + " from " + self);
                Thread.Sleep(2000);   // 부른 서비스가 결과를 남길 틈
                string err = ServiceTool.UpdateFiles(AgentCore.ServiceName, InstallDir, new[] { self }, false, m => log.Write("  " + m));
                log.Write(err == null ? "self-update done: " + AgentCore.Version : "self-update failed: " + err);
                return err == null ? 0 : 1;
            }
            catch (Exception ex)
            {
                log.Write("self-update error: " + ex.Message);
                try { ServiceTool.Start(AgentCore.ServiceName); } catch { }   // 서비스가 멈춘 채로 남지 않게
                return 1;
            }
        }

        public static int Uninstall()
        {
            if (ServiceTool.Exists(AgentCore.ServiceName))
            {
                ServiceTool.StopAndWait(AgentCore.ServiceName);
                ServiceTool.Delete(AgentCore.ServiceName);
            }
            AgentState st = AgentState.Load();
            var log = new FileLog(Path.Combine(AgentState.Dir, "agent.log"));
            AgentCore.Revert(st, log);
            AgentState.Delete();
            FirewallRemove();
            try { SetTrayAutostart(false); } catch { }
            StopTrays();
            Console.WriteLine(Tr.T("에이전트를 제거했습니다. 이 에이전트가 끈 실시간 보호를 켜고, 정책으로 넣은 제외를 지웠습니다.",
                                   "Agent removed. Real-time protection turned off by the agent was turned back on, and policy exclusions were removed."));
            Console.WriteLine(Tr.T("서버 대시보드에서도 이 PC를 삭제하세요.", "Also delete this PC in the server dashboard."));

            string self = Process.GetCurrentProcess().MainModule.FileName;
            if (self.StartsWith(InstallDir, StringComparison.OrdinalIgnoreCase))
            {
                Process.Start(new ProcessStartInfo(Shell.Sys("cmd.exe"), "/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"" + InstallDir + "\"") { UseShellExecute = false, CreateNoWindow = true });
            }
            else if (Directory.Exists(InstallDir))
            {
                try { Directory.Delete(InstallDir, true); } catch { }
            }
            return 0;
        }

        public static int Status()
        {
            AgentState st = AgentState.Load();
            Version inst = ServiceTool.ExeVersion(InstalledExe);
            Console.WriteLine("PolicyDrop Agent");
            Console.WriteLine(Tr.T("설치된 에이전트: ", "Installed agent: ") + (inst == null ? (File.Exists(InstalledExe) ? "?" : Tr.T("없음", "none")) : inst.ToString(3)) + "  (" + InstalledExe + ")");
            Console.WriteLine(Tr.T("이 파일: ", "This file: ") + AgentCore.Version);
            Console.WriteLine(Tr.T("서비스: ", "Service: ") + (ServiceTool.Exists(AgentCore.ServiceName) ? Tr.T("설치됨", "installed") : Tr.T("없음", "not installed")));
            Console.WriteLine(Tr.T("서버 설정: ", "Server setting: ") + (st.Server ?? "-"));
            Console.WriteLine(Tr.T("연결된 서버: ", "Connected server: ") + (st.LastGoodServer ?? "-"));
            Console.WriteLine(Tr.T("등록: ", "Enrolled: ") + (st.Enrolled ? st.AgentId + (st.ApprovalPending ? Tr.T(" (관리자 승인 대기)", " (awaiting approval)") : "")
                : ImageMode.Waiting(st.ImageHost, st.ImageUuid, st.ImageMacs, Environment.MachineName, HardwareInfo.Uuid, HardwareInfo.Macs) ? Tr.T("이미지 모드 — 이미지를 만든 PC라 등록하지 않음", "image mode — not enrolling on the PC the image was made on")
                : Tr.T("아직 (코드 대기)", "not yet (pending code)")));
            Console.WriteLine(Tr.T("하드웨어: ", "Hardware: ") + (HardwareInfo.Id ?? "-") + (HardwareInfo.Macs.Count > 0 ? "  MAC " + string.Join(", ", HardwareInfo.Macs.ToArray()) : ""));
            Console.WriteLine(Tr.T("정책: ", "Policy: ") + (st.Policy != null ? st.Policy.Name + " v" + st.Policy.Version : "-"));
            if (st.TimedOffUntil.HasValue)
                Console.WriteLine(Tr.T("실시간 보호 다시 켜짐: ", "Real-time protection back on at: ") + Time.FromMs(st.TimedOffUntil.Value).ToLocalTime().ToString("yyyy-MM-dd HH:mm"));
            if (st.OffIndefinite) Console.WriteLine(Tr.T("실시간 보호: 서버가 꺼 둠 (직접 켤 때까지)", "Real-time protection: turned off by the server (until turned on)"));
            Console.WriteLine(Tr.T("기록: ", "Log: ") + Path.Combine(AgentState.Dir, "agent.log"));
            return 0;
        }
    }

    static class AgentProgram
    {
        static void Usage()
        {
            Console.WriteLine("PolicyDrop Agent " + AgentCore.Version);
            Console.WriteLine();
            Console.WriteLine(Tr.T("사용법:", "Usage:"));
            Console.WriteLine("  PolicyDrop.Agent.exe --install --code XXXX-XXXX-XXXX [--server <host[:port]> | --server auto] [--image]");
            Console.WriteLine(Tr.T("    --image: 배포 이미지를 만들 PC에서. 이 PC에서는 등록하지 않고, 복제한 PC가 새 이름으로 처음 시작할 때 등록",
                                   "    --image: on the PC you capture an image from. Does not enroll here; clones enroll on first start under a new name"));
            Console.WriteLine("  PolicyDrop.Agent.exe --update [--force] " + Tr.T("(설치된 에이전트를 이 버전으로 바꿈, 등록 유지. 같거나 오래된 버전이면 --force 필요)", "(replace the installed agent with this version, stays enrolled; --force for same/older)"));
            Console.WriteLine("  PolicyDrop.Agent-Setup-....exe [--setup] " + Tr.T("(대시보드에서 받은 설치 파일: 더블클릭하거나 배포 도구에서 관리자로 --setup)", "(setup file from the dashboard: double-click, or --setup as admin from a deployment tool)"));
            Console.WriteLine("  PolicyDrop.Agent.exe --tray       " + Tr.T("(트레이 아이콘, 로그온할 때 자동 실행)", "(tray icon, starts at sign-in)"));
            Console.WriteLine("  PolicyDrop.Agent.exe --uninstall");
            Console.WriteLine("  PolicyDrop.Agent.exe --status");
            Console.WriteLine("  PolicyDrop.Agent.exe --run        " + Tr.T("(서비스 없이 콘솔에서 실행, 시험용)", "(run in this console without the service, for testing)"));
            Console.WriteLine();
            Console.WriteLine(Tr.T("  --server 를 빼거나 auto 로 두면 LAN에서 서버를 찾습니다 (UDP " + Proto.DefaultDiscoveryPort + ").",
                                   "  Omit --server or use auto to find the server on the LAN (UDP " + Proto.DefaultDiscoveryPort + ")."));
        }

        static string Arg(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }

        static bool Has(string[] args, string name)
        {
            foreach (string a in args) if (string.Equals(a, name, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        static int Main(string[] args)
        {
            // 서비스가 내려받은 새 exe로 자기를 바꿀 때 (서비스에서 띄우므로 대화형이 아님 → 서비스 실행보다 먼저 봄)
            if (args.Length == 1 && args[0] == "--self-update") return AgentInstaller.SelfUpdate();
            if (args.Length == 1 && args[0] == "--tray") return TrayProgram.Run();
            if (!Environment.UserInteractive)
            {
                ServiceBase.Run(new AgentService());
                return 0;
            }
            try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }

            // 대시보드에서 받은 설치 파일: 더블클릭(인자 없음)이면 설치 후 창을 잡아 둠, 배포 도구는 관리자로 --setup
            if (args.Length == 0 || Has(args, "--setup"))
            {
                SetupConfig sc = AgentInstaller.Embedded();
                if (sc != null) return AgentInstaller.Setup(sc, args.Length == 0 || Has(args, "--pause"));
                if (Has(args, "--setup")) { Console.WriteLine(Tr.T("이 파일에는 설치 설정이 없습니다. 대시보드 'PC 추가'에서 설치 파일을 받으세요.", "This file has no setup settings. Download a setup file from the dashboard's 'Add PCs' tab.")); return 2; }
            }
            if (args.Length == 0 || Has(args, "--help") || Has(args, "/?")) { Usage(); return 0; }
            if (Has(args, "--status")) return AgentInstaller.Status();
            if (!Shell.IsAdmin())
            {
                Console.WriteLine(Tr.T("관리자 권한이 필요합니다. 관리자 명령 프롬프트에서 실행하세요.", "Administrator rights are required. Run from an elevated command prompt."));
                return 5;
            }
            try
            {
                if (Has(args, "--install")) return AgentInstaller.Install(Arg(args, "--server"), Arg(args, "--code"), Has(args, "--image"));
                if (Has(args, "--update")) return AgentInstaller.Update(Has(args, "--force"));
                if (Has(args, "--uninstall")) return AgentInstaller.Uninstall();
                if (Has(args, "--run"))
                {
                    if (ServiceTool.Exists(AgentCore.ServiceName))
                        Console.WriteLine(Tr.T("주의: 서비스도 설치되어 있습니다. 같은 상태 파일을 쓰므로 서비스를 멈춘 뒤 시험하세요.", "Note: the service is installed too. Stop it first; both use the same state file."));
                    var core = new AgentCore();
                    core.Start();
                    Console.WriteLine(Tr.T("실행 중입니다. 끝내려면 Enter.", "Running. Press Enter to stop."));
                    Console.ReadLine();
                    core.Stop();
                    return 0;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(Tr.T("실패: ", "Failed: ") + ex.Message);
                return 1;
            }
            Usage();
            return 2;
        }
    }
}
