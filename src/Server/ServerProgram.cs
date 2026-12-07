using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.ServiceProcess;
using System.Threading;

namespace PolicyDrop.Server
{
    class ServerCore
    {
        public Store Store;
        AgentApi agents;
        UiApi ui;
        WebHost web;
        Discovery discovery;
        Timer housekeeping;
        readonly object discGate = new object();

        public int Port { get { return Store.Config.Port; } }

        public void Start(int? portOverride)
        {
            Store = new Store(Store.Dir);
            Store.Open();
            if (portOverride.HasValue && portOverride.Value != Store.Config.Port)
            {
                lock (Store.Gate) Store.Config.Port = portOverride.Value;
                Store.SaveNow();
            }
            agents = new AgentApi(Store);
            ui = new UiApi(Store, agents);
            web = new WebHost(agents, ui);
            web.Start(Store.Config.Port);
            ApplyDiscovery();
            housekeeping = new Timer(_ => { try { ui.CleanupUnenrolled(); } catch { } }, null, 5000, 5000);
            ServerProgram.Log("PolicyDrop Server " + ServerProgram.Version + " listening on port " + Store.Config.Port +
                              " (" + string.Join(", ", Web.LocalIPv4().ToArray()) + "), data " + Store.Dir);
        }

        public void ApplyDiscovery()
        {
            lock (discGate)
            {
                bool on;
                int udpPort, port;
                string only;
                lock (Store.Gate) { on = Store.Config.Discovery; udpPort = Store.Config.DiscoveryPort; port = Store.Config.Port; only = Store.Config.AgentIp; }
                if (discovery != null) { discovery.Stop(); discovery = null; }
                if (!on) return;
                try
                {
                    discovery = new Discovery();
                    discovery.Start(udpPort, port, only);
                }
                catch (Exception ex)
                {
                    discovery = null;
                    ServerProgram.Log("LAN discovery (UDP " + udpPort + ") unavailable: " + ex.Message);
                }
            }
        }

        public void Stop()
        {
            if (housekeeping != null) housekeeping.Dispose();
            if (agents != null) agents.SignalAll();
            lock (discGate) if (discovery != null) discovery.Stop();
            if (web != null) web.Stop();
            if (Store != null) Store.Close();
            ServerProgram.Log("stopped");
        }
    }

    class ServerService : ServiceBase
    {
        public ServerService()
        {
            ServiceName = ServerProgram.ServiceName;
            CanStop = true;
            CanShutdown = true;
        }

        protected override void OnStart(string[] args)
        {
            ServerProgram.Core = new ServerCore();
            ServerProgram.Core.Start(null);
        }

        protected override void OnStop() { ServerProgram.Core.Stop(); }
        protected override void OnShutdown() { ServerProgram.Core.Stop(); }
    }

    static class ServerProgram
    {
        public const string Version = "1.10.0";
        public const string ServiceName = "PolicyDropServer";
        public static ServerCore Core;
        static FileLog log;
        public static string LogDir = Store.Dir;   // 시험에서 바꿈

        public static void Log(string msg)
        {
            if (log == null)
            {
                try { Files.EnsureSecureDir(LogDir); } catch { }   // 관리자가 아닌 명령줄에서도 기록 때문에 죽지 않게 (어차피 쓰지 못함)
                log = new FileLog(Path.Combine(LogDir, "server.log"));
            }
            log.Write(msg);
        }

        public static string InstallDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"PolicyDrop\Server"); }
        }

        static string SelfPath { get { return Process.GetCurrentProcess().MainModule.FileName; } }

        // 대시보드에서 내려받게 할 에이전트 (서버 exe와 같은 폴더)
        public static string AgentExePath()
        {
            string p = Path.Combine(Path.GetDirectoryName(SelfPath), "PolicyDrop.Agent.exe");
            return File.Exists(p) ? p : null;
        }

        static void Usage()
        {
            Console.WriteLine("PolicyDrop Server " + Version);
            Console.WriteLine();
            Console.WriteLine(Tr.T("사용법:", "Usage:"));
            Console.WriteLine("  PolicyDrop.Server.exe                 " + Tr.T("콘솔에서 실행 (관리자)", "run in this console (administrator)"));
            Console.WriteLine("  PolicyDrop.Server.exe --install [--port N]   " + Tr.T("서비스로 설치·시작, 방화벽 규칙(LAN만) 추가", "install and start as a service, add firewall rules (LAN only)"));
            Console.WriteLine("  PolicyDrop.Server.exe --update [--force] " + Tr.T("설치된 서버를 이 버전으로 바꿈 (데이터·설정 유지. 같거나 오래된 버전이면 --force 필요)", "replace the installed server with this version (keeps data and settings; --force for same/older)"));
            Console.WriteLine("  PolicyDrop.Server.exe --uninstall     " +Tr.T("서비스·방화벽 규칙 제거 (데이터는 남김)", "remove the service and firewall rules (keeps data)"));
            Console.WriteLine("  PolicyDrop.Server.exe --reset-password " + Tr.T("대시보드 비밀번호 지우기 → 서버 PC에서 새로 정함", "clear the dashboard password → set a new one on the server PC"));
            Console.WriteLine("  PolicyDrop.Server.exe --backup <" + Tr.T("폴더", "folder") + ">   " + Tr.T("데이터를 그 폴더 안 날짜 이름 폴더로 복사 (서비스 실행 중에도 됨)", "copy the data into a dated folder inside it (works while running)"));
            Console.WriteLine("  PolicyDrop.Server.exe --restore <" + Tr.T("백업 폴더", "backup folder") + ">   " + Tr.T("백업으로 데이터 되돌림 (지금 데이터는 따로 남김)", "put a backup back (current data is kept aside)"));
            Console.WriteLine();
            Console.WriteLine(Tr.T("데이터: ", "Data: ") + Store.Dir);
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
            // 서비스는 인자 없이 시작됨. SYSTEM 예약 작업(--backup)도 UserInteractive가 false라 인자로 구분
            if (!Environment.UserInteractive && args.Length == 0)
            {
                ServiceBase.Run(new ServerService());
                return 0;
            }
            try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
            if (Has(args, "--help") || Has(args, "/?")) { Usage(); return 0; }
            if (!Shell.IsAdmin())
            {
                Console.WriteLine(Tr.T("관리자 권한이 필요합니다. 관리자 명령 프롬프트에서 실행하세요.", "Administrator rights are required. Run from an elevated command prompt."));
                return 5;
            }

            int? port = null;
            int pv;
            string ps = Arg(args, "--port");
            if (ps != null)
            {
                if (!int.TryParse(ps, out pv) || pv < 1 || pv > 65535) { Console.WriteLine("--port 1-65535"); return 2; }
                port = pv;
            }

            try
            {
                if (Has(args, "--update")) return Update(Has(args, "--force"));
                if (Has(args, "--install")) return Install(port);
                if (Has(args, "--uninstall")) return Uninstall();
                if (Has(args, "--reset-password")) return ResetPassword();
                if (Has(args, "--backup") || Has(args, "--restore"))
                {
                    string b = Arg(args, "--backup"), r = Arg(args, "--restore");
                    if (b == null && r == null) { Usage(); return 2; }
                    return b != null ? BackupCmd(b) : RestoreCmd(r);
                }
                return RunConsole(port);
            }
            catch (HttpListenerException ex)
            {
                Console.WriteLine(Tr.T("포트를 열 수 없습니다: ", "Cannot open the port: ") + ex.Message);
                Console.WriteLine(Tr.T("서비스로 이미 실행 중이면 먼저 멈추세요: sc stop " + ServiceName, "If the service is already running, stop it first: sc stop " + ServiceName));
                return 1;
            }
            catch (Exception ex)
            {
                Console.WriteLine(Tr.T("실패: ", "Failed: ") + ex.Message);
                return 1;
            }
        }

        static int RunConsole(int? port)
        {
            if (ServiceTool.Exists(ServiceName))
                Console.WriteLine(Tr.T("주의: 서비스도 설치되어 있습니다. 같은 데이터를 쓰므로 서비스를 멈춘 뒤 실행하세요.", "Note: the service is installed too. Stop it first; both use the same data."));
            Core = new ServerCore();
            Core.Start(port);
            Console.WriteLine();
            Console.WriteLine(Tr.T("대시보드: ", "Dashboard: ") + "http://localhost:" + Core.Port + "/");
            Console.WriteLine(Tr.T("끝내려면 Enter.", "Press Enter to stop."));
            Console.ReadLine();
            Core.Stop();
            return 0;
        }

        static void Firewall(int port, int udpPort, string exe)
        {
            string fw = Shell.Sys("netsh.exe");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"PolicyDrop Server (TCP)\"");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"PolicyDrop Server (UDP discovery)\"");
            // 같은 서브넷에서만 (remoteip=localsubnet)
            Shell.Run(fw, "advfirewall firewall add rule name=\"PolicyDrop Server (TCP)\" dir=in action=allow protocol=TCP localport=" + port + " remoteip=localsubnet profile=any");
            Shell.Run(fw, "advfirewall firewall add rule name=\"PolicyDrop Server (UDP discovery)\" dir=in action=allow protocol=UDP localport=" + udpPort + " remoteip=localsubnet program=\"" + exe + "\" profile=any");
        }

        static int Install(int? port)
        {
            if (ServiceTool.Exists(ServiceName))
            {
                Console.WriteLine(Tr.T("기존 서비스를 멈추고 다시 설치합니다...", "Stopping the existing service and reinstalling..."));
                ServiceTool.StopAndWait(ServiceName);
                ServiceTool.Delete(ServiceName);
                Thread.Sleep(1000);
            }
            Directory.CreateDirectory(InstallDir);
            string target = Path.Combine(InstallDir, "PolicyDrop.Server.exe");
            if (!string.Equals(Path.GetFullPath(SelfPath), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(SelfPath, target, true);
                string agent = AgentExePath();
                if (agent != null) File.Copy(agent, Path.Combine(InstallDir, "PolicyDrop.Agent.exe"), true);
            }

            // 포트 설정을 먼저 저장 (서비스가 읽음)
            var store = new Store(Store.Dir);
            store.Open();
            if (port.HasValue) lock (store.Gate) store.Config.Port = port.Value;
            int p = store.Config.Port, udp = store.Config.DiscoveryPort;
            store.Close();

            Firewall(p, udp, target);
            ServiceTool.Create(ServiceName, "PolicyDrop Server",
                "PolicyDrop 서버 — LAN의 PC들의 Microsoft Defender를 웹 대시보드로 관리합니다. / Manages Microsoft Defender on LAN PCs from a web dashboard.",
                target);
            ServiceTool.Start(ServiceName);
            string url = "http://localhost:" + p + "/";
            Console.WriteLine(Tr.T("설치했습니다: ", "Installed: ") + target);
            Console.WriteLine(Tr.T("대시보드: ", "Dashboard: ") + url);
            Console.WriteLine(Tr.T("처음 열면 대시보드 비밀번호를 정합니다.", "Set the dashboard password when you first open it."));
            try { Process.Start(url); } catch { }
            return 0;
        }

        // 설치된 서버를 이 exe(와 옆의 에이전트 exe)로 바꿈. 데이터·설정·방화벽 규칙은 그대로
        static int Update(bool force)
        {
            string err = ServiceTool.UpdateFiles(ServiceName, InstallDir, new[] { SelfPath, AgentExePath() }, force, Console.WriteLine);
            if (err != null) { Console.WriteLine(Tr.T("업데이트 실패: ", "Update failed: ") + err); return 1; }
            Console.WriteLine(Tr.T("업데이트했습니다: PolicyDrop Server ", "Updated: PolicyDrop Server ") + Version);
            return 0;
        }

        static int Uninstall()
        {
            if (ServiceTool.Exists(ServiceName))
            {
                ServiceTool.StopAndWait(ServiceName);
                ServiceTool.Delete(ServiceName);
            }
            string fw = Shell.Sys("netsh.exe");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"PolicyDrop Server (TCP)\"");
            Shell.Run(fw, "advfirewall firewall delete rule name=\"PolicyDrop Server (UDP discovery)\"");
            Console.WriteLine(Tr.T("서비스와 방화벽 규칙을 제거했습니다. 데이터는 남겨 둡니다: ", "Removed the service and firewall rules. Data is kept: ") + Store.Dir);
            Console.WriteLine(Tr.T("에이전트들은 서버를 찾지 못한 채 계속 다시 시도합니다. 각 PC에서 PolicyDrop.Agent.exe --uninstall 로 제거하세요.",
                                   "Agents will keep retrying. Remove them on each PC with PolicyDrop.Agent.exe --uninstall."));
            if (SelfPath.StartsWith(InstallDir, StringComparison.OrdinalIgnoreCase))
                Process.Start(new ProcessStartInfo(Shell.Sys("cmd.exe"), "/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"" + InstallDir + "\"") { UseShellExecute = false, CreateNoWindow = true });
            else if (Directory.Exists(InstallDir))
            {
                try { Directory.Delete(InstallDir, true); } catch { }
            }
            return 0;
        }

        static int BackupCmd(string destRoot)
        {
            string to = Backup(Store.Dir, destRoot);
            Console.WriteLine(Tr.T("백업했습니다: ", "Backed up: ") + to);
            return 0;
        }

        static int RestoreCmd(string from)
        {
            bool svc = ServiceTool.Exists(ServiceName);
            if (svc) ServiceTool.StopAndWait(ServiceName);
            try
            {
                string kept = Restore(from, Store.Dir);
                Console.WriteLine(Tr.T("되돌렸습니다. 이전 데이터: ", "Restored. Previous data: ") + kept);
                Console.WriteLine(Tr.T("백업 뒤에 등록한 PC는 다시 등록해야 합니다.", "PCs enrolled after the backup must enroll again."));
            }
            finally { if (svc) ServiceTool.Start(ServiceName); }
            return 0;
        }

        // 데이터 폴더의 파일을 destRoot\PolicyDrop-Server-<시각> 으로 복사하고 그 경로를 돌려줌
        //   mustLock: 잠글 수 없는 곳이면 거부 (대시보드에서). 명령줄은 경고만
        internal static string Backup(string dataDir, string destRoot, bool mustLock = false)
        {
            if (!File.Exists(Path.Combine(dataDir, "config.json"))) throw new IOException("No server data in " + dataDir);
            string to = Path.Combine(destRoot, "PolicyDrop-Server-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            if (Directory.Exists(to)) throw new IOException(to + " already exists");
            // 키·비밀번호 해시가 들어 있으므로 관리자·SYSTEM만. FAT32·exFAT(USB)처럼 권한이 없는 곳이면 경고만
            try { Files.EnsureSecureDir(to); }
            catch (Exception ex)
            {
                if (mustLock)
                {
                    try { Directory.Delete(to); } catch { }
                    throw new IOException("Cannot lock " + to + " (" + ex.Message + ")");
                }
                Directory.CreateDirectory(to);
                Console.WriteLine(Tr.T("주의: 백업 폴더를 잠그지 못했습니다 (", "Warning: could not lock the backup folder (") + ex.Message + Tr.T("). 서버 키가 들어 있으니 안전한 곳에 두세요.", "). It holds the server keys; keep it somewhere safe."));
            }
            foreach (string f in Directory.GetFiles(dataDir)) CopyShared(f, Path.Combine(to, Path.GetFileName(f)));
            return to;
        }

        // 지금 데이터를 <dataDir>-before-restore-<시각> 으로 옮겨 두고 백업 파일로 바꿈. 옮겨 둔 경로를 돌려줌
        internal static string Restore(string from, string dataDir)
        {
            if (!File.Exists(Path.Combine(from, "config.json"))) throw new IOException("Not a PolicyDrop server backup: " + from);
            string kept = dataDir.TrimEnd('\\') + "-before-restore-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
            if (Directory.Exists(dataDir)) Directory.Move(dataDir, kept);
            try
            {
                Files.EnsureSecureDir(dataDir);
                foreach (string f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(dataDir, Path.GetFileName(f)));
                if (Files.SecureAcl) Files.ResetTree(dataDir);   // 복사한 파일이 백업 위치의 권한을 갖지 않게
            }
            catch
            {
                // 반쯤 복사된 상태로 두지 않고 원래 데이터를 되돌림
                if (Directory.Exists(kept)) { try { Directory.Delete(dataDir, true); } catch { } Directory.Move(kept, dataDir); }
                throw;
            }
            return kept;
        }

        // 서버가 덧붙이는 중인 .jsonl도 읽을 수 있게 (File.Copy는 쓰기 중인 파일에서 실패)
        static void CopyShared(string src, string dst)
        {
            using (var i = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var o = new FileStream(dst, FileMode.CreateNew)) i.CopyTo(o);
        }

        static int ResetPassword()
        {
            bool running = ServiceTool.Exists(ServiceName);
            if (running) ServiceTool.StopAndWait(ServiceName);
            var store = new Store(Store.Dir);
            store.Open();
            lock (store.Gate) store.Config.PasswordHash = null;
            store.Close();
            store.AddAudit("local", "password.reset", null);
            if (running) ServiceTool.Start(ServiceName);
            Console.WriteLine(Tr.T("비밀번호를 지웠습니다. 서버 PC에서 대시보드를 열어 새로 정하세요.", "Password cleared. Open the dashboard on the server PC to set a new one."));
            return 0;
        }
    }
}
