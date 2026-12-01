using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace PolicyDrop.Agent
{
    // 트레이 → 서비스 요청. Op: status / excl / unlock / lock / cmd
    class LocalReq
    {
        public string Op, Password;
        public AgentCommand Cmd;     // Op = "cmd": rtp.on / rtp.off / excl.add / excl.remove / scan / sigupdate
    }

    class LocalReply
    {
        public bool Ok;
        public string Error;
        public string Version, Rtp, Policy, Server, Busy;
        public bool? Compliant;
        public bool Enrolled, PasswordSet;
        public bool Unlocked;            // 이 세션이 관리자 로그인 중
        public bool OtherSession;        // 다른 세션이 관리자 로그인 중
        public long? UnlockedUntil, WaitUntil;
        public Dictionary<string, string[]> Exclusions;   // Op = "excl"일 때. null = 읽을 수 없음
        public LocalProt Prot;                             // Op = "prot"일 때
    }

    class LocalProt
    {
        public Dictionary<string, long?> Prefs;     // PUAProtection, EnableControlledFolderAccess, EnableNetworkProtection, DisableRemovableDriveScanning
        public Dictionary<string, int> Asr;         // 설정된 ASR 규칙 id → 동작
        public bool DefenderInactive;               // 다른 백신 때문에 ASR을 쓸 수 없음
        public int? SmartScreen, EdgeSmartScreen;   // 실제 정책 값 (null = 정책 없음)
    }

    // 명명된 파이프 한 연결 = 한 줄 JSON 요청 → 한 줄 JSON 응답
    static class LocalPipe
    {
        public const string Name = "PolicyDropAgent";

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeClientSessionId(IntPtr pipe, out uint sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeServerSessionId(IntPtr pipe, out uint sessionId);

        public static string ReadLine(Stream s, int max)
        {
            var ms = new MemoryStream();
            var b = new byte[1];
            while (s.Read(b, 0, 1) == 1)
            {
                if (b[0] == (byte)'\n') break;
                if (ms.Length >= max) throw new IOException("request too long");
                ms.WriteByte(b[0]);
            }
            return Encoding.UTF8.GetString(ms.ToArray());
        }

        public static void WriteLine(Stream s, string line)
        {
            byte[] b = Encoding.UTF8.GetBytes(line + "\n");
            s.Write(b, 0, b.Length);
            s.Flush();
        }

        // 트레이 쪽. 서버가 세션 0(서비스)인지 먼저 확인: 서비스가 멈춘 사이 일반 사용자가 같은 이름의 파이프를 만들어
        // 관리 비밀번호를 가로채지 못하게. 연결 실패면 null
        public static LocalReply Call(LocalReq req, int timeoutMs)
        {
            try
            {
                using (var c = new NamedPipeClientStream(".", Name, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification))
                {
                    c.Connect(timeoutMs);
                    uint sid;
                    if (!GetNamedPipeServerSessionId(c.SafePipeHandle.DangerousGetHandle(), out sid) || sid != 0) return null;
                    WriteLine(c, Json.Write(req));
                    return Json.Read<LocalReply>(ReadLine(c, 1 << 22));
                }
            }
            catch { return null; }
        }

        [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW")]   // 결과를 유니코드로 읽음
        static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);

        [DllImport("wtsapi32.dll")]
        static extern void WTSFreeMemory(IntPtr memory);

        static string SessionInfo(int session, int infoClass)
        {
            IntPtr buf;
            int n;
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out buf, out n)) return null;
            try { return Marshal.PtrToStringUni(buf); }
            finally { WTSFreeMemory(buf); }
        }

        // 세션에 로그온한 사용자 "도메인\이름" (기록용). 모르면 null
        public static string SessionUser(int session)
        {
            if (session <= 0) return null;
            string user = SessionInfo(session, 5), domain = SessionInfo(session, 7);   // WTSUserName, WTSDomainName
            if (string.IsNullOrEmpty(user)) return null;
            return string.IsNullOrEmpty(domain) ? user : domain + "\\" + user;
        }

        public static int ClientSession(NamedPipeServerStream s)
        {
            uint id;
            return GetNamedPipeClientSessionId(s.SafePipeHandle.DangerousGetHandle(), out id) ? (int)id : -1;
        }
    }

    // 서비스(SYSTEM)가 로그온한 사용자 세션에 트레이를 띄움: 그 사용자의 토큰으로 CreateProcessAsUser.
    // 이미 떠 있으면 새 트레이는 뮤텍스를 보고 스스로 끝남
    static class TrayLauncher
    {
        [StructLayout(LayoutKind.Sequential)]
        struct WTS_SESSION_INFO { public int SessionId; public IntPtr WinStationName; public int State; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb;
            public string lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [DllImport("wtsapi32.dll", SetLastError = true, EntryPoint = "WTSEnumerateSessionsW")]
        static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);
        [DllImport("wtsapi32.dll", SetLastError = true)] static extern bool WTSQueryUserToken(int sessionId, out IntPtr token);
        [DllImport("userenv.dll", SetLastError = true)] static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr token, bool inherit);
        [DllImport("userenv.dll")] static extern bool DestroyEnvironmentBlock(IntPtr env);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUser(IntPtr token, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags,
                                               IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        const int WTSActive = 0;
        const uint CREATE_UNICODE_ENVIRONMENT = 0x400, CREATE_NO_WINDOW = 0x08000000;   // 콘솔 창 없이

        // skip(세션)이 true인 세션은 건너뜀 (이미 트레이가 떠 있음)
        public static int StartInSessions(string exe, string args, Func<int, bool> skip, Action<string> log)
        {
            IntPtr list;
            int count, started = 0;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out list, out count)) return 0;
            try
            {
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    var s = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(list.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
                    if (s.State != WTSActive || s.SessionId == 0 || skip(s.SessionId)) continue;
                    string err = StartIn(s.SessionId, exe, args);
                    if (err == null) started++;
                    else log("tray start in session " + s.SessionId + ": " + err);
                }
            }
            finally { WTSFreeMemory(list); }
            return started;
        }

        static string StartIn(int session, string exe, string args)
        {
            IntPtr token, env = IntPtr.Zero;
            if (!WTSQueryUserToken(session, out token)) return "no user token (" + Marshal.GetLastWin32Error() + ")";
            try
            {
                if (!CreateEnvironmentBlock(out env, token, false)) env = IntPtr.Zero;
                var si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)), lpDesktop = @"winsta0\default" };
                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUser(token, exe, "\"" + exe + "\" " + args, IntPtr.Zero, IntPtr.Zero, false,
                                         CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, env, System.IO.Path.GetDirectoryName(exe), ref si, out pi))
                    return "CreateProcessAsUser failed (" + Marshal.GetLastWin32Error() + ")";
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return null;
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                CloseHandle(token);
            }
        }
    }

    // 서비스 쪽. 연결마다 스레드 하나, 10초 안에 끝나지 않으면 끊음 (멈춘 클라이언트가 다른 요청을 막지 않게)
    class LocalServer
    {
        readonly Func<LocalReq, int, string, LocalReply> handle;
        readonly Action<string> log;
        volatile bool running;

        public LocalServer(Func<LocalReq, int, string, LocalReply> handle, Action<string> log)
        {
            this.handle = handle;
            this.log = log;
        }

        public void Start()
        {
            running = true;
            new Thread(Loop) { IsBackground = true, Name = "local" }.Start();
        }

        public void Stop()
        {
            running = false;
            try { using (var c = new NamedPipeClientStream(".", LocalPipe.Name)) c.Connect(200); } catch { }   // 기다리는 WaitForConnection을 깨움
        }

        static PipeSecurity Security()
        {
            // 로그온한 사용자는 읽기·쓰기만 (새 인스턴스를 만들 권한은 없음 → 같은 이름으로 끼어들 수 없음)
            var sec = new PipeSecurity();
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            return sec;
        }

        void Loop()
        {
            PipeSecurity sec = Security();
            int errors = 0;
            while (running)
            {
                NamedPipeServerStream s = null;
                try
                {
                    s = new NamedPipeServerStream(LocalPipe.Name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                                                  PipeTransmissionMode.Byte, PipeOptions.None, 4096, 4096, sec);
                    s.WaitForConnection();
                    errors = 0;
                    if (!running) { s.Dispose(); break; }
                    NamedPipeServerStream conn = s;
                    s = null;
                    new Thread(() => Serve(conn)) { IsBackground = true, Name = "local-conn" }.Start();
                }
                catch (Exception ex)
                {
                    if (s != null) s.Dispose();
                    if (++errors == 1) log("local pipe: " + ex.Message);
                    Thread.Sleep(Math.Min(30000, 500 * errors));
                }
            }
        }

        void Serve(NamedPipeServerStream s)
        {
            using (s)
            using (new Timer(_ => { try { s.Dispose(); } catch { } }, null, 10000, Timeout.Infinite))
            {
                try
                {
                    int session = LocalPipe.ClientSession(s);
                    string line = LocalPipe.ReadLine(s, 65536);
                    string user = LocalPipe.SessionUser(session);
                    LocalReply r;
                    try { r = handle(Json.Read<LocalReq>(line), session, user); }
                    catch (Exception ex) { r = new LocalReply { Error = ex.Message }; }
                    LocalPipe.WriteLine(s, Json.Write(r));
                    s.WaitForPipeDrain();
                }
                catch { }
            }
        }
    }
}
