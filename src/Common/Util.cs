using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace PolicyDrop
{
    static class Json
    {
        static JavaScriptSerializer Make()
        {
            var s = new JavaScriptSerializer();
            s.MaxJsonLength = int.MaxValue;
            s.RecursionLimit = 64;
            return s;
        }

        public static string Write(object o) { return Make().Serialize(o); }
        public static T Read<T>(string s) { return Make().Deserialize<T>(s); }
    }

    // 콘솔 문구 언어. 시스템 UI 언어가 한국어면 한국어
    static class Tr
    {
        public static bool Ko = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ko";
        public static string T(string ko, string en) { return Ko ? ko : en; }
    }

    static class Files
    {
        public static bool SecureAcl = true;   // 시험에서는 끔 (임시 폴더 권한을 바꾸지 않도록)

        static readonly HashSet<string> secured = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 관리자·SYSTEM만 읽고 쓸 수 있는 폴더 (키가 들어 있으므로 일반 사용자는 읽지도 못하게)
        //   - 소유자도 이 프로세스(SYSTEM/관리자)로 바꿈: 일반 사용자가 설치 전에 폴더를 먼저 만들어 두면
        //     소유자라서 나중에 권한을 되돌려 키를 읽거나 업데이트 exe를 바꿔치기할 수 있음
        //   - 위의 %ProgramData%\PolicyDrop도 잠금: 그 폴더를 가진 사용자는 안의 폴더 이름을 바꿔 바꿔치기할 수 있음
        //   - 처음 잠글 때 안의 파일·폴더를 상속 권한으로 되돌림 (미리 넣어 둔 파일은 File.Replace가 그 권한을 이어받음)
        //   - 잠그지 못하면 예외: 키를 안전하지 않은 곳에 쓰지 않음
        public static void EnsureSecureDir(string dir)
        {
            if (!SecureAcl) { Directory.CreateDirectory(dir); return; }
            string full = Path.GetFullPath(dir).TrimEnd('\\');
            lock (secured)
            {
                if (secured.Contains(full) && Directory.Exists(full)) return;
                string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PolicyDrop");
                if (full.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)) LockDir(root);
                LockDir(full);
                ResetTree(full);
                secured.Add(full);
            }
        }

        static bool IsLink(string path)
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }

        static SecurityIdentifier Me() { return WindowsIdentity.GetCurrent().User; }

        static void LockDir(string dir)
        {
            // 정션·심볼릭 링크면 권한을 바꿀 때 링크 대상(예: C:\Windows)이 바뀜 → 거부
            if (Directory.Exists(dir) && IsLink(dir)) throw new IOException(dir + " is a link (junction/symlink); delete it and try again");
            Directory.CreateDirectory(dir);
            var sec = new DirectorySecurity();
            sec.SetOwner(Me());
            sec.SetAccessRuleProtection(true, false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.SetAccessControl(dir, sec);
        }

        // 안의 항목: 소유자를 이 프로세스로, 직접 준 권한은 지우고 위 폴더 권한만 상속. 링크이거나 바꿀 수 없으면 지움
        public static void ResetTree(string dir)
        {
            foreach (string f in Directory.GetFiles(dir))
            {
                if (!IsLink(f))
                {
                    try
                    {
                        var fs = new FileSecurity();
                        fs.SetOwner(Me());
                        fs.SetAccessRuleProtection(false, false);
                        File.SetAccessControl(f, fs);
                        continue;
                    }
                    catch { }
                }
                File.SetAttributes(f, FileAttributes.Normal);
                File.Delete(f);
            }
            foreach (string d in Directory.GetDirectories(dir))
            {
                if (IsLink(d)) { Directory.Delete(d); continue; }   // 링크만 지움 (대상은 그대로)
                try
                {
                    var ds = new DirectorySecurity();
                    ds.SetOwner(Me());
                    ds.SetAccessRuleProtection(false, false);
                    Directory.SetAccessControl(d, ds);
                }
                catch { Directory.Delete(d, true); continue; }
                ResetTree(d);
            }
        }

        // 임시 파일에 쓴 뒤 바꿔 끼움 → 쓰는 도중 꺼져도 이전 파일이 남음
        //   디스크까지 쓴 뒤(Flush(true)) 바꿔 끼워, 전원이 갑자기 꺼져도 빈 파일·0으로 찬 파일이 남지 않게 함.
        //   바로 전 내용은 .bak으로 남김 (ReadJson이 본 파일을 못 읽으면 씀)
        public static void WriteAtomic(string path, string text)
        {
            WriteAtomicBytes(path, new UTF8Encoding(false).GetBytes(text));
        }

        public static void WriteAtomicBytes(string path, byte[] data)
        {
            string tmp = path + ".tmp", bak = path + ".bak";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(data, 0, data.Length);
                fs.Flush(true);
            }
            if (File.Exists(path))
            {
                try { File.Replace(tmp, path, bak, true); return; } catch { }
                try { File.Copy(path, bak, true); } catch { }
                File.Delete(path);
            }
            File.Move(tmp, path);
        }

        // path → .bak → .tmp 순서로, JSON으로 읽히는 첫 파일. from = 읽은 파일 (없으면 null)
        //   damaged = 파일은 있는데 하나도 읽히지 않음
        public static T ReadJson<T>(string path, out string from, out bool damaged) where T : class
        {
            from = null;
            damaged = false;
            foreach (string f in new[] { path, path + ".bak", path + ".tmp" })
            {
                string s = ReadOrNull(f);
                if (s == null) continue;
                if (s.Trim().Trim('\0').Length == 0) { damaged = true; continue; }
                try
                {
                    T v = Json.Read<T>(s);
                    if (v != null) { from = f; damaged = false; return v; }
                }
                catch { }
                damaged = true;
            }
            return null;
        }

        public static string ReadOrNull(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; } catch { return null; }
        }

        // 파일 끝에서 최대 maxLines 줄
        public static List<string> TailLines(string path, int maxLines)
        {
            var lines = new List<string>();
            if (!File.Exists(path)) return lines;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                {
                    var q = new Queue<string>();
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        if (line.Length == 0) continue;
                        q.Enqueue(line);
                        if (q.Count > maxLines) q.Dequeue();
                    }
                    lines.AddRange(q);
                }
            }
            catch { }
            return lines;
        }

        // 끝 줄부터 거꾸로. 앞에서부터 다 읽지 않아 "최근 N건"이 빠름. 덧붙이는 중인 파일도 읽음 (연 시점의 길이까지)
        public static IEnumerable<string> ReadLinesReverse(string path, int block = 65536)
        {
            FileStream fs = OpenShared(path);
            if (fs == null) yield break;
            using (fs)
            {
                long pos = fs.Length;
                byte[] carry = new byte[0];   // 앞 블록으로 이어지는 줄의 뒷부분
                while (pos > 0)
                {
                    int n = (int)Math.Min(block, pos);
                    pos -= n;
                    var data = new byte[n + carry.Length];
                    fs.Position = pos;
                    int got = 0;
                    while (got < n) { int r = fs.Read(data, got, n - got); if (r <= 0) break; got += r; }
                    Buffer.BlockCopy(carry, 0, data, n, carry.Length);
                    int end = data.Length;
                    for (int i = end - 1; i >= 0; i--)
                    {
                        if (data[i] != (byte)'\n') continue;
                        if (end - i - 1 > 0) yield return Encoding.UTF8.GetString(data, i + 1, end - i - 1).TrimEnd('\r');
                        end = i;
                    }
                    carry = new byte[end];
                    Buffer.BlockCopy(data, 0, carry, 0, end);
                }
                if (carry.Length > 0) yield return Encoding.UTF8.GetString(carry).TrimEnd('\r');
            }
        }

        static FileStream OpenShared(string path)
        {
            try { return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
            catch { return null; }
        }
    }

    // 간단한 파일 기록 (1MB 넘으면 .old 로 돌림)
    class FileLog
    {
        readonly string path;
        readonly object gate = new object();

        public FileLog(string path) { this.path = path; }

        public void Write(string msg)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + msg;
            lock (gate)
            {
                try
                {
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > 1024 * 1024)
                    {
                        string old = Path.ChangeExtension(path, ".old.log");
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(path, old);
                    }
                    File.AppendAllText(path, line + "\r\n", new UTF8Encoding(false));
                }
                catch { }
            }
            if (Environment.UserInteractive) Console.WriteLine(line);
        }
    }

    // sc.exe / netsh 같은 도구 실행
    static class Shell
    {
        public static int Run(string exe, string args, out string output)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using (Process p = Process.Start(psi))
            {
                string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                p.WaitForExit();
                output = o.Trim();
                return p.ExitCode;
            }
        }

        public static int Run(string exe, string args)
        {
            string ignored;
            return Run(exe, args, out ignored);
        }

        public static string Sys(string exe) { return Path.Combine(Environment.SystemDirectory, exe); }

        public static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }
    }

    // Windows 서비스 등록·삭제 (sc.exe)
    static class ServiceTool
    {
        public static bool Exists(string name)
        {
            return Shell.Run(Shell.Sys("sc.exe"), "query \"" + name + "\"") == 0;
        }

        // 자기보호용 서비스 보안 기술자(SDDL).
        //  Locked: 관리자(BA)에게 중지(WP)·일시중지(DT)·삭제(SD)를 거부. 시작(RP)·조회·WRITE_DAC(WD)는 남겨,
        //          우리 도구가 되돌릴 수 있고 작정한 관리자는 풀 수 있는 '문턱' 수준. SYSTEM은 그대로.
        //  Open:   기본값(관리자 전체). StopAndWait·Delete가 작업 전에 이걸로 되돌림.
        //  SYSTEM 토큰도 Administrators 그룹이라 거부가 함께 걸림 → SYSTEM에서 멈출 때도 먼저 Unlock (WD는 BA로 받음)
        const string SddlLocked = "D:(D;;WPDTSD;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPLOCRRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        public const string SddlOpen = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";

        public static void Harden(string name) { Shell.Run(Shell.Sys("sc.exe"), "sdset \"" + name + "\" \"" + SddlLocked + "\""); }
        // 에이전트 자기보호: 죽으면 5초 뒤 다시 시작 + 관리자 중지·삭제 거부. 에이전트 서비스가 시작될 때마다 부름
        // (업데이트·재설치 때 StopAndWait가 푼 잠금을 되돌리고, 예전에 설치한 PC에도 자동 업데이트로 적용)
        public static void Protect(string name)
        {
            Shell.Run(Shell.Sys("sc.exe"), "failure \"" + name + "\" reset= 86400 actions= restart/5000/restart/5000/restart/5000");
            Harden(name);
        }

        public static void Unlock(string name) { Shell.Run(Shell.Sys("sc.exe"), "sdset \"" + name + "\" \"" + SddlOpen + "\""); }

        public static void Create(string name, string display, string description, string binPath)
        {
            string o;
            int rc = Shell.Run(Shell.Sys("sc.exe"), "create \"" + name + "\" binPath= \"\\\"" + binPath + "\\\"\" start= auto obj= LocalSystem DisplayName= \"" + display + "\"", out o);
            if (rc != 0) throw new Exception("sc create: " + o);
            Shell.Run(Shell.Sys("sc.exe"), "description \"" + name + "\" \"" + description + "\"");
            // 비정상 종료 시 1분 뒤 다시 시작 (에이전트는 시작할 때 Protect로 5초 + 잠금)
            Shell.Run(Shell.Sys("sc.exe"), "failure \"" + name + "\" reset= 86400 actions= restart/60000/restart/60000/restart/300000");
        }

        public static void Start(string name) { Shell.Run(Shell.Sys("sc.exe"), "start \"" + name + "\""); }

        static string Query(string name)
        {
            string o;
            Shell.Run(Shell.Sys("sc.exe"), "query \"" + name + "\"", out o);
            return o ?? "";
        }

        public static bool IsStopped(string name)
        {
            string o = Query(name);
            return o.IndexOf("STOPPED", StringComparison.OrdinalIgnoreCase) >= 0 || o.IndexOf("1060", StringComparison.Ordinal) >= 0;
        }

        public static bool IsRunning(string name)
        {
            return Query(name).IndexOf("RUNNING", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool StopAndWait(string name, int seconds = 15)
        {
            Unlock(name);   // 자기보호 잠금을 풀어야 중지가 먹힘
            Shell.Run(Shell.Sys("sc.exe"), "stop \"" + name + "\"");
            for (int i = 0; i < seconds * 2; i++)
            {
                if (IsStopped(name)) return true;
                System.Threading.Thread.Sleep(500);
            }
            return IsStopped(name);
        }

        public static void Delete(string name) { Unlock(name); Shell.Run(Shell.Sys("sc.exe"), "delete \"" + name + "\""); }

        // 실행 파일 경로가 target인 다른 프로세스를 끝냄 (서비스가 멈추지 않을 때)
        public static void KillByPath(string target)
        {
            string full = Path.GetFullPath(target);
            int me = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(target)))
            {
                try
                {
                    if (p.Id == me) continue;
                    if (!string.Equals(Path.GetFullPath(p.MainModule.FileName), full, StringComparison.OrdinalIgnoreCase)) continue;
                    p.Kill();
                    p.WaitForExit(5000);
                }
                catch { }
                finally { p.Dispose(); }
            }
        }

        // 실행 중인 exe는 덮어쓸 수 없지만 이름은 바꿀 수 있음 (예: 사용자 세션의 트레이 아이콘) → 옆으로 옮긴 뒤 새 파일을 씀.
        // 예전 .old가 아직 실행 중이면 지우지 못하므로 .old.<시각>으로 비켜 둠 (다음 업데이트 때 지움)
        static bool MoveAside(string path, string old)
        {
            string dir = Path.GetDirectoryName(path);
            foreach (string f in Directory.GetFiles(dir, Path.GetFileName(old) + ".*")) { try { File.Delete(f); } catch { } }
            for (int i = 0; ; i++)
            {
                try
                {
                    if (File.Exists(old))
                    {
                        try { File.Delete(old); }
                        catch (UnauthorizedAccessException) { File.Move(old, old + "." + DateTime.Now.Ticks); }
                        catch (IOException) { File.Move(old, old + "." + DateTime.Now.Ticks); }
                    }
                    File.Move(path, old);
                    return true;
                }
                catch (IOException) { if (i >= 20) return false; }
                catch (UnauthorizedAccessException) { if (i >= 20) return false; }
                System.Threading.Thread.Sleep(500);
            }
        }

        static bool CopyRetry(string src, string dst)
        {
            for (int i = 0; ; i++)
            {
                try { File.Copy(src, dst, true); return true; }
                catch (IOException) { if (i >= 20) return false; }
                catch (UnauthorizedAccessException) { if (i >= 20) return false; }
                System.Threading.Thread.Sleep(500);
            }
        }

        // 서비스를 멈추고 → 실행 파일을 바꾸고 → 다시 시작. 데이터·설정은 그대로.
        // 바꾸거나 시작하는 데 실패하면 이전 파일(.old)로 되돌려 다시 시작함. 성공하면 null, 실패하면 이유.
        // exe의 PolicyDrop 버전. 파일 버전(1.2.1부터) → 없으면 exe 안의 버전 문자열(예전 빌드). 모르면 null
        public static Version ExeVersion(string path)
        {
            try
            {
                if (!File.Exists(path)) return null;
                Version v;
                string fv = FileVersionInfo.GetVersionInfo(path).FileVersion;
                // 예전 빌드는 파일 버전이 0.0.0.0 → 없는 것으로 보고 문자열에서 찾음
                if (!string.IsNullOrEmpty(fv) && Version.TryParse(fv, out v) && (v.Major > 0 || v.Minor > 0 || v.Build > 0)) return new Version(v.Major, v.Minor, Math.Max(0, v.Build));
                byte[] b = File.ReadAllBytes(path);
                var found = new HashSet<string>();
                foreach (int off in new[] { 0, 1 })
                {
                    string t = Encoding.Unicode.GetString(b, off, b.Length - off);
                    foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(t, @"(?<![0-9.])[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}(?![0-9.])"))
                        found.Add(m.Value);
                }
                if (found.Count == 1) foreach (string s in found) if (Version.TryParse(s, out v)) return v;
            }
            catch { }
            return null;
        }

        static string Ver(Version v) { return v == null ? "?" : v.ToString(3); }

        // 바꿀 판단: 새 파일이 설치본보다 오래되었거나 같으면 멈춤 (force면 그래도 진행). 진행해도 되면 null
        public static string CheckVersions(Version installed, Version incoming, bool force)
        {
            if (force || installed == null || incoming == null) return null;
            if (incoming < installed) return "older";
            if (incoming == installed) return "same";
            return null;
        }

        public static string UpdateFiles(string service, string installDir, string[] sources, bool force, Action<string> say)
        {
            if (!Exists(service)) return Tr.T("서비스가 설치되어 있지 않습니다. --install 로 설치하세요.", "The service is not installed. Use --install.");
            var pairs = new List<KeyValuePair<string, string>>();
            foreach (string s in sources)
            {
                if (s == null || !File.Exists(s)) continue;
                string dst = Path.Combine(installDir, Path.GetFileName(s));
                if (string.Equals(Path.GetFullPath(s), Path.GetFullPath(dst), StringComparison.OrdinalIgnoreCase)) continue;
                pairs.Add(new KeyValuePair<string, string>(s, dst));
            }
            if (pairs.Count == 0)
                return Tr.T("설치된 파일 자체를 실행했습니다. 새로 빌드한 exe(예: bin\\)에서 --update 를 실행하세요.",
                            "You ran the installed copy itself. Run --update from the new build (e.g. bin\\).");

            // 버전 확인: 예전 exe로 덮어쓰는 실수를 막음 (첫 파일 = 이 프로그램)
            Version inst = ExeVersion(pairs[0].Value), inc = ExeVersion(pairs[0].Key);
            say(Path.GetFileName(pairs[0].Value) + ": " + Ver(inst) + " → " + Ver(inc));
            string vc = CheckVersions(inst, inc, force);
            if (vc == "same")
                return Tr.T("설치된 것과 같은 버전(" + Ver(inst) + ")입니다. 새 exe인지 확인하세요 (대시보드의 \"에이전트 받기\"는 서버 버전과 같은 에이전트를 줍니다). 그래도 바꾸려면 --force.",
                            "Same version as installed (" + Ver(inst) + "). Check that this is the new exe (\"Download agent\" in the dashboard gives the server's version). Use --force to replace anyway.");
            if (vc == "older")
                return Tr.T("이 exe(" + Ver(inc) + ")가 설치된 버전(" + Ver(inst) + ")보다 오래되었습니다. 새 exe를 쓰세요. 그래도 바꾸려면 --force.",
                            "This exe (" + Ver(inc) + ") is older than the installed one (" + Ver(inst) + "). Use the new exe, or --force to replace anyway.");

            say(Tr.T("서비스를 멈추는 중...", "Stopping the service..."));
            if (!StopAndWait(service))
            {
                say(Tr.T("멈추지 않아 프로세스를 끝냅니다.", "It did not stop; ending the process."));
                foreach (var p in pairs) KillByPath(p.Value);
            }

            Directory.CreateDirectory(installDir);
            var done = new List<KeyValuePair<string, string>>();
            string error = null;
            foreach (var p in pairs)
            {
                string old = p.Value + ".old";
                if (File.Exists(p.Value) && !MoveAside(p.Value, old)) { error = Tr.T("백업 실패: ", "Backup failed: ") + p.Value; break; }
                if (!CopyRetry(p.Key, p.Value)) { error = Tr.T("파일을 바꿀 수 없습니다 (사용 중): ", "Cannot replace the file (in use): ") + p.Value; break; }
                done.Add(p);
                say(Tr.T("바꿈: ", "Replaced: ") + p.Value);
            }

            if (error == null)
            {
                say(Tr.T("서비스를 시작하는 중...", "Starting the service..."));
                Start(service);
                for (int i = 0; i < 30 && !IsRunning(service); i++) System.Threading.Thread.Sleep(500);
                if (IsRunning(service)) return null;
                error = Tr.T("새 버전이 시작되지 않았습니다.", "The new version did not start.");
                StopAndWait(service, 5);
            }

            // 되돌리기
            foreach (var p in done)
            {
                string old = p.Value + ".old";
                if (File.Exists(old) && CopyRetry(old, p.Value)) say(Tr.T("되돌림: ", "Restored: ") + p.Value);
            }
            Start(service);
            return error;
        }
    }
}
