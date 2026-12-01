using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

namespace PolicyDrop.Agent
{
    // 로그온한 사용자의 트레이 아이콘. 권한은 없고, 보여 주기와 서비스에 요청하기만 함 (LocalPipe)
    static class TrayProgram
    {
        [DllImport("kernel32.dll")] static extern bool FreeConsole();

        public static int Run()
        {
            FreeConsole();   // 콘솔 프로그램이라 Run 키로 시작하면 콘솔 창이 생김 → 바로 뗌
            bool created;
            using (var m = new Mutex(true, @"Local\PolicyDropTray", out created))
            {
                if (!created)
                {
                    // 이미 실행 중. 업데이트 직후 새 트레이는 예전 트레이가 끝나기를 잠깐 기다림
                    try { if (!m.WaitOne(10000)) return 0; }
                    catch (AbandonedMutexException) { }
                }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new TrayApp());
                return 0;
            }
        }
    }

    class TrayApp : ApplicationContext
    {
        [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr h);

        readonly Control ui = new Control();
        readonly NotifyIcon icon = new NotifyIcon();
        readonly ContextMenuStrip menu = new ContextMenuStrip();
        readonly ToolStripMenuItem miState, miPolicy, miServer, miLogin, miLock, miRtp, miExcl, miProt, miQuick, miFull, miSig;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 5000 };
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        LocalReply last;
        bool polling, restarting;
        ExclusionForm exclForm;
        ProtectionForm protForm;

        public TrayApp()
        {
            ui.CreateControl();
            Func<ToolStripMenuItem> info = () => new ToolStripMenuItem("") { Enabled = false };
            miState = info(); miPolicy = info(); miServer = info();
            miLogin = new ToolStripMenuItem(Tr.T("관리자 로그인…", "Administrator sign-in…"), null, (s, e) => Login());
            miLock = new ToolStripMenuItem(Tr.T("잠그기", "Lock"), null, (s, e) => Show(Call(new LocalReq { Op = "lock" }, 15000)));
            miRtp = new ToolStripMenuItem("", null, (s, e) => Cmd(new AgentCommand { Type = last != null && last.Rtp == "on" ? "rtp.off" : "rtp.on" }));
            miExcl = new ToolStripMenuItem(Tr.T("제외 목록…", "Exclusions…"), null, (s, e) => ShowExclusions());
            miProt = new ToolStripMenuItem(Tr.T("보호 설정…", "Protection settings…"), null, (s, e) => ShowProtection());
            miQuick = new ToolStripMenuItem(Tr.T("빠른 검사", "Quick scan"), null, (s, e) => Cmd(new AgentCommand { Type = "scan", ScanType = "quick" }));
            miFull = new ToolStripMenuItem(Tr.T("전체 검사", "Full scan"), null, (s, e) => Cmd(new AgentCommand { Type = "scan", ScanType = "full" }));
            miSig = new ToolStripMenuItem(Tr.T("보호 업데이트", "Update protection"), null, (s, e) => Cmd(new AgentCommand { Type = "sigupdate" }));
            var title = new ToolStripMenuItem("PolicyDrop " + AgentCore.Version) { Enabled = false };
            title.Font = new Font(menu.Font, FontStyle.Bold);
            menu.Items.AddRange(new ToolStripItem[]
            {
                title, miState, miPolicy, miServer, new ToolStripSeparator(),
                miLogin, miLock, new ToolStripSeparator(),
                miRtp, miExcl, miProt, miQuick, miFull, miSig,
                new ToolStripMenuItem(Tr.T("Windows 보안 열기", "Open Windows Security"), null, (s, e) => { try { Process.Start("windowsdefender://threat/"); } catch { } }),
            });   // 닫기 메뉴 없음: 끄지 못하게 (작업 관리자로 끝내도 서비스가 30초 안에 다시 띄움)
            icon.ContextMenuStrip = menu;
            icon.Visible = true;
            Show(null);
            timer.Tick += (s, e) => Poll();
            timer.Start();
            Poll();
        }

        protected override void ExitThreadCore()
        {
            timer.Stop();
            icon.Visible = false;
            icon.Dispose();
            foreach (Icon i in icons.Values) i.Dispose();
            base.ExitThreadCore();
        }

        static LocalReply Call(LocalReq q, int timeoutMs) { return LocalPipe.Call(q, timeoutMs); }

        // 상태는 백그라운드에서 읽음 (서비스가 멈췄을 때 메뉴가 굳지 않게)
        void Poll()
        {
            if (polling) return;
            polling = true;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                LocalReply r = Call(new LocalReq { Op = "status" }, 1500);
                try { ui.BeginInvoke((Action)(() => { polling = false; Show(r); })); } catch { }
            });
        }

        void Show(LocalReply r)
        {
            // 서비스가 새 버전으로 바뀌었으면 새 exe로 트레이를 다시 띄움
            if (r != null && r.Version != null && r.Version != AgentCore.Version && !restarting && File.Exists(AgentInstaller.InstalledExe))
            {
                restarting = true;
                try { Process.Start(AgentInstaller.InstalledExe, "--tray"); } catch { }
                ExitThread();
                return;
            }
            if (last != null && last.Unlocked && (r == null || !r.Unlocked))
                Balloon(Tr.T("다시 잠겼습니다. 관리자 로그인 중에 바꾼 설정은 원래대로 돌아갔습니다.", "Locked again. Settings changed while signed in were put back."), ToolTipIcon.Info);
            last = r;

            bool ok = r != null, unlocked = ok && r.Unlocked;
            string rtp = !ok ? null : r.Rtp == "on" ? Tr.T("켜짐", "On") : r.Rtp == "off" ? Tr.T("꺼짐", "Off") : Tr.T("알 수 없음", "Unknown");
            miState.Text = ok ? Tr.T("실시간 보호: ", "Real-time protection: ") + rtp : Tr.T("PolicyDrop 에이전트 서비스에 연결할 수 없습니다", "Cannot reach the PolicyDrop agent service");
            miPolicy.Visible = miServer.Visible = ok;
            if (ok)
            {
                miPolicy.Text = Tr.T("정책: ", "Policy: ") + (r.Policy == null ? Tr.T("없음", "None")
                    : r.Policy + (r.Compliant == true ? Tr.T(" (적용됨)", " (applied)") : r.Compliant == false ? Tr.T(" (문제 있음)", " (issues)") : ""));
                miServer.Text = Tr.T("서버: ", "Server: ") + (!r.Enrolled ? Tr.T("등록 전", "not enrolled") : r.Server ?? "—");
            }

            miLogin.Visible = !unlocked;
            miLock.Visible = unlocked;
            miLogin.Enabled = ok && r.PasswordSet && !r.OtherSession && !(r.WaitUntil > Time.NowMs());
            miLogin.Text = !ok || r.PasswordSet ? Tr.T("관리자 로그인…", "Administrator sign-in…")
                         : Tr.T("관리자 로그인 (서버에서 PC 관리 비밀번호를 정해야 함)", "Administrator sign-in (set a PC admin password on the server first)");
            if (ok && r.OtherSession) miLogin.Text = Tr.T("관리자 로그인 (다른 사용자가 로그인 중)", "Administrator sign-in (another user is signed in)");
            if (ok && r.WaitUntil > Time.NowMs()) miLogin.Text = Tr.T("관리자 로그인 (", "Administrator sign-in (try again at ") + Clock(r.WaitUntil.Value) + Tr.T("에 다시)", ")");
            if (unlocked) miLock.Text = Tr.T("잠그기 (", "Lock (signed in until ") + Clock(r.UnlockedUntil ?? 0) + Tr.T("까지 관리자 로그인)", ")");

            miRtp.Text = ok && r.Rtp == "on" ? Tr.T("실시간 보호 끄기", "Turn off real-time protection") : Tr.T("실시간 보호 켜기", "Turn on real-time protection");
            miRtp.Enabled = miExcl.Enabled = miProt.Enabled = unlocked;
            miQuick.Enabled = miFull.Enabled = miSig.Enabled = unlocked && r.Busy == null;
            if (exclForm != null && !exclForm.IsDisposed && !unlocked) exclForm.Close();
            if (protForm != null && !protForm.IsDisposed && !unlocked) protForm.Close();

            // DefenderTray 방패에 자물쇠: 닫힘=잠김, 열림=관리자 로그인, 몸통 안 ✗=실시간 보호 꺼짐
            Color fill = !ok ? Color.FromArgb(128, 128, 128) : unlocked ? Color.FromArgb(202, 80, 16)
                       : r.Rtp == "off" ? Color.FromArgb(218, 54, 51) : Color.FromArgb(46, 160, 67);
            icon.Icon = Icon(fill, !ok ? 0 : unlocked ? 2 : 1, ok && r.Rtp == "off");
            string tip = "PolicyDrop — " + (!ok ? Tr.T("연결 안 됨", "not connected")
                : Tr.T("보호 ", "protection ") + rtp + " · " + (unlocked ? Tr.T("관리자 로그인 중", "admin signed in") : Tr.T("잠김", "locked")));
            icon.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;
        }

        static string Clock(long ms) { return Time.FromMs(ms).ToLocalTime().ToString("HH:mm"); }

        void Balloon(string text, ToolTipIcon kind)
        {
            icon.BalloonTipTitle = "PolicyDrop";
            icon.BalloonTipText = text;
            icon.BalloonTipIcon = kind;
            icon.ShowBalloonTip(5000);
        }

        void Login()
        {
            using (var f = new PasswordForm())
            {
                if (f.ShowDialog() != DialogResult.OK) return;
                Cursor.Current = Cursors.WaitCursor;
                LocalReply r = Call(new LocalReq { Op = "unlock", Password = f.Password }, 15000);
                Cursor.Current = Cursors.Default;
                if (r != null && r.Unlocked)
                    Balloon(Tr.T("관리자 로그인: ", "Signed in until ") + Clock(r.UnlockedUntil ?? 0) + Tr.T("까지 설정을 바꿀 수 있습니다. 로그오프·화면 잠금·잠그기를 하면 원래대로 돌아갑니다.",
                                                                                              ". Signing out, locking the screen or choosing Lock puts settings back."), ToolTipIcon.Info);
                else Fail(r);
                Show(r);
            }
        }

        void Cmd(AgentCommand c)
        {
            LocalReply r = Call(new LocalReq { Op = "cmd", Cmd = c }, 15000);
            if (r == null || !r.Ok) Fail(r);
            else if (c.Type == "scan" || c.Type == "sigupdate") Balloon(c.Type == "scan" ? Tr.T("검사를 시작했습니다.", "Scan started.") : Tr.T("보호 업데이트를 시작했습니다.", "Protection update started."), ToolTipIcon.Info);
            Show(r);
        }

        void ShowExclusions()
        {
            if (exclForm == null || exclForm.IsDisposed) exclForm = new ExclusionForm(q => Call(q, 15000), Fail);
            exclForm.Show();
            exclForm.Activate();
        }

        void ShowProtection()
        {
            if (protForm == null || protForm.IsDisposed) protForm = new ProtectionForm(q => Call(q, 15000), Fail);
            protForm.Show();
            protForm.Activate();
        }

        void Fail(LocalReply r)
        {
            MessageBox.Show(ErrText(r), "PolicyDrop", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        public static string ErrText(LocalReply r)
        {
            if (r == null) return Tr.T("PolicyDrop 에이전트 서비스에 연결할 수 없습니다.", "Cannot reach the PolicyDrop agent service.");
            string e = r.Error ?? "", code = e.Split('|')[0], arg = e.IndexOf('|') >= 0 ? e.Substring(e.IndexOf('|') + 1) : "";
            switch (code)
            {
                case "E_PASSWORD": return Tr.T("비밀번호가 틀렸습니다.", "Wrong password.");
                case "E_WAIT": return Tr.T("너무 여러 번 틀렸습니다. ", "Too many wrong attempts. Try again at ") + (r.WaitUntil.HasValue ? Clock(r.WaitUntil.Value) : "") + Tr.T("에 다시 시도하세요.", ".");
                case "E_NOPASSWORD": return Tr.T("서버 대시보드에서 PC 관리 비밀번호를 정해야 로그인할 수 있습니다.", "Set a PC admin password in the server dashboard first.");
                case "E_OTHER": return Tr.T("다른 사용자가 관리자 로그인 중입니다.", "Another user is signed in as administrator.");
                case "E_LOCKED": return Tr.T("관리자 로그인이 끝났습니다. 다시 로그인하세요.", "The administrator sign-in ended. Sign in again.");
                case "E_SESSION": return Tr.T("이 세션에서는 로그인할 수 없습니다.", "Cannot sign in from this session.");
                case "E_TAMPER": return Tr.T("변조 방지가 켜져 있어 바꿀 수 없습니다.", "Tamper Protection is on, so this cannot be changed.");
                case "E_POLICY": return Tr.T("조직 정책(" + arg + ")이 고정한 값이라 바꿀 수 없습니다.", "Fixed by organization policy (" + arg + ").");
                case "E_BUSY": return Tr.T("다른 작업이 진행 중입니다: ", "Another task is running: ") + arg;
                case "E_KIND": case "E_VALUE": return Tr.T("제외 값이 올바르지 않습니다.", "The exclusion value is not valid.");
                default: return e.Length > 0 ? e : Tr.T("실패했습니다.", "Failed.");
            }
        }

        Icon Icon(Color fill, int lockState, bool rtpOff)
        {
            string key = fill.ToArgb() + "/" + lockState + "/" + rtpOff;
            Icon ic;
            if (icons.TryGetValue(key, out ic)) return ic;
            int size = SystemInformation.SmallIconSize.Width;
            using (var b = Render(size, fill, lockState, rtpOff))
            {
                IntPtr h = b.GetHicon();
                ic = (Icon)System.Drawing.Icon.FromHandle(h).Clone();
                DestroyIcon(h);
            }
            icons[key] = ic;
            return ic;
        }

        // 방패는 DefenderTray IconFactory.Render와 같은 좌표(32px 기준). 체크 자리에 흰 자물쇠
        // lockState: 0 연결 안 됨(물음표), 1 잠김(닫힌 자물쇠), 2 관리자 로그인(열린 자물쇠). rtpOff면 열쇠 구멍 대신 작은 ✗
        internal static Bitmap Render(int size, Color fill, int lockState, bool rtpOff)
        {
            var bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                float s = size / 32f;
                g.ScaleTransform(s, s);
                bool small = size <= 20;

                using (var path = new GraphicsPath())
                {
                    path.AddLine(16, 1, 29, 5.5f);
                    path.AddLine(29, 5.5f, 29, 15);
                    path.AddBezier(29, 15, 29, 23, 23, 28, 16, 31);
                    path.AddBezier(16, 31, 9, 28, 3, 23, 3, 15);
                    path.AddLine(3, 15, 3, 5.5f);
                    path.CloseFigure();
                    using (var br = new SolidBrush(fill)) g.FillPath(br, path);
                    using (var p = new Pen(Color.FromArgb(220, 255, 255, 255), small ? 1.8f : 1.4f) { LineJoin = LineJoin.Round }) g.DrawPath(p, path);
                }

                if (lockState == 0)
                {
                    const float cx = 16f, cy = 15f, k = 0.92f;
                    using (var pen = new Pen(Color.White, small ? 3.8f : 3.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    using (var q = new GraphicsPath())
                    {
                        q.AddArc(cx - 4.5f * k, cy - 8 * k, 9 * k, 8 * k, 200, 250);
                        q.AddLine(cx + 0.5f * k, cy + 0.2f * k, cx, cy + 2.6f * k);
                        g.DrawPath(pen, q);
                    }
                    using (var br = new SolidBrush(Color.White)) g.FillEllipse(br, cx - 1.9f * k, cy + 5 * k, 3.8f * k, 3.8f * k);
                    return bmp;
                }

                // 고리: 열림이면 위로 띄우고 오른쪽 다리를 뺌
                bool open = lockState == 2;
                float up = open ? 3.15f : 0f;
                using (var pen = new Pen(Color.White, small ? 3.4f : 3f))
                using (var sh = new GraphicsPath())
                {
                    sh.AddLine(11.5f, 15f, 11.5f, 11f - up);
                    sh.AddArc(11.5f, 6.5f - up, 9f, 9f, 180, 180);
                    if (!open) sh.AddLine(20.5f, 11f, 20.5f, 15f);
                    g.DrawPath(pen, sh);
                }
                using (var body = new GraphicsPath())
                {
                    const float x = 8.5f, y = 14f, w = 15f, h = 11f, r = 1.8f;
                    body.AddArc(x, y, 2 * r, 2 * r, 180, 90);
                    body.AddArc(x + w - 2 * r, y, 2 * r, 2 * r, 270, 90);
                    body.AddArc(x + w - 2 * r, y + h - 2 * r, 2 * r, 2 * r, 0, 90);
                    body.AddArc(x, y + h - 2 * r, 2 * r, 2 * r, 90, 90);
                    body.CloseFigure();
                    using (var br = new SolidBrush(Color.White)) g.FillPath(br, body);
                }
                if (rtpOff)
                    using (var p = new Pen(fill, small ? 2.6f : 2.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                    { g.DrawLine(p, 13.3f, 16.8f, 18.7f, 22.2f); g.DrawLine(p, 18.7f, 16.8f, 13.3f, 22.2f); }
                else
                    using (var br = new SolidBrush(fill)) { g.FillEllipse(br, 14.1f, 16.6f, 3.8f, 3.8f); g.FillRectangle(br, 15.1f, 19f, 1.8f, 3.6f); }
            }
            return bmp;
        }
    }

    class PasswordForm : Form
    {
        readonly TextBox box = new TextBox { UseSystemPasswordChar = true, Width = 280, AccessibleName = Tr.T("PC 관리 비밀번호", "PC admin password") };
        public string Password { get { return box.Text; } }

        public PasswordForm()
        {
            Text = Tr.T("PolicyDrop 관리자 로그인", "PolicyDrop administrator sign-in");
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = MinimizeBox = false;
            TopMost = true;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(12);
            var layout = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
            layout.Controls.Add(new Label { Text = Tr.T("로그인하면 " + MaintPlan.Minutes + "분 동안 이 PC의 Defender 설정을 바꿀 수 있습니다.\n로그오프·화면 잠금·잠그기를 하면 바꾼 설정이 원래대로 돌아갑니다.",
                                                         "Signing in lets you change Defender settings on this PC for " + MaintPlan.Minutes + " minutes.\nSigning out, locking the screen or choosing Lock puts changed settings back."),
                                            AutoSize = true, MaximumSize = new Size(360, 0), Margin = new Padding(0, 0, 0, 8) });
            layout.Controls.Add(new Label { Text = Tr.T("PC 관리 비밀번호(&P)", "PC admin &password"), AutoSize = true });
            layout.Controls.Add(box);
            var ok = new Button { Text = Tr.T("로그인", "Sign in"), DialogResult = DialogResult.OK, AutoSize = true };
            var cancel = new Button { Text = Tr.T("취소", "Cancel"), DialogResult = DialogResult.Cancel, AutoSize = true };
            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
            buttons.Controls.Add(ok);
            buttons.Controls.Add(cancel);
            layout.Controls.Add(buttons);
            Controls.Add(layout);
            AcceptButton = ok;
            CancelButton = cancel;
        }
    }

    // 보호 설정 (관리자 로그인 중에만). 고르면 바로 바꾸고, 잠글 때 로그인할 때 값으로 돌아감
    class ProtectionForm : Form
    {
        static readonly string[,] AsrRules =
        {
            { "56a863a9-875e-4185-98a7-b882c64b5ce5", "악용된 취약한 서명 드라이버 차단", "Block abuse of exploited vulnerable signed drivers" },
            { "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Adobe Reader의 자식 프로세스 생성 차단", "Block Adobe Reader from creating child processes" },
            { "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Office 앱의 자식 프로세스 생성 차단", "Block all Office applications from creating child processes" },
            { "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "LSASS에서 자격 증명 훔치기 차단", "Block credential stealing from LSASS" },
            { "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "메일·웹메일의 실행 파일 차단", "Block executable content from email client and webmail" },
            { "01443614-cd74-433a-b99e-2ecdc07bfc25", "흔하지 않거나 새롭거나 신뢰 목록에 없는 실행 파일 차단", "Block executables unless they meet a prevalence, age, or trusted list criterion" },
            { "5beb7efe-fd9a-4556-801d-275e5ffc04cc", "난독화된 스크립트 실행 차단", "Block execution of potentially obfuscated scripts" },
            { "d3e037e1-3eb8-44c8-a917-57927947596d", "JavaScript·VBScript가 내려받은 실행 파일 실행 차단", "Block JavaScript or VBScript from launching downloaded executable content" },
            { "3b576869-a4ec-4529-8536-b80a7769e899", "Office 앱의 실행 파일 만들기 차단", "Block Office applications from creating executable content" },
            { "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Office 앱의 다른 프로세스 코드 삽입 차단", "Block Office applications from injecting code into other processes" },
            { "26190899-1602-49e8-8b27-eb1d0a1ce869", "Office 통신 앱의 자식 프로세스 생성 차단", "Block Office communication application from creating child processes" },
            { "e6db77e5-3df2-4cf1-b95a-636979351e5b", "WMI 이벤트 구독을 통한 지속성 차단", "Block persistence through WMI event subscription" },
            { "d1e49aac-8f56-4280-b9ba-993a6d77406c", "PsExec·WMI 명령에서 시작된 프로세스 차단", "Block process creations originating from PSExec and WMI commands" },
            { "33ddedf1-c6e0-47cb-833e-de6133960387", "안전 모드로 다시 시작 차단", "Block rebooting machine in Safe Mode" },
            { "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "USB에서 실행되는 신뢰할 수 없는·서명 없는 프로세스 차단", "Block untrusted and unsigned processes that run from USB" },
            { "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "복사되거나 위장한 시스템 도구 사용 차단", "Block use of copied or impersonated system tools" },
            { "a8f5898e-1dc8-49a9-9878-85004b8a61e6", "서버의 웹 셸 생성 차단", "Block webshell creation for servers" },
            { "92e97fa1-2edb-4476-bdd6-9dd0b4dddc7b", "Office 매크로의 Win32 API 호출 차단", "Block Win32 API calls from Office macros" },
            { "c1db55ab-c21a-4637-bb3f-a12568109d35", "랜섬웨어 고급 보호 사용", "Use advanced protection against ransomware" }
        };

        readonly Func<LocalReq, LocalReply> call;
        readonly Action<LocalReply> fail;
        readonly TableLayoutPanel grid = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink };
        readonly Label note = new Label { AutoSize = true, MaximumSize = new Size(560, 0) };
        bool loading;

        public ProtectionForm(Func<LocalReq, LocalReply> call, Action<LocalReply> fail)
        {
            this.call = call;
            this.fail = fail;
            Text = Tr.T("PolicyDrop 보호 설정", "PolicyDrop protection settings");
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.Dpi;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            ClientSize = new Size(640, 560);
            var top = new Label { Text = Tr.T("고르면 바로 바뀝니다. 관리자 로그인 중에 바꾼 설정은 잠글 때 원래대로 돌아갑니다.", "Changes apply as soon as you choose. Settings changed while signed in are put back when you lock."),
                                  AutoSize = true, MaximumSize = new Size(600, 0), Dock = DockStyle.Top, Padding = new Padding(12, 12, 12, 4) };
            var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(12, 0, 12, 0) };
            scroll.Controls.Add(grid);
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, FlowDirection = FlowDirection.TopDown, Padding = new Padding(12, 4, 12, 12) };
            bottom.Controls.Add(note);
            var close = new Button { Text = Tr.T("닫기", "Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            close.Click += (s, e) => Close();
            bottom.Controls.Add(close);
            CancelButton = close;
            Controls.Add(scroll);
            Controls.Add(top);
            Controls.Add(bottom);
            Load += (s, e) => Reload();
        }

        static readonly string[] Mode3 = { "0", "1", "2" };
        static string[] Mode3Text() { return new[] { Tr.T("끔", "Off"), Tr.T("차단", "Block"), Tr.T("감사", "Audit") }; }

        void Reload()
        {
            loading = true;
            grid.SuspendLayout();
            grid.Controls.Clear();
            grid.RowStyles.Clear();
            grid.RowCount = 0;
            LocalReply r = call(new LocalReq { Op = "prot" });
            if (r == null || r.Prot == null)
            {
                note.Text = TrayApp.ErrText(r);
                grid.ResumeLayout();
                loading = false;
                return;
            }
            note.Text = "";
            LocalProt p = r.Prot;
            Head(Tr.T("보호", "Protection"));
            Pref(p, "PUAProtection", Tr.T("원치 않는 앱(PUA) 차단", "Potentially unwanted apps (PUA)"), Mode3, Mode3Text());
            Pref(p, "EnableControlledFolderAccess", Tr.T("랜섬웨어 보호 (제어된 폴더 액세스)", "Ransomware protection (Controlled folder access)"), Mode3, Mode3Text());
            Pref(p, "EnableNetworkProtection", Tr.T("네트워크 보호", "Network protection"), Mode3, Mode3Text());
            Pref(p, "DisableRemovableDriveScanning", Tr.T("이동식 드라이브 검사 (전체 검사 때)", "Scan removable drives (full scan)"), new[] { "0", "1" }, new[] { Tr.T("켬", "On"), Tr.T("끔", "Off") });
            string[] ssVals = { "", "1", "0" };
            string[] ssText = { Tr.T("정책 없음 (Windows 기본)", "No policy (Windows default)"), Tr.T("켬", "On"), Tr.T("끔", "Off") };
            Row(Tr.T("SmartScreen (앱·파일 확인)", "SmartScreen (apps and files)"), ssVals, ssText, p.SmartScreen.HasValue ? (p.SmartScreen.Value != 0 ? "1" : "0") : "",
                v => new AgentCommand { Type = "ss.set", Kind = "win", Value = v });
            Row(Tr.T("SmartScreen (Microsoft Edge)", "SmartScreen (Microsoft Edge)"), ssVals, ssText, p.EdgeSmartScreen.HasValue ? (p.EdgeSmartScreen.Value != 0 ? "1" : "0") : "",
                v => new AgentCommand { Type = "ss.set", Kind = "edge", Value = v });

            Head(Tr.T("공격 표면 축소(ASR) 규칙", "Attack surface reduction (ASR) rules"));
            if (p.DefenderInactive)
            {
                var l = new Label { Text = Tr.T("다른 백신이 주 백신이라 ASR 규칙을 쓸 수 없습니다.", "Another antivirus is the primary one, so ASR rules are unavailable."), AutoSize = true, MaximumSize = new Size(560, 0) };
                grid.Controls.Add(l);
                grid.SetColumnSpan(l, 2);
            }
            else
            {
                string[] asrVals = { "", "0", "1", "2", "6" };
                string[] asrText = { Tr.T("설정 안 함", "Not configured"), Tr.T("끔", "Off"), Tr.T("차단", "Block"), Tr.T("감사", "Audit"), Tr.T("경고", "Warn") };
                for (int i = 0; i < AsrRules.GetLength(0); i++)
                {
                    string id = AsrRules[i, 0];
                    int act;
                    string curVal = TryAsr(p.Asr, id, out act) ? act.ToString() : "";
                    Row(Tr.T(AsrRules[i, 1], AsrRules[i, 2]), asrVals, asrText, curVal, v => new AgentCommand { Type = "asr.set", Kind = id, Value = v });
                }
            }
            grid.ResumeLayout();
            loading = false;
        }

        static bool TryAsr(Dictionary<string, int> asr, string id, out int act)
        {
            act = 0;
            if (asr == null) return false;
            foreach (var kv in asr) if (string.Equals(kv.Key, id, StringComparison.OrdinalIgnoreCase)) { act = kv.Value; return true; }
            return false;
        }

        void Head(string text)
        {
            var l = new Label { Text = text, AutoSize = true, Font = new Font(Font, FontStyle.Bold), Margin = new Padding(0, 12, 0, 4) };
            grid.Controls.Add(l);
            grid.SetColumnSpan(l, 2);
        }

        void Pref(LocalProt p, string name, string label, string[] vals, string[] texts)
        {
            long? v;
            string cur = p.Prefs != null && p.Prefs.TryGetValue(name, out v) && v.HasValue ? v.Value.ToString() : null;
            Row(label, vals, texts, cur, x => new AgentCommand { Type = "pref.set", Kind = name, Value = x });
        }

        // 값을 모르면 "알 수 없음"을 맨 앞에 두고 고르게 함
        void Row(string label, string[] vals, string[] texts, string cur, Func<string, AgentCommand> make)
        {
            var lab = new Label { Text = label, AutoSize = true, MaximumSize = new Size(360, 0), Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 12, 6) };
            var box = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 190, AccessibleName = label };
            var values = new List<string>(vals);
            var labels = new List<string>(texts);
            if (cur == null || values.IndexOf(cur) < 0) { values.Insert(0, null); labels.Insert(0, Tr.T("알 수 없음", "Unknown") + (cur != null ? " (" + cur + ")" : "")); }
            foreach (string t in labels) box.Items.Add(t);
            box.SelectedIndex = cur == null || vals.Length == values.Count ? Math.Max(0, values.IndexOf(cur)) : 0;
            box.SelectedIndexChanged += (s, e) =>
            {
                if (loading) return;
                string v = values[box.SelectedIndex];
                if (v == null) return;
                LocalReply r = call(new LocalReq { Op = "cmd", Cmd = make(v) });
                if (r == null || !r.Ok) fail(r);
                BeginInvoke((Action)Reload);   // 실제로 바뀐 값으로 다시 그림
            };
            grid.Controls.Add(lab);
            grid.Controls.Add(box);
        }
    }

    // 제외 목록 (관리자 로그인 중에만). 여기서 바꾼 것은 잠글 때 원래대로 돌아감
    class ExclusionForm : Form
    {
        static readonly string[] Kinds = PolicyPlan.Kinds;
        readonly Func<LocalReq, LocalReply> call;
        readonly Action<LocalReply> fail;
        readonly ListView list = new ListView { View = View.Details, FullRowSelect = true, Width = 520, Height = 260, HideSelection = false, AccessibleName = Tr.T("제외 목록", "Exclusions") };
        readonly ComboBox kind = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110, AccessibleName = Tr.T("종류", "Type") };
        readonly TextBox value = new TextBox { Width = 300, AccessibleName = Tr.T("제외할 값", "Value to exclude") };
        readonly Label note = new Label { AutoSize = true, MaximumSize = new Size(520, 0) };

        static string KindText(string k)
        {
            return k == "Paths" ? Tr.T("경로", "Path") : k == "Processes" ? Tr.T("프로세스", "Process") : Tr.T("확장자", "Extension");
        }

        public ExclusionForm(Func<LocalReq, LocalReply> call, Action<LocalReply> fail)
        {
            this.call = call;
            this.fail = fail;
            Text = Tr.T("PolicyDrop 제외 목록", "PolicyDrop exclusions");
            Font = SystemFonts.MessageBoxFont;
            AutoScaleMode = AutoScaleMode.Dpi;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(12);
            list.Columns.Add(Tr.T("종류", "Type"), 100);
            list.Columns.Add(Tr.T("값", "Value"), 400);
            foreach (string k in Kinds) kind.Items.Add(KindText(k));
            kind.SelectedIndex = 0;

            var layout = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
            layout.Controls.Add(new Label { Text = Tr.T("관리자 로그인 중에 바꾼 제외는 잠글 때 원래대로 돌아갑니다.", "Exclusions changed while signed in are put back when you lock."), AutoSize = true, MaximumSize = new Size(520, 0) });
            layout.Controls.Add(list);
            var remove = new Button { Text = Tr.T("고른 항목 제거(&R)", "&Remove selected"), AutoSize = true };
            remove.Click += (s, e) => Remove();
            layout.Controls.Add(remove);
            layout.Controls.Add(note);

            var add = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true, WrapContents = false, Margin = new Padding(0, 8, 0, 0) };
            add.Controls.Add(kind);
            add.Controls.Add(value);
            var browse = new Button { Text = Tr.T("폴더…", "Folder…"), AutoSize = true };
            browse.Click += (s, e) => Browse();
            var addBtn = new Button { Text = Tr.T("추가(&A)", "&Add"), AutoSize = true };
            addBtn.Click += (s, e) => Add();
            add.Controls.Add(browse);
            add.Controls.Add(addBtn);
            layout.Controls.Add(new Label { Text = Tr.T("새 제외(&N)", "&New exclusion"), AutoSize = true, Margin = new Padding(0, 8, 0, 0) });
            layout.Controls.Add(add);
            var close = new Button { Text = Tr.T("닫기", "Close"), AutoSize = true, DialogResult = DialogResult.Cancel };
            close.Click += (s, e) => Close();
            layout.Controls.Add(close);
            Controls.Add(layout);
            AcceptButton = addBtn;
            CancelButton = close;
            Load += (s, e) => Reload();
        }

        void Reload()
        {
            LocalReply r = call(new LocalReq { Op = "excl" });
            list.Items.Clear();
            if (r == null) { note.Text = TrayApp.ErrText(null); return; }
            if (r.Exclusions == null) { note.Text = Tr.T("그룹 정책이 제외 목록을 숨겨 읽을 수 없습니다.", "Group Policy hides the exclusion list, so it cannot be read."); return; }
            note.Text = "";
            foreach (string k in Kinds)
            {
                string[] vals;
                if (!r.Exclusions.TryGetValue(k, out vals)) continue;
                foreach (string v in vals)
                {
                    var it = new ListViewItem(new[] { KindText(k), v }) { Tag = k };
                    list.Items.Add(it);
                }
            }
        }

        void Send(AgentCommand c)
        {
            LocalReply r = call(new LocalReq { Op = "cmd", Cmd = c });
            if (r == null || !r.Ok) fail(r);
        }

        void Remove()
        {
            foreach (ListViewItem it in list.SelectedItems)
                Send(new AgentCommand { Type = "excl.remove", Kind = (string)it.Tag, Value = it.SubItems[1].Text });
            Reload();
        }

        void Add()
        {
            if (value.Text.Trim().Length == 0) { value.Focus(); return; }
            Send(new AgentCommand { Type = "excl.add", Kind = Kinds[kind.SelectedIndex], Value = value.Text.Trim() });
            value.Clear();
            Reload();
        }

        void Browse()
        {
            using (var d = new FolderBrowserDialog())
                if (d.ShowDialog(this) == DialogResult.OK) { kind.SelectedIndex = 0; value.Text = d.SelectedPath; }
        }
    }
}
