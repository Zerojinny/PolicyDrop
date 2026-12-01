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
        readonly ToolStripMenuItem miState, miPolicy, miServer, miLogin, miLock, miRtp, miExcl, miQuick, miFull, miSig;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 5000 };
        readonly Dictionary<string, Icon> icons = new Dictionary<string, Icon>();
        LocalReply last;
        bool polling, restarting;
        ExclusionForm exclForm;

        public TrayApp()
        {
            ui.CreateControl();
            Func<ToolStripMenuItem> info = () => new ToolStripMenuItem("") { Enabled = false };
            miState = info(); miPolicy = info(); miServer = info();
            miLogin = new ToolStripMenuItem(Tr.T("관리자 로그인…", "Administrator sign-in…"), null, (s, e) => Login());
            miLock = new ToolStripMenuItem(Tr.T("잠그기", "Lock"), null, (s, e) => Show(Call(new LocalReq { Op = "lock" }, 15000)));
            miRtp = new ToolStripMenuItem("", null, (s, e) => Cmd(new AgentCommand { Type = last != null && last.Rtp == "on" ? "rtp.off" : "rtp.on" }));
            miExcl = new ToolStripMenuItem(Tr.T("제외 목록…", "Exclusions…"), null, (s, e) => ShowExclusions());
            miQuick = new ToolStripMenuItem(Tr.T("빠른 검사", "Quick scan"), null, (s, e) => Cmd(new AgentCommand { Type = "scan", ScanType = "quick" }));
            miFull = new ToolStripMenuItem(Tr.T("전체 검사", "Full scan"), null, (s, e) => Cmd(new AgentCommand { Type = "scan", ScanType = "full" }));
            miSig = new ToolStripMenuItem(Tr.T("보호 업데이트", "Update protection"), null, (s, e) => Cmd(new AgentCommand { Type = "sigupdate" }));
            var title = new ToolStripMenuItem("PolicyDrop " + AgentCore.Version) { Enabled = false };
            title.Font = new Font(menu.Font, FontStyle.Bold);
            menu.Items.AddRange(new ToolStripItem[]
            {
                title, miState, miPolicy, miServer, new ToolStripSeparator(),
                miLogin, miLock, new ToolStripSeparator(),
                miRtp, miExcl, miQuick, miFull, miSig, new ToolStripSeparator(),
                new ToolStripMenuItem(Tr.T("트레이 아이콘 닫기", "Close tray icon"), null, (s, e) => ExitThread()),
            });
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
            miRtp.Enabled = miExcl.Enabled = unlocked;
            miQuick.Enabled = miFull.Enabled = miSig.Enabled = unlocked && r.Busy == null;
            if (exclForm != null && !exclForm.IsDisposed && !unlocked) exclForm.Close();

            string state = !ok ? "gray" : unlocked ? "orange" : r.Rtp == "off" ? "red" : "green";
            icon.Icon = Icon(state);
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

        Icon Icon(string state)
        {
            Icon ic;
            if (icons.TryGetValue(state, out ic)) return ic;
            Color c = state == "green" ? Color.FromArgb(16, 124, 16) : state == "red" ? Color.FromArgb(196, 43, 28)
                    : state == "orange" ? Color.FromArgb(202, 80, 16) : Color.FromArgb(118, 118, 118);
            int size = SystemInformation.SmallIconSize.Width;
            using (var b = new Bitmap(size, size))
            using (var g = Graphics.FromImage(b))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                float k = size / 32f;
                var pts = new[] { new PointF(16, 2), new PointF(29, 7), new PointF(27, 19), new PointF(16, 30), new PointF(5, 19), new PointF(3, 7) };
                for (int i = 0; i < pts.Length; i++) pts[i] = new PointF(pts[i].X * k, pts[i].Y * k);
                using (var br = new SolidBrush(c)) g.FillPolygon(br, pts);
                using (var pen = new Pen(Color.White, 1.5f * k)) g.DrawPolygon(pen, pts);
                IntPtr h = b.GetHicon();
                ic = (Icon)System.Drawing.Icon.FromHandle(h).Clone();
                DestroyIcon(h);
            }
            icons[state] = ic;
            return ic;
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
