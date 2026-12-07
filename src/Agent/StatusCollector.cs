using System;
using System.Collections.Generic;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace PolicyDrop.Agent
{
    // 감염 흔적: 시스템 드라이브 맨 위의 이름 끝이 공백·점인 폴더 (예: "C:\Windows \")
    //   .NET 경로 함수는 끝 공백을 잘라 버리므로 \\?\ 경로로 Win32 FindFirstFile을 직접 부름
    static class Ioc
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
            public uint nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string name, out WIN32_FIND_DATA data);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool FindNextFileW(IntPtr h, out WIN32_FIND_DATA data);
        [DllImport("kernel32.dll")]
        static extern bool FindClose(IntPtr h);

        public static List<string> Find()
        {
            var r = new List<string>();
            try
            {
                string root = System.IO.Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
                WIN32_FIND_DATA d;
                IntPtr h = FindFirstFileW(@"\\?\" + root + "*", out d);
                if (h == new IntPtr(-1)) return r;
                try
                {
                    do
                    {
                        bool dir = (d.dwFileAttributes & 0x10) != 0;
                        if (dir && ExclusionRisk.IsMockName(d.cFileName) && r.Count < 10) r.Add("mockdir|" + root + d.cFileName + "\\");
                    } while (FindNextFileW(h, out d));
                }
                finally { FindClose(h); }
            }
            catch { }
            return r;
        }
    }

    static class StatusCollector
    {
        // 위협 목록은 1분마다 (또는 위협 관련 일이 있으면 바로) 다시 읽음
        public static volatile bool ForceThreats;
        static List<ThreatInfo> threats;
        static List<string> iocs;
        static long threatsAt;

        // 이동식 드라이브 + USB로 연결된 고정 드라이브(외장 하드·SSD). "E:" 형태
        public static List<string> RemovableDrives() { return UsbDrives(false); }

        // 미디어가 들어 있는 것만 (빈 카드 리더 제외)
        public static List<string> ReadyRemovableDrives() { return UsbDrives(true); }

        static List<string> UsbDrives(bool readyOnly)
        {
            var r = new List<string>();
            string sys = (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").ToUpperInvariant();
            try
            {
                foreach (System.IO.DriveInfo d in System.IO.DriveInfo.GetDrives())
                    try
                    {
                        string letter = d.Name.Substring(0, 2).ToUpperInvariant();
                        bool usb = d.DriveType == System.IO.DriveType.Removable
                            || (d.DriveType == System.IO.DriveType.Fixed && letter != sys && IsUsbBus(letter));
                        if (usb && (!readyOnly || d.IsReady)) r.Add(letter);
                    }
                    catch { }
            }
            catch { }
            return r;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

        // IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceProperty)의 BusType == BusTypeUsb(7)
        //   shortcut: UASP는 USB로 보고되지만 Thunderbolt·NVMe 케이스는 NVMe로 보여 빠짐
        static bool IsUsbBus(string letter)
        {
            using (var h = CreateFile(@"\\.\" + letter, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))   // 권한 0: 장치 정보만 물음, 공유 읽기·쓰기, OPEN_EXISTING
            {
                if (h.IsInvalid) return false;
                var query = new byte[12];   // PropertyId=0, QueryType=0 (PropertyStandardQuery)
                var desc = new byte[1024];
                int got;
                if (!DeviceIoControl(h, 0x2D1400, query, query.Length, desc, desc.Length, out got, IntPtr.Zero) || got < 32) return false;
                return BitConverter.ToInt32(desc, 28) == 7;   // STORAGE_DEVICE_DESCRIPTOR.BusType
            }
        }

        static int? AsInt(Dictionary<string, object> d, string name)
        {
            object v;
            if (!d.TryGetValue(name, out v)) return null;
            long? l = Defender.ToLong(v);
            return l.HasValue ? (int?)l.Value : null;
        }

        public static AgentStatus Collect(AgentState st, string busy, string version)
        {
            var s = new AgentStatus
            {
                Hostname = Environment.MachineName,
                AgentVersion = version,
                HardwareId = HardwareInfo.Id,
                Macs = HardwareInfo.Macs,
                Busy = busy,
                BootTime = Time.NowMs() - Environment.TickCount,
            };
            // 부팅 시각은 분 단위로 잘라 상태 비교가 흔들리지 않게
            s.BootTime = s.BootTime / 60000 * 60000;

            try { s.Domain = Environment.UserDomainName; } catch { }
            ReadOs(s);
            s.Ips = LocalIPv4();
            s.User = ConsoleUser();

            var cs = Defender.ReadProps("MSFT_MpComputerStatus",
                "RealTimeProtectionEnabled", "IsTamperProtected", "AntivirusSignatureVersion", "AntivirusSignatureLastUpdated",
                "AntivirusSignatureAge", "AMEngineVersion", "AMProductVersion", "QuickScanEndTime", "FullScanEndTime");
            object v;
            s.Rtp = cs.TryGetValue("RealTimeProtectionEnabled", out v) && v is bool ? ((bool)v ? "on" : "off") : "unknown";
            s.Tamper = cs.TryGetValue("IsTamperProtected", out v) && v is bool && (bool)v;
            {
                string mode;
                List<string> other;
                bool off;
                Defender.ActiveState(out mode, out other, out off);
                s.DefenderMode = mode;
                s.OtherAv = other;
                s.DefenderInactive = off;
            }
            s.SigVersion = cs.TryGetValue("AntivirusSignatureVersion", out v) ? v as string : null;
            s.EngineVersion = cs.TryGetValue("AMEngineVersion", out v) ? v as string : null;
            s.PlatformVersion = cs.TryGetValue("AMProductVersion", out v) ? v as string : null;
            s.SigUpdated = cs.TryGetValue("AntivirusSignatureLastUpdated", out v) ? Defender.WmiTime(v) : null;
            if (cs.TryGetValue("AntivirusSignatureAge", out v) && v != null)
            {
                try
                {
                    long a = Convert.ToInt64(v);
                    if (a >= 0 && a < 65535) s.SigAgeDays = (int)a;
                }
                catch { }
            }
            s.QuickScanEnd = cs.TryGetValue("QuickScanEndTime", out v) ? Defender.WmiTime(v) : null;
            s.FullScanEnd = cs.TryGetValue("FullScanEndTime", out v) ? Defender.WmiTime(v) : null;

            PolicyValue rtpPol = ManagedPolicy.Get("DisableRealtimeMonitoring");
            if (rtpPol != null && rtpPol.Value is bool) s.RtpPolicy = (bool)rtpPol.Value ? "off" : "on";

            s.ExclPaths = new List<string>(Defender.GetExclusions("Paths"));
            s.ExclProcesses = new List<string>(Defender.GetExclusions("Processes"));
            s.ExclExtensions = new List<string>(Defender.GetExclusions("Extensions"));
            s.ExclHidden = IsHidden(s.ExclPaths) || IsHidden(s.ExclProcesses) || IsHidden(s.ExclExtensions);
            if (s.ExclHidden) s.ExclPaths = s.ExclProcesses = s.ExclExtensions = null;
            s.LocalExclIgnored = ManagedPolicy.LocalExclusionsIgnored();
            s.RiskyExcl = new List<string>();
            if (!s.ExclHidden)
            {
                List<string> usb = RemovableDrives();
                string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                foreach (var kl in new[] { new KeyValuePair<string, List<string>>("Paths", s.ExclPaths), new KeyValuePair<string, List<string>>("Processes", s.ExclProcesses), new KeyValuePair<string, List<string>>("Extensions", s.ExclExtensions) })
                    foreach (string x in kl.Value)
                    {
                        string why = ExclusionRisk.Check(kl.Key, x, usb, windir);
                        if (why != null) s.RiskyExcl.Add(kl.Key + "|" + x + "|" + why);
                    }
            }

            var pr = Defender.ReadProps("MSFT_MpPreference", "PUAProtection", "EnableControlledFolderAccess", "EnableNetworkProtection",
                "ScanAvgCPULoadFactor", "DisableRemovableDriveScanning", "ControlledFolderAccessAllowedApplications");
            s.Pua = AsInt(pr, "PUAProtection");
            s.Cfa = AsInt(pr, "EnableControlledFolderAccess");
            s.NetProtect = AsInt(pr, "EnableNetworkProtection");
            s.CpuLoad = AsInt(pr, "ScanAvgCPULoadFactor");
            int? drm = AsInt(pr, "DisableRemovableDriveScanning");
            s.RemovableScan = drm.HasValue ? (bool?)(drm.Value == 0) : null;
            s.CfaApps = pr.TryGetValue("ControlledFolderAccessAllowedApplications", out v) && v is string[] ? new List<string>((string[])v) : new List<string>();
            s.Asr = new List<AsrRule>();
            foreach (var kv in Defender.GetAsr()) s.Asr.Add(new AsrRule { Id = kv.Key, Action = kv.Value });
            s.Asr.Sort((a, b) => string.CompareOrdinal(a.Id, b.Id));

            long now = Time.NowMs();
            if (ForceThreats || threats == null || now - threatsAt > 60000)
            {
                ForceThreats = false;
                threatsAt = now;
                threats = Defender.ReadThreats(20);
                iocs = Ioc.Find();
            }
            s.Threats = threats;
            s.Iocs = iocs;
            s.TimedExcl = new List<TimedExclusion>(st.TimedExcl);

            s.TimedOffUntil = st.TimedOffUntil;
            s.OffIndefinite = st.OffIndefinite;
            if (st.Policy != null)
            {
                s.PolicyId = st.Policy.Id;
                s.PolicyVersion = st.Policy.Version;
                s.PolicyCompliant = st.PolicyCompliant;
                s.PolicyIssues = new List<string>(st.PolicyIssues);
                s.PolicyApplied = st.PolicyApplied;
                s.PolicyStrict = st.Policy.StrictExclusions && !AgentCore.PolicyStale(st);
            }
            return s;
        }

        // 조직 정책이 목록을 숨기면 "N/A: Must be an administrator to view exclusions" 한 줄이 옴
        static bool IsHidden(List<string> l)
        {
            return l.Count == 1 && l[0] != null && l[0].StartsWith("N/A", StringComparison.OrdinalIgnoreCase);
        }

        static void ReadOs(AgentStatus s)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (k == null) return;
                    string name = k.GetValue("ProductName") as string;
                    string build = k.GetValue("CurrentBuild") as string;
                    object ubr = k.GetValue("UBR");
                    string disp = k.GetValue("DisplayVersion") as string;
                    int b;
                    // Windows 11도 ProductName이 "Windows 10 ..."으로 남아 있음 → 빌드 번호로 고침
                    if (name != null && build != null && int.TryParse(build, out b) && b >= 22000 && name.StartsWith("Windows 10"))
                        name = "Windows 11" + name.Substring(10);
                    s.OsName = name + (string.IsNullOrEmpty(disp) ? "" : " " + disp);
                    s.OsBuild = build + (ubr != null ? "." + ubr : "");
                }
            }
            catch { }
        }

        static List<string> LocalIPv4()
        {
            var r = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation a in ni.GetIPProperties().UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork && !r.Contains(a.Address.ToString()))
                            r.Add(a.Address.ToString());
                }
            }
            catch { }
            return r;
        }

        static string ConsoleUser()
        {
            try
            {
                using (var s = new ManagementObjectSearcher(@"root\cimv2", "SELECT UserName FROM Win32_ComputerSystem"))
                    foreach (ManagementObject mo in s.Get())
                        return mo["UserName"] as string;
            }
            catch { }
            return null;
        }
    }
}
