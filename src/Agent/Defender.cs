using System;
using System.Collections.Generic;
using System.Management;

namespace PolicyDrop.Agent
{
    // Microsoft Defender WMI (root\Microsoft\Windows\Defender). DefenderTray의 Defender.cs를 서비스용으로 옮김
    // (화면 문구·트레이 기록 없이, 실패는 예외로 알림).
    static class Defender
    {
        const string Ns = @"root\Microsoft\Windows\Defender";

        public static Dictionary<string, object> ReadProps(string cls, params string[] names)
        {
            var r = new Dictionary<string, object>();
            try
            {
                using (var searcher = new ManagementObjectSearcher(Ns, "SELECT " + string.Join(",", names) + " FROM " + cls))
                {
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        foreach (string n in names)
                        {
                            try { r[n] = mo[n]; } catch { }
                        }
                        break;
                    }
                }
            }
            catch { }
            return r;
        }

        public static string GetRtp()
        {
            var p = ReadProps("MSFT_MpComputerStatus", "RealTimeProtectionEnabled");
            object v;
            if (p.TryGetValue("RealTimeProtectionEnabled", out v) && v is bool) return (bool)v ? "on" : "off";
            return "unknown";
        }

        public static bool IsTamperProtected()
        {
            var p = ReadProps("MSFT_MpComputerStatus", "IsTamperProtected");
            object v;
            return p.TryGetValue("IsTamperProtected", out v) && v is bool && (bool)v;
        }

        static void Check(ManagementBaseObject result, string what)
        {
            if (result != null && result["ReturnValue"] != null)
            {
                uint rv = Convert.ToUInt32(result["ReturnValue"]);
                if (rv != 0) throw new Exception(string.Format("{0} failed (0x{1:X8})", what, rv));
            }
        }

        public static void SetRealtime(bool enable)
        {
            using (var mc = new ManagementClass(Ns, "MSFT_MpPreference", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Set");
                inParams["DisableRealtimeMonitoring"] = !enable;
                Check(mc.InvokeMethod("Set", inParams, null), "MSFT_MpPreference.Set");
            }
        }

        public static void SetPreferences(Dictionary<string, object> values)
        {
            if (values.Count == 0) return;
            using (var mc = new ManagementClass(Ns, "MSFT_MpPreference", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Set");
                foreach (var kv in values)
                    inParams[kv.Key] = kv.Value is TimeSpan
                        ? (object)ManagementDateTimeConverter.ToDmtfTimeInterval((TimeSpan)kv.Value)
                        : kv.Value;
                Check(mc.InvokeMethod("Set", inParams, null), "MSFT_MpPreference.Set");
            }
        }

        public static string ParamOf(string kind)
        {
            switch (kind)
            {
                case "Paths": return "ExclusionPath";
                case "Processes": return "ExclusionProcess";
                case "Extensions": return "ExclusionExtension";
                default: throw new Exception("Unknown exclusion type: " + kind);
            }
        }

        public static string[] GetExclusions(string kind)
        {
            string prop = ParamOf(kind);
            var p = ReadProps("MSFT_MpPreference", prop);
            object v;
            if (p.TryGetValue(prop, out v) && v is string[]) return (string[])v;
            return new string[0];
        }

        public static void SetExclusion(string kind, string value, bool present)
        {
            SetListItem(ParamOf(kind), value, present);
        }

        // 목록형 설정(제외, 랜섬웨어 보호 허용 앱 등)에 한 항목 넣기·빼기
        public static void SetListItem(string param, string value, bool present)
        {
            string method = present ? "Add" : "Remove";
            using (var mc = new ManagementClass(Ns, "MSFT_MpPreference", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters(method);
                inParams[param] = new string[] { value };
                Check(mc.InvokeMethod(method, inParams, null), "MSFT_MpPreference." + method);
            }
        }

        public static string[] GetList(string param)
        {
            var p = ReadProps("MSFT_MpPreference", param);
            object v;
            if (p.TryGetValue(param, out v) && v is string[]) return (string[])v;
            return new string[0];
        }

        // ASR 규칙: action = null 이면 규칙을 지움 (설정 안 됨으로)
        public static void SetAsr(string id, int? action)
        {
            string method = action.HasValue ? "Add" : "Remove";
            using (var mc = new ManagementClass(Ns, "MSFT_MpPreference", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters(method);
                inParams["AttackSurfaceReductionRules_Ids"] = new string[] { id };
                if (action.HasValue) inParams["AttackSurfaceReductionRules_Actions"] = new byte[] { (byte)action.Value };
                Check(mc.InvokeMethod(method, inParams, null), "MSFT_MpPreference." + method);
            }
        }

        static string modeCache;
        static List<string> avCache;
        static long modeAt;

        // 디펜더 실행 모드와 켜진 다른 백신 목록 (1분 캐시 — 정책은 10초마다 확인하므로)
        public static void ActiveState(out string mode, out List<string> otherAv, out bool inactive)
        {
            long now = Time.NowMs();
            if (avCache == null || now - modeAt > 60000)
            {
                object v;
                modeCache = ReadProps("MSFT_MpComputerStatus", "AMRunningMode").TryGetValue("AMRunningMode", out v) ? v as string : null;
                var l = new List<string>();
                try
                {
                    using (var s = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState, pathToSignedReportingExe FROM AntiVirusProduct"))
                        foreach (ManagementObject mo in s.Get())
                        {
                            string name = mo["displayName"] as string;
                            uint state = 0;
                            try { state = Convert.ToUInt32(mo["productState"]); } catch { }
                            if (!string.IsNullOrEmpty(name) && DefenderActive.ProductOn(state) && !DefenderActive.IsDefender(name, mo["pathToSignedReportingExe"] as string) && !l.Contains(name)) l.Add(name);
                        }
                }
                catch { }   // 서버 OS에는 SecurityCenter2가 없음
                avCache = l;
                modeAt = now;
            }
            mode = modeCache;
            otherAv = new List<string>(avCache);
            inactive = DefenderActive.Inactive(mode, otherAv);
        }

        // 지금 설정된 ASR 규칙 (GUID 소문자 → 동작)
        public static Dictionary<string, int> GetAsr()
        {
            var r = new Dictionary<string, int>();
            var p = ReadProps("MSFT_MpPreference", "AttackSurfaceReductionRules_Ids", "AttackSurfaceReductionRules_Actions");
            object ids, acts;
            p.TryGetValue("AttackSurfaceReductionRules_Ids", out ids);
            p.TryGetValue("AttackSurfaceReductionRules_Actions", out acts);
            var ia = ids as string[];
            var aa = acts as Array;
            if (ia == null || aa == null) return r;
            for (int i = 0; i < ia.Length && i < aa.Length; i++)
            {
                if (string.IsNullOrEmpty(ia[i])) continue;
                try { r[ia[i].Trim().ToLowerInvariant()] = Convert.ToInt32(aa.GetValue(i)); } catch { }
            }
            return r;
        }

        // 숫자·참거짓 설정 읽기 (bool → 1/0). 못 읽으면 null
        public static long? ToLong(object v)
        {
            if (v == null) return null;
            if (v is bool) return (bool)v ? 1 : 0;
            try { return Convert.ToInt64(v); } catch { return null; }
        }

        // 활성 위협을 모두 치료·제거 (Remove-MpThreat)
        public static void RemoveActiveThreats()
        {
            using (var mc = new ManagementClass(Ns, "MSFT_MpThreat", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Remove");
                Check(mc.InvokeMethod("Remove", inParams, null), "MSFT_MpThreat.Remove");
            }
        }

        public static int CountActiveThreats()
        {
            int n = 0;
            try
            {
                using (var s = new ManagementObjectSearcher(Ns, "SELECT IsActive FROM MSFT_MpThreat"))
                    foreach (ManagementObject mo in s.Get())
                        if (mo["IsActive"] is bool && (bool)mo["IsActive"]) n++;
            }
            catch { }
            return n;
        }

        // Microsoft Defender 오프라인 검사 (Start-MpWDOScan). PC가 곧 다시 시작됨
        public static void StartOfflineScan()
        {
            using (var mc = new ManagementClass(Ns, "MSFT_MpWDOScan", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Start");
                Check(mc.InvokeMethod("Start", inParams, null), "MSFT_MpWDOScan.Start");
            }
        }

        // 위협 기록: 발견 기록(MSFT_MpThreatDetection)에 위협 정보(MSFT_MpThreat)를 붙임. 새것부터 max개
        public static List<ThreatInfo> ReadThreats(int max)
        {
            var info = new Dictionary<long, ManagementBaseObject>();
            var list = new List<ThreatInfo>();
            try
            {
                using (var s = new ManagementObjectSearcher(Ns, "SELECT ThreatID, ThreatName, SeverityID, CategoryID, IsActive FROM MSFT_MpThreat"))
                    foreach (ManagementObject mo in s.Get())
                    {
                        long? id = ToLong(mo["ThreatID"]);
                        if (id.HasValue) info[id.Value] = mo;
                    }
                using (var s = new ManagementObjectSearcher(Ns, "SELECT ThreatID, ThreatStatusID, InitialDetectionTime, LastThreatStatusChangeTime, Resources, ProcessName, DomainUser FROM MSFT_MpThreatDetection"))
                    foreach (ManagementObject mo in s.Get())
                    {
                        long? id = ToLong(mo["ThreatID"]);
                        if (!id.HasValue) continue;
                        var t = new ThreatInfo
                        {
                            Id = id.Value,
                            Status = (int)(ToLong(mo["ThreatStatusID"]) ?? 0),
                            Detected = WmiTime(mo["InitialDetectionTime"]),
                            Changed = WmiTime(mo["LastThreatStatusChangeTime"]),
                            Process = Clip(mo["ProcessName"] as string, 260),
                            User = Clip(mo["DomainUser"] as string, 100),
                            Resources = new List<string>(),
                        };
                        var res = mo["Resources"] as string[];
                        if (res != null) foreach (string r in res) if (t.Resources.Count < 3 && !string.IsNullOrEmpty(r)) t.Resources.Add(Clip(r, 300));
                        ManagementBaseObject ti;
                        if (info.TryGetValue(id.Value, out ti))
                        {
                            t.Name = Clip(ti["ThreatName"] as string, 200);
                            t.Severity = (int)(ToLong(ti["SeverityID"]) ?? 0);
                            t.Category = (int)(ToLong(ti["CategoryID"]) ?? 0);
                            t.Active = ti["IsActive"] is bool && (bool)ti["IsActive"];
                        }
                        list.Add(t);
                    }
            }
            catch { }
            list.Sort((a, b) => (b.Detected ?? 0).CompareTo(a.Detected ?? 0));
            if (list.Count > max) list.RemoveRange(max, list.Count - max);
            return list;
        }

        static string Clip(string s, int n) { return s == null || s.Length <= n ? s : s.Substring(0, n); }

        // 최신 플랫폼 폴더의 MpCmdRun.exe (없으면 Program Files)
        public static string MpCmdRun()
        {
            string best = null;
            Version bestV = null;
            try
            {
                string root = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows Defender\Platform");
                foreach (string d in System.IO.Directory.GetDirectories(root))
                {
                    string name = System.IO.Path.GetFileName(d);
                    int dash = name.IndexOf('-');
                    Version v;
                    if (!Version.TryParse(dash > 0 ? name.Substring(0, dash) : name, out v)) continue;
                    string exe = System.IO.Path.Combine(d, "MpCmdRun.exe");
                    if (System.IO.File.Exists(exe) && (bestV == null || v > bestV)) { best = exe; bestV = v; }
                }
            }
            catch { }
            if (best != null) return best;
            return System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
        }

        // 격리 복원. path가 있으면 그 파일만, 없으면 그 위협 이름의 모든 항목
        public static void RestoreQuarantine(string threatName, string path)
        {
            string args = string.IsNullOrEmpty(path)
                ? "-Restore -Name \"" + threatName + "\" -All"
                : "-Restore -FilePath \"" + path + "\"";
            string o;
            int rc = Shell.Run(MpCmdRun(), args, out o);
            if (rc != 0)
            {
                string msg = (o ?? "").Trim();
                if (msg.Length > 300) msg = msg.Substring(msg.Length - 300);
                throw new Exception("MpCmdRun -Restore failed (" + rc + ")" + (msg.Length > 0 ? ": " + msg : ""));
            }
        }

        // ScanType: 1 = 빠른 검사, 2 = 전체 검사, 3 = 사용자 지정(ScanPath). 검사가 끝날 때까지 돌아오지 않음
        public static void StartScan(int scanType, string path)
        {
            using (var mc = new ManagementClass(Ns, "MSFT_MpScan", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Start");
                inParams["ScanType"] = (byte)scanType;
                if (scanType == 3) inParams["ScanPath"] = path;
                Check(mc.InvokeMethod("Start", inParams, null), "MSFT_MpScan.Start");
            }
        }

        public static void UpdateSignatures()
        {
            using (var mc = new ManagementClass(Ns, "MSFT_MpSignature", null))
            {
                ManagementBaseObject inParams = mc.GetMethodParameters("Update");
                ManagementBaseObject result = mc.InvokeMethod("Update", inParams, null);
                if (result != null && result["ReturnValue"] != null)
                {
                    uint rv = Convert.ToUInt32(result["ReturnValue"]);
                    if (rv != 0) throw new Exception(ExplainUpdateCode(rv));
                }
            }
        }

        public static string ExplainUpdateCode(uint rv)
        {
            string hex = string.Format("0x{0:X8}", rv);
            switch (rv)
            {
                case 0x8024402C:
                case 0x80072EE7:
                case 0x80072EFD:
                case 0x80072EE2:
                    return "Cannot reach the update server (" + hex + ")";
                case 0x80070652:
                    return "Another update is in progress (" + hex + ")";
                default:
                    return "Protection update failed (" + hex + ")";
            }
        }

        public static long? WmiTime(object v)
        {
            string s = v as string;
            if (string.IsNullOrEmpty(s)) return null;
            try
            {
                DateTime t = ManagementDateTimeConverter.ToDateTime(s);
                if (t.Year < 2000) return null;
                return Time.ToMs(t);
            }
            catch { return null; }
        }
    }

    // 폴더·파일 제외의 검사 범위 (DefenderTray ExclusionScope 와 같음)
    //   "D:\Backup"                          → 모든 검사 제외
    //   "D:\Backup\:{ScanTrigger:OnAccess}"  → 실시간 보호에서만 제외 (플랫폼 4.18.2205.7 이상)
    static class ExclusionScope
    {
        public const string RealtimeSuffix = @"\:{ScanTrigger:OnAccess}";
        const string Marker = @"\:{";

        public static string BasePath(string v)
        {
            int i = v == null ? -1 : v.IndexOf(Marker, StringComparison.Ordinal);
            if (i < 0) return v;
            string b = v.Substring(0, i);
            return (b.Length == 2 && b[1] == ':') ? b + "\\" : b;
        }

        public static bool IsRealtimeOnly(string v)
        {
            int i = v == null ? -1 : v.IndexOf(Marker, StringComparison.Ordinal);
            return i >= 0 && v.Substring(i) == RealtimeSuffix;
        }

        public static string Make(string path, bool realtimeOnly)
        {
            if (!realtimeOnly) return path;
            return path.TrimEnd('\\') + RealtimeSuffix;
        }

        // 정책·명령의 제외 항목 → Defender에 등록할 값
        public static string Effective(string kind, string value, bool realtimeOnly)
        {
            string v = (value ?? "").Trim();
            return kind == "Paths" ? Make(v, realtimeOnly) : v;
        }
    }
}
