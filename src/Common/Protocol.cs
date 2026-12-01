using System;
using System.Collections.Generic;
using System.Text;

namespace PolicyDrop
{
    // 에이전트와 서버가 주고받는 JSON 형태. 시각은 모두 Unix 밀리초(UTC).
    static class Proto
    {
        public const int DefaultPort = 8737;          // HTTP (대시보드 + 에이전트 API)
        public const int DefaultDiscoveryPort = 8738; // UDP LAN 검색
        public const string DiscoverMagic = "PDDISCOVER1";
        public const string ServerMagic = "PDSERVER1";
        public const int WaitSeconds = 25;            // 롱 폴링 최대 대기
        public const string AgentHeader = "X-PD-Agent";

        public const string SyncPath = "/api/agent/sync";
        public const string EnrollPath = "/api/agent/enroll";
        public const string DownloadPath = "/download/PolicyDrop.Agent.exe";
        public const int MaxServers = 12;

        // 서버 주소 목록에 넣어도 되는 값 ("호스트:포트", "1.2.3.4:8737", "[::1]:8737")
        public static bool ValidServerAddr(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length > 100) return false;
            foreach (char c in s)
                if (!(char.IsLetterOrDigit(c) && c < 128) && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' && c != '_') return false;
            return true;
        }

        // 목록의 표식 (순서까지 같아야 같은 목록)
        public static string ServersTag(List<string> servers)
        {
            if (servers == null || servers.Count == 0) return "";
            return Crypto.Hex(Crypto.Sha256(Encoding.UTF8.GetBytes(string.Join("\n", servers.ToArray())))).Substring(0, 16);
        }

        // "1.2.0" < "1.10.0" 처럼 숫자로 비교. 읽을 수 없으면 null
        public static Version ParseVersion(string v)
        {
            Version r;
            return !string.IsNullOrEmpty(v) && Version.TryParse(v.Trim(), out r) ? r : null;
        }
    }

    // ----- 등록 코드를 넣은 설치 파일 -----
    // 에이전트 exe 뒤에 [설정 JSON][JSON 길이 4바이트][PDSETUP1]을 붙임. Windows는 exe 뒤에 붙은 데이터를 무시함
    class SetupConfig { public string Server, Code; public bool Image; }

    static class SetupBundle
    {
        static readonly byte[] Magic = Encoding.ASCII.GetBytes("PDSETUP1");
        const int MaxJson = 4096;

        public static byte[] Make(byte[] exe, SetupConfig c)
        {
            int len;
            if (Read(exe, out len) != null) Array.Resize(ref exe, len);   // 이미 붙은 설정은 바꿈
            byte[] json = Encoding.UTF8.GetBytes(Json.Write(c));
            var r = new byte[exe.Length + json.Length + 4 + Magic.Length];
            Buffer.BlockCopy(exe, 0, r, 0, exe.Length);
            Buffer.BlockCopy(json, 0, r, exe.Length, json.Length);
            Buffer.BlockCopy(BitConverter.GetBytes(json.Length), 0, r, exe.Length + json.Length, 4);
            Buffer.BlockCopy(Magic, 0, r, r.Length - Magic.Length, Magic.Length);
            return r;
        }

        // 붙은 설정. 없거나 깨졌으면 null, exeLength = 설정을 뺀 원래 exe 길이
        public static SetupConfig Read(byte[] file, out int exeLength)
        {
            exeLength = file.Length;
            int t = file.Length - Magic.Length;
            if (t < 4) return null;
            for (int i = 0; i < Magic.Length; i++) if (file[t + i] != Magic[i]) return null;
            int n = BitConverter.ToInt32(file, t - 4);
            if (n <= 0 || n > MaxJson || n > t - 4) return null;
            try
            {
                SetupConfig c = Json.Read<SetupConfig>(Encoding.UTF8.GetString(file, t - 4 - n, n));
                if (c == null || string.IsNullOrEmpty(c.Code)) return null;
                exeLength = t - 4 - n;
                return c;
            }
            catch { return null; }
        }
    }

    // ----- 등록 -----
    class EnrollRequest
    {
        public string AgentPub, NonceA, Hostname, MachineId, AgentVersion, Mac;
        public string HardwareId;               // "uuid:…" 또는 "mac:…" — 같은 PC 판단 (이름·MachineGuid는 복제본끼리 같을 수 있음)
        public List<string> Macs;               // 메인보드 랜 카드 MAC (보기용)
    }

    class EnrollResponse
    {
        public string AgentId, ServerPub, NonceS, Mac, Error;
        public bool Pending;                    // 승인이 필요한 코드로 등록함 → 관리자가 승인할 때까지 대기
    }

    // ----- 동기화 -----
    class SyncRequest
    {
        public bool Wait;                       // 보낼 것이 없으면 true → 서버가 명령이 생길 때까지 최대 25초 기다림
        public AgentStatus Status;              // 바뀌었거나 오래됐을 때만
        public List<AgentEvent> Events;
        public List<CommandResult> Results;
        public List<string> Acks;               // 받은 명령 ID (서버는 확인받을 때까지 같은 명령을 다시 보냄)
        public string PolicyId;                 // 지금 가진 정책 (매번 보냄)
        public int PolicyVersion;
        public string ServersTag;               // 지금 가진 서버 주소 목록의 표식 (서버가 다르면 새 목록을 보냄)
    }

    class SyncResponse
    {
        public List<AgentCommand> Commands;
        public string PolicyState;              // "same" / "set" (Policy 포함) / "none" (정책 해제)
        public Policy Policy;
        public long ServerTime;
        public List<string> Servers;            // 이 서버에 닿을 수 있는 주소 "호스트:포트" (ServersTag가 다를 때만)
        public string ServersTag;
        public AgentPackage Update;             // 설치할 새 에이전트 (자동 업데이트·업데이트 요청일 때만)
        public bool Pending;                    // 관리자 승인 대기 중 (명령·정책·업데이트 없음)
        public string LocalAdmin;               // PC 관리 비밀번호 해시 (Crypto.HashPassword). null = 정하지 않음 → 트레이 로그인 불가
    }

    // 새 에이전트 exe. 서명된 응답으로 받은 해시와 맞을 때만 설치 (내려받기 자체는 평문 HTTP)
    class AgentPackage
    {
        public string Version, Sha256;          // Sha256 = 소문자 16진수
        public long Size;
        public string Path;                     // 서버의 내려받기 경로 (/download/PolicyDrop.Agent.exe)
    }

    class AgentStatus
    {
        public string Hostname, Domain, OsName, OsBuild, AgentVersion, User;
        public string HardwareId;
        public List<string> Macs;
        public List<string> Ips;
        public string Rtp;                      // "on" / "off" / "unknown"
        public string DefenderMode;             // AMRunningMode: "Normal" / "Passive Mode" / "EDR Block Mode" …
        public bool DefenderInactive;           // 다른 백신이 주 백신이라 디펜더 엔진 기능(ASR 등)이 작동하지 않음
        public List<string> OtherAv;            // Windows 보안 센터에 등록된 다른 백신 이름
        public bool Tamper;
        public string RtpPolicy;                // 조직 정책이 고정한 값: null / "on" / "off"
        public long? TimedOffUntil;             // 서버 명령으로 끈 경우 다시 켜질 시각
        public bool OffIndefinite;              // 서버 명령으로 "직접 켤 때까지" 끔
        public string SigVersion, EngineVersion, PlatformVersion;
        public long? SigUpdated;
        public int? SigAgeDays;
        public long? QuickScanEnd, FullScanEnd;
        public List<string> ExclPaths, ExclProcesses, ExclExtensions;
        public bool ExclHidden, LocalExclIgnored;
        public string Busy;                     // 진행 중인 오래 걸리는 작업 (예: "scan:full", "sigupdate")
        public string PolicyId;
        public int PolicyVersion;
        public bool? PolicyCompliant;
        public List<string> PolicyIssues;
        public long? PolicyApplied;
        public bool PolicyStrict;               // 에이전트가 정책 밖 제외 자동 제거를 실제로 적용 중
        public long BootTime;

        // 보호 설정 (읽지 못하면 null)
        public int? Pua;                        // PUAProtection 0 끔 / 1 차단 / 2 감사
        public int? Cfa;                        // EnableControlledFolderAccess 0 끔 / 1 차단 / 2 감사 (3·4 디스크 수정만)
        public int? NetProtect;                 // EnableNetworkProtection 0 끔 / 1 차단 / 2 감사
        public int? CpuLoad;                    // ScanAvgCPULoadFactor (%)
        public bool? RemovableScan;             // 이동식 드라이브 검사 (= !DisableRemovableDriveScanning)
        public List<string> CfaApps;            // 랜섬웨어 보호 허용 앱
        public List<AsrRule> Asr;               // ASR 규칙 (설정된 것만)
        public List<ThreatInfo> Threats;        // 최근 위협 (새것부터)
        public List<TimedExclusion> TimedExcl;  // 시간이 지나면 지울 제외
        public List<string> RiskyExcl;          // 의심스러운 제외 "Kind|값|이유" (이유: space / root / usb / system / lolbin / ext / wild)
        public List<string> Iocs;               // 감염 흔적 "mockdir|C:\Windows \" (가짜 시스템 폴더)
    }

    class AsrRule
    {
        public string Id;           // 규칙 GUID (소문자)
        public int Action;          // 0 끔 / 1 차단 / 2 감사 / 6 경고

        public static bool ValidAction(int a) { return a == 0 || a == 1 || a == 2 || a == 6; }

        public static string Norm(string id) { return (id ?? "").Trim().ToLowerInvariant(); }

        public static bool ValidId(string id)
        {
            if (id == null || id.Length != 36) return false;
            for (int i = 0; i < 36; i++)
            {
                char c = id[i];
                bool dash = i == 8 || i == 13 || i == 18 || i == 23;
                if (dash ? c != '-' : !Uri.IsHexDigit(c)) return false;
            }
            return true;
        }
    }

    class ThreatInfo
    {
        public long Id;             // ThreatID
        public string Name;
        public int Severity;        // SeverityID 0 알 수 없음 / 1 낮음 / 2 보통 / 4 높음 / 5 심각
        public int Category;
        public int Status;          // ThreatStatusID 1 발견 / 2 치료 / 3 격리 / 4 제거 / 5 허용 / 6 차단 / 102~ 실패
        public bool Active;
        public long? Detected, Changed;
        public List<string> Resources;
        public string Process, User;
    }

    class TimedExclusion
    {
        public string Kind, Value;  // Defender에 등록한 값 (범위 접미사 포함)
        public long Until;
    }

    class AgentEvent
    {
        public long Time;
        public string Type;     // 아래 Types 참고
        public string Kind, Value, Detail;
        public string By;       // "server" / "policy" / "timer" / "external" / "agent"
    }

    // 이벤트 종류
    //   agent.start, agent.enrolled, agent.error
    //   rtp.on, rtp.off (Detail = 분, 0 = 직접 켤 때까지)
    //   excl.add, excl.remove (Kind = Paths/Processes/Extensions, Value)
    //   threat (Value = 위협 이름, Detail = 경로, Kind = 심각도), threat.action (Detail = 조치)
    //   scan.done, scan.fail (Kind = quick/full/custom)
    //   sig.done (Value = 새 버전), sig.fail
    //   policy.applied (Value = 정책 이름), policy.issue (Detail = 문제)
    //   threat.clean (Detail = 결과), threat.restore (Value = 위협 이름, Detail = 경로), scan.offline
    //   excl.guard (정책 밖 제외를 지움: Kind, Value, Detail = 의심 이유 또는 null)

    class AgentCommand
    {
        public string Id;
        public string Type;         // refresh / rtp.on / rtp.off / excl.add / excl.remove / scan / sigupdate / unenroll
                                    // threat.clean (활성 위협 모두 제거) / threat.restore (격리 복원) / scan.offline (다시 시작해 오프라인 검사)
        public string Kind, Value;  // 제외: Kind = Paths / Processes / Extensions. threat.restore: Value = 위협 이름
        public bool RealtimeOnly;
        public int Minutes;         // rtp.off: 0 = 직접 켤 때까지. excl.add: 0 = 계속, N = N분 뒤 자동 제거
        public string ScanType;     // quick / full / custom
        public string Path;         // custom 검사 경로. threat.restore: 복원할 파일 (없으면 그 위협의 모든 항목)
        public long Created;
    }

    class CommandResult
    {
        public string Id;
        public bool Ok;
        public string Error, Info;
        public long Finished;
    }

    // ----- 정책 -----
    class Policy
    {
        public string Id, Name;
        public int Version;
        public long Updated;
        public bool EnforceRealtime;                    // 꺼져 있으면 다시 켬 (서버 명령으로 끈 기간 제외)
        public List<PolicyExclusion> Exclusions;
        public bool StrictExclusions;                   // 정책·대시보드로 넣지 않은 제외는 바로 지움 (바이러스가 스스로 넣는 제외 막기)
        public ScheduleSpec Schedule;                   // null = 예약 검사는 관리 안 함
        public int SigMaxAgeDays;                       // 0 = 관리 안 함. 이보다 오래되면 업데이트

        // 보호 설정 (null = 관리 안 함). 정책이 바꾼 설정은 원래 값을 기억했다가, 정책에서 빼면 되돌림
        public int? Pua;                                // 0 끔 / 1 차단 / 2 감사
        public int? Cfa;                                // 랜섬웨어 보호 0 끔 / 1 차단 / 2 감사
        public List<string> CfaApps;                    // 랜섬웨어 보호 허용 앱 (정책이 넣은 것만 관리)
        public int? NetProtect;                         // 네트워크 보호 0 끔 / 1 차단 / 2 감사
        public List<AsrRule> Asr;                       // ASR 규칙 (정책에 있는 규칙만 관리)
        public int? CpuLoad;                            // 검사 CPU 한도 5~100 %
        public bool? RemovableScan;                     // 전체 검사 때 이동식 드라이브 검사
        public bool UsbScan;                            // USB(이동식 드라이브)를 꽂으면 바로 그 드라이브를 검사
        public int? SmartScreen;                        // SmartScreen 앱 및 파일 확인: 1 켜기 / 0 끄기 (로컬 그룹 정책으로 고정)
        public bool HideVirusUi;                        // Windows 보안의 "바이러스 및 위협 방지" 화면 숨기기 (로컬 그룹 정책 UILockdown). 트레이 관리자 로그인 중에는 보임
        public int? EdgeSmartScreen;                    // Microsoft Edge SmartScreen: 1 켜기 / 0 끄기 (로컬 그룹 정책, Edge 다시 시작하면 반영)

        // 로컬 그룹 정책 (관리 템플릿, 컴퓨터 구성). 서버가 ADMX로 레지스트리 항목을 만들어 보냄
        public List<GpoSetting> Gpo;
    }

    class GpoSetting
    {
        public string Id;                               // ADMX 정책 ID ("파일:이름")
        public string Name, Category, Summary;          // 저장할 때의 표시 이름·분류·요약 (보기용)
        public string State;                            // "enabled" / "disabled"
        public Dictionary<string, string> Values;       // 옵션 값 (요소 ID → 값)
        public List<RegEntry> Entries;                  // 서버가 ADMX로 만든 레지스트리 항목 (에이전트가 Registry.pol에 씀)
    }

    class PolicyExclusion
    {
        public string Kind;         // Paths / Processes / Extensions
        public string Value;
        public bool RealtimeOnly;   // Paths 에만 의미 있음
    }

    class ScheduleSpec
    {
        public int Day;             // 0 = 매일, 1~7 = 일~토, 8 = 안 함
        public int TimeMinutes;     // 자정부터 분
        public int ScanType;        // 1 = 빠른, 2 = 전체
    }

    static class Time
    {
        static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        public static long NowMs() { return (long)(DateTime.UtcNow - Epoch).TotalMilliseconds; }
        public static long ToMs(DateTime t) { return (long)(t.ToUniversalTime() - Epoch).TotalMilliseconds; }
        public static DateTime FromMs(long ms) { return Epoch.AddMilliseconds(ms); }
    }
}
