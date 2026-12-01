using System;
using System.Collections.Generic;
using System.IO;

namespace PolicyDrop.Agent
{
    class OwnedExclusion
    {
        public string Kind, Value;   // Defender에 실제로 등록한 값 (범위 접미사 포함)
    }

    // 에이전트가 기억하는 것. %ProgramData%\PolicyDrop\Agent\agent.json (관리자·SYSTEM만 접근)
    class AgentState
    {
        // 연결
        public string Server;           // "호스트[:포트]" 또는 "auto"
        public string PendingCode;      // 아직 등록 전이면 등록 코드
        public string ImageHost;        // 이미지 모드: 이미지를 만든 PC에서는 등록하지 않음 (아래 하드웨어로 판단, 없으면 이름으로)
        public string ImageUuid;        //   이미지를 만든 PC의 SMBIOS UUID
        public List<string> ImageMacs;  //   이미지를 만든 PC의 메인보드 랜 카드 MAC
        public bool ApprovalPending;    // 관리자 승인 대기 중 (승인 필요 코드로 등록함)
        public string AgentId, EncKey, MacKey;
        public string LastGoodServer;   // 마지막으로 서명 확인에 성공한 주소
        public List<string> KnownServers = new List<string>();  // 서버가 알려 준 주소 (연결이 끊기면 차례로 시도)
        public string ServersTag;

        // 자동 업데이트: 같은 버전은 1시간에 한 번만 시도
        public string UpdateTriedVersion;
        public long UpdateTriedAt;

        // 실시간 보호 끄기 (서버 명령)
        public long? TimedOffUntil;
        public int TimedOffMinutes;
        public bool OffIndefinite;

        // 정책
        public Policy Policy;           // 서버가 내려 준 정책 (서버에 못 닿아도 계속 지킴)
        public string PolicyAgentVersion;   // 정책을 받아 저장한 에이전트 버전. 지금 버전과 다르면 정책을 다시 받음
                                            // (예전 에이전트는 모르는 정책 항목을 버리고 저장하므로)
        public List<OwnedExclusion> Owned = new List<OwnedExclusion>();
        public long? PolicyApplied;
        public bool? PolicyCompliant;
        public List<string> PolicyIssues = new List<string>();
        public long LastSigAttempt;
        public List<PrefOriginal> PrefOriginals = new List<PrefOriginal>();     // 정책이 바꾼 보호 설정의 원래 값
        public List<OwnedAsr> OwnedAsr = new List<OwnedAsr>();                  // 정책이 바꾼 ASR 규칙
        public List<OwnedExclusion> OwnedCfaApps = new List<OwnedExclusion>();  // 정책이 넣은 랜섬웨어 보호 허용 앱 (Kind = "CfaApps")

        // 정책이 로컬 그룹 정책(Registry.pol)에 넣은 항목과 그 전 값
        public List<OwnedPol> OwnedPol = new List<OwnedPol>();

        // 대시보드에서 기간 없이 넣은 제외 (정책 밖 제외 자동 제거에서 빼 줌)
        public List<OwnedExclusion> ServerExcl = new List<OwnedExclusion>();

        // 시간 제한 제외 (서버 명령). 시각이 지나면 지움
        public List<TimedExclusion> TimedExcl = new List<TimedExclusion>();

        // 트레이 관리자 로그인 (PC 관리 비밀번호). 로그인 중에는 정책을 강제하지 않고, 끝나면 아래 값으로 되돌림
        public string LocalAdminHash;
        public long? MaintUntil;                              // 로그인이 끝나는 시각 (null = 잠김)
        public int MaintSession;                              // 로그인한 Windows 세션
        public string MaintUser;
        public string MaintRtp;                               // 로그인할 때의 실시간 보호 "on"/"off"/"unknown"
        public Dictionary<string, List<string>> MaintExcl;    // 로그인할 때의 제외 목록 (null = 읽을 수 없었음)
        public Dictionary<string, long?> MaintPrefs;          // 로그인할 때의 보호 설정 (PrefPlan.Names)
        public Dictionary<string, int> MaintAsr;              // 로그인할 때의 ASR 규칙 (null = 읽지 않음: 디펜더가 꺼져 있음)
        public List<RegEntry> MaintPol;                       // 로그인할 때의 Registry.pol (null = 읽을 수 없었음)

        // 기록
        public long LastEventRecord = -1;
        public List<string> DoneCommands = new List<string>();
        public List<AgentEvent> PendingEvents = new List<AgentEvent>();

        // 되돌릴 것이 남아 있는지
        [System.Web.Script.Serialization.ScriptIgnore]
        public bool HasChanges
        {
            get
            {
                return Owned.Count > 0 || TimedOffUntil.HasValue || OffIndefinite || TimedExcl.Count > 0 ||
                       PrefOriginals.Count > 0 || OwnedAsr.Count > 0 || OwnedCfaApps.Count > 0 || OwnedPol.Count > 0;
            }
        }

        [System.Web.Script.Serialization.ScriptIgnore]
        public bool Enrolled { get { return !string.IsNullOrEmpty(AgentId) && !string.IsNullOrEmpty(MacKey); } }

        public static string Dir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"PolicyDrop\Agent"); }
        }

        static string FilePath { get { return Path.Combine(Dir, "agent.json"); } }

        // 마지막 Load가 알릴 것 (예비 파일에서 읽음 / 파일이 망가짐). 없으면 null
        [System.Web.Script.Serialization.ScriptIgnore]
        public string LoadNote;

        public static AgentState Load()
        {
            string from;
            bool damaged;
            AgentState st = Files.ReadJson<AgentState>(FilePath, out from, out damaged);
            string note = null;
            if (st != null && from != FilePath) note = "agent.json was unreadable; restored from " + Path.GetFileName(from);
            if (st == null && damaged)
            {
                // 망가진 파일은 덮어쓰기 전에 남겨 둠 (원인 확인용)
                try { File.Copy(FilePath, FilePath + ".damaged", true); } catch { }
                note = "agent.json is damaged and no backup could be read; starting unenrolled (copy kept as agent.json.damaged)";
            }
            if (st == null) st = new AgentState();
            st.LoadNote = note;
            if (st.Owned == null) st.Owned = new List<OwnedExclusion>();
            if (st.DoneCommands == null) st.DoneCommands = new List<string>();
            if (st.PendingEvents == null) st.PendingEvents = new List<AgentEvent>();
            if (st.PolicyIssues == null) st.PolicyIssues = new List<string>();
            if (st.PrefOriginals == null) st.PrefOriginals = new List<PrefOriginal>();
            if (st.OwnedAsr == null) st.OwnedAsr = new List<OwnedAsr>();
            if (st.OwnedCfaApps == null) st.OwnedCfaApps = new List<OwnedExclusion>();
            if (st.TimedExcl == null) st.TimedExcl = new List<TimedExclusion>();
            if (st.ServerExcl == null) st.ServerExcl = new List<OwnedExclusion>();
            if (st.KnownServers == null) st.KnownServers = new List<string>();
            if (st.OwnedPol == null) st.OwnedPol = new List<OwnedPol>();
            return st;
        }

        public void Save()
        {
            Files.EnsureSecureDir(Dir);
            if (PendingEvents.Count > 500) PendingEvents.RemoveRange(0, PendingEvents.Count - 500);
            if (DoneCommands.Count > 300) DoneCommands.RemoveRange(0, DoneCommands.Count - 300);
            Files.WriteAtomic(FilePath, Json.Write(this));
        }

        public static void Delete()
        {
            try { if (File.Exists(FilePath)) File.Delete(FilePath); } catch { }
        }
    }
}
