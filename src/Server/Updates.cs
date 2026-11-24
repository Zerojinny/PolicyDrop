using System;
using System.Collections.Generic;
using System.IO;

namespace PolicyDrop.Server
{
    // 서버 주소 알리기·에이전트 자동 업데이트 판단 (저장소·HTTP 없이 시험할 수 있게 따로 둠)
    static class Updates
    {
        // 주소에 포트가 없으면 붙임 ("host" → "host:8737", "[::1]" → "[::1]:8737")
        public static string WithPort(string s, int port)
        {
            s = (s ?? "").Trim();
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s.Substring(7);
            s = s.TrimEnd('/');
            if (s.Length == 0) return s;
            bool hasPort = s.StartsWith("[") ? s.IndexOf("]:", StringComparison.Ordinal) > 0 : s.IndexOf(':') > 0;
            return hasPort ? s : s + ":" + port;
        }

        // 에이전트에 알릴 주소: 관리자가 넣은 주소 먼저 (새 IP 등), 그다음 이 PC 이름과 지금 IP들
        public static List<string> Advertised(List<string> extra, bool auto, string host, List<string> ips, int port)
        {
            var r = new List<string>();
            Action<string> add = a =>
            {
                string v = WithPort(a, port);
                if (Proto.ValidServerAddr(v) && !r.Exists(x => string.Equals(x, v, StringComparison.OrdinalIgnoreCase)) && r.Count < Proto.MaxServers) r.Add(v);
            };
            if (extra != null) foreach (string e in extra) add(e);
            if (auto)
            {
                if (!string.IsNullOrEmpty(host)) add(host);
                if (ips != null) foreach (string ip in ips) add(ip);
            }
            return r;
        }

        // 이 에이전트에 새 버전을 보낼지: 더 새로운 버전이 있고, 자동 업데이트가 켜졌거나 그 PC에 업데이트를 요청했을 때
        public static bool ShouldOffer(string packageVersion, string agentVersion, bool autoUpdate, bool requested)
        {
            Version p = Proto.ParseVersion(packageVersion), a = Proto.ParseVersion(agentVersion);
            if (p == null || a == null || p <= a) return false;
            return autoUpdate || requested;
        }

        public static bool IsNewer(string packageVersion, string agentVersion)
        {
            Version p = Proto.ParseVersion(packageVersion), a = Proto.ParseVersion(agentVersion);
            return p != null && a != null && p > a;
        }
    }

    // 서버 exe 옆의 PolicyDrop.Agent.exe (서버 --update가 함께 바꿈). 파일이 바뀔 때만 해시를 다시 계산
    static class AgentPackageCache
    {
        static readonly object gate = new object();
        static string path;
        static DateTime stamp;
        static long length;
        static AgentPackage cached;

        public static AgentPackage Get()
        {
            string exe = ServerProgram.AgentExePath();
            if (exe == null) return null;
            try
            {
                var fi = new FileInfo(exe);
                lock (gate)
                {
                    if (cached != null && path == exe && stamp == fi.LastWriteTimeUtc && length == fi.Length) return cached;
                    byte[] data = File.ReadAllBytes(exe);
                    Version v = ServiceTool.ExeVersion(exe);
                    cached = v == null ? null : new AgentPackage
                    {
                        Version = v.ToString(3),
                        Sha256 = Crypto.Hex(Crypto.Sha256(data)).ToLowerInvariant(),
                        Size = data.Length,
                        Path = Proto.DownloadPath,
                    };
                    path = exe; stamp = fi.LastWriteTimeUtc; length = fi.Length;
                    return cached;
                }
            }
            catch { return null; }
        }
    }
}
