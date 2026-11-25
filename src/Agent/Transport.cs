using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace PolicyDrop.Agent
{
    // 서버가 이 에이전트를 모른다고 답함 (목록에서 삭제됨) 또는 서명이 맞지 않음
    class AuthException : Exception
    {
        public AuthException(string msg) : base(msg) { }
    }

    class Transport
    {
        readonly object gate = new object();
        HttpWebRequest current;
        bool currentIsWait;
        long lastTs;

        static Transport()
        {
            ServicePointManager.DefaultConnectionLimit = 8;
            ServicePointManager.Expect100Continue = false;
        }

        // 기다리는 중인 롱 폴링을 끊음 (보낼 것이 생겼을 때). 서버는 확인(Ack)받을 때까지 명령을 다시 보내므로 잃는 것이 없음
        public void AbortWait()
        {
            lock (gate)
            {
                if (current != null && currentIsWait)
                {
                    try { current.Abort(); } catch { }
                }
            }
        }

        byte[] Post(string url, byte[] body, string contentType, string agentId, int timeoutMs, bool isWait, out bool aborted)
        {
            aborted = false;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.Proxy = null;   // LAN 서버 — 시스템 프록시를 거치지 않음
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.ContentType = contentType;
            req.UserAgent = "PolicyDrop-Agent/" + AgentCore.Version;
            if (agentId != null) req.Headers[Proto.AgentHeader] = agentId;
            lock (gate) { current = req; currentIsWait = isWait; }
            try
            {
                req.ContentLength = body.Length;
                using (Stream s = req.GetRequestStream()) s.Write(body, 0, body.Length);
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (Stream rs = resp.GetResponseStream())
                {
                    var ms = new MemoryStream();
                    rs.CopyTo(ms);
                    return ms.ToArray();
                }
            }
            catch (WebException ex)
            {
                if (ex.Status == WebExceptionStatus.RequestCanceled) { aborted = true; return null; }
                var hr = ex.Response as HttpWebResponse;
                if (hr != null && (hr.StatusCode == HttpStatusCode.Unauthorized || hr.StatusCode == HttpStatusCode.Forbidden))
                {
                    string msg = "";
                    try { using (var sr = new StreamReader(hr.GetResponseStream())) msg = sr.ReadToEnd(); } catch { }
                    throw new AuthException("HTTP " + (int)hr.StatusCode + " " + msg);
                }
                throw;
            }
            finally
            {
                lock (gate) { current = null; currentIsWait = false; }
            }
        }

        // ===== 등록 =====
        public static string MachineId()
        {
            try
            {
                using (var k = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64)
                    .OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                {
                    string g = k == null ? null : k.GetValue("MachineGuid") as string;
                    if (!string.IsNullOrEmpty(g)) return g;
                }
            }
            catch { }
            return Environment.MachineName;
        }

        // 성공하면 state에 AgentId·키를 채움. 코드가 틀리거나 만료됐으면 AuthException
        public void Enroll(string server, AgentState st)
        {
            using (var ecdh = new EcdhKey())
            {
                byte[] pub = ecdh.PublicBlob;
                byte[] nonceA = Crypto.RandomBytes(16);
                string host = Environment.MachineName;
                string mid = MachineId();
                string hw = HardwareInfo.Id;
                var req = new EnrollRequest
                {
                    AgentPub = Convert.ToBase64String(pub),
                    NonceA = Convert.ToBase64String(nonceA),
                    Hostname = host,
                    MachineId = mid,
                    AgentVersion = AgentCore.Version,
                    HardwareId = hw,
                    Macs = HardwareInfo.Macs,
                    Mac = Convert.ToBase64String(Crypto.EnrollRequestMac(st.PendingCode, pub, nonceA, host, mid, hw)),
                };
                bool aborted;
                byte[] raw = Post(ServerAddr.Url(server, Proto.EnrollPath), Encoding.UTF8.GetBytes(Json.Write(req)), "application/json", null, 15000, false, out aborted);
                var resp = Json.Read<EnrollResponse>(Encoding.UTF8.GetString(raw));
                if (resp == null || !string.IsNullOrEmpty(resp.Error)) throw new AuthException(resp == null ? "empty" : resp.Error);

                byte[] serverPub = Convert.FromBase64String(resp.ServerPub);
                byte[] nonceS = Convert.FromBase64String(resp.NonceS);
                byte[] want = Crypto.EnrollResponseMac(st.PendingCode, pub, serverPub, nonceA, nonceS, resp.AgentId);
                if (!Crypto.FixedEq(want, Convert.FromBase64String(resp.Mac)))
                    throw new AuthException("server proof mismatch (wrong server or code)");

                byte[] shared = ecdh.Agree(serverPub);
                byte[] enc, mac;
                Crypto.DeriveSession(shared, st.PendingCode, nonceA, nonceS, resp.AgentId, out enc, out mac);
                st.AgentId = resp.AgentId;
                st.EncKey = Convert.ToBase64String(enc);
                st.MacKey = Convert.ToBase64String(mac);
                st.PendingCode = null;
                st.ImageHost = null;
                st.ImageUuid = null;
                st.ImageMacs = null;
                st.ApprovalPending = resp.Pending;
                st.LastGoodServer = ServerAddr.Normalize(server);
            }
        }

        // ===== 동기화 =====
        // 기다리던 중 AbortWait()로 끊기면 null
        public SyncResponse Sync(string server, AgentState st, SyncRequest body)
        {
            byte[] enc = Convert.FromBase64String(st.EncKey);
            byte[] mac = Convert.FromBase64String(st.MacKey);
            byte[] nonce = Crypto.RandomBytes(16);
            long ts = Time.NowMs();
            lock (gate) { if (ts <= lastTs) ts = lastTs + 1; lastTs = ts; }
            byte[] sealedReq = Crypto.Seal(enc, mac, "req", Crypto.U(st.AgentId + "|" + Proto.SyncPath), Encoding.UTF8.GetBytes(Json.Write(body)), ts, nonce);

            bool aborted;
            int timeout = body.Wait ? (Proto.WaitSeconds + 15) * 1000 : 30000;
            byte[] raw = Post(ServerAddr.Url(server, Proto.SyncPath), sealedReq, "application/octet-stream", st.AgentId, timeout, body.Wait, out aborted);
            if (aborted) return null;

            long rts;
            byte[] rnonce;
            byte[] plain;
            try { plain = Crypto.Open(enc, mac, "resp", nonce, raw, out rts, out rnonce); }
            catch (CryptographicException) { throw new AuthException("response signature mismatch"); }
            return Json.Read<SyncResponse>(Encoding.UTF8.GetString(plain));
        }

        // ===== 새 에이전트 내려받기 =====
        // 평문 HTTP. 받은 뒤 서명된 응답의 해시로 확인하므로 중간에서 바꿔치기해도 설치되지 않음
        public static byte[] Download(string url, long maxBytes)
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.Proxy = null;
            req.Timeout = 60000;
            req.ReadWriteTimeout = 60000;
            req.UserAgent = "PolicyDrop-Agent/" + AgentCore.Version;
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (Stream rs = resp.GetResponseStream())
            {
                var ms = new MemoryStream();
                var buf = new byte[65536];
                int n;
                while ((n = rs.Read(buf, 0, buf.Length)) > 0)
                {
                    if (ms.Length + n > maxBytes) throw new Exception("download too large");
                    ms.Write(buf, 0, n);
                }
                return ms.ToArray();
            }
        }

        // ===== LAN 검색 =====
        // UDP 방송으로 서버를 찾음 → "주소:포트" 목록. 응답을 믿지 않고, 등록·서명 확인에 성공한 주소만 씀
        public static List<string> Discover(int udpPort, int timeoutMs)
        {
            var found = new List<string>();
            try
            {
                using (var udp = new UdpClient(0))
                {
                    udp.EnableBroadcast = true;
                    byte[] msg = Encoding.ASCII.GetBytes(Proto.DiscoverMagic);
                    var targets = new List<IPAddress> { IPAddress.Broadcast };
                    foreach (IPAddress b in SubnetBroadcasts()) if (!targets.Contains(b)) targets.Add(b);
                    foreach (IPAddress t in targets)
                    {
                        try { udp.Send(msg, msg.Length, new IPEndPoint(t, udpPort)); } catch { }
                    }
                    DateTime end = DateTime.UtcNow.AddMilliseconds(timeoutMs);
                    while (DateTime.UtcNow < end)
                    {
                        int left = (int)(end - DateTime.UtcNow).TotalMilliseconds;
                        if (left <= 0) break;
                        udp.Client.ReceiveTimeout = left;
                        IPEndPoint from = null;
                        byte[] data;
                        try { data = udp.Receive(ref from); } catch (SocketException) { break; }
                        string s = Encoding.ASCII.GetString(data);
                        string[] p = s.Split(' ');
                        int port;
                        if (p.Length >= 2 && p[0] == Proto.ServerMagic && int.TryParse(p[1], out port) && port > 0 && port < 65536)
                        {
                            string addr = from.Address + ":" + port;
                            if (!found.Contains(addr)) found.Add(addr);
                        }
                    }
                }
            }
            catch { }
            return found;
        }

        static List<IPAddress> SubnetBroadcasts()
        {
            var r = new List<IPAddress>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation a in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (a.Address.AddressFamily != AddressFamily.InterNetwork || a.IPv4Mask == null) continue;
                        byte[] ip = a.Address.GetAddressBytes(), mask = a.IPv4Mask.GetAddressBytes();
                        var b = new byte[4];
                        for (int i = 0; i < 4; i++) b[i] = (byte)(ip[i] | ~mask[i]);
                        r.Add(new IPAddress(b));
                    }
                }
            }
            catch { }
            return r;
        }
    }
}
