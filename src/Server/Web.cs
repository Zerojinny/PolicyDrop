using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;

namespace PolicyDrop.Server
{
    static class Web
    {
        static void SecurityHeaders(HttpListenerResponse r)
        {
            r.Headers["X-Content-Type-Options"] = "nosniff";
            r.Headers["X-Frame-Options"] = "DENY";
            r.Headers["Referrer-Policy"] = "no-referrer";
            r.Headers["Cache-Control"] = "no-store";
            r.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        }

        public static void Send(HttpListenerContext ctx, int status, string contentType, byte[] body)
        {
            try
            {
                HttpListenerResponse r = ctx.Response;
                r.StatusCode = status;
                r.ContentType = contentType;
                SecurityHeaders(r);
                r.ContentLength64 = body.Length;
                r.OutputStream.Write(body, 0, body.Length);
                r.OutputStream.Close();
            }
            catch { }
        }

        public static void Status(HttpListenerContext ctx, int status, string text)
        {
            Send(ctx, status, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes(text ?? ""));
        }

        public static void SendJson(HttpListenerContext ctx, object o) { SendJson(ctx, 200, o); }

        public static void SendJson(HttpListenerContext ctx, int status, object o)
        {
            Send(ctx, status, "application/json; charset=utf-8", Encoding.UTF8.GetBytes(Json.Write(o)));
        }

        public static void Error(HttpListenerContext ctx, int status, string code)
        {
            SendJson(ctx, status, new { Error = code });
        }

        // 너무 크면 413을 보내고 null
        public static async Task<byte[]> ReadBody(HttpListenerContext ctx, int max)
        {
            if (ctx.Request.ContentLength64 > max) { Status(ctx, 413, "too large"); return null; }
            var ms = new MemoryStream();
            var buf = new byte[16384];
            Stream s = ctx.Request.InputStream;
            while (true)
            {
                int n = await s.ReadAsync(buf, 0, buf.Length);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
                if (ms.Length > max) { Status(ctx, 413, "too large"); return null; }
            }
            return ms.ToArray();
        }

        public static byte[] Resource(string name)
        {
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (s == null) return null;
                var ms = new MemoryStream();
                s.CopyTo(ms);
                return ms.ToArray();
            }
        }

        public static List<string> LocalIPv4()
        {
            var ranked = new List<KeyValuePair<int, string>>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    IPInterfaceProperties props = ni.GetIPProperties();
                    // 기본 게이트웨이가 있는 어댑터(실제 LAN)를 먼저. VMware·Hyper-V 가상 어댑터, Tailscale 등은 보통 없음
                    bool gw = false;
                    foreach (GatewayIPAddressInformation g in props.GatewayAddresses)
                        if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) gw = true;
                    foreach (UnicastIPAddressInformation a in props.UnicastAddresses)
                    {
                        string ip = a.Address.ToString();
                        if (a.Address.AddressFamily != AddressFamily.InterNetwork || AddrRank(ip) >= 9 || ranked.Exists(x => x.Value == ip)) continue;
                        ranked.Add(new KeyValuePair<int, string>(((gw ? 0 : 3) + AddrRank(ip)) * 1000 + ranked.Count, ip));   // 같은 순위는 원래 순서
                    }
                }
            }
            catch { }
            ranked.Sort((x, y) => x.Key.CompareTo(y.Key));
            return ranked.ConvertAll(x => x.Value);
        }

        // 에이전트 연결을 받을지: 고른 IP가 없으면 모두, 있으면 그 IP와 이 PC 안(루프백)만
        public static bool AgentIpAllowed(string only, IPAddress local)
        {
            if (string.IsNullOrEmpty(only) || local == null) return true;
            if (local.IsIPv4MappedToIPv6) local = local.MapToIPv4();
            return IPAddress.IsLoopback(local) || local.ToString() == only;
        }

        // 이 PC에서 그 IP의 서브넷 마스크. 없으면 null
        public static IPAddress MaskOf(string ip)
        {
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                    foreach (UnicastIPAddressInformation a in ni.GetIPProperties().UnicastAddresses)
                        if (a.Address.AddressFamily == AddressFamily.InterNetwork && a.Address.ToString() == ip) return a.IPv4Mask;
            }
            catch { }
            return null;
        }

        public static bool SameSubnet(IPAddress a, IPAddress b, IPAddress mask)
        {
            if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
            if (b.IsIPv4MappedToIPv6) b = b.MapToIPv4();
            byte[] x = a.GetAddressBytes(), y = b.GetAddressBytes(), m = mask.GetAddressBytes();
            if (x.Length != 4 || y.Length != 4 || m.Length != 4) return false;
            for (int i = 0; i < 4; i++) if ((x[i] & m[i]) != (y[i] & m[i])) return false;
            return true;
        }

        // 에이전트가 닿을 가능성이 큰 주소를 앞에. 방화벽은 같은 서브넷만 열어 두므로 VPN 주소(100.64/10, Tailscale 등)는 뒤로
        //   0 사설 LAN (10/8, 172.16/12, 192.168/16), 1 그 밖, 2 CGNAT·VPN 100.64/10, 9 링크 로컬 169.254 (뺌)
        public static int AddrRank(string ip)
        {
            string[] p = ip.Split('.');
            int a, b;
            if (p.Length != 4 || !int.TryParse(p[0], out a) || !int.TryParse(p[1], out b)) return 1;
            if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) return 0;
            if (a == 100 && b >= 64 && b <= 127) return 2;
            if (a == 169 && b == 254) return 9;
            return 1;
        }
    }

    class WebHost
    {
        readonly HttpListener listener = new HttpListener();
        readonly AgentApi agents;
        readonly UiApi ui;

        public WebHost(AgentApi agents, UiApi ui)
        {
            this.agents = agents;
            this.ui = ui;
        }

        public void Start(int port) { Start("http://+:" + port + "/"); }

        public void Start(string prefix)
        {
            listener.Prefixes.Add(prefix);
            listener.IgnoreWriteExceptions = true;
            listener.Start();
            Task.Run(() => AcceptLoop());
        }

        public void Stop()
        {
            try { listener.Stop(); listener.Close(); } catch { }
        }

        async Task AcceptLoop()
        {
            while (listener.IsListening)
            {
                HttpListenerContext ctx;
                try { ctx = await listener.GetContextAsync(); }
                catch { if (!listener.IsListening) break; continue; }
                Task t = Handle(ctx);
            }
        }

        async Task Handle(HttpListenerContext ctx)
        {
            try
            {
                string path = ctx.Request.Url.AbsolutePath;
                if (path.StartsWith("/api/agent/", StringComparison.Ordinal)) await agents.Handle(ctx, path);
                else await ui.Handle(ctx, path);
            }
            catch (Exception ex)
            {
                ServerProgram.Log("http error " + ctx.Request.Url.AbsolutePath + ": " + ex.Message);
                try { Web.Status(ctx, 500, "server error"); } catch { }
            }
            finally
            {
                try { ctx.Response.Close(); } catch { }
            }
        }
    }

    // LAN 검색 응답: "PDDISCOVER1" → "PDSERVER1 <HTTP 포트>"
    class Discovery
    {
        UdpClient udp;
        volatile bool running;

        // only: 고른 IP. 그 IP와 같은 서브넷에서 온 요청에만 응답 (응답은 그 서브넷의 IP, 곧 고른 IP에서 나감)
        public void Start(int udpPort, int httpPort, string only)
        {
            IPAddress onlyIp = null, mask = null;
            if (!string.IsNullOrEmpty(only))
            {
                onlyIp = IPAddress.Parse(only);
                mask = Web.MaskOf(only);
                if (mask == null) ServerProgram.Log("LAN discovery: " + only + " is not on this PC; not answering");
            }
            udp = new UdpClient(new IPEndPoint(IPAddress.Any, udpPort));
            running = true;
            byte[] reply = Encoding.ASCII.GetBytes(Proto.ServerMagic + " " + httpPort);
            Task.Run(async () =>
            {
                while (running)
                {
                    try
                    {
                        UdpReceiveResult r = await udp.ReceiveAsync();
                        if (onlyIp != null && (mask == null || !Web.SameSubnet(r.RemoteEndPoint.Address, onlyIp, mask))) continue;
                        if (Encoding.ASCII.GetString(r.Buffer).Trim() == Proto.DiscoverMagic)
                            await udp.SendAsync(reply, reply.Length, r.RemoteEndPoint);
                    }
                    catch (ObjectDisposedException) { break; }
                    catch { }
                }
            });
        }

        public void Stop()
        {
            running = false;
            try { if (udp != null) udp.Close(); } catch { }
        }
    }
}
