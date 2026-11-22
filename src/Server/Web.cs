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

        public void Start(int udpPort, int httpPort)
        {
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
