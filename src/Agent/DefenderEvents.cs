using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Xml;

namespace PolicyDrop.Agent
{
    // Defender 이벤트 로그(Operational)에서 서버로 보낼 사건을 골라냄
    //   1116 위협 발견, 1117 위협 조치, 1001 검사 완료, 1005 검사 실패, 2001 업데이트 실패,
    //   5000/5001 실시간 보호 켜짐/꺼짐, 5007 설정 변경(제외만), 1125/1126 네트워크 보호 감사/차단, 1121/1122 ASR 차단/감사
    static class DefenderEvents
    {
        const string LogName = "Microsoft-Windows-Windows Defender/Operational";

        static long NewestRecordId()
        {
            using (var reader = new EventLogReader(new EventLogQuery(LogName, PathType.LogName) { ReverseDirection = true }))
            using (EventRecord r = reader.ReadEvent())
                return r != null && r.RecordId.HasValue ? r.RecordId.Value : 0;
        }

        // last: 마지막으로 읽은 레코드 번호 (-1 = 처음 → 지금부터 감시)
        public static List<AgentEvent> ReadNew(ref long last, SelfLog self)
        {
            var result = new List<AgentEvent>();
            long newest = NewestRecordId();
            if (last < 0 || last > newest) { last = newest; return result; }
            if (last == newest) return result;

            string xpath = "*[System[(EventID=1116 or EventID=1117 or EventID=1001 or EventID=1005 or EventID=2001 or EventID=5000 or EventID=5001 or EventID=5007 or EventID=1125 or EventID=1126 or EventID=1121 or EventID=1122) and EventRecordID>" + last + "]]";
            long max = last;
            using (var reader = new EventLogReader(new EventLogQuery(LogName, PathType.LogName, xpath)))
            {
                for (EventRecord r = reader.ReadEvent(); r != null; r = reader.ReadEvent())
                {
                    using (r)
                    {
                        if (r.RecordId.HasValue && r.RecordId.Value > max) max = r.RecordId.Value;
                        try
                        {
                            AgentEvent e = Interpret(r, self);
                            // 네트워크 보호·ASR은 같은 일이 여러 번 일어나므로 한 번 읽을 때 같은 것은 하나만
                            bool repeat = e != null && (e.Type.StartsWith("net.", StringComparison.Ordinal) || e.Type == "asr.block" || e.Type == "asr.audit") &&
                                          result.Exists(x => x.Type == e.Type && x.Kind == e.Kind && x.Value == e.Value && x.Detail == e.Detail);
                            if (e != null && !repeat)
                                result.Add(e);
                        }
                        catch { }
                        if (result.Count >= 300) break;
                    }
                }
            }
            last = Math.Max(max, result.Count >= 300 ? max : newest);
            return result;
        }

        static Dictionary<string, string> Data(EventRecord r)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var doc = new XmlDocument();
            doc.LoadXml(r.ToXml());
            foreach (XmlNode n in doc.GetElementsByTagName("Data"))
            {
                XmlAttribute a = n.Attributes == null ? null : n.Attributes["Name"];
                if (a != null) d[a.Value] = n.InnerText.Trim();
            }
            return d;
        }

        static string Get(Dictionary<string, string> d, string k)
        {
            string v;
            return d.TryGetValue(k, out v) ? v : "";
        }

        static AgentEvent Interpret(EventRecord r, SelfLog self)
        {
            long t = r.TimeCreated.HasValue ? Time.ToMs(r.TimeCreated.Value) : Time.NowMs();
            Dictionary<string, string> d;
            switch (r.Id)
            {
                case 1116:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = "threat", Value = Get(d, "Threat Name"), Kind = Get(d, "Severity Name"), Detail = Get(d, "Path"), By = "external" };
                case 1117:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = "threat.action", Value = Get(d, "Threat Name"), Kind = Get(d, "Action Name"), Detail = Get(d, "Path"), By = "external" };
                case 1001:
                    {
                        d = Data(r);
                        string kind = EventParse.ScanKind(Get(d, "Scan Parameters"));
                        bool mine = self.IsMine("scan", null, null, t);
                        return new AgentEvent { Time = t, Type = "scan.done", Kind = kind, By = mine ? "server" : "external" };
                    }
                case 1005:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = "scan.fail", Kind = EventParse.ScanKind(Get(d, "Scan Parameters")), Detail = Get(d, "Error Description"), By = "external" };
                case 1121:
                case 1122:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = r.Id == 1121 ? "asr.block" : "asr.audit", Kind = Get(d, "ID").Trim('{', '}').ToLowerInvariant(), Value = Get(d, "Path"), Detail = Get(d, "Process Name"), By = "external" };
                case 1125:
                case 1126:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = r.Id == 1126 ? "net.block" : "net.audit", Value = Get(d, "Destination"), Detail = Get(d, "Process Name"), Kind = Get(d, "User"), By = "external" };
                case 2001:
                    d = Data(r);
                    return new AgentEvent { Time = t, Type = "sig.fail", Detail = Get(d, "Error Description"), By = "external" };
                case 5000:
                case 5001:
                    {
                        bool on = r.Id == 5000;
                        if (self.IsMine(on ? "on" : "off", null, null, t)) return null;   // 에이전트가 이미 알림
                        return new AgentEvent { Time = t, Type = on ? "rtp.on" : "rtp.off", By = "external" };
                    }
                case 5007:
                    {
                        d = Data(r);
                        string oldV = Get(d, "Old Value"), newV = Get(d, "New Value");
                        string kind, value;
                        bool policy, added;
                        if (oldV.Length == 0 && EventParse.ParseExclusion(newV, out kind, out value, out policy)) added = true;
                        else if (newV.Length == 0 && EventParse.ParseExclusion(oldV, out kind, out value, out policy)) added = false;
                        else return null;
                        if (!policy && self.IsMine(added ? "add" : "remove", kind, value, t)) return null;
                        return new AgentEvent { Time = t, Type = added ? "excl.add" : "excl.remove", Kind = kind, Value = value, By = policy ? "gpo" : "external" };
                    }
            }
            return null;
        }
    }
}
