using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Xml;

namespace PolicyDrop.Server
{
    // ===== ADMX(관리 템플릿) 목록 =====
    //   서버 PC의 %windir%\PolicyDefinitions\*.admx 와 <언어>\*.adml 을 읽어 gpedit의 "컴퓨터 구성 > 관리 템플릿"을 만듦.
    //   대시보드가 고른 상태·옵션으로 레지스트리 항목을 만드는 것도 서버가 함 (에이전트에는 항목만 보냄).

    class AdmxCategory { public string Id, Name, Parent; }

    class AdmxValue
    {
        public string Kind;     // decimal / longDecimal / string / delete
        public string Value;
    }

    class AdmxListItem
    {
        public string Key, ValueName;
        public AdmxValue Value;
    }

    class AdmxEnumItem
    {
        public string Name;
        public AdmxValue Value;
        public List<AdmxListItem> ValueList = new List<AdmxListItem>();
    }

    class AdmxElement
    {
        public string Type;     // boolean / decimal / longDecimal / text / multiText / enum / list
        public string Id, Key, ValueName, ValuePrefix;
        public bool Required, Expandable, StoreAsText, Additive, ExplicitValue, HasPrefix;
        public long Min = 0, Max = 9999;
        public int MaxLength = 1023, MaxStrings;
        public AdmxValue TrueValue, FalseValue;
        public List<AdmxListItem> TrueList = new List<AdmxListItem>(), FalseList = new List<AdmxListItem>();
        public List<AdmxEnumItem> Items = new List<AdmxEnumItem>();
    }

    class AdmxPresentation
    {
        public string Kind;     // checkBox / textBox / decimalTextBox / longDecimalTextBox / dropdownList / listBox / multiTextBox / comboBox / text
        public string RefId, Label, Default;
        public bool DefaultChecked;
        public int DefaultItem = -1;
        public List<string> Suggestions = new List<string>();
    }

    class AdmxPolicy
    {
        public string Id, Name, Explain, Class, Key, ValueName, Category, SupportedOn;
        public AdmxValue EnabledValue, DisabledValue;
        public List<AdmxListItem> EnabledList = new List<AdmxListItem>(), DisabledList = new List<AdmxListItem>();
        public List<AdmxElement> Elements = new List<AdmxElement>();
        public List<AdmxPresentation> Presentation = new List<AdmxPresentation>();
    }

    class AdmxCatalog
    {
        public Dictionary<string, AdmxCategory> Categories = new Dictionary<string, AdmxCategory>();
        public Dictionary<string, AdmxPolicy> Policies = new Dictionary<string, AdmxPolicy>();
        public List<string> Errors = new List<string>();
        internal Dictionary<string, string> Supported = new Dictionary<string, string>();
    }

    static class Admx
    {
        static readonly object gate = new object();
        static readonly Dictionary<string, AdmxCatalog> cache = new Dictionary<string, AdmxCatalog>();
        public static string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "PolicyDefinitions");

        // lang: "ko-KR" / "en-US" … (없으면 en-US로)
        public static AdmxCatalog Get(string lang)
        {
            lang = string.IsNullOrEmpty(lang) ? "en-US" : lang;
            lock (gate)
            {
                AdmxCatalog c;
                if (cache.TryGetValue(lang, out c)) return c;
                var files = new List<string[]>();
                if (Directory.Exists(Dir))
                    foreach (string admx in Directory.GetFiles(Dir, "*.admx"))
                    {
                        string bn = Path.GetFileNameWithoutExtension(admx);
                        string adml = Path.Combine(Dir, lang, bn + ".adml");
                        string en = Path.Combine(Dir, "en-US", bn + ".adml");
                        files.Add(new[] { bn, Read(admx), Read(adml), Read(en) });
                    }
                c = Load(files);
                cache[lang] = c;
                return c;
            }
        }

        static string Read(string p) { try { return File.Exists(p) ? File.ReadAllText(p) : null; } catch { return null; } }

        public static string LangOf(string ui) { return ui == "ko" ? "ko-KR" : "en-US"; }

        // files: { 이름, admx 내용, adml(고른 언어) 내용, adml(en-US) 내용 } — 시험에서 문자열로 넣을 수 있게
        public static AdmxCatalog Load(List<string[]> files)
        {
            var cat = new AdmxCatalog();
            var parsed = new List<KeyValuePair<string, XmlDocument>>();
            foreach (string[] f in files)
            {
                if (f[1] == null) continue;
                try
                {
                    var doc = new XmlDocument { XmlResolver = null };
                    doc.LoadXml(f[1]);
                    var strings = new Dictionary<string, string>();
                    var pres = new Dictionary<string, XmlElement>();
                    LoadAdml(f[3], strings, pres);   // en-US 먼저, 고른 언어로 덮어씀
                    LoadAdml(f[2], strings, pres);
                    ParseFile(f[0], doc, strings, pres, cat);
                }
                catch (Exception ex) { cat.Errors.Add(f[0] + ": " + ex.Message); }
            }
            // 지원 버전 이름
            foreach (AdmxPolicy p in cat.Policies.Values)
            {
                string s;
                if (p.SupportedOn != null && cat.Supported.TryGetValue(p.SupportedOn, out s)) p.SupportedOn = s;
                else p.SupportedOn = null;
            }
            // 부모가 없는 분류는 맨 위로
            foreach (AdmxCategory c in cat.Categories.Values) if (c.Parent != null && !cat.Categories.ContainsKey(c.Parent)) c.Parent = null;
            return cat;
        }

        static IEnumerable<XmlElement> Kids(XmlNode n, string local)
        {
            if (n == null) yield break;
            foreach (XmlNode c in n.ChildNodes)
            {
                var e = c as XmlElement;
                if (e != null && (local == null || e.LocalName == local)) yield return e;
            }
        }

        static XmlElement Kid(XmlNode n, string local) { return Kids(n, local).FirstOrDefault(); }

        static string Attr(XmlElement e, string name) { return e == null || !e.HasAttribute(name) ? null : e.GetAttribute(name); }

        static void LoadAdml(string xml, Dictionary<string, string> strings, Dictionary<string, XmlElement> pres)
        {
            if (xml == null) return;
            var doc = new XmlDocument { XmlResolver = null };
            doc.LoadXml(xml);
            XmlElement res = Kid(doc.DocumentElement, "resources");
            foreach (XmlElement s in Kids(Kid(res, "stringTable"), "string")) strings[Attr(s, "id") ?? ""] = s.InnerText;
            foreach (XmlElement p in Kids(Kid(res, "presentationTable"), "presentation")) pres[Attr(p, "id") ?? ""] = p;
        }

        static string Str(string v, Dictionary<string, string> strings)
        {
            if (v == null) return null;
            if (v.StartsWith("$(string.") && v.EndsWith(")"))
            {
                string s;
                return strings.TryGetValue(v.Substring(9, v.Length - 10), out s) ? s : v.Substring(9, v.Length - 10);
            }
            return v;
        }

        static void ParseFile(string file, XmlDocument doc, Dictionary<string, string> strings, Dictionary<string, XmlElement> pres, AdmxCatalog cat)
        {
            XmlElement root = doc.DocumentElement;
            var ns = new Dictionary<string, string>();
            string target = file;
            XmlElement pn = Kid(root, "policyNamespaces");
            XmlElement t = Kid(pn, "target");
            if (t != null) { target = Attr(t, "namespace"); ns[Attr(t, "prefix") ?? ""] = target; }
            foreach (XmlElement u in Kids(pn, "using")) ns[Attr(u, "prefix") ?? ""] = Attr(u, "namespace");
            Func<string, string> Ref = r =>
            {
                if (string.IsNullOrEmpty(r)) return null;
                int i = r.IndexOf(':');
                if (i < 0) return target + ":" + r;
                string n;
                return (ns.TryGetValue(r.Substring(0, i), out n) ? n : r.Substring(0, i)) + ":" + r.Substring(i + 1);
            };

            foreach (XmlElement d in Kids(Kid(Kid(root, "supportedOn"), "definitions"), "definition"))
                cat.Supported[target + ":" + Attr(d, "name")] = Str(Attr(d, "displayName"), strings);

            foreach (XmlElement c in Kids(Kid(root, "categories"), "category"))
            {
                var ac = new AdmxCategory { Id = target + ":" + Attr(c, "name"), Name = Str(Attr(c, "displayName"), strings) };
                XmlElement parent = Kid(c, "parentCategory");
                ac.Parent = parent == null ? null : Ref(Attr(parent, "ref"));
                cat.Categories[ac.Id] = ac;
            }

            foreach (XmlElement p in Kids(Kid(root, "policies"), "policy"))
            {
                string cls = Attr(p, "class") ?? "Machine";
                if (cls == "User") continue;   // 컴퓨터 구성만 (에이전트는 컴퓨터 정책만 씀)
                var ap = new AdmxPolicy
                {
                    Id = target + ":" + Attr(p, "name"),
                    Name = Str(Attr(p, "displayName"), strings),
                    Explain = Str(Attr(p, "explainText"), strings),
                    Class = cls,
                    Key = Attr(p, "key"),
                    ValueName = Attr(p, "valueName"),
                };
                XmlElement pc = Kid(p, "parentCategory");
                ap.Category = pc == null ? null : Ref(Attr(pc, "ref"));
                XmlElement so = Kid(p, "supportedOn");
                ap.SupportedOn = so == null ? null : Ref(Attr(so, "ref"));
                ap.EnabledValue = ValueOf(Kid(p, "enabledValue"));
                ap.DisabledValue = ValueOf(Kid(p, "disabledValue"));
                ap.EnabledList = ListOf(Kid(p, "enabledList"), ap.Key);
                ap.DisabledList = ListOf(Kid(p, "disabledList"), ap.Key);
                foreach (XmlElement el in Kids(Kid(p, "elements"), null)) ap.Elements.Add(ElementOf(el, ap.Key, strings));
                string pid = Attr(p, "presentation");
                XmlElement pe;
                if (pid != null && pid.StartsWith("$(presentation.") && pres.TryGetValue(pid.Substring(15, pid.Length - 16), out pe))
                    foreach (XmlElement x in Kids(pe, null)) ap.Presentation.Add(PresOf(x));
                cat.Policies[ap.Id] = ap;
            }
        }

        // <enabledValue><decimal value="1"/></enabledValue> 또는 <value>…</value>
        static AdmxValue ValueOf(XmlElement holder)
        {
            if (holder == null) return null;
            XmlElement v = Kids(holder, null).FirstOrDefault();
            if (v == null) return null;
            switch (v.LocalName)
            {
                case "decimal": return new AdmxValue { Kind = "decimal", Value = Attr(v, "value") ?? "0" };
                case "longDecimal": return new AdmxValue { Kind = "longDecimal", Value = Attr(v, "value") ?? "0" };
                case "string": return new AdmxValue { Kind = "string", Value = v.InnerText };
                case "delete": return new AdmxValue { Kind = "delete" };
            }
            return null;
        }

        static List<AdmxListItem> ListOf(XmlElement list, string policyKey)
        {
            var r = new List<AdmxListItem>();
            if (list == null) return r;
            string defKey = Attr(list, "defaultKey") ?? policyKey;
            foreach (XmlElement it in Kids(list, "item"))
                r.Add(new AdmxListItem { Key = Attr(it, "key") ?? defKey, ValueName = Attr(it, "valueName"), Value = ValueOf(Kid(it, "value")) });
            return r;
        }

        static AdmxElement ElementOf(XmlElement el, string policyKey, Dictionary<string, string> strings)
        {
            var e = new AdmxElement
            {
                Type = el.LocalName,
                Id = Attr(el, "id"),
                Key = Attr(el, "key") ?? policyKey,
                ValueName = Attr(el, "valueName"),
                Required = Attr(el, "required") == "true",
                Expandable = Attr(el, "expandable") == "true",
                StoreAsText = Attr(el, "storeAsText") == "true",
                Additive = Attr(el, "additive") == "true",
                ExplicitValue = Attr(el, "explicitValue") == "true",
                ValuePrefix = Attr(el, "valuePrefix"),
                HasPrefix = el.HasAttribute("valuePrefix"),
            };
            long l;
            int i;
            if (long.TryParse(Attr(el, "minValue"), out l)) e.Min = l;
            if (long.TryParse(Attr(el, "maxValue"), out l)) e.Max = l;
            else if (e.Type == "longDecimal") e.Max = long.MaxValue;
            if (int.TryParse(Attr(el, "maxLength"), out i)) e.MaxLength = i;
            if (int.TryParse(Attr(el, "maxStrings"), out i)) e.MaxStrings = i;
            if (e.Type == "boolean")
            {
                e.TrueValue = ValueOf(Kid(el, "trueValue"));
                e.FalseValue = ValueOf(Kid(el, "falseValue"));
                e.TrueList = ListOf(Kid(el, "trueList"), e.Key);
                e.FalseList = ListOf(Kid(el, "falseList"), e.Key);
            }
            if (e.Type == "enum")
                foreach (XmlElement it in Kids(el, "item"))
                {
                    var ei = new AdmxEnumItem { Name = Str(Attr(it, "displayName"), strings), Value = ValueOf(Kid(it, "value")) };
                    ei.ValueList = ListOf(Kid(it, "valueList"), e.Key);
                    e.Items.Add(ei);
                }
            return e;
        }

        static AdmxPresentation PresOf(XmlElement x)
        {
            var p = new AdmxPresentation { Kind = x.LocalName, RefId = Attr(x, "refId") };
            XmlElement label = Kid(x, "label");
            p.Label = label != null ? label.InnerText : (x.LocalName == "textBox" || x.LocalName == "comboBox" ? null : x.InnerText);
            if (x.LocalName == "text") p.Label = x.InnerText;
            XmlElement dv = Kid(x, "defaultValue");
            p.Default = dv != null ? dv.InnerText : Attr(x, "defaultValue");
            p.DefaultChecked = Attr(x, "defaultChecked") == "true";
            int di;
            if (int.TryParse(Attr(x, "defaultItem"), out di)) p.DefaultItem = di;
            foreach (XmlElement s in Kids(x, "suggestion")) p.Suggestions.Add(s.InnerText);
            return p;
        }

        // ===== 상태·옵션 → 레지스트리 항목 =====
        //   사용: enabledValue(없으면 DWORD 1) + enabledList + 요소 값
        //   사용 안 함: disabledValue(없으면 DWORD 0) + disabledList, 요소 값은 지움
        //   오류 코드 "gpo.<이유>|요소ID" 또는 null
        public static string Compile(AdmxPolicy p, string state, Dictionary<string, string> values, out List<RegEntry> entries)
        {
            entries = new List<RegEntry>();
            var list = entries;
            values = values ?? new Dictionary<string, string>();
            if (state != "enabled" && state != "disabled") return "gpo.state";
            bool on = state == "enabled";
            Action<string, string, AdmxValue> add = (key, name, v) =>
            {
                if (string.IsNullOrEmpty(key) || v == null) return;
                if (v.Kind == "delete") list.Add(new RegEntry { Key = key, Name = name, Kind = "del" });
                else if (name != null) list.Add(Entry(key, name, v));
            };
            Action<List<AdmxListItem>> addList = items => { foreach (AdmxListItem it in items) add(it.Key, it.ValueName, it.Value); };

            if (p.ValueName != null)
                add(p.Key, p.ValueName, on ? (p.EnabledValue ?? new AdmxValue { Kind = "decimal", Value = "1" })
                                           : (p.DisabledValue ?? new AdmxValue { Kind = "decimal", Value = "0" }));
            addList(on ? p.EnabledList : p.DisabledList);

            foreach (AdmxElement e in p.Elements)
            {
                if (!on)
                {
                    if (e.Type == "list") list.Add(new RegEntry { Key = e.Key, Kind = "delvals", Name = "" });
                    else if (e.ValueName != null) list.Add(new RegEntry { Key = e.Key, Name = e.ValueName, Kind = "del" });
                    continue;
                }
                string v;
                bool has = values.TryGetValue(e.Id ?? "", out v) && v != null;
                AdmxPresentation pr = p.Presentation.Find(x => x.RefId == e.Id);
                if (!has && pr != null)
                {
                    if (e.Type == "boolean") { v = pr.DefaultChecked ? "true" : "false"; has = true; }
                    else if (e.Type == "enum" && pr.DefaultItem >= 0) { v = pr.DefaultItem.ToString(); has = true; }
                    else if (pr.Default != null) { v = pr.Default; has = true; }
                }
                string err = CompileElement(e, has ? v : null, list);
                if (err != null) return err + "|" + e.Id;
            }
            return null;
        }

        static RegEntry Entry(string key, string name, AdmxValue v)
        {
            switch (v.Kind)
            {
                case "decimal": return new RegEntry { Key = key, Name = name, Kind = "dword", Value = ((uint)ParseLong(v.Value)).ToString() };
                case "longDecimal": return new RegEntry { Key = key, Name = name, Kind = "qword", Value = ((ulong)ParseLong(v.Value)).ToString() };
                default: return new RegEntry { Key = key, Name = name, Kind = "sz", Value = v.Value ?? "" };
            }
        }

        static long ParseLong(string s)
        {
            long l;
            if (long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out l)) return l;
            ulong u;
            return ulong.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out u) ? (long)u : 0;
        }

        static bool BadText(string s) { return s.IndexOf('\0') >= 0; }

        static string CompileElement(AdmxElement e, string v, List<RegEntry> list)
        {
            string key = e.Key;
            switch (e.Type)
            {
                case "boolean":
                    {
                        bool b = v == "true" || v == "1";
                        AdmxValue val = b ? (e.TrueValue ?? new AdmxValue { Kind = "decimal", Value = "1" }) : (e.FalseValue ?? new AdmxValue { Kind = "decimal", Value = "0" });
                        if (e.ValueName != null)
                        {
                            if (val.Kind == "delete") list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "del" });
                            else list.Add(Entry(key, e.ValueName, val));
                        }
                        foreach (AdmxListItem it in b ? e.TrueList : e.FalseList)
                        {
                            if (it.Value == null) continue;
                            if (it.Value.Kind == "delete") list.Add(new RegEntry { Key = it.Key, Name = it.ValueName, Kind = "del" });
                            else if (it.ValueName != null) list.Add(Entry(it.Key, it.ValueName, it.Value));
                        }
                        return null;
                    }
                case "decimal":
                case "longDecimal":
                    {
                        if (string.IsNullOrEmpty((v ?? "").Trim())) return e.Required ? "gpo.required" : null;
                        long n;
                        if (!long.TryParse(v.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out n)) return "gpo.number";
                        if (n < e.Min || n > e.Max) return "gpo.range";
                        if (e.ValueName == null) return null;
                        if (e.StoreAsText) list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "sz", Value = n.ToString(CultureInfo.InvariantCulture) });
                        else if (e.Type == "longDecimal") list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "qword", Value = ((ulong)n).ToString() });
                        else list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "dword", Value = ((uint)n).ToString() });
                        return null;
                    }
                case "text":
                    {
                        v = v ?? "";
                        if (v.Length == 0 && e.Required) return "gpo.required";
                        if (v.Length > e.MaxLength || BadText(v) || v.IndexOf('\n') >= 0) return "gpo.text";
                        if (e.ValueName != null) list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = e.Expandable ? "expand" : "sz", Value = v });
                        return null;
                    }
                case "multiText":
                    {
                        var lines = Lines(v);
                        if (lines.Count == 0 && e.Required) return "gpo.required";
                        if ((e.MaxStrings > 0 && lines.Count > e.MaxStrings) || lines.Exists(x => x.Length > e.MaxLength || BadText(x))) return "gpo.text";
                        if (e.ValueName != null) list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "multi", Value = string.Join("\n", lines.ToArray()) });
                        return null;
                    }
                case "enum":
                    {
                        int idx;
                        if (string.IsNullOrEmpty(v)) return e.Required ? "gpo.required" : null;
                        if (!int.TryParse(v, out idx) || idx < 0 || idx >= e.Items.Count) return "gpo.choice";
                        AdmxEnumItem it = e.Items[idx];
                        if (it.Value != null && e.ValueName != null)
                        {
                            if (it.Value.Kind == "delete") list.Add(new RegEntry { Key = key, Name = e.ValueName, Kind = "del" });
                            else list.Add(Entry(key, e.ValueName, it.Value));
                        }
                        foreach (AdmxListItem li in it.ValueList)
                        {
                            if (li.Value == null) continue;
                            if (li.Value.Kind == "delete") list.Add(new RegEntry { Key = li.Key, Name = li.ValueName, Kind = "del" });
                            else if (li.ValueName != null) list.Add(Entry(li.Key, li.ValueName, li.Value));
                        }
                        return null;
                    }
                case "list":
                    {
                        var lines = Lines(v);
                        if (lines.Count == 0 && e.Required) return "gpo.required";
                        if (lines.Count > 1000) return "gpo.text";
                        if (!e.Additive) list.Add(new RegEntry { Key = key, Kind = "delvals", Name = "" });
                        int n = 0;
                        foreach (string line in lines)
                        {
                            string name, val;
                            if (e.ExplicitValue)
                            {
                                int eq = line.IndexOf('=');
                                if (eq <= 0) return "gpo.pair";
                                name = line.Substring(0, eq).Trim();
                                val = line.Substring(eq + 1).Trim();
                            }
                            else
                            {
                                n++;
                                name = e.HasPrefix ? (e.ValuePrefix ?? "") + n : line;
                                val = line;
                            }
                            if (name.Length == 0 || name.Length > 255 || BadText(name) || BadText(val)) return "gpo.text";
                            list.Add(new RegEntry { Key = key, Name = name, Kind = e.Expandable ? "expand" : "sz", Value = val });
                        }
                        return null;
                    }
            }
            return null;   // 모르는 요소는 건너뜀
        }

        static List<string> Lines(string v)
        {
            var r = new List<string>();
            foreach (string l in (v ?? "").Replace("\r", "").Split('\n')) if (l.Trim().Length > 0) r.Add(l.Trim());
            return r;
        }
    }
}
