using System;
using System.Collections.Generic;

namespace PolicyDrop.Server
{
    // PC 그룹 (트리). groups.json
    class GroupRecord
    {
        public string Id, Name;
        public string ParentId;     // null = 맨 위
        public string PolicyId;     // null = 위 그룹에서 물려받음, "-" = 정책 없음, 그 밖 = 정책 ID
    }

    // 그룹 트리 계산 (저장소·HTTP 없이 시험할 수 있게 따로 둠)
    static class Groups
    {
        public const string NoPolicy = "-";
        public const int MaxDepth = 8;

        // 최종 정책: PC에 직접 지정한 것 → 그 PC의 그룹 → 위 그룹 … 순서로 처음 정해진 것.
        //   from = "pc" (직접) / 그룹 ID (그 그룹에서 물려받음) / null (어디에도 없음)
        //   반환 = 정책 ID 또는 null (정책 없음)
        public static string Effective(AgentRecord a, Dictionary<string, GroupRecord> groups, Dictionary<string, Policy> pols, out string from)
        {
            from = null;
            if (a.PolicyId != null) { from = "pc"; return Pick(a.PolicyId, pols); }
            string gid = a.GroupId;
            for (int i = 0; gid != null && i < 64; i++)
            {
                GroupRecord g;
                if (!groups.TryGetValue(gid, out g)) break;
                if (g.PolicyId != null) { from = g.Id; return Pick(g.PolicyId, pols); }
                gid = g.ParentId;
            }
            return null;
        }

        public static string Effective(AgentRecord a, Dictionary<string, GroupRecord> groups, Dictionary<string, Policy> pols)
        {
            string from;
            return Effective(a, groups, pols, out from);
        }

        // 그룹 자체가 물려받는 정책 (그룹 편집 화면에 "물려받음: …" 표시용)
        public static string Inherited(string groupId, Dictionary<string, GroupRecord> groups, Dictionary<string, Policy> pols, out string from)
        {
            from = null;
            GroupRecord g;
            string gid = groups.TryGetValue(groupId ?? "", out g) ? g.ParentId : null;
            for (int i = 0; gid != null && i < 64; i++)
            {
                if (!groups.TryGetValue(gid, out g)) break;
                if (g.PolicyId != null) { from = g.Id; return Pick(g.PolicyId, pols); }
                gid = g.ParentId;
            }
            return null;
        }

        static string Pick(string id, Dictionary<string, Policy> pols)
        {
            if (id == NoPolicy) return null;
            return pols.ContainsKey(id) ? id : null;
        }

        // ancestor가 id 자신이거나 그 위에 있는지
        public static bool IsSelfOrAncestor(Dictionary<string, GroupRecord> groups, string ancestor, string id)
        {
            for (int i = 0; id != null && i < 64; i++)
            {
                if (id == ancestor) return true;
                GroupRecord g;
                if (!groups.TryGetValue(id, out g)) return false;
                id = g.ParentId;
            }
            return false;
        }

        public static int Depth(Dictionary<string, GroupRecord> groups, string id)
        {
            int d = 0;
            for (int i = 0; id != null && i < 64; i++)
            {
                GroupRecord g;
                if (!groups.TryGetValue(id, out g)) break;
                d++;
                id = g.ParentId;
            }
            return d;
        }

        // 아래 단계 수 (자기 자신 = 1)
        public static int Height(Dictionary<string, GroupRecord> groups, string id)
        {
            int h = 1;
            foreach (GroupRecord c in groups.Values)
                if (c.ParentId == id) h = Math.Max(h, 1 + Height(groups, c.Id));
            return h;
        }

        // 그룹과 그 아래 모든 그룹
        public static HashSet<string> Subtree(Dictionary<string, GroupRecord> groups, string id)
        {
            var r = new HashSet<string>();
            if (id == null) return r;
            r.Add(id);
            bool grew = true;
            while (grew)
            {
                grew = false;
                foreach (GroupRecord g in groups.Values)
                    if (g.ParentId != null && r.Contains(g.ParentId) && r.Add(g.Id)) grew = true;
            }
            return r;
        }

        // "본관 / 컴퓨터실1"
        public static string PathOf(Dictionary<string, GroupRecord> groups, string id)
        {
            var names = new List<string>();
            for (int i = 0; id != null && i < 64; i++)
            {
                GroupRecord g;
                if (!groups.TryGetValue(id, out g)) break;
                names.Insert(0, g.Name);
                id = g.ParentId;
            }
            return string.Join(" / ", names.ToArray());
        }

        // 그룹 만들기·고치기 검사. 오류 코드 또는 null
        public static string Validate(Dictionary<string, GroupRecord> groups, Dictionary<string, Policy> pols, string id, string name, string parentId, string policyId)
        {
            name = (name ?? "").Trim();
            if (name.Length == 0 || name.Length > 60 || name.IndexOfAny(new[] { '\r', '\n', '\0', '/' }) >= 0) return "grp.name";
            if (parentId != null)
            {
                if (!groups.ContainsKey(parentId)) return "grp.parent";
                if (id != null && IsSelfOrAncestor(groups, id, parentId)) return "grp.cycle";   // 자기 아래로 옮길 수 없음
                int below = id != null && groups.ContainsKey(id) ? Height(groups, id) : 1;
                if (Depth(groups, parentId) + below > MaxDepth) return "grp.depth";
            }
            else if (id != null && groups.ContainsKey(id) && Height(groups, id) > MaxDepth) return "grp.depth";
            if (policyId != null && policyId != NoPolicy && !pols.ContainsKey(policyId)) return "policy";
            foreach (GroupRecord g in groups.Values)
                if (g.Id != id && g.ParentId == parentId && string.Equals(g.Name.Trim(), name, StringComparison.CurrentCultureIgnoreCase)) return "grp.dup";
            return null;
        }
    }
}
