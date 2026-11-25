using System;
using System.Collections.Generic;
using System.Management;

namespace PolicyDrop.Agent
{
    // 이 PC의 하드웨어 ID. 이미지로 복제해도, 이름을 바꿔도 바뀌지 않는 값으로 PC를 구분함
    //   1) 메인보드의 SMBIOS UUID (Win32_ComputerSystemProduct.UUID) — 비었거나 흔한 자리 표시 값이면 쓰지 않음
    //   2) 메인보드에 붙은 랜 카드의 MAC (장치 경로가 PCI\ 인 것만 — USB 어댑터·가상 어댑터·블루투스 제외)
    static class HardwareInfo
    {
        static string uuid;
        static List<string> macs;
        static bool loaded;

        public static string Uuid { get { Load(); return uuid; } }
        public static List<string> Macs { get { Load(); return new List<string>(macs); } }

        // "uuid:…" 또는 "mac:…" (둘 다 없으면 null)
        public static string Id { get { Load(); return MakeId(uuid, macs); } }

        static void Load()
        {
            if (loaded) return;
            loaded = true;
            macs = new List<string>();
            try
            {
                using (var s = new ManagementObjectSearcher(@"root\cimv2", "SELECT UUID FROM Win32_ComputerSystemProduct"))
                    foreach (ManagementObject mo in s.Get()) { uuid = NormUuid(mo["UUID"] as string); break; }
            }
            catch { }
            try
            {
                using (var s = new ManagementObjectSearcher(@"root\cimv2", "SELECT MACAddress, PNPDeviceID FROM Win32_NetworkAdapter WHERE PhysicalAdapter = TRUE AND MACAddress IS NOT NULL"))
                    foreach (ManagementObject mo in s.Get())
                    {
                        string m = NormMac(mo["MACAddress"] as string);
                        if (m != null && IsBoardNic(mo["PNPDeviceID"] as string) && !macs.Contains(m)) macs.Add(m);
                    }
            }
            catch { }
            macs.Sort(StringComparer.Ordinal);
        }

        public static string MakeId(string uuid, List<string> macs)
        {
            if (uuid != null) return "uuid:" + uuid;
            if (macs != null && macs.Count > 0) return "mac:" + macs[0];
            return null;
        }

        // 메인보드·확장 슬롯의 랜 카드만 (USB 어댑터는 여러 PC에 옮겨 꽂을 수 있어서 뺌)
        public static bool IsBoardNic(string pnp)
        {
            return pnp != null && pnp.StartsWith(@"PCI\", StringComparison.OrdinalIgnoreCase);
        }

        // 제조사가 채우지 않은 UUID (모두 0·F, 흔한 자리 표시 값)는 PC마다 같을 수 있어 쓰지 않음
        public static string NormUuid(string u)
        {
            u = (u ?? "").Trim().ToUpperInvariant();
            Guid g;
            if (!Guid.TryParse(u, out g)) return null;
            string hex = u.Replace("-", "");
            if (hex.Trim('0').Length == 0 || hex.Trim('F').Length == 0) return null;
            if (u == "03000200-0400-0500-0006-000700080009") return null;
            return u;
        }

        public static string NormMac(string m)
        {
            string hex = (m ?? "").Replace(":", "").Replace("-", "").Trim().ToUpperInvariant();
            if (hex.Length != 12) return null;
            foreach (char c in hex) if (!Uri.IsHexDigit(c)) return null;
            if (hex == "000000000000" || hex == "FFFFFFFFFFFF") return null;
            var parts = new string[6];
            for (int i = 0; i < 6; i++) parts[i] = hex.Substring(i * 2, 2);
            return string.Join(":", parts);
        }
    }
}
