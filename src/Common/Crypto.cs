using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace PolicyDrop
{
    // 에이전트-서버 사이의 암호화.
    //
    // 등록: 등록 코드(관리자가 대시보드에서 만든 12자리)를 아는 쪽끼리 ECDH(P-256)로 PC별 비밀을 만든다.
    //   요청 MAC = HMAC(code, "enroll-req", 에이전트 공개키, nonceA, 호스트 이름, MachineGuid)
    //   응답 MAC = HMAC(code, "enroll-resp", 에이전트 공개키, 서버 공개키, nonceA, nonceS, agentId)
    //   → 코드를 모르는 중간자는 공개키를 바꿔 끼울 수 없고, 엿듣기만 해서는 ECDH 비밀을 알 수 없다.
    // 메시지: AES-256-CBC로 암호화한 뒤 HMAC-SHA256 (encrypt-then-MAC). 형식은 Seal() 참고.
    static class Crypto
    {
        static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

        public static byte[] RandomBytes(int n)
        {
            var b = new byte[n];
            lock (Rng) Rng.GetBytes(b);
            return b;
        }

        public static byte[] U(string s) { return Encoding.UTF8.GetBytes(s ?? ""); }

        // 각 부분 앞에 길이를 붙여 이어 붙인 뒤 HMAC → 부분 경계를 바꿔 같은 값을 만드는 것을 막음
        public static byte[] Hmac(byte[] key, params byte[][] parts)
        {
            var ms = new MemoryStream();
            foreach (byte[] p in parts)
            {
                byte[] part = p ?? new byte[0];
                ms.Write(BitConverter.GetBytes(part.Length), 0, 4);
                ms.Write(part, 0, part.Length);
            }
            using (var h = new HMACSHA256(key)) return h.ComputeHash(ms.ToArray());
        }

        public static byte[] Sha256(byte[] data)
        {
            using (var s = SHA256.Create()) return s.ComputeHash(data);
        }

        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (byte x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        public static bool FixedEq(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        // ===== 등록 코드 =====
        // Crockford Base32 (헷갈리는 I L O U 없음). 12자 = 60비트, "XXXX-XXXX-XXXX"
        const string CodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

        public static string NewCode()
        {
            byte[] r = RandomBytes(12);
            var sb = new StringBuilder();
            for (int i = 0; i < 12; i++)
            {
                if (i > 0 && i % 4 == 0) sb.Append('-');
                sb.Append(CodeAlphabet[r[i] & 31]);
            }
            return sb.ToString();
        }

        // 사용자가 입력한 코드 정리: 대문자, 구분자 제거, 헷갈리는 글자(O→0, I/L→1)
        public static string NormCode(string code)
        {
            if (code == null) return "";
            var sb = new StringBuilder();
            foreach (char c0 in code.ToUpperInvariant())
            {
                char c = c0;
                if (c == 'O') c = '0';
                else if (c == 'I' || c == 'L') c = '1';
                if (CodeAlphabet.IndexOf(c) >= 0) sb.Append(c);
            }
            return sb.ToString();
        }

        public static string FormatCode(string norm)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < norm.Length; i++)
            {
                if (i > 0 && i % 4 == 0) sb.Append('-');
                sb.Append(norm[i]);
            }
            return sb.ToString();
        }

        // hardwareId가 있으면 MAC에 포함 (1.6.1부터). 없는 예전 에이전트는 예전 방식 그대로
        public static byte[] EnrollRequestMac(string code, byte[] agentPub, byte[] nonceA, string hostname, string machineId, string hardwareId)
        {
            if (string.IsNullOrEmpty(hardwareId)) return EnrollRequestMac(code, agentPub, nonceA, hostname, machineId);
            return Hmac(U(NormCode(code)), U("PolicyDrop/1 enroll-req-hw"), agentPub, nonceA, U(hostname ?? ""), U(machineId ?? ""), U(hardwareId));
        }

        public static byte[] EnrollRequestMac(string code, byte[] agentPub, byte[] nonceA, string hostname, string machineId)
        {
            return Hmac(U(NormCode(code)), U("PolicyDrop/1 enroll-req"), agentPub, nonceA, U(hostname), U(machineId));
        }

        public static byte[] EnrollResponseMac(string code, byte[] agentPub, byte[] serverPub, byte[] nonceA, byte[] nonceS, string agentId)
        {
            return Hmac(U(NormCode(code)), U("PolicyDrop/1 enroll-resp"), agentPub, serverPub, nonceA, nonceS, U(agentId));
        }

        public static void DeriveSession(byte[] shared, string code, byte[] nonceA, byte[] nonceS, string agentId, out byte[] encKey, out byte[] macKey)
        {
            byte[] k = Hmac(shared, U("PolicyDrop/1 session"), U(NormCode(code)), nonceA, nonceS, U(agentId));
            encKey = Hmac(k, U("enc"));
            macKey = Hmac(k, U("mac"));
        }

        // ===== 메시지 봉인 =====
        // [1 버전][8 시각(ms, big-endian)][16 nonce][16 IV][암호문][32 MAC]
        // MAC = HMAC(macKey, label, context, 앞부분 전체)
        //   요청: label "req",  context = agentId + "|" + 경로
        //   응답: label "resp", context = 요청의 nonce
        const int HeaderLen = 1 + 8 + 16 + 16;
        const int TagLen = 32;

        public static byte[] Seal(byte[] encKey, byte[] macKey, string label, byte[] context, byte[] plain, long ts, byte[] nonce)
        {
            if (nonce == null || nonce.Length != 16) throw new ArgumentException("nonce");
            byte[] iv = RandomBytes(16);
            byte[] ct;
            using (Aes aes = Aes.Create())
            {
                aes.Key = encKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using (ICryptoTransform t = aes.CreateEncryptor()) ct = t.TransformFinalBlock(plain, 0, plain.Length);
            }
            var body = new byte[HeaderLen + ct.Length];
            body[0] = 1;
            for (int i = 0; i < 8; i++) body[1 + i] = (byte)(ts >> (56 - 8 * i));
            Buffer.BlockCopy(nonce, 0, body, 9, 16);
            Buffer.BlockCopy(iv, 0, body, 25, 16);
            Buffer.BlockCopy(ct, 0, body, HeaderLen, ct.Length);
            byte[] tag = Hmac(macKey, U(label), context, body);
            var result = new byte[body.Length + TagLen];
            Buffer.BlockCopy(body, 0, result, 0, body.Length);
            Buffer.BlockCopy(tag, 0, result, body.Length, TagLen);
            return result;
        }

        // MAC이 맞지 않거나 형식이 틀리면 CryptographicException
        public static byte[] Open(byte[] encKey, byte[] macKey, string label, byte[] context, byte[] data, out long ts, out byte[] nonce)
        {
            if (data == null || data.Length < HeaderLen + 16 + TagLen || data[0] != 1)
                throw new CryptographicException("bad message");
            int bodyLen = data.Length - TagLen;
            var body = new byte[bodyLen];
            Buffer.BlockCopy(data, 0, body, 0, bodyLen);
            var tag = new byte[TagLen];
            Buffer.BlockCopy(data, bodyLen, tag, 0, TagLen);
            if (!FixedEq(tag, Hmac(macKey, U(label), context, body)))
                throw new CryptographicException("bad mac");

            ts = 0;
            for (int i = 0; i < 8; i++) ts = (ts << 8) | body[1 + i];
            nonce = new byte[16];
            Buffer.BlockCopy(body, 9, nonce, 0, 16);
            var iv = new byte[16];
            Buffer.BlockCopy(body, 25, iv, 0, 16);
            using (Aes aes = Aes.Create())
            {
                aes.Key = encKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using (ICryptoTransform t = aes.CreateDecryptor())
                    return t.TransformFinalBlock(body, HeaderLen, bodyLen - HeaderLen);
            }
        }

        // ===== 대시보드 비밀번호 =====
        const int PwIterations = 200000;

        public static string HashPassword(string pw)
        {
            byte[] salt = RandomBytes(16);
            byte[] hash;
            using (var kdf = new Rfc2898DeriveBytes(pw, salt, PwIterations, HashAlgorithmName.SHA256)) hash = kdf.GetBytes(32);
            return "pbkdf2-sha256$" + PwIterations + "$" + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(hash);
        }

        public static bool VerifyPassword(string pw, string stored)
        {
            if (string.IsNullOrEmpty(stored) || pw == null) return false;
            string[] p = stored.Split('$');
            int iter;
            if (p.Length != 4 || p[0] != "pbkdf2-sha256" || !int.TryParse(p[1], out iter)) return false;
            try
            {
                byte[] salt = Convert.FromBase64String(p[2]);
                byte[] want = Convert.FromBase64String(p[3]);
                using (var kdf = new Rfc2898DeriveBytes(pw, salt, iter, HashAlgorithmName.SHA256))
                    return FixedEq(want, kdf.GetBytes(want.Length));
            }
            catch { return false; }
        }
    }

    // ECDH P-256 키 쌍 (Windows CNG)
    sealed class EcdhKey : IDisposable
    {
        readonly ECDiffieHellmanCng k;

        public EcdhKey()
        {
            k = new ECDiffieHellmanCng(256);
            k.KeyDerivationFunction = ECDiffieHellmanKeyDerivationFunction.Hash;
            k.HashAlgorithm = CngAlgorithm.Sha256;
        }

        public byte[] PublicBlob { get { return k.PublicKey.ToByteArray(); } }

        // BCRYPT_ECCPUBLIC_BLOB: "ECK1"(P-256 공개키) + 길이 32 + X(32) + Y(32) = 72바이트
        public static bool IsP256Blob(byte[] b)
        {
            return b != null && b.Length == 72 && b[0] == 0x45 && b[1] == 0x43 && b[2] == 0x4B && b[3] == 0x31 && b[4] == 32 && b[5] == 0 && b[6] == 0 && b[7] == 0;
        }

        public byte[] Agree(byte[] otherBlob)
        {
            if (!IsP256Blob(otherBlob)) throw new CryptographicException("bad public key");
            using (ECDiffieHellmanPublicKey pk = ECDiffieHellmanCngPublicKey.FromByteArray(otherBlob, CngKeyBlobFormat.EccPublicBlob))
                return k.DeriveKeyMaterial(pk);
        }

        public void Dispose() { k.Dispose(); }
    }

    // 재전송 막기. 같은 nonce는 한 번만, 지금까지 본 가장 늦은 시각보다 10분 넘게 앞선 메시지는 거부.
    // 시각은 보낸 쪽(에이전트) 시계 기준이라 PC끼리 시계가 달라도 동작함.
    class ReplayGuard
    {
        public const long WindowMs = 10 * 60 * 1000;
        readonly Dictionary<string, long> seen = new Dictionary<string, long>();
        long maxTs;

        public ReplayGuard(long lastTs) { maxTs = lastTs; }

        public long MaxTs { get { lock (seen) return maxTs; } }

        public bool Accept(long ts, byte[] nonce)
        {
            lock (seen)
            {
                if (ts < maxTs - WindowMs) return false;
                string key = Convert.ToBase64String(nonce);
                if (seen.ContainsKey(key)) return false;
                seen[key] = ts;
                if (ts > maxTs) maxTs = ts;
                if (seen.Count > 64)
                {
                    var old = new List<string>();
                    foreach (var kv in seen) if (kv.Value < maxTs - WindowMs) old.Add(kv.Key);
                    foreach (string o in old) seen.Remove(o);
                }
                return true;
            }
        }
    }
}
