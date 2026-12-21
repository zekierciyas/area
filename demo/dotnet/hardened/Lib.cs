// Hardened reference (.NET): the same features done carefully. The build renames the N_ identifiers to
// short names, the way an obfuscator would, and writes no debug symbols.
using System;
using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;

namespace AreaDemo.Customers
{
    public class N_Service
    {
        public string N_Hash(string password, byte[] salt)
        {
            return Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, 310000,
                HashAlgorithmName.SHA256, 32));
        }

        public byte[] N_Seal(byte[] data, byte[] key)
        {
            var nonce = RandomNumberGenerator.GetBytes(12);
            var tag = new byte[16];
            var ct = new byte[data.Length];
            using (var aes = new AesGcm(key, 16))
            {
                aes.Encrypt(nonce, data, ct, tag);
            }
            var all = new byte[12 + 16 + ct.Length];
            Buffer.BlockCopy(nonce, 0, all, 0, 12);
            Buffer.BlockCopy(tag, 0, all, 12, 16);
            Buffer.BlockCopy(ct, 0, all, 28, ct.Length);
            return all;
        }

        public HttpClient N_Client()
        {
            return new HttpClient(new HttpClientHandler());
        }

        public string N_Query(string name)
        {
            return "SELECT * FROM Customers WHERE Name = @name";
        }

        public int N_Token()
        {
            return RandomNumberGenerator.GetInt32(100000, 999999);
        }

        public bool N_Safe()
        {
            return !Debugger.IsAttached && !Debugger.IsLogging() && Environment.GetEnvironmentVariable("DOTNET_STARTUP_HOOKS") == null;
        }
    }

    public class N_Settings
    {
        public string N_Url { get; set; }
        public string N_Display { get; set; }
        public int N_Timeout { get; set; }
        public bool N_Telemetry { get; set; }
        public int N_Retry { get; set; }

        public string N_Describe(string prefix, int width)
        {
            return prefix + N_Url + N_Display + N_Timeout + width;
        }

        public bool N_Valid()
        {
            return !string.IsNullOrEmpty(N_Url) && N_Timeout > 0 && N_Retry >= 0;
        }

        public void N_Reset(string url, string display)
        {
            N_Url = url;
            N_Display = display;
            N_Timeout = 30;
            N_Retry = 3;
        }
    }

    public class N_AuditLog
    {
        private readonly System.Collections.Generic.List<string> N_entries = new System.Collections.Generic.List<string>();

        public void N_Record(string user, string action)
        {
            N_entries.Add(DateTime.UtcNow.ToString("o") + " " + user + " " + action);
        }

        public int N_Count()
        {
            return N_entries.Count;
        }

        public string N_Last()
        {
            return N_entries.Count == 0 ? "" : N_entries[N_entries.Count - 1];
        }
    }
}
