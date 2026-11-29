// VULNERABLE demo (.NET): readable names, secrets in strings, weak crypto, certificate validation off, a command
// built from input. Every secret is fake.
using System;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;

namespace AreaDemo.Customers
{
    public class CustomerService
    {
        private const string AwsAccessKey = "AKIA" + "DEMO0FAKE1KEY2XY";
        private const string ApiToken = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIiwiYWRtaW4iOnRydWV9.c2lnbmF0dXJl";
        private const string PrivateKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----";
        private const string DbPassword = "Admin123!";

        public string HashPassword(string password)
        {
            using (var md5 = MD5.Create())
            {
                return Convert.ToBase64String(md5.ComputeHash(Encoding.UTF8.GetBytes(password)));
            }
        }

        public byte[] Encrypt(byte[] data)
        {
            using (var des = DES.Create())
            {
                des.Key = Encoding.ASCII.GetBytes("12345678");
                des.IV = new byte[8];
                des.Mode = CipherMode.ECB;
                return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
            }
        }

        public HttpClient CreateClient()
        {
            ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
            var handler = new HttpClientHandler();
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            return new HttpClient(handler);
        }

        public void Ping(string host)
        {
            Process.Start("cmd.exe", "/c ping " + host);
        }

        public string BuildQuery(string name)
        {
            return "SELECT * FROM Customers WHERE Name = '" + name + "' AND Pwd = '" + DbPassword + "'";
        }

        public int Token()
        {
            return new Random().Next(100000, 999999);
        }
    }

    public class Settings
    {
        public string ServerUrl { get; set; }
        public string DisplayName { get; set; }
        public int TimeoutSeconds { get; set; }
        public bool UseTelemetry { get; set; }
        public int RetryCount { get; set; }

        public string Describe(string prefix, int width)
        {
            return prefix + ServerUrl + DisplayName + TimeoutSeconds + width;
        }

        public bool IsValid()
        {
            return !string.IsNullOrEmpty(ServerUrl) && TimeoutSeconds > 0 && RetryCount >= 0;
        }

        public void Reset(string url, string display)
        {
            ServerUrl = url;
            DisplayName = display;
            TimeoutSeconds = 30;
            RetryCount = 3;
        }
    }

    public class AuditLog
    {
        private readonly System.Collections.Generic.List<string> entries = new System.Collections.Generic.List<string>();

        public void Record(string user, string action)
        {
            entries.Add(DateTime.UtcNow.ToString("o") + " " + user + " " + action);
        }

        public int Count()
        {
            return entries.Count;
        }

        public string Last()
        {
            return entries.Count == 0 ? "" : entries[entries.Count - 1];
        }
    }
}
