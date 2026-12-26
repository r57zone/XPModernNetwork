/*
 * dotnetdiag.exe - diagnoses HTTPS through the .NET Framework (SslStream / HttpWebRequest -> schannel.dll)
 *
 *   dotnetdiag.exe [-n tries] [-t timeout_ms] [-d delay_ms] [-q] [url ...]
 *   dotnetdiag.exe -u <url>        single URL for scripts: prints one line, exit code 0 = OK, 1 = error
 *
 * Without URLs the https:// lines of urls.txt next to the EXE are used. Every URL is tested several
 * times, phase by phase, with timings:
 *   DNS   name resolution            TCP  connect to port 443
 *   TLS   SslStream handshake (certificate errors are only reported, not enforced)
 *   RAW   HTTP request over that SslStream
 *   WEB   HttpWebRequest with normal certificate validation (what applications really do)
 * A failure therefore shows WHERE it happens. Everything is also written to dotnet_diag_log.txt.
 *
 * Plain C# 2.0, targets CLR 2.0 (runs on XP with .NET 2.0/3.5 and on newer frameworks).
 */
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;

class Stats
{
    public int Dns, Tcp, Tls, Raw, Web;
}

static class Program
{
    static StreamWriter log;
    static int repeat = 3;
    static int timeoutMs = 20000;
    static int delayMs = 0;
    static string userAgent = "Mozilla/5.0 (Windows NT 5.1; rv:52.0) Gecko/20100101 Firefox/52.0";
    static string policy = "callback not called";

    static void Say(string s)
    {
        Console.WriteLine(s);
        if (log != null) { log.WriteLine(s); log.Flush(); }
    }

    static string ExText(Exception e)
    {
        string s = "";
        while (e != null)
        {
            if (s.Length > 0) s += " | ";
            s += e.GetType().Name + ": " + e.Message;
            e = e.InnerException;
        }
        return s;
    }

    static string Ms(Stopwatch sw)
    {
        return sw.ElapsedMilliseconds.ToString().PadLeft(5) + " ms";
    }

    static bool CertCallback(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
    {
        policy = errors.ToString();
        return true;   // diagnosis only: the handshake itself is tested here
    }

    static void TestOnce(string url, Stats st)
    {
        Uri uri = new Uri(url);
        string host = uri.Host;
        int port = uri.Port;
        string path = uri.PathAndQuery;
        IPAddress ip = null;
        Stopwatch sw;

        // ---- DNS
        sw = Stopwatch.StartNew();
        try
        {
            IPAddress[] addrs = Dns.GetHostAddresses(host);
            foreach (IPAddress a in addrs)
                if (ip == null && a.AddressFamily == AddressFamily.InterNetwork) ip = a;
            if (ip == null) ip = addrs[0];
            st.Dns++;
            Say("  DNS  OK   " + Ms(sw) + "   " + ip);
        }
        catch (Exception e)
        {
            Say("  DNS  FAIL " + Ms(sw) + "   " + ExText(e));
            return;
        }

        // ---- TCP
        TcpClient client = new TcpClient(ip.AddressFamily);
        client.ReceiveTimeout = timeoutMs;
        client.SendTimeout = timeoutMs;
        sw = Stopwatch.StartNew();
        try
        {
            client.Connect(ip, port);
            st.Tcp++;
            Say("  TCP  OK   " + Ms(sw));
        }
        catch (Exception e)
        {
            Say("  TCP  FAIL " + Ms(sw) + "   " + ExText(e));
            try { client.Close(); } catch { }
            return;
        }

        // ---- TLS handshake
        policy = "callback not called";
        SslStream ssl = new SslStream(client.GetStream(), false, new RemoteCertificateValidationCallback(CertCallback));
        ssl.ReadTimeout = timeoutMs;
        ssl.WriteTimeout = timeoutMs;
        bool tlsOk = false;
        sw = Stopwatch.StartNew();
        try
        {
            ssl.AuthenticateAsClient(host);
            tlsOk = true;
            st.Tls++;
            Say("  TLS  OK   " + Ms(sw) + "   " + ssl.SslProtocol + ", " + ssl.CipherAlgorithm + " " + ssl.CipherStrength +
                " bit, hash " + ssl.HashAlgorithm + ", kx " + ssl.KeyExchangeAlgorithm);
            Say("       certificate policy errors: " + policy);
            if (ssl.RemoteCertificate != null)
            {
                X509Certificate2 x = new X509Certificate2(ssl.RemoteCertificate);
                Say("       cert: " + x.Subject + "  | issuer: " + x.Issuer + "  | " +
                    x.NotBefore.ToString("yyyy-MM-dd") + " .. " + x.NotAfter.ToString("yyyy-MM-dd"));
            }
        }
        catch (Exception e)
        {
            Say("  TLS  FAIL " + Ms(sw) + "   " + ExText(e));
        }

        // ---- HTTP request over the SslStream
        if (tlsOk)
        {
            long total = 0;
            string first = "";
            sw = Stopwatch.StartNew();
            try
            {
                string req = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + userAgent +
                             "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
                byte[] rb = Encoding.ASCII.GetBytes(req);
                ssl.Write(rb, 0, rb.Length);
                ssl.Flush();
                byte[] buf = new byte[8192];
                while (true)
                {
                    int n = ssl.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    if (total == 0)
                    {
                        string txt = Encoding.ASCII.GetString(buf, 0, n);
                        int i = txt.IndexOf('\r');
                        first = i > 0 ? txt.Substring(0, i) : txt.Substring(0, Math.Min(60, txt.Length));
                    }
                    total += n;
                    if (total > 2000000) break;
                }
                if (total > 0)
                {
                    st.Raw++;
                    Say("  RAW  OK   " + Ms(sw) + "   " + first + "  (" + total + " bytes)");
                }
                else
                    Say("  RAW  FAIL " + Ms(sw) + "   connection closed without any data");
            }
            catch (Exception e)
            {
                Say("  RAW  FAIL " + Ms(sw) + "   after " + total + " bytes: " + ExText(e));
            }
        }
        try { ssl.Close(); } catch { }
        try { client.Close(); } catch { }

        // ---- HttpWebRequest with normal validation
        sw = Stopwatch.StartNew();
        try
        {
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
            r.UserAgent = userAgent;
            r.KeepAlive = false;
            r.Timeout = timeoutMs;
            HttpWebResponse resp = (HttpWebResponse)r.GetResponse();
            int code = (int)resp.StatusCode;
            StreamReader sr = new StreamReader(resp.GetResponseStream());
            string t = sr.ReadToEnd();
            sr.Close();
            resp.Close();
            st.Web++;
            Say("  WEB  OK   " + Ms(sw) + "   HTTP " + code + ", " + t.Length + " chars");
        }
        catch (WebException we)
        {
            if (we.Status == WebExceptionStatus.ProtocolError)
            {
                st.Web++;
                Say("  WEB  OK   " + Ms(sw) + "   TLS fine, the server answered with an HTTP error status: " + we.Message);
            }
            else
                Say("  WEB  FAIL " + Ms(sw) + "   " + ExText(we));
        }
        catch (Exception e)
        {
            Say("  WEB  FAIL " + Ms(sw) + "   " + ExText(e));
        }
    }

    static int RunSingle(string url)
    {
        try
        {
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
            r.UserAgent = userAgent;
            r.KeepAlive = false;
            r.Timeout = timeoutMs;
            HttpWebResponse resp = (HttpWebResponse)r.GetResponse();
            int code = (int)resp.StatusCode;
            StreamReader sr = new StreamReader(resp.GetResponseStream());
            int len = sr.ReadToEnd().Length;
            sr.Close();
            resp.Close();
            Console.WriteLine("  " + url + " : HTTP " + code + ", " + len + " chars");
            return 0;
        }
        catch (WebException we)
        {
            if (we.Status == WebExceptionStatus.ProtocolError)
            {
                Console.WriteLine("  " + url + " : TLS fine, HTTP error status: " + we.Message);
                return 0;
            }
            Console.WriteLine("  " + url + " : " + ExText(we));
            return 1;
        }
        catch (Exception e)
        {
            Console.WriteLine("  " + url + " : " + ExText(e));
            return 1;
        }
    }

    static string RegText(string key, string name)
    {
        try
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(key))
            {
                if (k == null) return null;
                object v = k.GetValue(name);
                return v == null ? null : v.ToString();
            }
        }
        catch { return null; }
    }

    static void Header()
    {
        Say("dotnetdiag  " + DateTime.Now);
        Say(".NET CLR " + Environment.Version + ", " + (IntPtr.Size * 8) + "-bit process, " + Environment.OSVersion.VersionString);
        string fw = "";
        string[][] keys = new string[][] {
            new string[] { "v2.0.50727", "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v2.0.50727", "Install", "SP" },
            new string[] { "v3.0",       "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.0",       "InstallSuccess", "SP" },
            new string[] { "v3.5",       "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v3.5",       "Install", "SP" },
            new string[] { "v4 Client",  "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Client", "Install", "Release" },
            new string[] { "v4 Full",    "SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full",   "Install", "Release" } };
        foreach (string[] k in keys)
        {
            string inst = RegText(k[1], k[2]);
            if (inst == "1")
            {
                string extra = RegText(k[1], k[3]);
                fw += (fw.Length > 0 ? ", " : "") + k[0] + (extra != null ? " (" + k[3] + "=" + extra + ")" : "");
            }
        }
        Say("Installed .NET Framework versions: " + (fw.Length > 0 ? fw : "(none found in the registry)"));
        Say("ServicePointManager.SecurityProtocol = " + ServicePointManager.SecurityProtocol);
        try
        {
            string dll = Path.Combine(Environment.SystemDirectory, "schannel.dll");
            FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(dll);
            Say(dll + ": version " + fvi.FileVersion + "  (" + fvi.LegalCopyright + ")");
        }
        catch { Say("schannel.dll: not readable"); }
        string dbg = RegText("SOFTWARE\\schannel-wolfssl", "Debug");
        Say("DLL log (registry value Debug): " + (dbg == "1" ? "ON" : "off (run debug-on.reg and start the program again to log)"));
        Say("tries = " + repeat + ", timeout = " + timeoutMs + " ms");
    }

    static string NormalizeUrl(string u)
    {
        string l = u.ToLower();
        if (l.StartsWith("https://") || l.StartsWith("http://")) return u;
        return "https://" + u;
    }

    static void Usage()
    {
        Console.WriteLine("dotnetdiag.exe [-n tries] [-t timeout_ms] [-d delay_ms] [-q] [url ...]");
        Console.WriteLine("dotnetdiag.exe -u <url>     single URL, exit code 0 = OK, 1 = error");
        Console.WriteLine("Without URLs the https:// lines of urls.txt next to the EXE are used.");
    }

    static int Main(string[] args)
    {
        System.Collections.ArrayList urls = new System.Collections.ArrayList();
        bool quiet = false;
        string single = null;
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            string al = a.ToLower();
            if (al == "-n" && i + 1 < args.Length) repeat = Math.Max(1, int.Parse(args[++i]));
            else if (al == "-t" && i + 1 < args.Length) timeoutMs = Math.Max(1000, int.Parse(args[++i]));
            else if (al == "-d" && i + 1 < args.Length) delayMs = Math.Max(0, int.Parse(args[++i]));
            else if (al == "-u" && i + 1 < args.Length) single = NormalizeUrl(args[++i]);
            else if (al == "-q" || al == "/q") quiet = true;
            else if (al == "-h" || al == "-?" || al == "/?" || al == "--help") { Usage(); return 0; }
            else if (a.StartsWith("-")) { Console.WriteLine("Unknown option: " + a); Usage(); return 2; }
            else urls.Add(NormalizeUrl(a));
        }
        if (single != null) return RunSingle(single);

        string dir = AppDomain.CurrentDomain.BaseDirectory;
        try { log = new StreamWriter(Path.Combine(dir, "dotnet_diag_log.txt"), false, new UTF8Encoding(true)); } catch { log = null; }
        Header();

        if (urls.Count == 0)
        {
            string list = Path.Combine(dir, "urls.txt");
            if (File.Exists(list))
            {
                foreach (string line in File.ReadAllLines(list))
                {
                    string l = line.Trim();
                    if (l.Length == 0 || l.StartsWith("#") || l.StartsWith(";")) continue;
                    if (l.ToLower().StartsWith("http://")) continue;
                    urls.Add(NormalizeUrl(l));
                }
            }
            if (urls.Count == 0) { urls.Add("https://example.com"); urls.Add("https://github.com"); }
        }

        System.Collections.ArrayList summary = new System.Collections.ArrayList();
        foreach (string url in urls)
        {
            Say("");
            Say("######## " + url + " ########");
            Stats st = new Stats();
            try
            {
                for (int i = 1; i <= repeat; i++)
                {
                    Say("-- try " + i + " of " + repeat);
                    TestOnce(url, st);
                    if (delayMs > 0) System.Threading.Thread.Sleep(delayMs);
                }
            }
            catch (Exception e) { Say("  ERROR: " + ExText(e)); }
            summary.Add(url + "   DNS " + st.Dns + "/" + repeat + "  TCP " + st.Tcp + "/" + repeat + "  TLS " + st.Tls + "/" + repeat +
                        "  RAW " + st.Raw + "/" + repeat + "  WEB " + st.Web + "/" + repeat);
        }

        Say("");
        Say("======== summary (successful tries) ========");
        foreach (string s in summary) Say(s);
        Say("");
        Say("Saved in " + Path.Combine(dir, "dotnet_diag_log.txt"));
        if (log != null) log.Close();
        if (!quiet)
        {
            Console.WriteLine("Press Enter to exit...");
            Console.ReadLine();
        }
        return 0;
    }
}
