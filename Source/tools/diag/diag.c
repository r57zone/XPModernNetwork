/*
 * diag.exe - diagnostics for schannel.dll (wolfSSL) on Windows XP
 *
 *   diag.exe [host ...] [/q]
 *   diag.exe -u <url>             single-URL test for scripts (tests.bat): one detail line,
 *                                 exit code 0 = request completed, 1 = failed. -y is an alias.
 *
 * URLs to test, in order of priority: command line, then urls.txt next to the EXE
 * (one full URL per line, '#' or ';' starts a comment), then the built-in defaults.
 * The protocol is taken from the URL (http:// or https://); without one, https:// is assumed.
 * -u/-y: exit code 0 = request completed, 1 = failed.
 *
 * Checks: Windows/IE version, which schannel.dll is installed, SecurityProviders entry,
 * SSPI packages (via secur32), then HTTPS requests via WinINet (like IE) with error codes.
 * During the tests the DLL's debug log is enabled (registry value Debug) and the part
 * written meanwhile is printed afterwards. Everything also ends up in diag_log.txt next to the EXE.
 * No C runtime needed.
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdarg.h>

#define MAXHOSTS 64
#define SC_SECURITY_FLAGS_IGNORE_ALL (0x100 | 0x200 | 0x1000 | 0x2000 | 0x80)

static HANDLE g_file = INVALID_HANDLE_VALUE;
static HANDLE g_out;

static void out(const char* fmt, ...)
{
    static char buf[2048];
    va_list ap; int n; DWORD w;
    va_start(ap, fmt);
    n = wvsprintfA(buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    buf[n++] = '\r'; buf[n++] = '\n';
    WriteFile(g_out, buf, (DWORD)n, &w, NULL);
    if (g_file != INVALID_HANDLE_VALUE) WriteFile(g_file, buf, (DWORD)n, &w, NULL);
}

static const char* inet_err(DWORD e)
{
    switch (e) {
    case 12002: return "ERROR_INTERNET_TIMEOUT";
    case 12007: return "ERROR_INTERNET_NAME_NOT_RESOLVED";
    case 12029: return "ERROR_INTERNET_CANNOT_CONNECT";
    case 12030: return "ERROR_INTERNET_CONNECTION_ABORTED";
    case 12031: return "ERROR_INTERNET_CONNECTION_RESET";
    case 12037: return "ERROR_INTERNET_SEC_CERT_DATE_INVALID";
    case 12038: return "ERROR_INTERNET_SEC_CERT_CN_INVALID";
    case 12044: return "ERROR_INTERNET_CLIENT_AUTH_CERT_NEEDED";
    case 12045: return "ERROR_INTERNET_INVALID_CA";
    case 12157: return "ERROR_INTERNET_SECURITY_CHANNEL_ERROR (handshake/Schannel error)";
    case 12169: return "ERROR_INTERNET_SEC_INVALID_CERT";
    case 12170: return "ERROR_INTERNET_SEC_CERT_REVOKED";
    case 12175: return "ERROR_INTERNET_SEC_CERT_ERRORS";
    case 12178: return "ERROR_INTERNET_SEC_CERT_NO_REV";
    case 12179: return "ERROR_INTERNET_SEC_CERT_REV_FAILED";
    default: return "";
    }
}


static BOOL has_prefix(const char* u, const char* pre)
{
    int n = lstrlenA(pre);
    return CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, u, n, pre, n) == CSTR_EQUAL;
}

/* Split a URL into host, port and path (+query); a URL without http:// or https:// is treated as https://.
   FALSE if the URL is invalid. */
static BOOL crack_url(const char* in, char* host /*256*/, WORD* port, char* path /*2048*/, BOOL* secure)
{
    static char url[1100], p[1024], extra[1024];
    URL_COMPONENTSA uc;
    if (lstrlenA(in) > 1000) return FALSE;
    if (has_prefix(in, "http://") || has_prefix(in, "https://")) lstrcpyA(url, in);
    else { lstrcpyA(url, "https://"); lstrcatA(url, in); }
    ZeroMemory(&uc, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = p; uc.dwUrlPathLength = sizeof p;
    uc.lpszExtraInfo = extra; uc.dwExtraInfoLength = sizeof extra;
    if (!InternetCrackUrlA(url, 0, 0, &uc) || !host[0]) return FALSE;
    if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) return FALSE;
    *secure = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    *port = uc.nPort;
    lstrcpyA(path, p[0] ? p : "/"); lstrcatA(path, extra);
    return TRUE;
}

static BOOL exists(const char* p) { return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; }

static BOOL file_contains(const char* path, const char* needle)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD sz, got, nl = (DWORD)lstrlenA(needle), i, j;
    BYTE* b; BOOL found = FALSE;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    sz = GetFileSize(h, NULL);
    b = (BYTE*)HeapAlloc(GetProcessHeap(), 0, sz ? sz : 1);
    if (b && ReadFile(h, b, sz, &got, NULL)) {
        for (i = 0; i + nl <= got && !found; i++) {
            for (j = 0; j < nl && b[i + j] == (BYTE)needle[j]; j++) {}
            if (j == nl) found = TRUE;
        }
    }
    if (b) HeapFree(GetProcessHeap(), 0, b);
    CloseHandle(h);
    return found;
}

static void file_version(const char* path, char* dst /*64*/)
{
    DWORD h, sz = GetFileVersionInfoSizeA((char*)path, &h);
    static BYTE buf[8192];
    VS_FIXEDFILEINFO* fi; UINT l;
    lstrcpyA(dst, "(no version info)");
    if (!sz || sz > sizeof buf) return;
    if (GetFileVersionInfoA((char*)path, 0, sz, buf) && VerQueryValueA(buf, "\\", (void**)&fi, &l))
        wsprintfA(dst, "%u.%u.%u.%u", HIWORD(fi->dwFileVersionMS), LOWORD(fi->dwFileVersionMS),
                  HIWORD(fi->dwFileVersionLS), LOWORD(fi->dwFileVersionLS));
}

static void reg_str(HKEY root, const char* key, const char* val, char* dst, DWORD cap)
{
    HKEY k; DWORD type, n = cap - 1;
    lstrcpyA(dst, "(not set)");
    if (RegOpenKeyExA(root, key, 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, val, NULL, &type, (BYTE*)dst, &n) == ERROR_SUCCESS) {
            if (type == REG_DWORD) wsprintfA(dst, "0x%lx", *(DWORD*)dst);
            else dst[n < cap ? n : cap - 1] = 0;
            { DWORD i; for (i = 0; i + 1 < n; i++) if (dst[i] == 0 && type == REG_MULTI_SZ) dst[i] = ' '; }
        } else lstrcpyA(dst, "(not set)");
        RegCloseKey(k);
    }
}

static void check_install(void)
{
    char sys[MAX_PATH], path[MAX_PATH], ver[64], val[512];
    OSVERSIONINFOA os;
    static const char* dlls[] = { "wininet.dll", "secur32.dll", "crypt32.dll", "urlmon.dll", "schannel.dll" };
    int i;

    os.dwOSVersionInfoSize = sizeof os; GetVersionExA(&os);
    out("== System ==");
    out("Windows %lu.%lu build %lu %s", os.dwMajorVersion, os.dwMinorVersion, os.dwBuildNumber, os.szCSDVersion);
    GetSystemDirectoryA(sys, MAX_PATH);
    for (i = 0; i < 5; i++) {
        lstrcpyA(path, sys); lstrcatA(path, "\\"); lstrcatA(path, dlls[i]);
        file_version(path, ver);
        out("  %-13s %s", dlls[i], ver);
    }
    lstrcpyA(path, sys); lstrcatA(path, "\\schannel.dll");
    out("");
    out("== Installed schannel.dll ==");
    if (file_contains(path, "wolfSSL")) out("  system32\\schannel.dll is the wolfSSL version -> good");
    else out("  system32\\schannel.dll is the ORIGINAL Microsoft one (TLS 1.0 only) -> our DLL is NOT installed system-wide");
    lstrcpyA(path, sys); lstrcatA(path, "\\dllcache\\schannel.dll");
    if (exists(path)) out("  dllcache\\schannel.dll present (%s)", file_contains(path, "wolfSSL") ? "wolfSSL" : "original");
    reg_str(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders", "SecurityProviders", val, sizeof val);
    out("  SecurityProviders = %s", val);
    reg_str(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "SecureProtocols", val, sizeof val);
    out("  IE SecureProtocols (HKCU) = %s", val);
    reg_str(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Internet Explorer", "Version", val, sizeof val);
    out("  Internet Explorer Version = %s", val);
    reg_str(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyEnable", val, sizeof val);
    out("  IE ProxyEnable = %s", val);
    reg_str(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyServer", val, sizeof val);
    out("  IE ProxyServer = %s", val);
    reg_str(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "AutoConfigURL", val, sizeof val);
    out("  IE AutoConfigURL = %s", val);
    reg_str(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "GlobalUserOffline", val, sizeof val);
    out("  IE GlobalUserOffline (offline mode) = %s", val);
}

typedef LONG (WINAPI *ENUMPKG)(unsigned long*, void**);
typedef struct { unsigned long caps; unsigned short ver, rpc; unsigned long maxtok; char* name; char* comment; } PKGA;

static void check_sspi(void)
{
    HMODULE m = LoadLibraryA("secur32.dll");
    ENUMPKG f = m ? (ENUMPKG)GetProcAddress(m, "EnumerateSecurityPackagesA") : NULL;
    unsigned long n = 0, i; PKGA* p = NULL; LONG st;
    out("");
    out("== SSPI packages (secur32) ==");
    if (!f) { out("  EnumerateSecurityPackagesA not found"); return; }
    st = f(&n, (void**)&p);
    if (st != 0) { out("  EnumerateSecurityPackages: 0x%08lx", (unsigned long)st); return; }
    for (i = 0; i < n; i++)
        out("  %s  [%s]%s", p[i].name, p[i].comment,
            (p[i].comment && lstrcmpA(p[i].comment, "Schannel Security Package (wolfSSL)") == 0) ? "  <- our DLL" : "");
}

static BOOL send_request(HINTERNET req, DWORD* err)
{
    if (HttpSendRequestA(req, NULL, 0, NULL, 0)) { *err = 0; return TRUE; }
    *err = GetLastError();
    return FALSE;
}

static DWORD do_request(HINTERNET inet, const char* host, WORD port, const char* path, BOOL secure)
{
    HINTERNET con, req; DWORD err, status = 0, sl = sizeof status, flags, n = 0, total = 0;
    char buf[256]; BOOL ok;
    con = InternetConnectA(inet, host, port,
                           NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (!con) { err = GetLastError(); out("  InternetConnect failed: %lu %s", err, inet_err(err)); return err; }
    req = HttpOpenRequestA(con, "GET", path, NULL, NULL, NULL,
                           (secure ? INTERNET_FLAG_SECURE : 0) | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE |
                           INTERNET_FLAG_KEEP_CONNECTION, 0);
    if (!req) { err = GetLastError(); out("  HttpOpenRequest failed: %lu %s", err, err == 127 ? "(ERROR_PROC_NOT_FOUND: schannel.dll does not export a required function)" : inet_err(err)); InternetCloseHandle(con); return err; }

    ok = send_request(req, &err);
    if (ok) out(secure ? "  Request OK (TLS handshake and certificate validation passed)" : "  Request OK");
    else {
        out("  ERROR: %lu %s", err, inet_err(err));
        if (secure && (err == 12045 || err == 12038 || err == 12037 || err == 12175 || err == 12169 || err == 12157)) {
            out("  -> retrying with certificate errors ignored, to separate handshake from certificate validation:");
            flags = SC_SECURITY_FLAGS_IGNORE_ALL;
            InternetSetOptionA(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, sizeof flags);
            if (send_request(req, &err)) { ok = TRUE; out("     OK -> TLS handshake works, only certificate validation in WinINet/crypt32 fails"); }
            else out("     Still ERROR %lu %s -> the handshake or the Schannel interface itself fails", err, inet_err(err));
        }
    }
    if (ok) {
        HttpQueryInfoA(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &sl, NULL);
        out("  HTTP-Status: %lu", status);
        if (secure) {
            flags = 0; sl = sizeof flags;
            if (InternetQueryOptionA(req, INTERNET_OPTION_SECURITY_KEY_BITNESS, &flags, &sl)) out("  Key length according to WinINet: %lu Bit", flags);
        }
        while (InternetReadFile(req, buf, sizeof buf, &n) && n) total += n;
        out("  %lu bytes of response read", total);
        err = 0;
    }
    InternetCloseHandle(req);
    InternetCloseHandle(con);
    return err;
}

static void test_host(HINTERNET inet, HINTERNET inet_direct, const char* url)
{
    char host[256], path[2048]; WORD port; BOOL secure; struct hostent* he; int i; DWORD err;
    out("");
    out("######## %s ########", url);
    if (!crack_url(url, host, &port, path, &secure)) { out("  ERROR: invalid URL - skipped"); return; }
    he = gethostbyname(host);
    if (!he) out("  DNS (gethostbyname): ERROR, WSA code %d", WSAGetLastError());
    else {
        out("  DNS (gethostbyname): ok");
        for (i = 0; he->h_addr_list[i] && i < 4; i++) out("    %s", inet_ntoa(*(struct in_addr*)he->h_addr_list[i]));
    }
    out(secure ? "-- WinINet HTTPS (system settings/proxy) --" : "-- WinINet HTTP (system settings/proxy) --");
    err = do_request(inet, host, port, path, secure);
    if (err == 12007 && inet_direct) {
        out("-- WinINet (WITHOUT proxy/PAC: INTERNET_OPEN_TYPE_DIRECT) --");
        do_request(inet_direct, host, port, path, secure);
    }
}

static void print_log_since(DWORD from)
{
    HANDLE h = CreateFileA("C:\\schannel-wolfssl.log", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD sz, got, start; static char buf[60000];
    out("");
    out("== DLL debug log (C:\\schannel-wolfssl.log, new part) ==");
    if (h == INVALID_HANDLE_VALUE) { out("  (no log file created: was schannel.dll never loaded by WinINet, or is logging off (registry value Debug)?)"); return; }
    sz = GetFileSize(h, NULL);
    if (sz <= from) { out("  (nothing logged: the DLL was not used in this run)"); CloseHandle(h); return; }
    start = from;
    if (sz - start > sizeof buf - 1) start = sz - (DWORD)(sizeof buf - 1);
    SetFilePointer(h, (LONG)start, NULL, FILE_BEGIN);
    if (ReadFile(h, buf, sizeof buf - 1, &got, NULL)) {
        DWORD w; buf[got] = 0;
        WriteFile(g_out, buf, got, &w, NULL);
        if (g_file != INVALID_HANDLE_VALUE) WriteFile(g_file, buf, got, &w, NULL);
    }
    CloseHandle(h);
}

static BOOL has_flag(const char* cmd, const char* flag)
{
    int fl = lstrlenA(flag), n = lstrlenA(cmd), i;
    for (i = 0; i + fl <= n; i++)
        if (CompareStringA(LOCALE_SYSTEM_DEFAULT, NORM_IGNORECASE, cmd + i, fl, flag, fl) == CSTR_EQUAL && (i == 0 || cmd[i - 1] == ' ')) return TRUE;
    return FALSE;
}


/* Value following -u / -y on the command line (also accepts /u, /y); NULL if absent */
static const char* url_arg(const char* cmd, char* dst, int cap)
{
    const char* p = cmd; int inq = 0, n;
    if (*p == '"') { inq = 1; p++; }
    while (*p && !(inq ? *p == '"' : *p == ' ')) p++;
    while (*p) {
        const char* t; int l;
        while (*p == ' ') p++;
        t = p; while (*p && *p != ' ') p++;
        l = (int)(p - t);
        if (l == 2 && (t[0] == '-' || t[0] == '/') && (t[1] == 'u' || t[1] == 'U' || t[1] == 'y' || t[1] == 'Y')) {
            while (*p == ' ') p++;
            t = p; while (*p && *p != ' ') p++;
            n = (int)(p - t);
            if (n <= 0 || n >= cap) return NULL;
            { int i; for (i = 0; i < n; i++) dst[i] = t[i]; dst[n] = 0; }
            return dst;
        }
    }
    return NULL;
}

/* Single URL test for scripts: returns the process exit code (0 = OK, 1 = error) */
static int run_url(const char* url)
{
    static char host[256], path[2048], buf[1024];
    HINTERNET inet, con = NULL, req = NULL; DWORD err = 0, status = 0, sl = sizeof status, n = 0, total = 0;
    WORD port; BOOL ok, secure;

    if (!crack_url(url, host, &port, path, &secure)) { out("  %s : invalid URL", url); return 1; }
    inet = InternetOpenA("diag/1.1", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!inet) { out("  %s : InternetOpen failed: %lu", url, GetLastError()); return 1; }
    con = InternetConnectA(inet, host, port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (con) req = HttpOpenRequestA(con, "GET", path, NULL, NULL, NULL,
                      (secure ? INTERNET_FLAG_SECURE : 0) | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
    if (!req) err = GetLastError();
    else if (!HttpSendRequestA(req, NULL, 0, NULL, 0)) err = GetLastError();
    ok = (req != NULL && err == 0);
    if (ok) {
        HttpQueryInfoA(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &sl, NULL);
        while (InternetReadFile(req, buf, sizeof buf, &n) && n) total += n;
        out("  %s : HTTP %lu, %lu bytes", url, status, total);
    } else out("  %s : error %lu %s", url, err, inet_err(err));
    if (req) InternetCloseHandle(req);
    if (con) InternetCloseHandle(con);
    InternetCloseHandle(inet);
    return ok ? 0 : 1;
}

void WINAPI start(void)
{
    char dir[MAX_PATH], txt[MAX_PATH]; int i;
    char* cmd = GetCommandLineA();
    static char hosts[MAXHOSTS][512]; int nh = 0;
    HINTERNET inet, inet_direct; WSADATA wsa; BOOL created_marker = FALSE; DWORD logsize = 0, w;
    HANDLE hl;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    {
        static char u[1024];
        if (url_arg(cmd, u, sizeof u)) ExitProcess((UINT)run_url(u));
    }
    i = (int)GetModuleFileNameA(NULL, dir, MAX_PATH);
    while (i > 0 && dir[i - 1] != '\\') i--;
    dir[i] = 0;
    lstrcpyA(txt, dir); lstrcatA(txt, "diag_log.txt");
    g_file = CreateFileA(txt, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

    /* Hosts from the command line (after the program name) */
    {
        char* p = cmd; int inq = 0;
        if (*p == '"') { inq = 1; p++; }
        while (*p && !(inq ? *p == '"' : *p == ' ')) p++;
        if (*p) p++;
        while (*p) {
            char tok[512]; int t = 0;
            while (*p == ' ') p++;
            while (*p && *p != ' ' && t < 511) tok[t++] = *p++;
            tok[t] = 0;
            if (t && tok[0] != '/' && tok[0] != '-' && nh < MAXHOSTS) lstrcpyA(hosts[nh++], tok);
        }
    }
    if (!nh) {   /* urls.txt next to the EXE */
        char lst[MAX_PATH]; HANDLE hf; static char fb[32768]; DWORD got = 0;
        lstrcpyA(lst, dir); lstrcatA(lst, "urls.txt");
        hf = CreateFileA(lst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            if (ReadFile(hf, fb, sizeof fb - 1, &got, NULL)) {
                char* q = fb; fb[got] = 0;
                while (*q && nh < MAXHOSTS) {
                    char* e; char* l = q; int len;
                    while (*q && *q != '\n') q++;
                    e = q; if (*q) q++;
                    while (l < e && (*l == ' ' || *l == '\t' || *l == '\r' || (BYTE)*l == 0xEF || (BYTE)*l == 0xBB || (BYTE)*l == 0xBF)) l++;   /* trim + UTF-8 BOM */
                    if (l < e && (*l == '#' || *l == ';')) continue;
                    while (e > l && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) e--;
                    len = (int)(e - l);
                    if (len > 0 && len < 512) { int k; for (k = 0; k < len; k++) hosts[nh][k] = l[k]; hosts[nh][len] = 0; nh++; }
                }
            }
            CloseHandle(hf);
            if (nh) out("(URLs read from urls.txt)");
        }
    }
    if (!nh) { lstrcpyA(hosts[0], "https://example.com"); lstrcpyA(hosts[1], "https://www.wikipedia.org"); lstrcpyA(hosts[2], "https://github.com"); nh = 3; }

    out("diag.exe - schannel.dll (wolfSSL) diagnostics");
    check_install();

    /* Enable the debug log for the duration of the tests */
    {
        HKEY k; DWORD v = 0, sz = sizeof v, t = 0;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\schannel-wolfssl", 0, NULL, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
            if (RegQueryValueExA(k, "Debug", NULL, &t, (BYTE*)&v, &sz) != ERROR_SUCCESS || t != REG_DWORD || v == 0) {
                v = 1;
                if (RegSetValueExA(k, "Debug", 0, REG_DWORD, (BYTE*)&v, sizeof v) == ERROR_SUCCESS) created_marker = TRUE;
            }
            RegCloseKey(k);
        } else out("WARNING: cannot write HKLM\\SOFTWARE\\schannel-wolfssl (run as administrator to get the DLL log)");
    }
    hl = CreateFileA("C:\\schannel-wolfssl.log", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hl != INVALID_HANDLE_VALUE) { logsize = GetFileSize(hl, NULL); CloseHandle(hl); }

    check_sspi();
    WSAStartup(MAKEWORD(2, 2), &wsa);
    inet = InternetOpenA("diag/1.0", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    inet_direct = InternetOpenA("diag/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (!inet) out("InternetOpen failed: %lu", GetLastError());
    else {
        for (i = 0; i < nh; i++) test_host(inet, inet_direct, hosts[i]);
        InternetCloseHandle(inet);
        if (inet_direct) InternetCloseHandle(inet_direct);
    }
    print_log_since(logsize);
    if (created_marker) {   /* switch logging off again */
        HKEY k;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\schannel-wolfssl", 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) { RegDeleteValueA(k, "Debug"); RegCloseKey(k); }
    }

    out("");
    out("Done. Result is also saved in %s", txt);
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (!has_flag(cmd, "/q")) {
        char c; out("Press Enter to exit..."); ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &w, NULL);
    }
    ExitProcess(0);
}
