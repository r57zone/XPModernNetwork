/*
 * diag.exe - diagnostics for schannel.dll (wolfSSL) on Windows XP
 *
 *   diag.exe [host ...] [/q]      default hosts: example.com www.wikipedia.org github.com
 *
 * Checks: Windows/IE version, which schannel.dll is installed, SecurityProviders entry,
 * SSPI packages (via secur32), then HTTPS requests via WinINet (like IE) with error codes.
 * During the tests the DLL's debug log is enabled (C:\schannel-wolfssl.debug) and the part
 * written meanwhile is printed afterwards. Everything also ends up in diag.txt next to the EXE.
 * No C runtime needed.
 */
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdarg.h>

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
    out("== Installierte schannel.dll ==");
    if (file_contains(path, "wolfSSL")) out("  system32\\schannel.dll is the wolfSSL version -> good");
    else out("  system32\\schannel.dll is the ORIGINAL Microsoft one (TLS 1.0 only) -> our DLL is NOT installed system-wide");
    lstrcpyA(path, sys); lstrcatA(path, "\\dllcache\\schannel.dll");
    if (exists(path)) out("  dllcache\\schannel.dll vorhanden (%s)", file_contains(path, "wolfSSL") ? "wolfSSL" : "Original");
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
    out("  IE GlobalUserOffline (Offline-Modus) = %s", val);
}

typedef LONG (WINAPI *ENUMPKG)(unsigned long*, void**);
typedef struct { unsigned long caps; unsigned short ver, rpc; unsigned long maxtok; char* name; char* comment; } PKGA;

static void check_sspi(void)
{
    HMODULE m = LoadLibraryA("secur32.dll");
    ENUMPKG f = m ? (ENUMPKG)GetProcAddress(m, "EnumerateSecurityPackagesA") : NULL;
    unsigned long n = 0, i; PKGA* p = NULL; LONG st;
    out("");
    out("== SSPI-Pakete (secur32) ==");
    if (!f) { out("  EnumerateSecurityPackagesA not found"); return; }
    st = f(&n, (void**)&p);
    if (st != 0) { out("  EnumerateSecurityPackages: 0x%08lx", (unsigned long)st); return; }
    for (i = 0; i < n; i++)
        out("  %s  [%s]%s", p[i].name, p[i].comment,
            (p[i].comment && lstrcmpA(p[i].comment, "Schannel Security Package (wolfSSL)") == 0) ? "  <- unsere DLL" : "");
}

static BOOL send_request(HINTERNET req, DWORD* err)
{
    if (HttpSendRequestA(req, NULL, 0, NULL, 0)) { *err = 0; return TRUE; }
    *err = GetLastError();
    return FALSE;
}

static DWORD do_request(HINTERNET inet, const char* host, int secure)
{
    HINTERNET con, req; DWORD err, status = 0, sl = sizeof status, flags, n = 0, total = 0;
    char buf[256]; BOOL ok;
    con = InternetConnectA(inet, host, secure ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT,
                           NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (!con) { err = GetLastError(); out("  InternetConnect failed: %lu %s", err, inet_err(err)); return err; }
    req = HttpOpenRequestA(con, "GET", "/", NULL, NULL, NULL,
                           (secure ? INTERNET_FLAG_SECURE : 0) | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE |
                           INTERNET_FLAG_KEEP_CONNECTION, 0);
    if (!req) { err = GetLastError(); out("  HttpOpenRequest failed: %lu %s", err, err == 127 ? "(ERROR_PROC_NOT_FOUND: schannel.dll does not export a required function)" : inet_err(err)); InternetCloseHandle(con); return err; }

    ok = send_request(req, &err);
    if (ok) out(secure ? "  Request OK (TLS handshake and certificate validation passed)" : "  Request OK");
    else {
        out("  FEHLER: %lu %s", err, inet_err(err));
        if (secure && (err == 12045 || err == 12038 || err == 12037 || err == 12175 || err == 12169 || err == 12157)) {
            out("  -> retrying with certificate errors ignored, to separate handshake from certificate validation:");
            flags = SC_SECURITY_FLAGS_IGNORE_ALL;
            InternetSetOptionA(req, INTERNET_OPTION_SECURITY_FLAGS, &flags, sizeof flags);
            if (send_request(req, &err)) { ok = TRUE; out("     OK -> TLS handshake works, only certificate validation in WinINet/crypt32 fails"); }
            else out("     Auch dann FEHLER %lu %s -> schon der Handshake bzw. die Schannel-Schnittstelle scheitert", err, inet_err(err));
        }
    }
    if (ok) {
        HttpQueryInfoA(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &sl, NULL);
        out("  HTTP-Status: %lu", status);
        if (secure) {
            flags = 0; sl = sizeof flags;
            if (InternetQueryOptionA(req, INTERNET_OPTION_SECURITY_KEY_BITNESS, &flags, &sl)) out("  Schluessellaenge laut WinINet: %lu Bit", flags);
        }
        while (InternetReadFile(req, buf, sizeof buf, &n) && n) total += n;
        out("  %lu bytes of response read", total);
        err = 0;
    }
    InternetCloseHandle(req);
    InternetCloseHandle(con);
    return err;
}

static void test_host(HINTERNET inet, HINTERNET inet_direct, const char* host)
{
    struct hostent* he; int i; DWORD err;
    out("");
    out("######## %s ########", host);
    he = gethostbyname(host);
    if (!he) out("  DNS (gethostbyname): FEHLER, WSA-Code %d", WSAGetLastError());
    else {
        out("  DNS (gethostbyname): ok");
        for (i = 0; he->h_addr_list[i] && i < 4; i++) out("    %s", inet_ntoa(*(struct in_addr*)he->h_addr_list[i]));
    }
    out("-- WinINet HTTP (port 80, system settings/proxy) --");
    do_request(inet, host, 0);
    out("-- WinINet HTTPS (port 443, system settings/proxy) --");
    err = do_request(inet, host, 1);
    if (err == 12007 && inet_direct) {
        out("-- WinINet HTTPS (Port 443, OHNE Proxy/PAC: INTERNET_OPEN_TYPE_DIRECT) --");
        do_request(inet_direct, host, 1);
    }
}

static void print_log_since(DWORD from)
{
    HANDLE h = CreateFileA("C:\\schannel-wolfssl.log", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD sz, got, start; static char buf[60000];
    out("");
    out("== DLL debug log (C:\\schannel-wolfssl.log, new part) ==");
    if (h == INVALID_HANDLE_VALUE) { out("  (no log file created: was schannel.dll NEVER loaded/called by WinINet?)"); return; }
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

void WINAPI start(void)
{
    char dir[MAX_PATH], txt[MAX_PATH]; int i;
    char* cmd = GetCommandLineA();
    static char hosts[8][128]; int nh = 0;
    HINTERNET inet, inet_direct; WSADATA wsa; BOOL created_marker = FALSE; DWORD logsize = 0, w;
    HANDLE hl;

    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    i = (int)GetModuleFileNameA(NULL, dir, MAX_PATH);
    while (i > 0 && dir[i - 1] != '\\') i--;
    dir[i] = 0;
    lstrcpyA(txt, dir); lstrcatA(txt, "diag.txt");
    g_file = CreateFileA(txt, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

    /* Hosts from the command line (after the program name) */
    {
        char* p = cmd; int inq = 0;
        if (*p == '"') { inq = 1; p++; }
        while (*p && !(inq ? *p == '"' : *p == ' ')) p++;
        if (*p) p++;
        while (*p) {
            char tok[128]; int t = 0;
            while (*p == ' ') p++;
            while (*p && *p != ' ' && t < 127) tok[t++] = *p++;
            tok[t] = 0;
            if (t && tok[0] != '/' && nh < 8) lstrcpyA(hosts[nh++], tok);
        }
    }
    if (!nh) { lstrcpyA(hosts[0], "example.com"); lstrcpyA(hosts[1], "www.wikipedia.org"); lstrcpyA(hosts[2], "github.com"); nh = 3; }

    out("diag.exe - schannel.dll (wolfSSL) Diagnose");
    check_install();

    /* Enable the debug log for the duration of the tests */
    if (!exists("C:\\schannel-wolfssl.debug")) {
        HANDLE m = CreateFileA("C:\\schannel-wolfssl.debug", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (m != INVALID_HANDLE_VALUE) { CloseHandle(m); created_marker = TRUE; }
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
    if (created_marker) DeleteFileA("C:\\schannel-wolfssl.debug");  /* Logging off again */

    out("");
    out("Done. Result is also saved in %s", txt);
    if (g_file != INVALID_HANDLE_VALUE) CloseHandle(g_file);
    if (!has_flag(cmd, "/q")) {
        char c; out("Enter druecken zum Beenden..."); ReadFile(GetStdHandle(STD_INPUT_HANDLE), &c, 1, &w, NULL);
    }
    ExitProcess(0);
}
