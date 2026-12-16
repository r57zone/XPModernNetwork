/*
 * CreateLocalCertificate.exe - console program.
 *
 * Without parameters it creates a new local CA (RSA key + self-signed certificate), writes the key file
 * "schannel-localca.bin" NEXT TO THIS PROGRAM and installs the certificate (public part) in the
 * trusted root store of this computer (administrator rights needed for that step).
 * Every computer should create its own key; never share the key file.
 * The key file must then be copied to the System32 folder (SysWOW64 for 32-bit programs on
 * 64-bit Windows), next to schannel.dll.
 *
 * The key generation is the code of schannel.dll (src/localca.c) linked into this program,
 * so no DLL is needed.
 */
#include <windows.h>
#include "i18n.h"
#include "texts.h"

#define T(id) (g_str[g_lang][id])

extern int WolfSchannelCreateLocalCAFile(const char* path);
void sc_dbg_str(const char* s) { (void)s; }

static HANDLE g_out;
static int g_is_console;

static void out(const WCHAR* s)
{
    DWORD w;
    int n = lstrlenW(s);
    if (g_is_console) {
        WriteConsoleW(g_out, s, (DWORD)n, &w, NULL);
        WriteConsoleW(g_out, L"\r\n", 2, &w, NULL);
    } else {
        char buf[1024];
        int m = WideCharToMultiByte(CP_UTF8, 0, s, n, buf, sizeof buf - 2, NULL, NULL);
        buf[m++] = '\r'; buf[m++] = '\n';
        WriteFile(g_out, buf, (DWORD)m, &w, NULL);
    }
}

void WINAPI start(void)
{
    char path[MAX_PATH + 32];
    WCHAR msg[1024];
    DWORD mode, n, i;
    int rc;
    const char* name = "schannel-localca.bin";

    i18n_init(GetCommandLineW());
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_is_console = GetConsoleMode(g_out, &mode) != 0;
    /* old consoles have no fonts for these scripts: use English there */
    if (g_is_console && (g_lang == L_ZHS || g_lang == L_ZHT || g_lang == L_JA || g_lang == L_KO || g_lang == L_AR))
        g_lang = L_EN;

    n = GetModuleFileNameA(NULL, path, MAX_PATH);
    while (n > 0 && path[n - 1] != '\\') n--;
    for (i = 0; name[i]; i++) path[n + i] = name[i];
    path[n + i] = 0;

    rc = WolfSchannelCreateLocalCAFile(path);
    if (rc == 0 || rc == 3) {
        WCHAR wn[64];
        MultiByteToWideChar(CP_ACP, 0, name, -1, wn, 64);
        wsprintfW(msg, T(S_DONE), wn);
        out(msg);
        out(rc == 0 ? T(S_INSTALLED) : T(S_WARN_STORE));
    } else {
        wsprintfW(msg, T(S_ERR), rc);
        out(msg);
    }
    if (g_is_console) {   /* the window may close right after start (UAC elevation) */
        WCHAR line[8];
        DWORD r;
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        out(L"");
        out(T(S_PRESS));
        ReadConsoleW(in, line, 8, &r, NULL);
    }
    ExitProcess(rc == 0 ? 0 : rc);
}
