/*
 * schannel.dll for Windows XP (x86) based on wolfSSL
 *
 * Implements the client-side part of the SSPI interface of the
 * "Microsoft Unified Security Protocol Provider" (Schannel) with TLS 1.2/1.3.
 * secur32.dll loads this DLL via HKLM\SYSTEM\CurrentControlSet\Control\
 * SecurityProviders and calls InitSecurityInterfaceW/A.
 *
 * Not implemented: server side (AcceptSecurityContext), client certificates,
 * signatures (MakeSignature/VerifySignature), revocation checking.
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>

/* Rename the SSPI names we export ourselves before including the
 * Windows headers, so that they do not conflict with the headers'
 * declarations. */
#define AcquireCredentialsHandleA      hdr_AcquireCredentialsHandleA
#define AcquireCredentialsHandleW      hdr_AcquireCredentialsHandleW
#define InitializeSecurityContextA     hdr_InitializeSecurityContextA
#define InitializeSecurityContextW     hdr_InitializeSecurityContextW
#define AcceptSecurityContext          hdr_AcceptSecurityContext
#define DeleteSecurityContext          hdr_DeleteSecurityContext
#define FreeCredentialsHandle          hdr_FreeCredentialsHandle
#define FreeContextBuffer              hdr_FreeContextBuffer
#define QueryContextAttributesA        hdr_QueryContextAttributesA
#define QueryContextAttributesW        hdr_QueryContextAttributesW
#define QuerySecurityPackageInfoA      hdr_QuerySecurityPackageInfoA
#define QuerySecurityPackageInfoW      hdr_QuerySecurityPackageInfoW
#define EnumerateSecurityPackagesA     hdr_EnumerateSecurityPackagesA
#define EnumerateSecurityPackagesW     hdr_EnumerateSecurityPackagesW
#define ApplyControlToken              hdr_ApplyControlToken
#define CompleteAuthToken              hdr_CompleteAuthToken
#define ImpersonateSecurityContext     hdr_ImpersonateSecurityContext
#define RevertSecurityContext          hdr_RevertSecurityContext
#define MakeSignature                  hdr_MakeSignature
#define VerifySignature                hdr_VerifySignature
#define SealMessage                    hdr_SealMessage
#define UnsealMessage                  hdr_UnsealMessage
#define InitSecurityInterfaceA         hdr_InitSecurityInterfaceA
#define InitSecurityInterfaceW         hdr_InitSecurityInterfaceW
#define SslEmptyCacheA hdr_SslEmptyCacheA
#define SslEmptyCacheW hdr_SslEmptyCacheW
#define SslGenerateRandomBits hdr_SslGenerateRandomBits
#define SslCrackCertificate hdr_SslCrackCertificate
#define SslFreeCertificate hdr_SslFreeCertificate
#define SslGenerateKeyPair hdr_SslGenerateKeyPair
#include <security.h>
#include <sspi.h>
#include <schannel.h>
#undef AcquireCredentialsHandleA
#undef AcquireCredentialsHandleW
#undef InitializeSecurityContextA
#undef InitializeSecurityContextW
#undef AcceptSecurityContext
#undef DeleteSecurityContext
#undef FreeCredentialsHandle
#undef FreeContextBuffer
#undef QueryContextAttributesA
#undef QueryContextAttributesW
#undef QuerySecurityPackageInfoA
#undef QuerySecurityPackageInfoW
#undef EnumerateSecurityPackagesA
#undef EnumerateSecurityPackagesW
#undef ApplyControlToken
#undef CompleteAuthToken
#undef ImpersonateSecurityContext
#undef RevertSecurityContext
#undef MakeSignature
#undef VerifySignature
#undef SealMessage
#undef UnsealMessage
#undef InitSecurityInterfaceA
#undef InitSecurityInterfaceW
#undef SslEmptyCacheA
#undef SslEmptyCacheW
#undef SslGenerateRandomBits
#undef SslCrackCertificate
#undef SslFreeCertificate
#undef SslGenerateKeyPair

#include <string.h>
#include <stdarg.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#define EXPORT __declspec(dllexport)

/* ------------------------------------------------------------------ */
/* Missing constants (older MinGW headers)                            */
/* ------------------------------------------------------------------ */
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SECPKG_ATTR_CONNECTION_INFO
#define SECPKG_ATTR_CONNECTION_INFO 0x5A
#endif
#ifndef SECPKG_ATTR_REMOTE_CERT_CONTEXT
#define SECPKG_ATTR_REMOTE_CERT_CONTEXT 0x53
#endif
#ifndef SECPKG_ATTR_CIPHER_INFO
#define SECPKG_ATTR_CIPHER_INFO 0x64
#endif
#ifndef SECPKG_ATTR_APPLICATION_PROTOCOL
#define SECPKG_ATTR_APPLICATION_PROTOCOL 35
#endif
#ifndef SCH_CRED_NO_SERVERNAME_CHECK
#define SCH_CRED_NO_SERVERNAME_CHECK 0x00000004
#endif
#ifndef SCH_CRED_MANUAL_CRED_VALIDATION
#define SCH_CRED_MANUAL_CRED_VALIDATION 0x00000008
#endif
#ifndef SCH_CRED_NO_DEFAULT_CREDS
#define SCH_CRED_NO_DEFAULT_CREDS 0x00000010
#endif
#ifndef SCH_CRED_AUTO_CRED_VALIDATION
#define SCH_CRED_AUTO_CRED_VALIDATION 0x00000020
#endif
#ifndef SCH_CRED_IGNORE_NO_REVOCATION_CHECK
#define SCH_CRED_IGNORE_NO_REVOCATION_CHECK 0x00000800
#endif
#ifndef SCHANNEL_SHUTDOWN
#define SCHANNEL_SHUTDOWN 1
#endif
#ifndef SEC_E_ILLEGAL_MESSAGE
#define SEC_E_ILLEGAL_MESSAGE ((SECURITY_STATUS)0x80090326L)
#endif
#ifndef SEC_E_UNTRUSTED_ROOT
#define SEC_E_UNTRUSTED_ROOT ((SECURITY_STATUS)0x80090325L)
#endif
#ifndef SEC_E_CERT_EXPIRED
#define SEC_E_CERT_EXPIRED ((SECURITY_STATUS)0x80090328L)
#endif
#ifndef SEC_E_WRONG_PRINCIPAL
#define SEC_E_WRONG_PRINCIPAL ((SECURITY_STATUS)0x80090322L)
#endif
#ifndef SEC_E_ALGORITHM_MISMATCH
#define SEC_E_ALGORITHM_MISMATCH ((SECURITY_STATUS)0x80090331L)
#endif
#ifndef SEC_E_DECRYPT_FAILURE
#define SEC_E_DECRYPT_FAILURE ((SECURITY_STATUS)0x80090330L)
#endif
#ifndef SEC_I_CONTEXT_EXPIRED
#define SEC_I_CONTEXT_EXPIRED ((SECURITY_STATUS)0x00090317L)
#endif
#ifndef SEC_E_INCOMPLETE_MESSAGE
#define SEC_E_INCOMPLETE_MESSAGE ((SECURITY_STATUS)0x80090318L)
#endif
#ifndef SEC_E_CERT_UNKNOWN
#define SEC_E_CERT_UNKNOWN ((SECURITY_STATUS)0x800B0101L)
#endif

/* ------------------------------------------------------------------ */
/* Global state                                                       */
/* ------------------------------------------------------------------ */
#define MAX_RECORD_CIPHER (16384 + 2048)
#define CRED_MAGIC 0x43524544u /* 'CRED' */
#define CTX_MAGIC  0x43545854u /* 'CTXT' */
/* IE passes handles that were invalidated by the caller (all bits set, SecInvalidateHandle) or zeroed after
   DeleteSecurityContext; none of them may be dereferenced. */
static void* handle_ptr(const SecHandle* h)
{
    ULONG_PTR v;
    if (!h) return NULL;
    v = h->dwLower;
    if (v == 0 || v == (ULONG_PTR)-1 || IsBadReadPtr((const void*)v, 2 * sizeof(DWORD))) return NULL;
    return (void*)v;
}

static volatile LONG    g_serial;     /* handle serial numbers */
static volatile LONG    g_live_ctx;   /* live contexts (diagnostics) */
static HINSTANCE        g_hInst;
static CRITICAL_SECTION g_cs;
static int              g_cs_ok;
static WOLFSSL_CTX*     g_ctx;        /* shared client context incl. root store */
static int              g_wolf_init;

/* ------------------------------------------------------------------ */
/* Debug log                                                          */
/* Enable: registry DWORD HKLM\SOFTWARE\schannel-wolfssl\Debug = 1 (restart the process). */
/* Output: C:\schannel-wolfssl.log (otherwise %TEMP%) and OutputDebugString.           */
/* Debug = 2 additionally enables wolfSSL internals (only in a build with WOLFDEBUG=1).  */
/* ------------------------------------------------------------------ */
extern int sc_vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap);
static int sc_snprintf(char* b, size_t c, const char* f, ...)
{
    va_list ap; int n;
    va_start(ap, f);
    n = sc_vsnprintf(b, c, f, ap);
    va_end(ap);
    return n;
}


extern int lca_available(void);
extern int lca_resign(const BYTE* der, DWORD len, BYTE** out, DWORD* outLen);
extern int lca_resign2(const BYTE* der, DWORD len, int flags, BYTE** out, DWORD* outLen);
extern int lca_self_issued(const BYTE* der, DWORD len);
#define LCA_REAL_ISSUER 1
#define LCA_CA          2
#define LCA_BADSIG      4
#define LCA_FAKE_ROOT   8


static void w2a(const WCHAR* w, char* out, int cap)
{
    out[0] = 0;
    if (!w) { lstrcpyA(out, "(null)"); return; }
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, out, cap, NULL, NULL)) out[cap - 1] = 0;
}


#ifdef SC_DEBUG
static HANDLE g_logh = INVALID_HANDLE_VALUE;
static int    g_dbg;
static char   g_procname[MAX_PATH];

static void dbg_write(const char* line, int n)
{
    DWORD w;
    if (g_logh != INVALID_HANDLE_VALUE) WriteFile(g_logh, line, (DWORD)n, &w, NULL);
    OutputDebugStringA(line);
}

static void dbg(const char* fmt, ...)
{
    char line[1100]; int hl, n; va_list ap; const char* pn = g_procname; const char* q;
    if (!g_dbg) return;
    for (q = pn; *q; q++) if (*q == '\\' || *q == '/') pn = q + 1;
    hl = sc_snprintf(line, 200, "[%lu %s pid=%lu tid=%lu] ", GetTickCount(), pn,
                     GetCurrentProcessId(), GetCurrentThreadId());
    if (hl < 0 || hl > 200) hl = 0;
    va_start(ap, fmt);
    n = sc_vsnprintf(line + hl, sizeof line - (size_t)hl - 3, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if ((size_t)n > sizeof line - (size_t)hl - 3) n = (int)(sizeof line - (size_t)hl - 3);
    n += hl;
    line[n++] = '\r'; line[n++] = '\n'; line[n] = 0;
    dbg_write(line, n);
}
#define DBG(...) do { if (g_dbg) dbg(__VA_ARGS__); } while (0)
void sc_dbg_str(const char* str) { if (g_dbg) dbg("%s", str); }

static void dbg_hex(const char* label, const void* p, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    char out[3 * 32 + 1]; size_t i, m = n > 32 ? 32 : n; const BYTE* b = (const BYTE*)p;
    if (!g_dbg || !p) return;
    for (i = 0; i < m; i++) { out[3 * i] = hx[b[i] >> 4]; out[3 * i + 1] = hx[b[i] & 15]; out[3 * i + 2] = ' '; }
    out[3 * m] = 0;
    dbg("%s (%lu bytes): %s%s", label, (unsigned long)n, out, n > m ? "..." : "");
}

static const char* sec_name(long s)
{
    switch ((unsigned long)s) {
    case 0x00000000: return "SEC_E_OK";
    case 0x00090312: return "SEC_I_CONTINUE_NEEDED";
    case 0x00090317: return "SEC_I_CONTEXT_EXPIRED";
    case 0x00090321: return "SEC_I_INCOMPLETE_CREDENTIALS";
    case 0x80090300: return "SEC_E_INSUFFICIENT_MEMORY";
    case 0x80090301: return "SEC_E_INVALID_HANDLE";
    case 0x80090302: return "SEC_E_UNSUPPORTED_FUNCTION";
    case 0x80090304: return "SEC_E_INTERNAL_ERROR";
    case 0x80090305: return "SEC_E_SECPKG_NOT_FOUND";
    case 0x80090308: return "SEC_E_INVALID_TOKEN";
    case 0x80090318: return "SEC_E_INCOMPLETE_MESSAGE";
    case 0x80090321: return "SEC_E_BUFFER_TOO_SMALL";
    case 0x80090322: return "SEC_E_WRONG_PRINCIPAL";
    case 0x80090325: return "SEC_E_UNTRUSTED_ROOT";
    case 0x80090326: return "SEC_E_ILLEGAL_MESSAGE";
    case 0x80090328: return "SEC_E_CERT_EXPIRED";
    case 0x80090330: return "SEC_E_DECRYPT_FAILURE";
    case 0x80090331: return "SEC_E_ALGORITHM_MISMATCH";
    case 0x800B0101: return "SEC_E_CERT_UNKNOWN";
    case 0x8009030D: return "SEC_E_NO_CREDENTIALS";
    case 0x80070057: return "E_INVALIDARG";
    default: return "?";
    }
}

static void dbg_bufdesc(const char* label, PSecBufferDesc d)
{
    unsigned long i;
    if (!g_dbg) return;
    if (!d) { dbg("%s: (null)", label); return; }
    dbg("%s: %lu buffers", label, d->cBuffers);
    for (i = 0; i < d->cBuffers && i < 8; i++)
        dbg("    buf[%lu] type=0x%lx size=%lu", i, d->pBuffers[i].BufferType, d->pBuffers[i].cbBuffer);
}

static LPTOP_LEVEL_EXCEPTION_FILTER g_prev_uef;
static volatile LONG g_in_uef;

/* Only for unhandled exceptions (no vectored handler: it also runs for normal, internally
   handled exceptions and is dangerous in system processes). */
static LONG WINAPI sc_uef(EXCEPTION_POINTERS* ep)
{
    if (InterlockedCompareExchange(&g_in_uef, 1, 0) == 0) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        ULONG_PTR a = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
        ULONG_PTR base = (ULONG_PTR)g_hInst;
        CONTEXT* cx = ep->ContextRecord;
        ULONG_PTR* sp;
        int i;
#ifdef _WIN64
        sp = (ULONG_PTR*)cx->Rsp;
#else
        sp = (ULONG_PTR*)cx->Esp;
#endif
        DBG("!!! UNHANDLED EXCEPTION 0x%08lx at 0x%llx (schannel.dll+0x%llx%s) info0=%llu info1=0x%llx",
            (unsigned long)code, (unsigned long long)a, (unsigned long long)(a - base),
            (a >= base && a - base < 0x800000) ? "" : " - OUTSIDE our DLL",
            (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0],
            (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
#ifdef _WIN64
        DBG("    rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx rbp=%llx rsp=%llx",
            (unsigned long long)cx->Rax, (unsigned long long)cx->Rbx, (unsigned long long)cx->Rcx,
            (unsigned long long)cx->Rdx, (unsigned long long)cx->Rsi, (unsigned long long)cx->Rdi,
            (unsigned long long)cx->Rbp, (unsigned long long)cx->Rsp);
#else
        DBG("    eax=%08lx ebx=%08lx ecx=%08lx edx=%08lx esi=%08lx edi=%08lx ebp=%08lx esp=%08lx",
            (unsigned long)cx->Eax, (unsigned long)cx->Ebx, (unsigned long)cx->Ecx, (unsigned long)cx->Edx,
            (unsigned long)cx->Esi, (unsigned long)cx->Edi, (unsigned long)cx->Ebp, (unsigned long)cx->Esp);
#endif
        for (i = 0; i < 64 && !IsBadReadPtr(sp + i, sizeof *sp); i++) {
            ULONG_PTR v = sp[i];
            if (v >= base && v - base < 0x800000)
                DBG("    stack[%d] = schannel.dll+0x%llx", i, (unsigned long long)(v - base));
        }
    }
    return g_prev_uef ? g_prev_uef(ep) : EXCEPTION_CONTINUE_SEARCH;
}

static int is_test_process(const char* path)
{
    const char* b = path; const char* p;
    for (p = path; *p; p++) if (*p == '\\') b = p + 1;
    return !_stricmp(b, "diag.exe") || !_stricmp(b, "iexplore.exe") || !_stricmp(b, "sspi_test.exe");
}

/* Reads the DWORD value "Debug" from HKLM\\SOFTWARE\\schannel-wolfssl (or HKCU). A 32-bit DLL on 64-bit
   Windows also looks into the 64-bit view, so one .reg file works for both kinds of programs. */
static DWORD reg_debug_level(void)
{
    static const REGSAM views[] = { 0, 0x0100 /* KEY_WOW64_64KEY */ };
    HKEY roots[2]; int ri, vi; DWORD lvl = 0;
    roots[0] = HKEY_LOCAL_MACHINE; roots[1] = HKEY_CURRENT_USER;
    for (ri = 0; ri < 2; ri++)
        for (vi = 0; vi < 2; vi++) {
            HKEY k; DWORD type = 0, val = 0, sz = sizeof val;
#ifdef _WIN64
            if (vi) continue;
#endif
            if (RegOpenKeyExA(roots[ri], "SOFTWARE\\schannel-wolfssl", 0, KEY_QUERY_VALUE | views[vi], &k) != ERROR_SUCCESS) continue;
            if (RegQueryValueExA(k, "Debug", NULL, &type, (BYTE*)&val, &sz) == ERROR_SUCCESS && type == REG_DWORD && val > lvl) lvl = val;
            RegCloseKey(k);
        }
    return lvl;
}

static void dbg_open(void)
{
    char tmp[MAX_PATH + 32]; DWORD n, lvl = reg_debug_level();
    if (lvl >= 2) g_dbg = 2;
    else if (lvl == 1) g_dbg = 1;
    if (!g_dbg) return;
    GetModuleFileNameA(NULL, g_procname, MAX_PATH);
    if (is_test_process(g_procname)) g_prev_uef = SetUnhandledExceptionFilter(sc_uef);
    g_logh = CreateFileA("C:\\schannel-wolfssl.log", FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_logh == INVALID_HANDLE_VALUE) {
        n = GetEnvironmentVariableA("TEMP", tmp, MAX_PATH);
        if (n && n < MAX_PATH) {
            lstrcatA(tmp, "\\schannel-wolfssl.log");
            g_logh = CreateFileA(tmp, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                 OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
    }
}

#else  /* !SC_DEBUG: build without logging code */
#define g_dbg 0
#define dbg(...)             ((void)0)
#define DBG(...)             ((void)0)
#define dbg_hex(...)         ((void)0)
#define dbg_bufdesc(...)     ((void)0)
#define dump_peer_chain(...) ((void)0)
#define dbg_open()           ((void)0)
#define sec_name(s)          ""
#define sc_dbg_str(s)        ((void)0)
#endif /* SC_DEBUG */

typedef struct {
    DWORD magic;
    DWORD serial;       /* unique handle id (dwUpper) */
    DWORD flags;        /* SCH_CRED_* */
    DWORD protocols;    /* grbitEnabledProtocols (currently ignored) */
    int   outbound;
} SC_CRED;

enum { ST_HANDSHAKE = 0, ST_ESTABLISHED, ST_SHUTDOWN_PENDING, ST_CLOSED, ST_FAILED };

typedef struct {
    DWORD    magic;
    DWORD    serial;    /* unique handle id (dwUpper) */
    WOLFSSL* ssl;
    int      state;
    int      manual_validation;
    int      resign;
    int      cert_err;      /* first certificate error seen by wolfSSL (manual mode), 0 = none */
    int      cert_depth;
    size_t   skip;              /* bytes at the start of the next decrypt buffer that were already processed (tickets) */
    int      framed;            /* caller does its own record framing (.NET SslStream: ISC_REQ_MANUAL_CRED_VALIDATION) */
    int      server_name_check;
    char*    target;            /* UTF-8, for SNI/name checking */
    /* IO: current receive region (owned by the caller) */
    const BYTE* in;
    size_t   in_len, in_pos;
    /* collected outgoing data */
    BYTE*    out;
    size_t   out_len, out_cap;
    /* plaintext that came from wolfSSL's internal buffer */
    BYTE*    plain;
    PCCERT_CONTEXT remote_cert;
    char     alpn[32];
} SC_CTX;

static void lock(void)   { EnterCriticalSection(&g_cs); }
static void unlock(void) { LeaveCriticalSection(&g_cs); }

/* ------------------------------------------------------------------ */
/* wolfSSL IO callbacks                                               */
/* ------------------------------------------------------------------ */
static int cb_recv(WOLFSSL* ssl, char* buf, int sz, void* vctx)
{
    SC_CTX* c = (SC_CTX*)vctx;
    size_t avail = c->in_len - c->in_pos;
    (void)ssl;
    if (avail == 0) return WOLFSSL_CBIO_ERR_WANT_READ;
    if ((size_t)sz > avail) sz = (int)avail;
    memcpy(buf, c->in + c->in_pos, (size_t)sz);
    c->in_pos += (size_t)sz;
    return sz;
}

static int cb_send(WOLFSSL* ssl, char* buf, int sz, void* vctx)
{
    SC_CTX* c = (SC_CTX*)vctx;
    (void)ssl;
    if (c->out_len + (size_t)sz > c->out_cap) {
        size_t ncap = (c->out_cap ? c->out_cap * 2 : 4096);
        BYTE* n;
        while (ncap < c->out_len + (size_t)sz) ncap *= 2;
        n = (BYTE*)sc_realloc(c->out, ncap);
        if (!n) return WOLFSSL_CBIO_ERR_GENERAL;
        c->out = n; c->out_cap = ncap;
    }
    memcpy(c->out + c->out_len, buf, (size_t)sz);
    c->out_len += (size_t)sz;
    return sz;
}

/* ------------------------------------------------------------------ */
/* Load root certificates                                             */
/* ------------------------------------------------------------------ */
static const char* wolf_err_str(int e)
{
    static char buf[96];
    wolfSSL_ERR_error_string((unsigned long)e, buf);
    return buf;
}

static void load_pem_file(WOLFSSL_CTX* ctx, const char* path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD sz, got = 0;
    BYTE* buf;
    if (h == INVALID_HANDLE_VALUE) { DBG("roots: %s not found (error %lu)", path, GetLastError()); return; }
    sz = GetFileSize(h, NULL);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > 8u * 1024 * 1024) {
        DBG("roots: %s has unusable size %lu", path, sz); CloseHandle(h); return;
    }
    buf = (BYTE*)sc_malloc(sz);
    if (buf && ReadFile(h, buf, sz, &got, NULL) && got == sz) {
        int r = wolfSSL_CTX_load_verify_buffer(ctx, buf, (long)sz, WOLFSSL_FILETYPE_PEM);
        DBG("roots: %s (%lu bytes) -> wolfSSL result %d (%s)", path, sz, r, r == WOLFSSL_SUCCESS ? "ok" : wolf_err_str(r));
    }
    sc_free(buf);
    CloseHandle(h);
}

static void load_roots(WOLFSSL_CTX* ctx)
{
    char path[MAX_PATH + 32];
    DWORD n;
    HCERTSTORE st;
    PCCERT_CONTEXT cc = NULL;

    /* 1) schannel-roots.pem next to the DLL */
    n = GetModuleFileNameA(g_hInst, path, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        char* slash = path + n;
        while (slash > path && slash[-1] != '\\' && slash[-1] != '/') slash--;
        strcpy(slash, "schannel-roots.pem");
        load_pem_file(ctx, path);
    }
    /* 2) Windows certificate store "ROOT" (newer roots can be imported there) */
    st = CertOpenSystemStoreA(0, "ROOT");
    if (!st) { DBG("roots: cannot open ROOT store (error %lu)", GetLastError()); return; }
    {
        DWORD total = 0, ok = 0, bad = 0;
        while ((cc = CertEnumCertificatesInStore(st, cc)) != NULL) {
            int r = wolfSSL_CTX_load_verify_buffer(ctx, cc->pbCertEncoded, (long)cc->cbCertEncoded,
                                                   WOLFSSL_FILETYPE_ASN1);
            total++;
            if (r == WOLFSSL_SUCCESS) ok++;
            else {
                bad++;
                if (bad <= 10)
                    DBG("roots: ROOT cert #%lu (%lu bytes) rejected: %d (%s)", total,
                        cc->cbCertEncoded, r, wolf_err_str(r));
            }
        }
        DBG("roots: ROOT store: %lu certificates, %lu loaded, %lu rejected by wolfSSL", total, ok, bad);
    }
    CertCloseStore(st, 0);
}

#ifdef DEBUG_WOLFSSL
static void wolf_log_cb(const int level, const char* msg) { (void)level; DBG("wolfSSL: %s", msg); }
#endif

static int ensure_ctx(void)
{
    if (g_ctx) return 1;
    if (!g_wolf_init) {
        if (wolfSSL_Init() != WOLFSSL_SUCCESS) { DBG("wolfSSL_Init failed"); return 0; }
        g_wolf_init = 1;
#ifdef DEBUG_WOLFSSL
        if (g_dbg >= 2) { wolfSSL_SetLoggingCb(wolf_log_cb); wolfSSL_Debugging_ON(); }
#endif
        DBG("wolfSSL %s initialised", wolfSSL_lib_version());
    }
    g_ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (!g_ctx) { DBG("wolfSSL_CTX_new failed"); return 0; }
    wolfSSL_CTX_SetMinVersion(g_ctx, WOLFSSL_TLSV1_2);
    wolfSSL_CTX_SetIORecv(g_ctx, cb_recv);
    wolfSSL_CTX_SetIOSend(g_ctx, cb_send);
    load_roots(g_ctx);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Helper functions                                                   */
/* ------------------------------------------------------------------ */

#ifdef SC_DEBUG
/* Debug: log the chain sent by the server (subject/issuer), e.g. on "no signer" */
static void dump_peer_chain(WOLFSSL* ssl)
{
    WOLFSSL_X509_CHAIN* ch = wolfSSL_get_peer_chain(ssl);
    int i, cnt;
    if (!ch) { DBG("  peer chain: (none)"); return; }
    cnt = wolfSSL_get_chain_count(ch);
    for (i = 0; i < cnt; i++) {
        BYTE* der = wolfSSL_get_chain_cert(ch, i);
        int len = wolfSSL_get_chain_length(ch, i);
        PCCERT_CONTEXT cc = CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der, (DWORD)len);
        if (cc) {
            char sub[128], iss[128];
            sub[0] = iss[0] = 0;
            CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, sub, sizeof sub);
            CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, iss, sizeof iss);
            DBG("  peer chain[%d] (%d bytes): subject=\"%s\" issuer=\"%s\" sigalg=%s", i, len, sub, iss,
                cc->pCertInfo->SignatureAlgorithm.pszObjId ? cc->pCertInfo->SignatureAlgorithm.pszObjId : "?");
            CertFreeCertificateContext(cc);
        } else
            DBG("  peer chain[%d] (%d bytes): not parseable by crypt32 (error %lu)", i, len, GetLastError());
        /* the certificate as PEM, so that a failing server chain can be reproduced from the log */
        if (der && len > 0) {
            DWORD pl = 0;
            if (CryptBinaryToStringA(der, (DWORD)len, CRYPT_STRING_BASE64HEADER, NULL, &pl) && pl) {
                char* pem = (char*)sc_malloc(pl + 1);
                if (pem && CryptBinaryToStringA(der, (DWORD)len, CRYPT_STRING_BASE64HEADER, pem, &pl)) {
                    char* a = pem; char* e;
                    pem[pl] = 0;
                    while (*a) {
                        e = a; while (*e && *e != '\r' && *e != '\n') e++;
                        if (e > a) { char sv = *e; *e = 0; DBG("    %s", a); *e = sv; }
                        a = e; while (*a == '\r' || *a == '\n') a++;
                    }
                }
                if (pem) sc_free(pem);
            }
        }
    }
}
#endif

/* Manual validation mode: do not abort on certificate errors - remember the first one and let
   the handshake finish; the caller (WinINet/IE) then finds the same error itself in the
   replacement certificate chain, like with the original Schannel. */
static SC_CTX* g_cur;
static int sc_verify_cb(int ok, WOLFSSL_X509_STORE_CTX* st)
{
    SC_CTX* c = g_cur;
    int err = st ? st->error : 0;
    (void)ok;
    if (!c || !err) return 1;
    if (err == ASN_NO_SIGNER_E && st->error_depth > 0) return 1;   /* alternative chains skip such CAs */
    if (c->cert_err == 0 || (st->error_depth == 0 && c->cert_depth != 0)) {
        c->cert_err = err; c->cert_depth = st->error_depth;
    }
    return 1;
}

static SECURITY_STATUS map_wolf_error(int err)
{
    switch (err) {
    case ASN_NO_SIGNER_E:         return SEC_E_UNTRUSTED_ROOT;
    case ASN_AFTER_DATE_E:
    case ASN_BEFORE_DATE_E:       return SEC_E_CERT_EXPIRED;
    case DOMAIN_NAME_MISMATCH:    return SEC_E_WRONG_PRINCIPAL;
    case VERSION_ERROR:
    case MATCH_SUITE_ERROR:
    case UNSUPPORTED_SUITE:       return SEC_E_ALGORITHM_MISMATCH;
    case VERIFY_CERT_ERROR:
    case ASN_SIG_CONFIRM_E:
    case ASN_SIG_HASH_E:
    case ASN_SIG_KEY_E:           return SEC_E_CERT_UNKNOWN;
    case DECRYPT_ERROR:
    case VERIFY_MAC_ERROR:        return SEC_E_DECRYPT_FAILURE;
    case MEMORY_E:                return SEC_E_INSUFFICIENT_MEMORY;
    default:                      return SEC_E_ILLEGAL_MESSAGE;
    }
}

static SecBuffer* find_buf(PSecBufferDesc d, unsigned long type, unsigned long* start)
{
    unsigned long i = start ? *start : 0;
    if (!d) return NULL;
    for (; i < d->cBuffers; i++)
        if ((d->pBuffers[i].BufferType & ~SECBUFFER_ATTRMASK) == type) {
            if (start) *start = i + 1;
            return &d->pBuffers[i];
        }
    return NULL;
}

/* Splits a TLS data stream into complete records.
 * *complete = bytes of complete records, *missing = bytes still missing
 * for the partial record. Returns 1 on invalid data. */
static int scan_records(const BYTE* p, size_t n, size_t* complete, size_t* missing)
{
    size_t pos = 0;
    *missing = 0;
    while (pos < n) {
        size_t rem = n - pos, len;
        if (rem < 5) { *missing = 5 - rem; break; }
        if (p[pos] < 20 || p[pos] > 23 || p[pos + 1] != 3) return 1;
        len = ((size_t)p[pos + 3] << 8) | p[pos + 4];
        if (len > MAX_RECORD_CIPHER) return 1;
        if (rem < 5 + len) { *missing = 5 + len - rem; break; }
        pos += 5 + len;
    }
    *complete = pos;
    return 0;
}

static int is_tls13(SC_CTX* c)
{
    const char* v = wolfSSL_get_version(c->ssl);
    return v && v[4] == '1' && v[6] == '3';  /* "TLSv1.3" */
}

/* Length of the record header incl. explicit nonce (TLS 1.2 + AES-GCM) */
static DWORD hdr_len(SC_CTX* c)
{
    WOLFSSL_CIPHER* ci;
    const char* n;
    if (is_tls13(c)) return 5;
    ci = wolfSSL_get_current_cipher(c->ssl);
    n = ci ? wolfSSL_CIPHER_get_name(ci) : NULL;
    if (n && strstr(n, "GCM")) return 13;
    return 5;
}
static DWORD trl_len(SC_CTX* c) { return is_tls13(c) ? 17 : 16; }

static void ctx_reset_out(SC_CTX* c) { c->out_len = 0; }

/* Context pool. Observation on real XP: .NET handshakes only succeeded while the context handle
   (our pointer) had the same value as the first context of the process; a context at any other
   address was rejected by .NET/secur32 ("Not enough memory"). So contexts come from one fixed block
   (lowest free slot first): sequential connections always see the same handle value. */
#define CTX_POOL 64
static SC_CTX* g_pool;
static unsigned char g_pool_used[CTX_POOL];
static SC_CTX* ctx_alloc(void)
{
    int i;
    if (!g_pool) g_pool = (SC_CTX*)sc_malloc(sizeof(SC_CTX) * CTX_POOL);
    if (g_pool)
        for (i = 0; i < CTX_POOL; i++)
            if (!g_pool_used[i]) { g_pool_used[i] = 1; memset(&g_pool[i], 0, sizeof(SC_CTX)); return &g_pool[i]; }
    return (SC_CTX*)sc_malloc(sizeof(SC_CTX));
}
static void ctx_release(SC_CTX* c)
{
    if (g_pool && c >= g_pool && c < g_pool + CTX_POOL) g_pool_used[c - g_pool] = 0;
    else sc_free(c);
}

static void ctx_free(SC_CTX* c)
{
    if (!c) return;
    c->magic = 0;
    InterlockedDecrement(&g_live_ctx);
    if (c->ssl) wolfSSL_free(c->ssl);
    if (c->remote_cert) CertFreeCertificateContext(c->remote_cert);
    sc_free(c->target);
    sc_free(c->out);
    sc_free(c->plain);
    ctx_release(c);
}

static int looks_like_ip(const char* s)
{
    int digits_dots = 1;
    const char* p;
    if (strchr(s, ':')) return 1;
    for (p = s; *p; p++)
        if (!((*p >= '0' && *p <= '9') || *p == '.')) { digits_dots = 0; break; }
    return digits_dots && *s;
}

static char* wide_to_utf8(const WCHAR* w)
{
    int n; char* r;
    if (!w || !*w) return NULL;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    r = (char*)sc_malloc((size_t)n);
    if (r) WideCharToMultiByte(CP_UTF8, 0, w, -1, r, n, NULL, NULL);
    return r;
}

/* ------------------------------------------------------------------ */
/* Credentials                                                        */
/* ------------------------------------------------------------------ */
static SECURITY_STATUS acquire_cred(ULONG fCredentialUse, void* pAuthData,
                                    PCredHandle phCredential, PTimeStamp ptsExpiry)
{
    SC_CRED* cr;
    if (!phCredential) return SEC_E_INVALID_HANDLE;
    if (fCredentialUse & SECPKG_CRED_INBOUND) return SEC_E_UNSUPPORTED_FUNCTION; /* no server */

    lock();
    if (!ensure_ctx()) { unlock(); return SEC_E_INTERNAL_ERROR; }
    unlock();

    cr = (SC_CRED*)sc_malloc(sizeof *cr);
    if (!cr) return SEC_E_INSUFFICIENT_MEMORY;
    cr->magic = CRED_MAGIC;
    cr->serial = (DWORD)InterlockedIncrement(&g_serial);
    cr->outbound = 1;
    cr->protocols = 0;
    cr->flags = SCH_CRED_AUTO_CRED_VALIDATION;
    if (pAuthData) {
        /* SCHANNEL_CRED (dwVersion 1..4); the fields up to dwFlags are stable */
        SCHANNEL_CRED* sc = (SCHANNEL_CRED*)pAuthData;
        if (sc->dwVersion >= SCHANNEL_CRED_VERSION) {
            cr->protocols = sc->grbitEnabledProtocols;
            cr->flags = sc->dwFlags;
            /* Without an explicit choice, automatic validation applies */
            if (!(cr->flags & (SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_MANUAL_CRED_VALIDATION)))
                cr->flags |= SCH_CRED_AUTO_CRED_VALIDATION;
        }
    }
    if (g_dbg) {
        if (pAuthData) {
            SCHANNEL_CRED* sc = (SCHANNEL_CRED*)pAuthData;
            DBG("  SCHANNEL_CRED: version=%lu cCreds=%lu hRootStore=%p cMappers=%lu cSupportedAlgs=%lu "
                "protocols=0x%lx minCipher=%lu maxCipher=%lu lifespan=%lu flags=0x%lx credFormat=%lu",
                sc->dwVersion, sc->cCreds, (void*)sc->hRootStore, sc->cMappers, sc->cSupportedAlgs,
                sc->grbitEnabledProtocols, sc->dwMinimumCipherStrength, sc->dwMaximumCipherStrength,
                sc->dwSessionLifespan, sc->dwFlags, sc->dwCredFormat);
        } else DBG("  no auth data (defaults)");
        DBG("  -> effective flags=0x%lx (%s validation); protocol flags are ignored, TLS 1.2/1.3 is always offered",
            cr->flags, (cr->flags & SCH_CRED_MANUAL_CRED_VALIDATION) ? "manual" : "automatic");
    }
    phCredential->dwLower = (ULONG_PTR)cr;
    phCredential->dwUpper = 0;
    if (ptsExpiry) { ptsExpiry->LowPart = 0xFFFFFFFF; ptsExpiry->HighPart = 0x7FFFFFFF; }
    return SEC_E_OK;
}

EXPORT SECURITY_STATUS SEC_ENTRY AcquireCredentialsHandleW(
    SEC_WCHAR* pszPrincipal, SEC_WCHAR* pszPackage, unsigned long fCredentialUse,
    void* pvLogonId, void* pAuthData, SEC_GET_KEY_FN pGetKeyFn, void* pvGetKeyArgument,
    PCredHandle phCredential, PTimeStamp ptsExpiry)
{
    SECURITY_STATUS r; char pk[96];
    (void)pszPrincipal; (void)pvLogonId; (void)pGetKeyFn; (void)pvGetKeyArgument;
    if (g_dbg) w2a(pszPackage, pk, sizeof pk); else pk[0] = 0;
    DBG("AcquireCredentialsHandleW(package=\"%s\", use=0x%lx)", pk, fCredentialUse);
    r = acquire_cred(fCredentialUse, pAuthData, phCredential, ptsExpiry);
    DBG("AcquireCredentialsHandleW -> 0x%08lx %s", (unsigned long)r, sec_name((long)r));
    return r;
}

EXPORT SECURITY_STATUS SEC_ENTRY AcquireCredentialsHandleA(
    SEC_CHAR* pszPrincipal, SEC_CHAR* pszPackage, unsigned long fCredentialUse,
    void* pvLogonId, void* pAuthData, SEC_GET_KEY_FN pGetKeyFn, void* pvGetKeyArgument,
    PCredHandle phCredential, PTimeStamp ptsExpiry)
{
    SECURITY_STATUS r;
    (void)pszPrincipal; (void)pvLogonId; (void)pGetKeyFn; (void)pvGetKeyArgument;
    DBG("AcquireCredentialsHandleA(package=\"%s\", use=0x%lx)", pszPackage ? pszPackage : "(null)", fCredentialUse);
    r = acquire_cred(fCredentialUse, pAuthData, phCredential, ptsExpiry);
    DBG("AcquireCredentialsHandleA -> 0x%08lx %s", (unsigned long)r, sec_name((long)r));
    return r;
}

EXPORT SECURITY_STATUS SEC_ENTRY FreeCredentialsHandle(PCredHandle ph)
{
    SC_CRED* cr;
    if (!(cr = (SC_CRED*)handle_ptr(ph))) return SEC_E_INVALID_HANDLE;
    if (cr->magic != CRED_MAGIC) return SEC_E_INVALID_HANDLE;
    cr->magic = 0;
    DBG("FreeCredentialsHandle");
    sc_free(cr);
    ph->dwLower = ph->dwUpper = 0;
    return SEC_E_OK;
}

/* ------------------------------------------------------------------ */
/* InitializeSecurityContext                                          */
/* ------------------------------------------------------------------ */
static SECURITY_STATUS deliver_output(SC_CTX* c, PSecBufferDesc pOutput,
                                      unsigned long fContextReq, unsigned long* attr)
{
    SecBuffer* ob = find_buf(pOutput, SECBUFFER_TOKEN, NULL);
    if (!ob) { if (c->out_len == 0) return SEC_E_OK; return SEC_E_INVALID_TOKEN; }
    if (c->out_len == 0) { ob->cbBuffer = 0; return SEC_E_OK; }
    if (fContextReq & ISC_REQ_ALLOCATE_MEMORY) {
        void* m = LocalAlloc(LMEM_FIXED, c->out_len);
        if (!m) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(m, c->out, c->out_len);
        ob->pvBuffer = m;
        ob->cbBuffer = (ULONG)c->out_len;
        *attr |= ISC_RET_ALLOCATED_MEMORY;
    } else {
        if (ob->cbBuffer < c->out_len) { ob->cbBuffer = (ULONG)c->out_len; return SEC_E_BUFFER_TOO_SMALL; }
        memcpy(ob->pvBuffer, c->out, c->out_len);
        ob->cbBuffer = (ULONG)c->out_len;
    }
    return SEC_E_OK;
}

static SECURITY_STATUS init_ctx_w(PCredHandle phCredential, PCtxtHandle phContext,
    const WCHAR* pszTargetName, unsigned long fContextReq, PSecBufferDesc pInput,
    PCtxtHandle phNewContext, PSecBufferDesc pOutput, unsigned long* pfContextAttr,
    PTimeStamp ptsExpiry)
{
    SC_CTX* c;
    SC_CRED* cr;
    SecBuffer *ib = NULL, *extra = NULL;
    SECURITY_STATUS ret;
    unsigned long attr;
    size_t complete = 0, missing = 0, total = 0;
    int first = 0, r, werr = 0;

    if (!(cr = (SC_CRED*)handle_ptr(phCredential))) return SEC_E_INVALID_HANDLE;
    if (cr->magic != CRED_MAGIC) return SEC_E_INVALID_HANDLE;

    if (!phContext) {
        /* new context */
        if (!phNewContext) return SEC_E_INVALID_HANDLE;
        c = ctx_alloc();
        if (!c) return SEC_E_INSUFFICIENT_MEMORY;
        memset(c, 0, sizeof *c);
        c->magic = CTX_MAGIC;
        c->serial = (DWORD)InterlockedIncrement(&g_serial);
        InterlockedIncrement(&g_live_ctx);
        c->manual_validation = ((cr->flags & SCH_CRED_MANUAL_CRED_VALIDATION) ||
                                (fContextReq & ISC_REQ_MANUAL_CRED_VALIDATION)) ? 1 : 0;
        c->framed = (fContextReq & ISC_REQ_MANUAL_CRED_VALIDATION) ? 1 : 0;
        c->server_name_check = (cr->flags & SCH_CRED_NO_SERVERNAME_CHECK) ? 0 : 1;
        c->target = wide_to_utf8(pszTargetName);
        c->ssl = wolfSSL_new(g_ctx);
        if (!c->ssl) { ctx_free(c); return SEC_E_INSUFFICIENT_MEMORY; }
        wolfSSL_SetIOReadCtx(c->ssl, c);
        wolfSSL_SetIOWriteCtx(c->ssl, c);
        if (c->target) {
            if (!looks_like_ip(c->target))
                wolfSSL_UseSNI(c->ssl, WOLFSSL_SNI_HOST_NAME, c->target, (word16)strlen(c->target));
        }
        if (c->manual_validation && lca_available()) {
            /* local CA present: wolfSSL checks the chain strictly, the caller gets
               an RSA-signed replacement certificate (XP crypt32 cannot do ECDSA) */
            c->resign = 1;
            wolfSSL_set_verify(c->ssl, WOLFSSL_VERIFY_PEER, sc_verify_cb);
        } else if (c->manual_validation) {
            wolfSSL_set_verify(c->ssl, WOLFSSL_VERIFY_NONE, NULL);
        } else {
            wolfSSL_set_verify(c->ssl, WOLFSSL_VERIFY_PEER, NULL);
            if (c->target && c->server_name_check) {
                if (looks_like_ip(c->target)) wolfSSL_check_ip_address(c->ssl, c->target);
                else                          wolfSSL_check_domain_name(c->ssl, c->target);
            }
        }
        first = 1;
        phNewContext->dwLower = (ULONG_PTR)c;
        phNewContext->dwUpper = 0;
    } else {
        c = (SC_CTX*)handle_ptr(phContext);
        if (!c || c->magic != CTX_MAGIC) return SEC_E_INVALID_HANDLE;
        if (phNewContext) { phNewContext->dwLower = phContext->dwLower; phNewContext->dwUpper = 0; }
    }

    attr = ISC_RET_REPLAY_DETECT | ISC_RET_SEQUENCE_DETECT | ISC_RET_CONFIDENTIALITY |
           ISC_RET_STREAM | ISC_RET_EXTENDED_ERROR |
           (fContextReq & (ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_USE_SUPPLIED_CREDS));
    if (ptsExpiry) { ptsExpiry->LowPart = 0xFFFFFFFF; ptsExpiry->HighPart = 0x7FFFFFFF; }
    ctx_reset_out(c);

    /* Closing after ApplyControlToken(SCHANNEL_SHUTDOWN): fetch the alert */
    if (c->state == ST_SHUTDOWN_PENDING) {
        c->state = ST_CLOSED;
        ret = deliver_output(c, pOutput, fContextReq, &attr);
        *pfContextAttr = attr;
        return ret == SEC_E_OK ? SEC_E_OK : ret;
    }
    if (c->state == ST_CLOSED) {            /* already closed (by the peer) */
        if (pOutput) { SecBuffer* ob = find_buf(pOutput, SECBUFFER_TOKEN, NULL); if (ob) ob->cbBuffer = 0; }
        *pfContextAttr = attr;
        return SEC_E_OK;
    }
    if (c->state != ST_HANDSHAKE) return SEC_E_INVALID_HANDLE;

    /* Check input */
    if (pInput) ib = find_buf(pInput, SECBUFFER_TOKEN, NULL);
    if (ib && ib->cbBuffer) {
        total = ib->cbBuffer;
        if (scan_records((const BYTE*)ib->pvBuffer, total, &complete, &missing)) {
            dbg_hex("  input is not a valid TLS record stream", ib->pvBuffer, total);
            return SEC_E_ILLEGAL_MESSAGE;
        }
        if (complete == 0) {
            /* Nothing processable: the caller should supply more data (and pass everything again) */
            SecBuffer* mb = find_buf(pInput, SECBUFFER_EMPTY, NULL);
            if (mb) { mb->BufferType = SECBUFFER_MISSING; mb->cbBuffer = (ULONG)missing; }
            return SEC_E_INCOMPLETE_MESSAGE;
        }
        c->in = (const BYTE*)ib->pvBuffer;
        c->in_len = complete;
        c->in_pos = 0;
    } else if (!first) {
        /* Follow-up call without data */
        c->in = NULL; c->in_len = c->in_pos = 0;
    } else {
        c->in = NULL; c->in_len = c->in_pos = 0;
    }

    lock();
    g_cur = c;
    r = wolfSSL_connect(c->ssl);
    g_cur = NULL;
    if (r != WOLFSSL_SUCCESS) werr = wolfSSL_get_error(c->ssl, r);
    unlock();
    if (g_dbg) {
        if (r == WOLFSSL_SUCCESS)
            DBG("  handshake complete: %s, cipher %s", wolfSSL_get_version(c->ssl),
                wolfSSL_CIPHER_get_name(wolfSSL_get_current_cipher(c->ssl)));
        else if (werr == WOLFSSL_ERROR_WANT_READ || werr == WOLFSSL_ERROR_WANT_WRITE)
            DBG("  handshake continues (wolfSSL wants more data), %lu bytes pending output", (unsigned long)c->out_len);
        else
        {
            DBG("  HANDSHAKE ERROR: wolfSSL error %d (%s)", werr, wolf_err_str(werr));
            dump_peer_chain(c->ssl);
        }
    }

    if (r == WOLFSSL_SUCCESS) {
        if (g_dbg && c->cert_err)
            DBG("  certificate error %d (%s) at depth %d recorded, handshake continues (manual validation)",
                c->cert_err, wolf_err_str(c->cert_err), c->cert_depth);
        c->state = ST_ESTABLISHED;
        ret = SEC_E_OK;
    } else if (werr == WOLFSSL_ERROR_WANT_READ || werr == WOLFSSL_ERROR_WANT_WRITE) {
        ret = SEC_I_CONTINUE_NEEDED;
    } else {
        c->state = ST_FAILED;
        ret = map_wolf_error(werr);
    }

    /* Report unconsumed input back as EXTRA */
    if (ib && total > c->in_pos) {
        extra = find_buf(pInput, SECBUFFER_EMPTY, NULL);
        if (extra) {
            extra->BufferType = SECBUFFER_EXTRA;
            extra->cbBuffer = (ULONG)(total - c->in_pos);
        }
    }
    c->in = NULL; c->in_len = c->in_pos = 0;

    {
        SECURITY_STATUS dr = deliver_output(c, pOutput, fContextReq, &attr);
        if (dr != SEC_E_OK && (ret == SEC_E_OK || ret == SEC_I_CONTINUE_NEEDED)) ret = dr;
    }
    *pfContextAttr = attr;
    return ret;
}

EXPORT SECURITY_STATUS SEC_ENTRY InitializeSecurityContextW(
    PCredHandle phCredential, PCtxtHandle phContext, SEC_WCHAR* pszTargetName,
    unsigned long fContextReq, unsigned long Reserved1, unsigned long TargetDataRep,
    PSecBufferDesc pInput, unsigned long Reserved2, PCtxtHandle phNewContext,
    PSecBufferDesc pOutput, unsigned long* pfContextAttr, PTimeStamp ptsExpiry)
{
    SECURITY_STATUS s; char tn[260];
    (void)Reserved1; (void)Reserved2; (void)TargetDataRep;
    if (g_dbg) {
        w2a(pszTargetName, tn, sizeof tn);
        DBG("InitializeSecurityContextW(%s, target=\"%s\", req=0x%lx, live contexts %ld)", phContext ? "continue" : "new", tn, fContextReq, (long)g_live_ctx);
        dbg_bufdesc("  input", pInput);
        if (pInput && pInput->cBuffers && pInput->pBuffers[0].pvBuffer)
            dbg_hex("  input[0] start", pInput->pBuffers[0].pvBuffer, pInput->pBuffers[0].cbBuffer);
    }
    lock();
    s = init_ctx_w(phCredential, phContext, pszTargetName, fContextReq, pInput,
                   phNewContext, pOutput, pfContextAttr, ptsExpiry);
    unlock();
    if (g_dbg) {
        DBG("InitializeSecurityContextW -> 0x%08lx %s", (unsigned long)s, sec_name((long)s));
        dbg_bufdesc("  input after", pInput);
        dbg_bufdesc("  output", pOutput);
        if (pfContextAttr) DBG("  returned attributes 0x%lx", *pfContextAttr);
        DBG("  handles: cred=%08lx:%08lx ctx_in=%08lx:%08lx ctx_out=%08lx:%08lx token=%p",
            phCredential ? (unsigned long)phCredential->dwUpper : 0UL, phCredential ? (unsigned long)phCredential->dwLower : 0UL,
            phContext ? (unsigned long)phContext->dwUpper : 0UL, phContext ? (unsigned long)phContext->dwLower : 0UL,
            phNewContext ? (unsigned long)phNewContext->dwUpper : 0UL, phNewContext ? (unsigned long)phNewContext->dwLower : 0UL,
            (pOutput && pOutput->cBuffers) ? pOutput->pBuffers[0].pvBuffer : NULL);
    }
    return s;
}

EXPORT SECURITY_STATUS SEC_ENTRY InitializeSecurityContextA(
    PCredHandle phCredential, PCtxtHandle phContext, SEC_CHAR* pszTargetName,
    unsigned long fContextReq, unsigned long Reserved1, unsigned long TargetDataRep,
    PSecBufferDesc pInput, unsigned long Reserved2, PCtxtHandle phNewContext,
    PSecBufferDesc pOutput, unsigned long* pfContextAttr, PTimeStamp ptsExpiry)
{
    WCHAR* w = NULL;
    SECURITY_STATUS s;
    if (pszTargetName && *pszTargetName) {
        int n = MultiByteToWideChar(CP_ACP, 0, pszTargetName, -1, NULL, 0);
        w = (WCHAR*)sc_malloc((size_t)(n + 1) * sizeof(WCHAR));
        if (!w) return SEC_E_INSUFFICIENT_MEMORY;
        MultiByteToWideChar(CP_ACP, 0, pszTargetName, -1, w, n);
    }
    s = InitializeSecurityContextW(phCredential, phContext, w, fContextReq, Reserved1,
                                   TargetDataRep, pInput, Reserved2, phNewContext, pOutput,
                                   pfContextAttr, ptsExpiry);
    sc_free(w);
    return s;
}

/* ------------------------------------------------------------------ */
/* Encrypt / decrypt                                                  */
/* ------------------------------------------------------------------ */
static SECURITY_STATUS seal_message(PCtxtHandle phContext, ULONG fQOP, PSecBufferDesc pMessage,
                                    ULONG seq)
{
    SC_CTX* c;
    SecBuffer *hb, *db, *tb;
    DWORD hl, tl;
    int n, r;
    (void)fQOP; (void)seq;
    if (!phContext || !(c = (SC_CTX*)handle_ptr(phContext)) || c->magic != CTX_MAGIC)
        return SEC_E_INVALID_HANDLE;
    if (c->state != ST_ESTABLISHED) return SEC_E_INVALID_HANDLE;
    hb = find_buf(pMessage, SECBUFFER_STREAM_HEADER, NULL);
    db = find_buf(pMessage, SECBUFFER_DATA, NULL);
    tb = find_buf(pMessage, SECBUFFER_STREAM_TRAILER, NULL);
    if (db && (!hb || !tb)) {
        /* Older layout (XP WinINet): SECBUFFER_TOKEN | SECBUFFER_DATA | SECBUFFER_TOKEN */
        unsigned long di, k;
        di = (unsigned long)(db - pMessage->pBuffers);
        for (k = 0; k < pMessage->cBuffers; k++) {
            unsigned long t = pMessage->pBuffers[k].BufferType & ~SECBUFFER_ATTRMASK;
            if (t != SECBUFFER_TOKEN) continue;
            if (k < di && !hb) hb = &pMessage->pBuffers[k];
            else if (k > di && !tb) tb = &pMessage->pBuffers[k];
        }
    }
    if (!hb || !db || !tb) return SEC_E_INVALID_TOKEN;
    hl = hdr_len(c); tl = trl_len(c);
    if (hb->cbBuffer < hl || tb->cbBuffer < tl) return SEC_E_BUFFER_TOO_SMALL;
    if (db->cbBuffer > 16384) return SEC_E_BUFFER_TOO_SMALL;
    if (db->cbBuffer == 0) { hb->cbBuffer = 0; tb->cbBuffer = 0; return SEC_E_OK; }

    ctx_reset_out(c);
    n = (int)db->cbBuffer;
    r = wolfSSL_write(c->ssl, db->pvBuffer, n);
    if (r != n) return SEC_E_INTERNAL_ERROR;
    if (c->out_len != hl + (size_t)n + tl) {
        /* Unexpected record structure (e.g. padding) - cannot be mapped in place */
        return SEC_E_INTERNAL_ERROR;
    }
    memcpy(hb->pvBuffer, c->out, hl);
    memcpy(db->pvBuffer, c->out + hl, (size_t)n);
    memcpy(tb->pvBuffer, c->out + hl + n, tl);
    hb->cbBuffer = hl;
    tb->cbBuffer = tl;
    ctx_reset_out(c);
    return SEC_E_OK;
}

static SECURITY_STATUS unseal_message(PCtxtHandle phContext, PSecBufferDesc pMessage,
                                      ULONG seq, ULONG* pfQOP)
{
    SC_CTX* c;
    SecBuffer* in;
    BYTE* base;
    size_t total, pos = 0, complete, missing;
    BYTE tmp[16384];
    unsigned long i;
    (void)seq;
    if (pfQOP) *pfQOP = 0;
    if (!phContext || !(c = (SC_CTX*)handle_ptr(phContext)) || c->magic != CTX_MAGIC)
        return SEC_E_INVALID_HANDLE;
    if (c->state != ST_ESTABLISHED) return SEC_E_INVALID_HANDLE;
    in = find_buf(pMessage, SECBUFFER_DATA, NULL);
    if (!in || pMessage->cBuffers < 4) return SEC_E_INVALID_TOKEN;
    base = (BYTE*)in->pvBuffer;
    total = in->cbBuffer;

    /* Skip already processed records (e.g. NewSessionTicket) at the start:
     * the caller keeps them in the buffer after SEC_E_INCOMPLETE_MESSAGE. */
    if (c->skip) {
        if (total < c->skip) { c->skip = 0; }
        else { base += c->skip; total -= c->skip; }
    }
    if (scan_records(base, total, &complete, &missing)) return SEC_E_ILLEGAL_MESSAGE;

    lock();
    ctx_reset_out(c);

    /* 1) Process leftovers from wolfSSL's internal buffer (e.g. tickets that
     *    arrived together with the end of the handshake) */
    c->in = NULL; c->in_len = c->in_pos = 0;
    {
        int r = wolfSSL_read(c->ssl, tmp, (int)sizeof tmp);
        if (r > 0) {
            if (!c->plain) c->plain = (BYTE*)sc_malloc(sizeof tmp);
            if (c->plain) {
                SecBuffer* eb = &pMessage->pBuffers[0];
                memcpy(c->plain, tmp, (size_t)r);
                for (i = 0; i < pMessage->cBuffers; i++) {
                    pMessage->pBuffers[i].BufferType = SECBUFFER_EMPTY;
                    pMessage->pBuffers[i].cbBuffer = 0;
                }
                pMessage->pBuffers[1].BufferType = SECBUFFER_DATA;
                pMessage->pBuffers[1].pvBuffer = c->plain;
                pMessage->pBuffers[1].cbBuffer = (ULONG)r;
                eb->BufferType = SECBUFFER_STREAM_HEADER;
                pMessage->pBuffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
                if (total) {
                    pMessage->pBuffers[3].BufferType = SECBUFFER_EXTRA;
                    pMessage->pBuffers[3].pvBuffer = base;
                    pMessage->pBuffers[3].cbBuffer = (ULONG)total;
                }
                c->skip = 0; unlock();
                return SEC_E_OK;
            }
        }
    }

    /* 2) Feed records one by one until application data is available */
    if (complete == 0) {
        SecBuffer* mb;
        unlock();
        mb = find_buf(pMessage, SECBUFFER_EMPTY, NULL);
        if (mb) { mb->BufferType = SECBUFFER_MISSING; mb->cbBuffer = (ULONG)missing; }
        return SEC_E_INCOMPLETE_MESSAGE;
    }

    while (pos < complete) {
        size_t rl = 5 + (((size_t)base[pos + 3] << 8) | base[pos + 4]);
        DWORD hl = hdr_len(c);
        int r, werr = 0;
        c->in = base + pos; c->in_len = rl; c->in_pos = 0;
        r = wolfSSL_read(c->ssl, tmp, (int)sizeof tmp);
        if (r <= 0) werr = wolfSSL_get_error(c->ssl, r);
        c->in = NULL; c->in_len = c->in_pos = 0;

        if (r > 0) {
            size_t rest = total - (pos + rl);
            memcpy(base + pos + hl, tmp, (size_t)r);
            for (i = 0; i < pMessage->cBuffers; i++) {
                pMessage->pBuffers[i].BufferType = SECBUFFER_EMPTY;
                pMessage->pBuffers[i].cbBuffer = 0;
                pMessage->pBuffers[i].pvBuffer = NULL;
            }
            pMessage->pBuffers[0].BufferType = SECBUFFER_STREAM_HEADER;
            pMessage->pBuffers[0].pvBuffer = base + pos;
            pMessage->pBuffers[0].cbBuffer = hl;
            pMessage->pBuffers[1].BufferType = SECBUFFER_DATA;
            pMessage->pBuffers[1].pvBuffer = base + pos + hl;
            pMessage->pBuffers[1].cbBuffer = (ULONG)r;
            pMessage->pBuffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
            pMessage->pBuffers[2].pvBuffer = base + pos + hl + r;
            pMessage->pBuffers[2].cbBuffer = (ULONG)(rl - hl - (size_t)r);
            if (rest) {
                pMessage->pBuffers[3].BufferType = SECBUFFER_EXTRA;
                pMessage->pBuffers[3].pvBuffer = base + pos + rl;
                pMessage->pBuffers[3].cbBuffer = (ULONG)rest;
            }
            c->skip = 0; unlock();
            return SEC_E_OK;
        }
        if (werr == WOLFSSL_ERROR_ZERO_RETURN) { c->state = ST_CLOSED; unlock(); return SEC_I_CONTEXT_EXPIRED; }
        if (werr != WOLFSSL_ERROR_WANT_READ && werr != WOLFSSL_ERROR_WANT_WRITE) {
            c->state = ST_FAILED;
            unlock();
            return map_wolf_error(werr);
        }
        pos += rl; /* record processed (e.g. NewSessionTicket), but no data */
    }

    /* Everything consumed, but no application data (e.g. only a NewSessionTicket).
     * An empty SEC_E_OK would be treated by WinINet as an empty response (error 12152).
     * Like the real Schannel: SEC_E_INCOMPLETE_MESSAGE -> the caller keeps reading.
     * We remember the processed bytes and skip them on the next call. */
    if (c->framed && pos == total) {
        /* .NET SslStream hands over exactly one complete record and treats SEC_E_INCOMPLETE_MESSAGE as a
         * fatal "decryption failed". A record without application data (TLS 1.3 NewSessionTicket) is
         * answered like an empty TLS record: SEC_E_OK with a zero-length data buffer; it reads on. */
        for (i = 0; i < pMessage->cBuffers; i++) {
            pMessage->pBuffers[i].BufferType = SECBUFFER_EMPTY;
            pMessage->pBuffers[i].cbBuffer = 0;
            pMessage->pBuffers[i].pvBuffer = NULL;
        }
        pMessage->pBuffers[1].BufferType = SECBUFFER_DATA;
        pMessage->pBuffers[1].pvBuffer = base + pos;
        pMessage->pBuffers[1].cbBuffer = 0;
        c->skip = 0;
        if (g_dbg) DBG("  %lu bytes of non-application records consumed -> SEC_E_OK, 0 bytes (framed caller)", (unsigned long)pos);
        unlock();
        return SEC_E_OK;
    }
    {
        SecBuffer* mb;
        size_t need = (total > pos) ? missing : 5;
        c->skip += pos;
        if (g_dbg) DBG("  %lu bytes of non-application records consumed -> INCOMPLETE_MESSAGE (skip=%lu)",
                       (unsigned long)pos, (unsigned long)c->skip);
        unlock();
        if (need == 0) need = 5;
        mb = find_buf(pMessage, SECBUFFER_EMPTY, NULL);
        if (mb) { mb->BufferType = SECBUFFER_MISSING; mb->cbBuffer = (ULONG)need; }
        return SEC_E_INCOMPLETE_MESSAGE;
    }
}

EXPORT SECURITY_STATUS SEC_ENTRY SealMessage(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s)
{
    SECURITY_STATUS r;
    if (g_dbg) { DBG("EncryptMessage(..)"); dbg_bufdesc("  message in", m); }
    lock(); r = seal_message(h, q, m, s); unlock();
    if (g_dbg) { DBG("EncryptMessage -> 0x%08lx %s", (unsigned long)r, sec_name((long)r)); if (r != 0) dbg_bufdesc("  message", m); }
    return r;
}
EXPORT SECURITY_STATUS SEC_ENTRY UnsealMessage(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q)
{
    SECURITY_STATUS r;
    if (g_dbg) { DBG("DecryptMessage(..)"); dbg_bufdesc("  message in", m); }
    r = unseal_message(h, m, s, q);
    if (g_dbg) {
        DBG("DecryptMessage -> 0x%08lx %s", (unsigned long)r, sec_name((long)r));
        dbg_bufdesc("  message out", m);
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* Context attributes                                                 */
/* ------------------------------------------------------------------ */
static PCCERT_CONTEXT build_remote_cert(SC_CTX* c)
{
    WOLFSSL_X509_CHAIN* ch;
    int i, cnt;
    HCERTSTORE st;
    PCCERT_CONTEXT leaf = NULL;
    int full = 0, flags0 = 0;
    ch = wolfSSL_get_peer_chain(c->ssl);
    if (!ch) return NULL;
    cnt = wolfSSL_get_chain_count(ch);
    if (cnt <= 0) return NULL;
    st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (!st) return NULL;

    /* Emulate the certificate problem so that crypt32 on the caller's side finds the same one:
       - expired / not yet valid: validity is copied -> crypt32 reports it itself
       - broken signature: replacement certificate with a corrupted signature
       - unknown / untrusted CA, self-signed: replacement chain with the REAL names, ending in
         an untrusted self-signed root named like the real issuer */
    if (c->resign && c->cert_err) {
        switch (c->cert_err) {
        case ASN_AFTER_DATE_E:
        case ASN_BEFORE_DATE_E: break;
        case ASN_SIG_CONFIRM_E:
        case ASN_SIG_HASH_E:
        case ASN_SIG_KEY_E:     flags0 = LCA_BADSIG; break;
        default:                full = 1; break;
        }
        DBG("  emulating certificate error %d: %s", c->cert_err,
            full ? "untrusted chain with real names" : (flags0 ? "invalid signature" : "validity period"));
    }

    for (i = 0; i < cnt; i++) {
        PCCERT_CONTEXT out = NULL;
        BYTE* der = wolfSSL_get_chain_cert(ch, i);
        int len = wolfSSL_get_chain_length(ch, i);
        BYTE* rs = NULL;
        DWORD rl = 0;
        if (!der || len <= 0) continue;
        if (c->resign && (i == 0 || full)) {
            int fl = full ? (LCA_REAL_ISSUER | (i > 0 || lca_self_issued(der, (DWORD)len) ? LCA_CA : 0))
                          : (i == 0 ? flags0 : 0);
            if (lca_resign2(der, (DWORD)len, fl, &rs, &rl)) {
                DBG("  certificate %d re-signed by local CA (%d -> %lu bytes, flags %d)", i, len, (unsigned long)rl, fl);
                der = rs; len = (int)rl;
            } else {
                DBG("  re-signing failed, original certificate is returned");
            }
        } else if (c->resign) {
            continue; /* replacement chain holds only the leaf; the root comes from the ROOT store */
        }
        if (CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der, (DWORD)len,
                                             CERT_STORE_ADD_ALWAYS, i == 0 ? &out : NULL)) {
            if (i == 0) leaf = out;
        }
        if (rs) sc_free(rs);
    }
    if (full) {
        /* top of the real chain not self-issued: invent the untrusted root of its issuer */
        BYTE* der = wolfSSL_get_chain_cert(ch, cnt - 1);
        int len = wolfSSL_get_chain_length(ch, cnt - 1);
        BYTE* rs = NULL;
        DWORD rl = 0;
        if (der && len > 0 && !lca_self_issued(der, (DWORD)len) &&
            lca_resign2(der, (DWORD)len, LCA_FAKE_ROOT, &rs, &rl)) {
            CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, rs, rl, CERT_STORE_ADD_ALWAYS, NULL);
            DBG("  untrusted root for the issuer of the top certificate added");
            sc_free(rs);
        }
    }
    CertCloseStore(st, 0); /* context keeps the store alive */
    return leaf;
}

static const char* proto_name(SC_CTX* c) { return wolfSSL_get_version(c->ssl); }

static SECURITY_STATUS query_attr(PCtxtHandle phContext, ULONG attr, void* buf)
{
    SC_CTX* c;
    if (!phContext || !(c = (SC_CTX*)handle_ptr(phContext)) || c->magic != CTX_MAGIC)
        return SEC_E_INVALID_HANDLE;
    if (!buf) return SEC_E_INVALID_PARAMETER;

    switch (attr) {
    case SECPKG_ATTR_STREAM_SIZES: {
        SecPkgContext_StreamSizes* s = (SecPkgContext_StreamSizes*)buf;
        if (c->state != ST_ESTABLISHED) return SEC_E_INVALID_HANDLE;
        s->cbHeader = hdr_len(c);
        s->cbTrailer = trl_len(c);
        s->cbMaximumMessage = 16384;
        s->cBuffers = 4;
        s->cbBlockSize = 1;
        return SEC_E_OK;
    }
    case SECPKG_ATTR_SIZES: {
        SecPkgContext_Sizes* s = (SecPkgContext_Sizes*)buf;
        s->cbMaxToken = 0x4000 + 0x1000;
        s->cbMaxSignature = 0;
        s->cbBlockSize = 1;
        s->cbSecurityTrailer = 5 + 8 + 17;
        return SEC_E_OK;
    }
    case SECPKG_ATTR_REMOTE_CERT_CONTEXT: {
        if (c->state != ST_ESTABLISHED) return SEC_E_INVALID_HANDLE;
        lock();
        if (!c->remote_cert) c->remote_cert = build_remote_cert(c);
        unlock();
        if (!c->remote_cert) return SEC_E_INTERNAL_ERROR;
        /* The caller frees the context -> hand out our own reference */
        if (g_dbg) {
            CERT_CHAIN_PARA para;
            PCCERT_CHAIN_CONTEXT cc = NULL;
            memset(&para, 0, sizeof para);
            para.cbSize = sizeof para;
            DBG("  remote cert: enc=%lu bytes sigalg=%s keyalg=%s",
                (unsigned long)c->remote_cert->cbCertEncoded,
                c->remote_cert->pCertInfo->SignatureAlgorithm.pszObjId,
                c->remote_cert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId);
            if (CertGetCertificateChain(NULL, c->remote_cert, NULL, c->remote_cert->hCertStore,
                                        &para, 0, NULL, &cc) && cc) {
                DBG("  XP-crypt32 chain: error=0x%lx info=0x%lx simple chains=%lu elements=%lu",
                    (unsigned long)cc->TrustStatus.dwErrorStatus,
                    (unsigned long)cc->TrustStatus.dwInfoStatus,
                    (unsigned long)cc->cChain,
                    cc->cChain ? (unsigned long)cc->rgpChain[0]->cElement : 0UL);
                CertFreeCertificateChain(cc);
            } else {
                DBG("  CertGetCertificateChain failed: %lu", (unsigned long)GetLastError());
            }
        }
        *(PCCERT_CONTEXT*)buf = CertDuplicateCertificateContext(c->remote_cert);
        return SEC_E_OK;
    }
    case SECPKG_ATTR_CONNECTION_INFO: {
        SecPkgContext_ConnectionInfo* ci = (SecPkgContext_ConnectionInfo*)buf;
        WOLFSSL_CIPHER* cp;
        const char* n;
        if (c->state != ST_ESTABLISHED) return SEC_E_INVALID_HANDLE;
        memset(ci, 0, sizeof *ci);
        /* XP WinINet/applications only know values that XP Schannel itself delivers
           (TLS1.0, AES/3DES/RC4, MD5/SHA1, RSA/DH). Unknown values lead to
           error 12157. Therefore report "compatible" values; the real values are in the log. */
        ci->dwProtocol = 0x00000080;                     /* SP_PROT_TLS1_CLIENT */
        cp = wolfSSL_get_current_cipher(c->ssl);
        n = cp ? wolfSSL_CIPHER_get_name(cp) : "";
        if (strstr(n, "AES_256") || strstr(n, "AES256")) { ci->aiCipher = 0x6610; ci->dwCipherStrength = 256; }
        else                  { ci->aiCipher = 0x660e; ci->dwCipherStrength = 128; }
        ci->aiHash = 0x8004;                             /* CALG_SHA1 */
        ci->dwHashStrength = 160;
        ci->aiExch = 0xa400;                             /* CALG_RSA_KEYX */
        ci->dwExchStrength = 2048;
        if (g_dbg) DBG("  ConnectionInfo: real=%s %s -> reported proto=0x%lx cipher=0x%x/%lu hash=0x%x exch=0x%x",
                       proto_name(c), n, (unsigned long)ci->dwProtocol, (unsigned)ci->aiCipher,
                       (unsigned long)ci->dwCipherStrength, (unsigned)ci->aiHash, (unsigned)ci->aiExch);
        return SEC_E_OK;
    }
    case SECPKG_ATTR_APPLICATION_PROTOCOL:
        return SEC_E_UNSUPPORTED_FUNCTION;
    default:
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
}

static SECURITY_STATUS query_attr_logged(const char* fn, PCtxtHandle h, unsigned long a, void* b)
{
    SECURITY_STATUS r = query_attr(h, a, b);
    if (g_dbg) DBG("%s(attribute 0x%lx) -> 0x%08lx %s", fn, a, (unsigned long)r, sec_name((long)r));
    return r;
}
EXPORT SECURITY_STATUS SEC_ENTRY QueryContextAttributesW(PCtxtHandle h, unsigned long a, void* b)
{ return query_attr_logged("QueryContextAttributesW", h, a, b); }
EXPORT SECURITY_STATUS SEC_ENTRY QueryContextAttributesA(PCtxtHandle h, unsigned long a, void* b)
{ return query_attr_logged("QueryContextAttributesA", h, a, b); }

/* ------------------------------------------------------------------ */
/* Other SSPI functions                                               */
/* ------------------------------------------------------------------ */
EXPORT SECURITY_STATUS SEC_ENTRY DeleteSecurityContext(PCtxtHandle h)
{
    SC_CTX* c;
    if (!h || !(c = (SC_CTX*)handle_ptr(h)) || c->magic != CTX_MAGIC) return SEC_E_INVALID_HANDLE;
    DBG("DeleteSecurityContext (handle %08lx:%08lx, live contexts before: %ld)", (unsigned long)h->dwUpper, (unsigned long)h->dwLower, (long)g_live_ctx);
    lock();
    ctx_free(c);
    unlock();
    h->dwLower = h->dwUpper = 0;
    return SEC_E_OK;
}

EXPORT SECURITY_STATUS SEC_ENTRY ApplyControlToken(PCtxtHandle h, PSecBufferDesc pInput)
{
    SC_CTX* c;
    SecBuffer* b;
    if (!h || !(c = (SC_CTX*)handle_ptr(h)) || c->magic != CTX_MAGIC) return SEC_E_INVALID_HANDLE;
    b = find_buf(pInput, SECBUFFER_TOKEN, NULL);
    if (!b || b->cbBuffer < sizeof(DWORD)) return SEC_E_INVALID_TOKEN;
    DBG("ApplyControlToken(type %lu)", (unsigned long)*(DWORD*)b->pvBuffer);
    if (*(DWORD*)b->pvBuffer == SCHANNEL_SHUTDOWN) {
        lock();
        ctx_reset_out(c);
        if (c->state == ST_ESTABLISHED) {
            wolfSSL_shutdown(c->ssl); /* schreibt close_notify in c->out */
            c->state = ST_SHUTDOWN_PENDING;
        }
        unlock();
        return SEC_E_OK;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}

EXPORT SECURITY_STATUS SEC_ENTRY FreeContextBuffer(PVOID p)
{
    DBG("FreeContextBuffer(%p)", p);
    if (p) LocalFree(p);
    return SEC_E_OK;
}

EXPORT SECURITY_STATUS SEC_ENTRY AcceptSecurityContext(PCredHandle a, PCtxtHandle b, PSecBufferDesc c,
    unsigned long d, unsigned long e, PCtxtHandle f, PSecBufferDesc g, unsigned long* h, PTimeStamp i)
{ (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;(void)i; DBG("AcceptSecurityContext called (server side is not supported)"); return SEC_E_UNSUPPORTED_FUNCTION; }
EXPORT SECURITY_STATUS SEC_ENTRY CompleteAuthToken(PCtxtHandle h, PSecBufferDesc d)
{ (void)h;(void)d; DBG("CompleteAuthToken called (unsupported)"); return SEC_E_UNSUPPORTED_FUNCTION; }
EXPORT SECURITY_STATUS SEC_ENTRY ImpersonateSecurityContext(PCtxtHandle h)
{ (void)h; return SEC_E_UNSUPPORTED_FUNCTION; }
EXPORT SECURITY_STATUS SEC_ENTRY RevertSecurityContext(PCtxtHandle h)
{ (void)h; return SEC_E_UNSUPPORTED_FUNCTION; }
EXPORT SECURITY_STATUS SEC_ENTRY MakeSignature(PCtxtHandle h, ULONG q, PSecBufferDesc m, ULONG s)
{ (void)h;(void)q;(void)m;(void)s; DBG("MakeSignature called (unsupported)"); return SEC_E_UNSUPPORTED_FUNCTION; }
EXPORT SECURITY_STATUS SEC_ENTRY VerifySignature(PCtxtHandle h, PSecBufferDesc m, ULONG s, PULONG q)
{ (void)h;(void)m;(void)s;(void)q; DBG("VerifySignature called (unsupported)"); return SEC_E_UNSUPPORTED_FUNCTION; }

/* --- Package information --- */
#define PKG_NAME_W    L"Microsoft Unified Security Protocol Provider"
#define PKG_COMMENT_W L"Schannel Security Package (wolfSSL)"
#define PKG_CAPS (SECPKG_FLAG_INTEGRITY | SECPKG_FLAG_PRIVACY | SECPKG_FLAG_CONNECTION | \
                  SECPKG_FLAG_MULTI_REQUIRED | SECPKG_FLAG_EXTENDED_ERROR | \
                  SECPKG_FLAG_IMPERSONATION | SECPKG_FLAG_ACCEPT_WIN32_NAME | SECPKG_FLAG_STREAM)

static int pkg_name_matches_w(const WCHAR* n)
{
    return n && (lstrcmpiW(n, PKG_NAME_W) == 0 || lstrcmpiW(n, L"Schannel") == 0);
}

static SECURITY_STATUS pkg_info_w(PSecPkgInfoW* out)
{
    SecPkgInfoW* p;
    size_t nl = sizeof(PKG_NAME_W), cl = sizeof(PKG_COMMENT_W);
    BYTE* mem = (BYTE*)LocalAlloc(LMEM_FIXED, sizeof(SecPkgInfoW) + nl + cl);
    if (!mem) return SEC_E_INSUFFICIENT_MEMORY;
    p = (SecPkgInfoW*)mem;
    p->fCapabilities = PKG_CAPS;
    p->wVersion = 1;
    p->wRPCID = 0xFFFF;
    p->cbMaxToken = 0x4000 + 0x1000;
    p->Name = (SEC_WCHAR*)(mem + sizeof *p);
    p->Comment = (SEC_WCHAR*)(mem + sizeof *p + nl);
    memcpy(p->Name, PKG_NAME_W, nl);
    memcpy(p->Comment, PKG_COMMENT_W, cl);
    *out = p;
    return SEC_E_OK;
}

static SECURITY_STATUS pkg_info_a(PSecPkgInfoA* out)
{
    static const char NAME[] = "Microsoft Unified Security Protocol Provider";
    static const char COMM[] = "Schannel Security Package (wolfSSL)";
    SecPkgInfoA* p;
    BYTE* mem = (BYTE*)LocalAlloc(LMEM_FIXED, sizeof(SecPkgInfoA) + sizeof NAME + sizeof COMM);
    if (!mem) return SEC_E_INSUFFICIENT_MEMORY;
    p = (SecPkgInfoA*)mem;
    p->fCapabilities = PKG_CAPS;
    p->wVersion = 1;
    p->wRPCID = 0xFFFF;
    p->cbMaxToken = 0x4000 + 0x1000;
    p->Name = (SEC_CHAR*)(mem + sizeof *p);
    p->Comment = (SEC_CHAR*)(mem + sizeof *p + sizeof NAME);
    memcpy(p->Name, NAME, sizeof NAME);
    memcpy(p->Comment, COMM, sizeof COMM);
    *out = p;
    return SEC_E_OK;
}

EXPORT SECURITY_STATUS SEC_ENTRY EnumerateSecurityPackagesW(unsigned long* pc, PSecPkgInfoW* pp)
{
    DBG("EnumerateSecurityPackagesW");
    SECURITY_STATUS s = pkg_info_w(pp);
    if (s == SEC_E_OK) *pc = 1;
    return s;
}
EXPORT SECURITY_STATUS SEC_ENTRY EnumerateSecurityPackagesA(unsigned long* pc, PSecPkgInfoA* pp)
{
    DBG("EnumerateSecurityPackagesA");
    SECURITY_STATUS s = pkg_info_a(pp);
    if (s == SEC_E_OK) *pc = 1;
    return s;
}
EXPORT SECURITY_STATUS SEC_ENTRY QuerySecurityPackageInfoW(SEC_WCHAR* n, PSecPkgInfoW* pp)
{
    if (g_dbg) { char nm[96]; w2a(n, nm, sizeof nm); DBG("QuerySecurityPackageInfoW(\"%s\") -> %s", nm, pkg_name_matches_w(n) ? "found" : "not found"); }
    if (!pkg_name_matches_w(n)) return SEC_E_SECPKG_NOT_FOUND;
    return pkg_info_w(pp);
}
EXPORT SECURITY_STATUS SEC_ENTRY QuerySecurityPackageInfoA(SEC_CHAR* n, PSecPkgInfoA* pp)
{
    DBG("QuerySecurityPackageInfoA(\"%s\")", n ? n : "(null)");
    if (!n || (lstrcmpiA(n, "Microsoft Unified Security Protocol Provider") != 0 &&
               lstrcmpiA(n, "Schannel") != 0))
        return SEC_E_SECPKG_NOT_FOUND;
    return pkg_info_a(pp);
}

/* --- Function tables --- */
static SECURITY_STATUS SEC_ENTRY tbl_QueryCredAttrW(PCredHandle h, unsigned long a, void* b)
{ (void)h;(void)b; DBG("QueryCredentialsAttributesW(0x%lx) unsupported", a); return SEC_E_UNSUPPORTED_FUNCTION; }
static SECURITY_STATUS SEC_ENTRY tbl_QueryCredAttrA(PCredHandle h, unsigned long a, void* b)
{ (void)h;(void)b; DBG("QueryCredentialsAttributesA(0x%lx) unsupported", a); return SEC_E_UNSUPPORTED_FUNCTION; }
static SECURITY_STATUS SEC_ENTRY tbl_QueryContextToken(PCtxtHandle h, void** t)
{ (void)h;(void)t; DBG("QuerySecurityContextToken unsupported"); return SEC_E_UNSUPPORTED_FUNCTION; }
static SECURITY_STATUS SEC_ENTRY tbl_SetContextAttr(PCtxtHandle h, unsigned long a, void* b, unsigned long l)
{ (void)h;(void)b;(void)l; DBG("SetContextAttributes(0x%lx) unsupported", a); return SEC_E_UNSUPPORTED_FUNCTION; }

/* Unused table entries: never leave NULL (older callers may call them via the offset) */
static SECURITY_STATUS SEC_ENTRY tbl_unsup4(void* a, void* b, void* c, void* d) { (void)a;(void)b;(void)c;(void)d; return SEC_E_UNSUPPORTED_FUNCTION; }
static SECURITY_STATUS SEC_ENTRY tbl_unsup8(void* a, void* b, void* c, void* d, void* e, void* f, void* g, void* h)
{ (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return SEC_E_UNSUPPORTED_FUNCTION; }

static SecurityFunctionTableW g_tblW;
static SecurityFunctionTableA g_tblA;
static int g_tbl_init;

static void init_tables(void)
{
    if (g_tbl_init) return;
    memset(&g_tblW, 0, sizeof g_tblW);
    memset(&g_tblA, 0, sizeof g_tblA);
    g_tblW.dwVersion = SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_3;
    g_tblW.hdr_EnumerateSecurityPackagesW = EnumerateSecurityPackagesW;
    g_tblW.QueryCredentialsAttributesW = tbl_QueryCredAttrW;
    g_tblW.hdr_AcquireCredentialsHandleW = AcquireCredentialsHandleW;
    g_tblW.hdr_FreeCredentialsHandle = FreeCredentialsHandle;
    g_tblW.hdr_InitializeSecurityContextW = InitializeSecurityContextW;
    g_tblW.hdr_AcceptSecurityContext = AcceptSecurityContext;
    g_tblW.hdr_CompleteAuthToken = CompleteAuthToken;
    g_tblW.hdr_DeleteSecurityContext = DeleteSecurityContext;
    g_tblW.hdr_ApplyControlToken = ApplyControlToken;
    g_tblW.hdr_QueryContextAttributesW = QueryContextAttributesW;
    g_tblW.hdr_ImpersonateSecurityContext = ImpersonateSecurityContext;
    g_tblW.hdr_RevertSecurityContext = RevertSecurityContext;
    g_tblW.hdr_MakeSignature = MakeSignature;
    g_tblW.hdr_VerifySignature = VerifySignature;
    g_tblW.hdr_FreeContextBuffer = FreeContextBuffer;
    g_tblW.hdr_QuerySecurityPackageInfoW = QuerySecurityPackageInfoW;
    g_tblW.QuerySecurityContextToken = tbl_QueryContextToken;
    g_tblW.EncryptMessage = SealMessage;
    g_tblW.Reserved3 = (void*)SealMessage;      /* historical slots of EncryptMessage/DecryptMessage */
    g_tblW.Reserved4 = (void*)UnsealMessage;
    g_tblW.ExportSecurityContext = (EXPORT_SECURITY_CONTEXT_FN)tbl_unsup4;
    g_tblW.ImportSecurityContextW = (IMPORT_SECURITY_CONTEXT_FN_W)tbl_unsup4;
    g_tblW.AddCredentialsW = (ADD_CREDENTIALS_FN_W)tbl_unsup8;
    g_tblW.SetCredentialsAttributesW = (SET_CREDENTIALS_ATTRIBUTES_FN_W)tbl_unsup4;
    g_tblW.DecryptMessage = UnsealMessage;
    g_tblW.SetContextAttributesW = tbl_SetContextAttr;

    g_tblA.dwVersion = SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_3;
    g_tblA.hdr_EnumerateSecurityPackagesA = EnumerateSecurityPackagesA;
    g_tblA.QueryCredentialsAttributesA = tbl_QueryCredAttrA;
    g_tblA.hdr_AcquireCredentialsHandleA = AcquireCredentialsHandleA;
    g_tblA.hdr_FreeCredentialsHandle = FreeCredentialsHandle;
    g_tblA.hdr_InitializeSecurityContextA = InitializeSecurityContextA;
    g_tblA.hdr_AcceptSecurityContext = AcceptSecurityContext;
    g_tblA.hdr_CompleteAuthToken = CompleteAuthToken;
    g_tblA.hdr_DeleteSecurityContext = DeleteSecurityContext;
    g_tblA.hdr_ApplyControlToken = ApplyControlToken;
    g_tblA.hdr_QueryContextAttributesA = QueryContextAttributesA;
    g_tblA.hdr_ImpersonateSecurityContext = ImpersonateSecurityContext;
    g_tblA.hdr_RevertSecurityContext = RevertSecurityContext;
    g_tblA.hdr_MakeSignature = MakeSignature;
    g_tblA.hdr_VerifySignature = VerifySignature;
    g_tblA.hdr_FreeContextBuffer = FreeContextBuffer;
    g_tblA.hdr_QuerySecurityPackageInfoA = QuerySecurityPackageInfoA;
    g_tblA.QuerySecurityContextToken = tbl_QueryContextToken;
    g_tblA.EncryptMessage = SealMessage;
    g_tblA.Reserved3 = (void*)SealMessage;      /* historical slots of EncryptMessage/DecryptMessage */
    g_tblA.Reserved4 = (void*)UnsealMessage;
    g_tblA.ExportSecurityContext = (EXPORT_SECURITY_CONTEXT_FN)tbl_unsup4;
    g_tblA.ImportSecurityContextA = (IMPORT_SECURITY_CONTEXT_FN_A)tbl_unsup4;
    g_tblA.AddCredentialsA = (ADD_CREDENTIALS_FN_A)tbl_unsup8;
    g_tblA.SetCredentialsAttributesA = (SET_CREDENTIALS_ATTRIBUTES_FN_A)tbl_unsup4;
    g_tblA.DecryptMessage = UnsealMessage;
    g_tblA.SetContextAttributesA = (SET_CONTEXT_ATTRIBUTES_FN_A)tbl_SetContextAttr;
    g_tbl_init = 1;
}

EXPORT PSecurityFunctionTableW SEC_ENTRY InitSecurityInterfaceW(void)
{ DBG("InitSecurityInterfaceW"); lock(); init_tables(); unlock(); return &g_tblW; }
EXPORT PSecurityFunctionTableA SEC_ENTRY InitSecurityInterfaceA(void)
{ DBG("InitSecurityInterfaceA"); lock(); init_tables(); unlock(); return &g_tblA; }

/* LSA entry points: server side/LSASS is not supported. The DLL deliberately
 * reports itself as unavailable there, so that lsass.exe never runs our code. */
EXPORT NTSTATUS NTAPI SpLsaModeInitialize(ULONG v, PULONG pv, PVOID* pt, PULONG pc)
{ (void)v;(void)pv;(void)pt;(void)pc; return (NTSTATUS)0xC00000BBL; /* STATUS_NOT_SUPPORTED */ }
EXPORT NTSTATUS NTAPI SpUserModeInitialize(ULONG v, PULONG pv, PVOID* pt, PULONG pc)
{ (void)v;(void)pv;(void)pt;(void)pc; return (NTSTATUS)0xC00000BBL; }

/* ------------------------------------------------------------------ */
/* Further exports of the original schannel.dll. WinINet (IE), IIS and Perfmon */
/* fetch them via GetProcAddress; if one is missing, HttpOpenRequest fails with */
/* ERROR_PROC_NOT_FOUND (127). Order/ordinals match the original.              */
/* ------------------------------------------------------------------ */
EXPORT BOOL WINAPI SslEmptyCacheW(LPWSTR pszTargetName, DWORD dwFlags)
{ (void)pszTargetName; (void)dwFlags; DBG("SslEmptyCacheW (nothing cached, ok)"); return TRUE; }
EXPORT BOOL WINAPI SslEmptyCacheA(LPSTR pszTargetName, DWORD dwFlags)
{ (void)pszTargetName; (void)dwFlags; DBG("SslEmptyCacheA (nothing cached, ok)"); return TRUE; }

EXPORT DWORD WINAPI SslGetMaximumKeySize(DWORD Reserved)
{ (void)Reserved; DBG("SslGetMaximumKeySize -> 128"); return 128; /* like XP with the High Encryption Pack */ }

EXPORT void WINAPI SslGenerateRandomBits(PUCHAR pRandomData, LONG cRandomData)
{
    HCRYPTPROV prov = 0;
    DBG("SslGenerateRandomBits(%ld)", cRandomData);
    if (!pRandomData || cRandomData <= 0) return;
    if (CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(prov, (DWORD)cRandomData, pRandomData);
        CryptReleaseContext(prov, 0);
    }
}

/* Obsolete IIS/CertEnroll functions: not supported */
EXPORT BOOL WINAPI SslCrackCertificate(PUCHAR pb, DWORD cb, DWORD flags, void** ppCert)
{ (void)pb; (void)cb; (void)flags; (void)ppCert; DBG("SslCrackCertificate (unsupported)"); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
EXPORT void WINAPI SslFreeCertificate(void* pCert)
{ (void)pCert; DBG("SslFreeCertificate"); }
EXPORT BOOL WINAPI SslLoadCertificate(void* a, void* b, void* c)
{ (void)a; (void)b; (void)c; DBG("SslLoadCertificate (unsupported)"); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
EXPORT BOOL WINAPI SslGenerateKeyPair(void* a, void* b, void* c, void* d, DWORD e)
{ (void)a; (void)b; (void)c; (void)d; (void)e; DBG("SslGenerateKeyPair (unsupported)"); SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

EXPORT BOOL WINAPI SupportsChannelBinding(void)
{ DBG("SupportsChannelBinding -> FALSE"); return FALSE; }

/* Performance monitor hooks: empty counters */
EXPORT DWORD WINAPI OpenSslPerformanceData(LPWSTR lpDeviceNames)
{ (void)lpDeviceNames; return ERROR_SUCCESS; }
EXPORT DWORD WINAPI CollectSslPerformanceData(LPWSTR lpValueName, LPVOID* lppData, LPDWORD lpcbTotalBytes, LPDWORD lpNumObjectTypes)
{
    (void)lpValueName; (void)lppData;
    if (lpcbTotalBytes) *lpcbTotalBytes = 0;
    if (lpNumObjectTypes) *lpNumObjectTypes = 0;
    return ERROR_SUCCESS;
}
EXPORT DWORD WINAPI CloseSslPerformanceData(void)
{ return ERROR_SUCCESS; }

/* ------------------------------------------------------------------ */
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hInst = h;
        DisableThreadLibraryCalls(h);
        InitializeCriticalSection(&g_cs);
        g_cs_ok = 1;
        dbg_open();
        if (g_dbg) {
            char me[MAX_PATH];
            GetModuleFileNameA(h, me, MAX_PATH);
            DBG("=== schannel.dll (wolfSSL) loaded: %s (debug level %d)", me, g_dbg);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        /* No wolfSSL cleanup under the loader lock; the process ends anyway. */
        if (g_cs_ok && !reserved) DeleteCriticalSection(&g_cs);
    }
    return TRUE;
}
