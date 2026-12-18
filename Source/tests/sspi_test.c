/*
 * Test client: talks to schannel.dll (our wolfSSL version) directly via
 * InitSecurityInterfaceW, the way secur32/wininet/curl would.
 *
 *   sspi_test.exe <schannel.dll> <ip> <port> <servername> [--insecure] [--get /path] [--expect-fail]
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <sspi.h>
#include <schannel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SECPKG_ATTR_CONNECTION_INFO
#define SECPKG_ATTR_CONNECTION_INFO 0x5A
#endif
#ifndef SECPKG_ATTR_REMOTE_CERT_CONTEXT
#define SECPKG_ATTR_REMOTE_CERT_CONTEXT 0x53
#endif

static PSecurityFunctionTableW T;
static SOCKET S;

static int send_all(const BYTE* p, int n)
{
    while (n > 0) { int r = send(S, (const char*)p, n, 0); if (r <= 0) return -1; p += r; n -= r; }
    return 0;
}

int main(int argc, char** argv)
{
    HMODULE m; PSecurityFunctionTableW (SEC_ENTRY *init)(void);
    WSADATA wsa; struct sockaddr_in a; WCHAR host[256];
    CredHandle cred; CtxtHandle ctx; int have_ctx = 0;
    SCHANNEL_CRED sc; TimeStamp ts; SECURITY_STATUS st;
    int insecure = 0, expect_fail = 0; const char* path = "/";
    BYTE* buf = (BYTE*)malloc(1 << 20); size_t blen = 0;
    int i, done = 0, rounds = 0;
    unsigned long attr;

    if (argc < 5) { fprintf(stderr, "usage\n"); return 2; }
    for (i = 5; i < argc; i++) {
        if (!strcmp(argv[i], "--insecure")) insecure = 1;
        else if (!strcmp(argv[i], "--expect-fail")) expect_fail = 1;
        else if (!strcmp(argv[i], "--get") && i + 1 < argc) path = argv[++i];
    }
    m = LoadLibraryA(argv[1]);
    if (!m) { printf("LoadLibrary failed %lu\n", GetLastError()); return 1; }
    init = (void*)GetProcAddress(m, "InitSecurityInterfaceW");
    if (!init) { printf("no InitSecurityInterfaceW\n"); return 1; }
    T = init();
    printf("table version %lu\n", T->dwVersion);
    {   /* invalidated handles (all bits set / zero) must be rejected, not dereferenced (IE passes them) */
        CtxtHandle bad; PCCERT_CONTEXT cc2 = NULL; SECURITY_STATUS r1, r2;
        bad.dwLower = bad.dwUpper = (ULONG_PTR)-1;
        r1 = T->QueryContextAttributesW(&bad, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cc2);
        bad.dwLower = bad.dwUpper = 0;
        r2 = T->DeleteSecurityContext(&bad);
        printf("invalid handles: 0x%08lx 0x%08lx\n", (unsigned long)r1, (unsigned long)r2);
    }

    WSAStartup(MAKEWORD(2, 2), &wsa);
    S = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)atoi(argv[3]));
    a.sin_addr.s_addr = inet_addr(argv[2]);
    if (connect(S, (struct sockaddr*)&a, sizeof a)) { printf("connect failed\n"); return 1; }
    MultiByteToWideChar(CP_ACP, 0, argv[4], -1, host, 256);

    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.dwFlags = insecure ? SCH_CRED_MANUAL_CRED_VALIDATION : SCH_CRED_AUTO_CRED_VALIDATION;
    sc.dwFlags |= SCH_CRED_NO_DEFAULT_CREDS;
    st = T->AcquireCredentialsHandleW(NULL, (SEC_WCHAR*)L"Microsoft Unified Security Protocol Provider",
            SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &cred, &ts);
    if (st != SEC_E_OK) { printf("AcquireCredentialsHandle: 0x%08lx\n", (unsigned long)st); return 1; }

    /* ---- Handshake ---- */
    {
        DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                    ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
        int need_read = 0;
        while (!done && rounds++ < 50) {
            SecBuffer in[2], out[1]; SecBufferDesc ind, outd;
            if (need_read) {
                int r = recv(S, (char*)buf + blen, (1 << 20) - (int)blen, 0);
                if (r <= 0) { printf("recv during handshake: %d\n", r); return expect_fail ? 0 : 1; }
                blen += (size_t)r;
            }
            in[0].pvBuffer = buf; in[0].cbBuffer = (ULONG)blen; in[0].BufferType = SECBUFFER_TOKEN;
            in[1].pvBuffer = NULL; in[1].cbBuffer = 0; in[1].BufferType = SECBUFFER_EMPTY;
            ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 2; ind.pBuffers = in;
            out[0].pvBuffer = NULL; out[0].cbBuffer = 0; out[0].BufferType = SECBUFFER_TOKEN;
            outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = out;

            st = T->InitializeSecurityContextW(&cred, have_ctx ? &ctx : NULL, host, req, 0, 0,
                    have_ctx ? &ind : NULL, 0, &ctx, &outd, &attr, &ts);
            have_ctx = 1;
            printf("  ISC round %d: status 0x%08lx, out %lu bytes, in %lu\n", rounds,
                   (unsigned long)st, out[0].cbBuffer, (unsigned long)blen);
            if (out[0].cbBuffer && out[0].pvBuffer) {
                send_all((BYTE*)out[0].pvBuffer, (int)out[0].cbBuffer);
                T->FreeContextBuffer(out[0].pvBuffer);
            }
            if (st == SEC_E_INCOMPLETE_MESSAGE) { need_read = 1; continue; }
            if (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_OK) {
                if (in[1].BufferType == SECBUFFER_EXTRA && in[1].cbBuffer) {
                    memmove(buf, buf + blen - in[1].cbBuffer, in[1].cbBuffer);
                    blen = in[1].cbBuffer;
                    printf("  (EXTRA %lu bytes)\n", (unsigned long)blen);
                    need_read = 0; /* process again immediately if necessary */
                    if (st == SEC_I_CONTINUE_NEEDED) need_read = 0;
                } else { blen = 0; need_read = (st == SEC_I_CONTINUE_NEEDED); }
                if (st == SEC_E_OK) done = 1;
                continue;
            }
            printf("HANDSHAKE FAILED: 0x%08lx\n", (unsigned long)st);
            return expect_fail ? 0 : 1;
        }
    }
    if (!done) { printf("handshake did not finish\n"); return 1; }
    if (expect_fail) { printf("UNEXPECTED SUCCESS\n"); return 1; }

    /* ---- Attributes ---- */
    {
        SecPkgContext_ConnectionInfo ci; SecPkgContext_StreamSizes ss; PCCERT_CONTEXT cc = NULL;
        char name[256] = "?";
        T->QueryContextAttributesW(&ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
        printf("protocol 0x%lx cipher 0x%lx/%lu hash 0x%lx\n", ci.dwProtocol, ci.aiCipher, ci.dwCipherStrength, ci.aiHash);
        st = T->QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &ss);
        printf("stream sizes: hdr %lu trl %lu max %lu (st 0x%lx)\n", ss.cbHeader, ss.cbTrailer, ss.cbMaximumMessage, (unsigned long)st);
        st = T->QueryContextAttributesW(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cc);
        if (st == SEC_E_OK && cc) {
            CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name);
            printf("remote cert: %s\n", name);
            {
                char iss[256]; CERT_CHAIN_PARA para; PCCERT_CHAIN_CONTEXT ch = NULL;
                CertGetNameStringA(cc, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, iss, sizeof iss);
                memset(&para, 0, sizeof para); para.cbSize = sizeof para;
                printf("remote cert issuer: %s\n", iss);
                if (CertGetCertificateChain(NULL, cc, NULL, cc->hCertStore, &para, 0, NULL, &ch) && ch) {
                    DWORD ei;
                    printf("system chain error=0x%lx\n", (unsigned long)ch->TrustStatus.dwErrorStatus);
                    for (ei = 0; ei < ch->rgpChain[0]->cElement; ei++) {
                        char sn[128];
                        PCERT_CHAIN_ELEMENT el = ch->rgpChain[0]->rgpElement[ei];
                        CertGetNameStringA(el->pCertContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, sn, sizeof sn);
                        printf("  chain[%lu] %s err=0x%lx\n", (unsigned long)ei, sn, (unsigned long)el->TrustStatus.dwErrorStatus);
                    }
                    CertFreeCertificateChain(ch);
                }
            }
            CertFreeCertificateContext(cc);
        } else printf("remote cert: status 0x%lx\n", (unsigned long)st);

        /* ---- HTTP request ---- */
        {
            char req[512]; int rl = _snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, argv[4]);
            BYTE* msg = (BYTE*)malloc(ss.cbHeader + rl + ss.cbTrailer);
            SecBuffer b[4]; SecBufferDesc d;
            memcpy(msg + ss.cbHeader, req, rl);
            b[0].pvBuffer = msg; b[0].cbBuffer = ss.cbHeader; b[0].BufferType = getenv("SSPI_OLDBUFS") ? SECBUFFER_TOKEN : SECBUFFER_STREAM_HEADER;
            b[1].pvBuffer = msg + ss.cbHeader; b[1].cbBuffer = rl; b[1].BufferType = SECBUFFER_DATA;
            b[2].pvBuffer = msg + ss.cbHeader + rl; b[2].cbBuffer = ss.cbTrailer; b[2].BufferType = getenv("SSPI_OLDBUFS") ? SECBUFFER_TOKEN : SECBUFFER_STREAM_TRAILER;
            b[3].pvBuffer = NULL; b[3].cbBuffer = 0; b[3].BufferType = SECBUFFER_EMPTY;
            d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
            st = T->EncryptMessage(&ctx, 0, &d, 0);
            printf("EncryptMessage: 0x%lx (%lu+%lu+%lu)\n", (unsigned long)st, b[0].cbBuffer, b[1].cbBuffer, b[2].cbBuffer);
            if (st != SEC_E_OK) return 1;
            send_all(msg, (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer));
            free(msg);
        }

        /* ---- Read response ---- */
        {
            size_t total = 0; unsigned long sum = 0; int shown = 0; blen = 0; int closed = 0;
            while (!closed) {
                SecBuffer b[4]; SecBufferDesc d;
                int r;
                if (blen == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
                    r = recv(S, (char*)buf + blen, (1 << 20) - (int)blen, 0);
                    if (r <= 0) break;
                    blen += (size_t)r;
                }
                b[0].pvBuffer = buf; b[0].cbBuffer = (ULONG)blen; b[0].BufferType = SECBUFFER_DATA;
                for (i = 1; i < 4; i++) { b[i].pvBuffer = NULL; b[i].cbBuffer = 0; b[i].BufferType = SECBUFFER_EMPTY; }
                d.ulVersion = SECBUFFER_VERSION; d.cBuffers = 4; d.pBuffers = b;
                st = T->DecryptMessage(&ctx, &d, 0, NULL);
                if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
                if (st == SEC_I_CONTEXT_EXPIRED) { printf("close_notify received\n"); closed = 1; break; }
                if (st != SEC_E_OK) { printf("DecryptMessage failed 0x%lx\n", (unsigned long)st); return 1; }
                for (i = 0; i < 4; i++) {
                    if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer) {
                        BYTE* p = (BYTE*)b[i].pvBuffer; ULONG k;
                        if (!shown) { printf("--- first bytes ---\n%.*s\n---\n", (int)(b[i].cbBuffer > 120 ? 120 : b[i].cbBuffer), p); shown = 1; }
                        for (k = 0; k < b[i].cbBuffer; k++) sum = sum * 31 + p[k];
                        total += b[i].cbBuffer;
                    }
                }
                {
                    SecBuffer* ex = NULL;
                    for (i = 0; i < 4; i++) if (b[i].BufferType == SECBUFFER_EXTRA) ex = &b[i];
                    if (ex && ex->cbBuffer) { memmove(buf, ex->pvBuffer, ex->cbBuffer); blen = ex->cbBuffer; }
                    else blen = 0;
                }
            }
            printf("RESPONSE total=%lu hash=%lu\n", (unsigned long)total, sum);
        }
    }

    /* ---- Clean shutdown ---- */
    {
        DWORD tok = SCHANNEL_SHUTDOWN; SecBuffer sb; SecBufferDesc sd; SecBuffer ob; SecBufferDesc od;
        DWORD req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
        sb.pvBuffer = &tok; sb.cbBuffer = sizeof tok; sb.BufferType = SECBUFFER_TOKEN;
        sd.ulVersion = SECBUFFER_VERSION; sd.cBuffers = 1; sd.pBuffers = &sb;
        st = T->ApplyControlToken(&ctx, &sd);
        ob.pvBuffer = NULL; ob.cbBuffer = 0; ob.BufferType = SECBUFFER_TOKEN;
        od.ulVersion = SECBUFFER_VERSION; od.cBuffers = 1; od.pBuffers = &ob;
        st = T->InitializeSecurityContextW(&cred, &ctx, host, req, 0, 0, NULL, 0, &ctx, &od, &attr, &ts);
        printf("shutdown: ISC 0x%lx, %lu bytes alert\n", (unsigned long)st, ob.cbBuffer);
        if (ob.pvBuffer) T->FreeContextBuffer(ob.pvBuffer);
        T->DeleteSecurityContext(&ctx);
        T->FreeCredentialsHandle(&cred);
    }
    closesocket(S);
    printf("OK\n");
    return 0;
}
