/*
 * localca.c - local CA for XP WinINet/IE
 *
 * Problem: crypt32.dll of Windows XP cannot verify ECDSA signatures. WinINet/IE, however,
 * validate the server certificate themselves (SCH_CRED_MANUAL_CRED_VALIDATION) and abort on
 * ECDSA chains with error 12157.
 *
 * Solution: wolfSSL verifies the real chain (VERIFY_PEER against the root certificates). Only if
 * it is valid, the caller gets a replacement certificate that takes over subject, validity and
 * SubjectAltName of the real certificate, but is RSA/SHA1-signed by a local CA.
 * This CA must be installed as a root in the machine "ROOT" store (localca.exe).
 *
 * SECURITY: The CA key is stored in schannel-localca.bin next to the DLL and must be readable by
 * all processes that use HTTPS. Whoever can read this file can issue certificates
 * that this machine trusts.
 */
#include <windows.h>
#include <wincrypt.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/sha.h>

void* sc_malloc(size_t n);
void  sc_free(void* p);
#ifdef SC_DEBUG
void  sc_dbg_str(const char* s);
#else
#define sc_dbg_str(s) ((void)0)
#endif

#define LCA_FILE "schannel-localca.bin"
#define LCA_REAL_ISSUER 1
#define LCA_CA          2
#define LCA_BADSIG      4
#define LCA_FAKE_ROOT   8
#define LCA_CN   "wolfSSL Schannel Local CA"

typedef struct { const BYTE* p; DWORD n; } Span;
typedef struct { Span issuer, validity, subject, spki, san; int has_san; } CertParts;

static const BYTE SIGALG_SHA1RSA[] = { 0x30,0x0D,0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x05,0x05,0x00 };

/* ---------------- ASN.1 reading ---------------- */
static int rd(const BYTE* p, DWORD avail, BYTE* tag, DWORD* hl, DWORD* cl)
{
    DWORD l, h, i, k;
    if (avail < 2) return 0;
    *tag = p[0]; l = p[1]; h = 2;
    if (l & 0x80) {
        k = l & 0x7f;
        if (k == 0 || k > 3 || avail < 2 + k) return 0;
        l = 0;
        for (i = 0; i < k; i++) l = (l << 8) | p[2 + i];
        h = 2 + k;
    }
    if (h + l > avail) return 0;
    *hl = h; *cl = l;
    return 1;
}

/* next child in 'content' from position *pos; returns the whole TLV and its content */
static int next(Span content, DWORD* pos, BYTE* tag, Span* whole, Span* inner)
{
    DWORD hl, cl;
    if (*pos >= content.n) return 0;
    if (!rd(content.p + *pos, content.n - *pos, tag, &hl, &cl)) return 0;
    whole->p = content.p + *pos; whole->n = hl + cl;
    inner->p = whole->p + hl;    inner->n = cl;
    *pos += hl + cl;
    return 1;
}

static int parse_cert(const BYTE* der, DWORD len, CertParts* o)
{
    Span all, w, in, tbs, ext;
    DWORD pos = 0, tp = 0;
    BYTE tag;
    memset(o, 0, sizeof *o);
    all.p = der; all.n = len;
    if (!next(all, &pos, &tag, &w, &in) || tag != 0x30) return 0;
    pos = 0;
    if (!next(in, &pos, &tag, &w, &tbs) || tag != 0x30) return 0;
    if (!next(tbs, &tp, &tag, &w, &in)) return 0;
    if (tag == 0xA0 && !next(tbs, &tp, &tag, &w, &in)) return 0;        /* skip version -> serial */
    if (!next(tbs, &tp, &tag, &w, &in)) return 0;                        /* sigalg */
    if (!next(tbs, &tp, &tag, &o->issuer, &in)) return 0;
    if (!next(tbs, &tp, &tag, &o->validity, &in)) return 0;
    if (!next(tbs, &tp, &tag, &o->subject, &in)) return 0;
    if (!next(tbs, &tp, &tag, &o->spki, &in)) return 0;
    while (next(tbs, &tp, &tag, &w, &ext)) {
        Span seq, e, ein;
        DWORD ep = 0;
        BYTE t2;
        if (tag != 0xA3) continue;
        if (!next(ext, &ep, &t2, &w, &seq) || t2 != 0x30) return 1;
        ep = 0;
        while (next(seq, &ep, &t2, &e, &ein)) {
            Span a, ai;
            DWORD ap = 0;
            BYTE t3;
            if (t2 != 0x30) continue;
            if (next(ein, &ap, &t3, &a, &ai) && t3 == 0x06 && ai.n == 3 &&
                ai.p[0] == 0x55 && ai.p[1] == 0x1D && ai.p[2] == 0x11) {
                o->san = e; o->has_san = 1;
            }
        }
    }
    return 1;
}

/* ---------------- ASN.1 writing ---------------- */
static DWORD put_hdr(BYTE* o, BYTE tag, DWORD len)
{
    o[0] = tag;
    if (len < 128)  { o[1] = (BYTE)len; return 2; }
    if (len < 256)  { o[1] = 0x81; o[2] = (BYTE)len; return 3; }
    o[1] = 0x82; o[2] = (BYTE)(len >> 8); o[3] = (BYTE)len; return 4;
}
static DWORD put_tlv(BYTE* o, BYTE tag, const BYTE* c, DWORD len)
{
    DWORD h = put_hdr(o, tag, len);
    memmove(o + h, c, len);
    return h + len;
}
static DWORD put_raw(BYTE* o, Span s) { memcpy(o, s.p, s.n); return s.n; }

/* ---------------- State ---------------- */
static struct {
    int      state;                 /* 0 = not tried, 1 = loaded, -1 = not present */
    RsaKey   key;
    BYTE*    cert;
    DWORD    certLen;
    CertParts parts;
} g_lca;
static volatile LONG g_lock;
static int g_sigrc;

static void lk(void)   { while (InterlockedCompareExchange(&g_lock, 1, 0)) Sleep(0); }
static void unlk(void) { InterlockedExchange(&g_lock, 0); }

static int module_dir_file(char* path, DWORD cap)
{
    HMODULE h = NULL;
    DWORD n, i;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)&module_dir_file, &h)) return 0;
    n = GetModuleFileNameA(h, path, cap);
    if (n == 0 || n >= cap - 32) return 0;
    for (i = n; i > 0 && path[i - 1] != '\\'; i--) { }
    lstrcpyA(path + i, LCA_FILE);
    return 1;
}

/* For reading: first next to the DLL, otherwise system32 (the DLL may also be app-local) */
static int find_file(char* path, DWORD cap)
{
    if (module_dir_file(path, cap) && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) return 1;
    if (GetSystemDirectoryA(path, cap - 32) == 0) return 0;
    lstrcatA(path, "\\" LCA_FILE);
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static BYTE* read_file(const char* path, DWORD* len)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD sz, got = 0;
    BYTE* b;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 16 || sz > 65536) { CloseHandle(f); return NULL; }
    b = (BYTE*)sc_malloc(sz);
    if (!b || !ReadFile(f, b, sz, &got, NULL) || got != sz) { if (b) sc_free(b); CloseHandle(f); return NULL; }
    CloseHandle(f);
    *len = sz;
    return b;
}

static DWORD rd32(const BYTE* p) { return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24); }
static void  wr32(BYTE* p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static int load_locked(void)
{
    char path[MAX_PATH];
    DWORD len = 0, cl, kl; word32 idx = 0;
    BYTE* b;
    int rc;
    if (g_lca.state) return g_lca.state > 0;
    g_lca.state = -1;
    if (!find_file(path, sizeof path)) { sc_dbg_str("localca: " LCA_FILE " not found (neither next to the DLL nor in the system folder)"); return 0; }
    { char m[MAX_PATH + 48]; lstrcpyA(m, "localca: reading "); lstrcatA(m, path); sc_dbg_str(m); }
    b = read_file(path, &len);
    if (!b) { sc_dbg_str("localca: file cannot be read (size/permissions)"); return 0; }
    if (len < 12 || memcmp(b, "WSLC", 4) != 0) { sc_free(b); sc_dbg_str("localca: bad file header"); return 0; }
    cl = rd32(b + 4);
    if (8 + cl + 4 > len) { sc_free(b); sc_dbg_str("localca: file truncated (certificate)"); return 0; }
    kl = rd32(b + 8 + cl);
    if (12 + cl + kl > len) { sc_free(b); sc_dbg_str("localca: file truncated (key)"); return 0; }
    g_lca.cert = (BYTE*)sc_malloc(cl);
    if (!g_lca.cert) { sc_free(b); return 0; }
    memcpy(g_lca.cert, b + 8, cl);
    g_lca.certLen = cl;
    if (!parse_cert(g_lca.cert, cl, &g_lca.parts)) { sc_free(b); sc_dbg_str("localca: certificate in file not parseable"); return 0; }
    rc = wc_InitRsaKey(&g_lca.key, NULL);
    if (rc == 0) rc = wc_RsaPrivateKeyDecode(b + 12 + cl, &idx, &g_lca.key, kl);
    if (rc != 0) {
        sc_free(b);
        sc_dbg_str("localca: private key in file cannot be decoded");
        return 0;
    }
    SecureZeroMemory(b, len);
    sc_free(b);
    g_lca.state = 1;
#ifdef SC_DEBUG
    {
        /* diagnosis: which file was used, and is exactly this CA certificate in the ROOT store? */
        char m[MAX_PATH + 64];
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, "ROOT");
        PCCERT_CONTEXT f = NULL;
        lstrcpyA(m, "localca: CA loaded from "); lstrcatA(m, path); sc_dbg_str(m);
        if (st) {
            CRYPT_INTEGER_BLOB dummy; (void)dummy;
            f = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING,
                    CertCreateCertificateContext(X509_ASN_ENCODING, g_lca.cert, g_lca.certLen), NULL);
            sc_dbg_str(f ? "localca: this CA certificate is in the ROOT store - OK"
                         : "localca: WARNING: this CA certificate is NOT in the ROOT store (file and store do not match: run CreateLocalCertificate again and use the NEW file everywhere)");
            if (f) CertFreeCertificateContext(f);
            CertCloseStore(st, 0);
        }
    }
#endif
    sc_dbg_str("localca: CA loaded");
    return 1;
}

int lca_available(void)
{
    int r;
    lk(); r = load_locked(); unlk();
    return r;
}

/* ---------------- Build + sign certificate ---------------- */
static int sign_cert(RsaKey* key, WC_RNG* rng, const BYTE* tbsBody, DWORD tbsLen, BYTE** out, DWORD* outLen)
{
    BYTE* tbs = (BYTE*)sc_malloc(tbsLen + 8);
    BYTE* cert = (BYTE*)sc_malloc(tbsLen + 8 + 512);
    BYTE sig[512];
    BYTE bs[520];
    word32 sigLen = sizeof sig;
    DWORD tl, n = 0, sl;
    int rc;
    if (!tbs || !cert) { if (tbs) sc_free(tbs); if (cert) sc_free(cert); return 0; }
    tl = put_tlv(tbs, 0x30, tbsBody, tbsLen);
    {
        byte dig[WC_SHA_DIGEST_SIZE];
        byte enc[64];
        word32 encSz;
        rc = wc_ShaHash(tbs, tl, dig);
        if (rc == 0) {
            encSz = wc_EncodeSignature(enc, dig, WC_SHA_DIGEST_SIZE, wc_HashGetOID(WC_HASH_TYPE_SHA));
            rc = (int)encSz > 0 ? wc_RsaSSL_Sign(enc, encSz, sig, sigLen, key, rng) : -1;
            if (rc > 0) { sigLen = (word32)rc; rc = 0; }
        }
    }
    g_sigrc = rc;
    if (rc != 0) { sc_free(tbs); sc_free(cert); return 0; }
    bs[0] = 0;
    memcpy(bs + 1, sig, sigLen);
    sl = put_tlv(cert + 8, 0x30, tbs, 0);    /* placeholder, built properly below */
    (void)sl;
    {
        /* content: tbs | sigalg | BITSTRING */
        BYTE* body = (BYTE*)sc_malloc(tl + sizeof SIGALG_SHA1RSA + sigLen + 16);
        DWORD bl = 0;
        if (!body) { sc_free(tbs); sc_free(cert); return 0; }
        memcpy(body + bl, tbs, tl); bl += tl;
        memcpy(body + bl, SIGALG_SHA1RSA, sizeof SIGALG_SHA1RSA); bl += sizeof SIGALG_SHA1RSA;
        bl += put_tlv(body + bl, 0x03, bs, sigLen + 1);
        n = put_tlv(cert, 0x30, body, bl);
        sc_free(body);
    }
    sc_free(tbs);
    *out = cert; *outLen = n;
    return 1;
}

static void rand_serial(WC_RNG* rng, BYTE* s8)
{
    wc_RNG_GenerateBlock(rng, s8, 8);
    s8[0] &= 0x7f;
    s8[0] |= 0x10;
}

/* Is the certificate self-issued (issuer == subject)? */
int lca_self_issued(const BYTE* der, DWORD len)
{
    CertParts p;
    if (!parse_cert(der, len, &p)) return 0;
    return p.issuer.n == p.subject.n && memcmp(p.issuer.p, p.subject.p, p.subject.n) == 0;
}

/* BasicConstraints CA:TRUE + KeyUsage keyCertSign|cRLSign / extensions for CA certificates */
static const BYTE EXT_CA[] = {
    0xA3, 0x23, 0x30, 0x21,
    0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF,
    0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06
};
/* Fixed validity for invented roots (2000-01-01 .. 2049-12-31) */
static const BYTE VALID_FIXED[] = {
    0x30, 0x1E, 0x17, 0x0D, '0','0','0','1','0','1','0','0','0','0','0','0','Z',
                0x17, 0x0D, '4','9','1','2','3','1','2','3','5','9','5','9','Z'
};

/* Replacement certificate for a real (already wolfSSL-checked) server certificate.
   flags: LCA_REAL_ISSUER  issuer = issuer of the real certificate (not the local CA)
          LCA_CA           add CA extensions
          LCA_BADSIG       corrupt the signature
          LCA_FAKE_ROOT    invent a self-signed root for the issuer of this certificate. */
int lca_resign2(const BYTE* der, DWORD len, int flags, BYTE** out, DWORD* outLen)
{
    CertParts p;
    BYTE* body;
    BYTE serial[8];
    WC_RNG rng;
    DWORD bl = 0, extLen;
    int ok = 0;
    if (!lca_available()) return 0;
    if (!parse_cert(der, len, &p)) return 0;
    body = (BYTE*)sc_malloc(len * 2 + g_lca.parts.spki.n + g_lca.parts.subject.n + 512);
    if (!body) return 0;
    if (wc_InitRng(&rng) != 0) { sc_free(body); return 0; }
    rand_serial(&rng, serial);

    body[bl++] = 0xA0; body[bl++] = 0x03; body[bl++] = 0x02; body[bl++] = 0x01; body[bl++] = 0x02; /* v3 */
    bl += put_tlv(body + bl, 0x02, serial, 8);
    memcpy(body + bl, SIGALG_SHA1RSA, sizeof SIGALG_SHA1RSA); bl += sizeof SIGALG_SHA1RSA;
    if (flags & LCA_FAKE_ROOT) {
        bl += put_raw(body + bl, p.issuer);
        memcpy(body + bl, VALID_FIXED, sizeof VALID_FIXED); bl += sizeof VALID_FIXED;
        bl += put_raw(body + bl, p.issuer);
    } else {
        bl += put_raw(body + bl, (flags & LCA_REAL_ISSUER) ? p.issuer : g_lca.parts.subject);
        bl += put_raw(body + bl, p.validity);
        bl += put_raw(body + bl, p.subject);
    }
    bl += put_raw(body + bl, g_lca.parts.spki);
    if (flags & (LCA_CA | LCA_FAKE_ROOT)) {
        memcpy(body + bl, EXT_CA, sizeof EXT_CA); bl += sizeof EXT_CA;
    } else if (p.has_san) {
        BYTE* seq = body + bl + 8;                       /* build temporarily behind */
        extLen = put_tlv(seq, 0x30, p.san.p, p.san.n);   /* SEQUENCE OF Extension */
        bl += put_tlv(body + bl, 0xA3, seq, extLen);
    }
    lk();
    wc_RsaSetRNG(&g_lca.key, &rng);
    ok = sign_cert(&g_lca.key, &rng, body, bl, out, outLen);
    unlk();
    wc_FreeRng(&rng);
    sc_free(body);
    if (ok && (flags & LCA_BADSIG) && *outLen > 8) (*out)[*outLen - 3] ^= 0x5A;
    return ok;
}

int lca_resign(const BYTE* der, DWORD len, BYTE** out, DWORD* outLen)
{
    return lca_resign2(der, len, 0, out, outLen);
}

/* ---------------- Installation / removal ---------------- */
static void put_utc(BYTE* o, int y, int mo, int d, int h, int mi, int s)
{
    int v[6]; int i;
    v[0] = y % 100; v[1] = mo; v[2] = d; v[3] = h; v[4] = mi; v[5] = s;
    for (i = 0; i < 6; i++) { o[i * 2] = (BYTE)('0' + v[i] / 10); o[i * 2 + 1] = (BYTE)('0' + v[i] % 10); }
    o[12] = 'Z';
}

static int remove_from_root(void)
{
    HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT");
    PCCERT_CONTEXT c;
    int n = 0;
    if (!st) return -1;
    while ((c = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_A, LCA_CN, NULL)) != NULL) {
        if (CertDeleteCertificateFromStore(c)) n++; else break;
    }
    CertCloseStore(st, 0);
    return n;
}

/* Creates key + CA certificate, writes them to 'path' and installs the certificate in the machine ROOT store.
 * Returns 0 = ok, otherwise an error code (1x/10x = key, 2 = file, 3 = root store, 11-14/10xx = certificate). */
static int create_ca(const char* path)
{
    RsaKey key;
    WC_RNG rng;
    BYTE *keyDer = NULL, *spki = NULL, *body = NULL, *cert = NULL, *file = NULL;
    BYTE name[64], nameSeq[96], setSeq[110], serial[8], vd[40], utc1[13], utc2[13], exts[64];
    int kl, sl, rc = 1;
    DWORD bl = 0, certLen = 0, nl, i, cnl;
    SYSTEMTIME t;
    HANDLE f;
    DWORD wrote;
    HCERTSTORE st;

    if (!path || !path[0]) return 2;
    if (wc_InitRng(&rng) != 0) return 1;
    if (wc_InitRsaKey(&key, NULL) != 0) { wc_FreeRng(&rng); return 1; }
    { int e = wc_MakeRsaKey(&key, 2048, 65537, &rng); if (e != 0) { rc = 100 + (-e % 100); goto done; } }
    keyDer = (BYTE*)sc_malloc(2400);
    spki = (BYTE*)sc_malloc(400);
    body = (BYTE*)sc_malloc(2048);
    if (!keyDer || !spki || !body) { rc = 11; goto done; }
    kl = wc_RsaKeyToDer(&key, keyDer, 2400);
    sl = wc_RsaKeyToPublicDer(&key, spki, 400);
    if (kl <= 0 || sl <= 0) { rc = 12; goto done; }

    /* Name: SEQ{ SET{ SEQ{ OID 2.5.4.3, UTF8String } } } */
    cnl = (DWORD)lstrlenA(LCA_CN);
    {
        BYTE tmp[96];
        DWORD o = 0;
        tmp[o++] = 0x06; tmp[o++] = 0x03; tmp[o++] = 0x55; tmp[o++] = 0x04; tmp[o++] = 0x03;
        o += put_tlv(tmp + o, 0x0C, (const BYTE*)LCA_CN, cnl);
        nl = put_tlv(name, 0x30, tmp, o);
        nl = put_tlv(setSeq, 0x31, name, nl);
        nl = put_tlv(nameSeq, 0x30, setSeq, nl);
    }
    GetSystemTime(&t);
    put_utc(utc1, (t.wYear > 2000 ? t.wYear : 2020), t.wMonth, t.wDay > 1 ? t.wDay - 1 : 1, 0, 0, 0);
    put_utc(utc2, (t.wYear > 2000 ? t.wYear : 2020) + 20, t.wMonth, 28, 0, 0, 0);
    i = 0;
    i += put_tlv(vd + i, 0x17, utc1, 13);
    i += put_tlv(vd + i, 0x17, utc2, 13);
    rand_serial(&rng, serial);

    body[bl++] = 0xA0; body[bl++] = 0x03; body[bl++] = 0x02; body[bl++] = 0x01; body[bl++] = 0x02;
    bl += put_tlv(body + bl, 0x02, serial, 8);
    memcpy(body + bl, SIGALG_SHA1RSA, sizeof SIGALG_SHA1RSA); bl += sizeof SIGALG_SHA1RSA;
    memcpy(body + bl, nameSeq, nl); bl += nl;
    bl += put_tlv(body + bl, 0x30, vd, i);
    memcpy(body + bl, nameSeq, nl); bl += nl;
    memcpy(body + bl, spki, (DWORD)sl); bl += (DWORD)sl;
    {
        static const BYTE bc[] = { 0x30,0x12,0x06,0x03,0x55,0x1D,0x13,0x01,0x01,0xFF,0x04,0x08,0x30,0x06,0x01,0x01,0xFF,0x02,0x01,0x00 };
        static const BYTE ku[] = { 0x30,0x0E,0x06,0x03,0x55,0x1D,0x0F,0x01,0x01,0xFF,0x04,0x04,0x03,0x02,0x02,0x04 };
        BYTE seq[48];
        memcpy(exts, bc, sizeof bc);
        memcpy(exts + sizeof bc, ku, sizeof ku);
        i = put_tlv(seq, 0x30, exts, sizeof bc + sizeof ku);
        bl += put_tlv(body + bl, 0xA3, seq, i);
    }
    wc_RsaSetRNG(&key, &rng);
    if (!sign_cert(&key, &rng, body, bl, &cert, &certLen)) { rc = 1000 + (-g_sigrc); goto done; }

    /* write file */
    file = (BYTE*)sc_malloc(12 + certLen + (DWORD)kl);
    if (!file) { rc = 14; goto done; }
    memcpy(file, "WSLC", 4);
    wr32(file + 4, certLen);
    memcpy(file + 8, cert, certLen);
    wr32(file + 8 + certLen, (DWORD)kl);
    memcpy(file + 12 + certLen, keyDer, (DWORD)kl);
    remove_from_root();
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) { rc = 2; goto done; }
    if (!WriteFile(f, file, 12 + certLen + (DWORD)kl, &wrote, NULL) || wrote != 12 + certLen + (DWORD)kl) {
        CloseHandle(f); rc = 2; goto done;
    }
    CloseHandle(f);

    st = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT");
    if (!st) { rc = 3; goto done; }
    if (!CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, cert, certLen,
                                          CERT_STORE_ADD_REPLACE_EXISTING, NULL)) {
        CertCloseStore(st, 0); rc = 3; goto done;
    }
    CertCloseStore(st, 0);
    rc = 0;
done:
    if (keyDer) { SecureZeroMemory(keyDer, 2400); sc_free(keyDer); }
    if (file) { SecureZeroMemory(file, 12 + certLen + (DWORD)(kl > 0 ? kl : 0)); sc_free(file); }
    if (spki) sc_free(spki);
    if (body) sc_free(body);
    if (cert) sc_free(cert);
    wc_FreeRsaKey(&key);
    wc_FreeRng(&rng);
    return rc;
}

/* Installs the certificate stored in an existing file in the ROOT store (no new key). 0 = ok. */
static int install_ca(const char* path)
{
    DWORD len = 0, cl;
    BYTE* b;
    HCERTSTORE st;
    int rc = 3;
    if (!path || !path[0]) return 2;
    b = read_file(path, &len);
    if (!b) return 2;
    if (len < 12 || memcmp(b, "WSLC", 4) != 0) { sc_free(b); return 2; }
    cl = rd32(b + 4);
    if (8 + cl + 4 > len) { sc_free(b); return 2; }
    st = CertOpenStore(CERT_STORE_PROV_SYSTEM_A, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, "ROOT");
    if (st) {
        remove_from_root();
        if (CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, b + 8, cl, CERT_STORE_ADD_REPLACE_EXISTING, NULL)) rc = 0;
        CertCloseStore(st, 0);
    }
    sc_free(b);
    return rc;
}

/* Removes the certificate from the ROOT store and deletes the file (if path is given). 0 = ok */
static int remove_ca(const char* path)
{
    int n = remove_from_root();
    if (path && path[0]) DeleteFileA(path);
    return n < 0 ? 3 : 0;
}

/* Exports used by "Create Local Certificate.exe" (explicit file path) */
__declspec(dllexport) int WINAPI WolfSchannelCreateLocalCAFile(const char* path)  { return create_ca(path); }
__declspec(dllexport) int WINAPI WolfSchannelInstallLocalCAFile(const char* path) { return install_ca(path); }
__declspec(dllexport) int WINAPI WolfSchannelRemoveLocalCAFile(const char* path)  { return remove_ca(path); }

/* Variants without arguments: file next to the DLL (used by the test scripts) */
__declspec(dllexport) int WINAPI WolfSchannelCreateLocalCA(void)
{
    char path[MAX_PATH];
    return module_dir_file(path, sizeof path) ? create_ca(path) : 2;
}
__declspec(dllexport) int WINAPI WolfSchannelRemoveLocalCA(void)
{
    char path[MAX_PATH];
    return remove_ca(module_dir_file(path, sizeof path) ? path : NULL);
}
