/* wolfSSL configuration for the XP schannel.dll (TLS client only, TLS 1.2/1.3) */
#ifndef SC_USER_SETTINGS_H
#define SC_USER_SETTINGS_H

#include <stddef.h>
#include <stdarg.h>
extern int sc_vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap);

/* --- Platform ----------------------------------------------------------- */
#define WOLFSSL_USER_IO
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_DEV_RANDOM
#define USE_WINDOWS_API          /* Randomness via CryptGenRandom (advapi32, OK on XP) */
#define SINGLE_THREADED          /* we serialize ourselves with a critical section */
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_IGNORE_FILE_WARN

/* Memory/time come from src/libc_min.c (no CRT dependency) */
extern void* sc_malloc(size_t n);
extern void  sc_free(void* p);
extern void* sc_realloc(void* p, size_t n);
#define XMALLOC_OVERRIDE
#define XMALLOC(s, h, t)     ((void)(h), (void)(t), sc_malloc((s)))
#define XFREE(p, h, t)       ((void)(h), (void)(t), sc_free((p)))
#define XREALLOC(p, n, h, t) ((void)(h), (void)(t), sc_realloc((p), (n)))

#define TIME_OVERRIDES
#define HAVE_TM_TYPE
#define HAVE_TIME_T_TYPE
#include <time.h>
#define XVSNPRINTF sc_vsnprintf  /* own implementation in libc_min.c */
#define XTIME   sc_time     /* time_t sc_time(time_t*)                      */
#define XGMTIME sc_gmtime   /* struct tm* sc_gmtime(const time_t*, struct tm*) */

/* --- Protocols --------------------------------------------------------- */
#define WOLFSSL_TLS13
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI
#define HAVE_ALPN
#define HAVE_EXTENDED_MASTER
/* HAVE_SESSION_TICKET deliberately off: without psk_key_exchange_modes servers send no NewSessionTicket records,
   which XP WinINet cannot handle as an "empty" decryption */
#define HAVE_HKDF
#define NO_OLD_TLS
#define WOLFSSL_ALT_NAMES
/* Servers often send a cross-signature of the root (e.g. SSL.com Root 2022 <- AAA Certificate Services).
   With ALT_CERT_CHAINS a trusted certificate further down the chain is sufficient. */
#define WOLFSSL_ALT_CERT_CHAINS
/* wolfSSL keeps the peer chain in fixed slots. A certificate that does not fit is dropped, and then the
   caller gets no remote certificate (microsoft.com: a leaf of ~10 KB with a long SAN list). Slots are
   allocated per connection only (no session cache): 8 slots x 16 KB x 2 chains. */
/* Real-world roots such as "Go Daddy Class 2 Certification Authority" have serial number 0. wolfSSL 5.9 rejects that
   (ASN_PARSE_E, -140) unless the certificate is loaded as a trust anchor, but servers send such roots in the chain. */
#define WOLFSSL_ASN_ALLOW_0_SERIAL
#define MAX_X509_SIZE   (16 * 1024)
#define MAX_CHAIN_DEPTH 8
/* no session resumption: the static cache would be >1 MB with ALT_CERT_CHAINS */
#define NO_SESSION_CACHE
#define KEEP_PEER_CERT
#define SESSION_CERTS
#define WOLFSSL_CERT_EXT
#define WOLFSSL_KEY_GEN
#define WOLFSSL_DER_LOAD

/* --- Crypto ------------------------------------------------------------- */
#define WOLFSSL_SP_MATH_ALL
#define SP_INT_BITS 4096
#define WOLFSSL_SP_SMALL
#define WC_RSA_PSS
#define WC_RSA_BLINDING
#define WOLFSSL_PSS_LONG_SALT
#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH
#define HAVE_ECC
#define ECC_SHAMIR
#define ECC_TIMING_RESISTANT
#define HAVE_CURVE25519
#define HAVE_ECC384
#define HAVE_ECC521
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_SHA224

/* --- Disabled ---------------------------------------------------------- */
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_DES3
#define NO_MD4
#define NO_PSK
#define NO_PWDBASED
#define NO_HC128
#define NO_RABBIT

#endif
