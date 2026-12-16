/*
 * Minimal libc replacement functions. The DLL is linked without a C runtime
 * (-nostdlib) so that it runs on Windows XP - regardless of whether the compiler
 * defaults to msvcrt (old) or UCRT (w64devkit, new).
 */
#include <windows.h>
#include <stddef.h>
#include <time.h>

/* ---- Memory ---- */
void* sc_malloc(size_t n)            { return HeapAlloc(GetProcessHeap(), 0, n ? n : 1); }
void  sc_free(void* p)               { if (p) HeapFree(GetProcessHeap(), 0, p); }
void* sc_realloc(void* p, size_t n)  {
    if (!p) return sc_malloc(n);
    return HeapReAlloc(GetProcessHeap(), 0, p, n ? n : 1);
}

/* ---- Time ---- */
time_t sc_time(time_t* t)
{
    FILETIME ft; ULARGE_INTEGER u; time_t r;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    r = (time_t)((u.QuadPart - 116444736000000000ULL) / 10000000ULL);
    if (t) *t = r;
    return r;
}

struct tm* sc_gmtime(const time_t* t, struct tm* o)
{
    long long z = (long long)*t;
    long long days = z / 86400, rem = z % 86400;
    long long y, era, doe, yoe, doy, mp, d, m;
    if (rem < 0) { rem += 86400; days--; }
    o->tm_hour = (int)(rem / 3600);
    o->tm_min  = (int)((rem % 3600) / 60);
    o->tm_sec  = (int)(rem % 60);
    o->tm_wday = (int)((days + 4) % 7); if (o->tm_wday < 0) o->tm_wday += 7;
    days += 719468;
    era = (days >= 0 ? days : days - 146096) / 146097;
    doe = days - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y++;
    o->tm_year = (int)(y - 1900);
    o->tm_mon  = (int)(m - 1);
    o->tm_mday = (int)d;
    {
        static const int cum[] = {0,31,59,90,120,151,181,212,243,273,304,334};
        int yy = (int)y, leap = (yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0));
        o->tm_yday = cum[o->tm_mon] + o->tm_mday - 1 + (leap && o->tm_mon > 1);
    }
    o->tm_isdst = 0;
    return o;
}

/* ---- Memory functions (rep movsb/stosb: no recursion risk from gcc pattern recognition) ---- */
void* memcpy(void* d, const void* s, size_t n)
{
    void* r = d;
    __asm__ volatile ("cld; rep movsb" : "+D"(d), "+S"(s), "+c"(n) : : "memory");
    return r;
}
void* memset(void* d, int c, size_t n)
{
    void* r = d;
    __asm__ volatile ("cld; rep stosb" : "+D"(d), "+c"(n) : "a"(c) : "memory");
    return r;
}
void* memmove(void* d, const void* s, size_t n)
{
    unsigned char* dp = (unsigned char*)d; const unsigned char* sp = (const unsigned char*)s;
    if (dp == sp || n == 0) return d;
    if (dp < sp || dp >= sp + n) return memcpy(d, s, n);
    dp += n - 1; sp += n - 1;
    __asm__ volatile ("std; rep movsb; cld" : "+D"(dp), "+S"(sp), "+c"(n) : : "memory");
    return d;
}
int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char *x = (const unsigned char*)a, *y = (const unsigned char*)b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
    return 0;
}
void* memchr(const void* s, int c, size_t n)
{
    const unsigned char* p = (const unsigned char*)s;
    while (n--) { if (*p == (unsigned char)c) return (void*)p; p++; }
    return 0;
}

/* ---- Strings ---- */
size_t strlen(const char* s) { const char* p = s; while (*p) p++; return (size_t)(p - s); }
int strcmp(const char* a, const char* b)
{ while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
int strncmp(const char* a, const char* b, size_t n)
{
    while (n && *a && *a == *b) { a++; b++; n--; }
    return n ? (unsigned char)*a - (unsigned char)*b : 0;
}
static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
int _strnicmp(const char* a, const char* b, size_t n)
{
    while (n && *a && lc((unsigned char)*a) == lc((unsigned char)*b)) { a++; b++; n--; }
    return n ? lc((unsigned char)*a) - lc((unsigned char)*b) : 0;
}
int _stricmp(const char* a, const char* b)
{
    while (*a && lc((unsigned char)*a) == lc((unsigned char)*b)) { a++; b++; }
    return lc((unsigned char)*a) - lc((unsigned char)*b);
}
int strncasecmp(const char* a, const char* b, size_t n) { return _strnicmp(a, b, n); }
int strcasecmp(const char* a, const char* b) { return _stricmp(a, b); }
char* strncpy(char* d, const char* s, size_t n)
{
    size_t i = 0;
    for (; i < n && s[i]; i++) d[i] = s[i];
    for (; i < n; i++) d[i] = 0;
    return d;
}
char* strcat(char* d, const char* s) { char* r = d; d += strlen(d); while ((*d++ = *s++)) {} return r; }
char* strcpy(char* d, const char* s) { char* r = d; while ((*d++ = *s++)) {} return r; }
char* strstr(const char* h, const char* n)
{
    size_t nl = strlen(n);
    if (!nl) return (char*)h;
    for (; *h; h++) if (*h == *n && strncmp(h, n, nl) == 0) return (char*)h;
    return 0;
}
char* strchr(const char* s, int c)
{
    for (;; s++) { if (*s == (char)c) return (char*)s; if (!*s) return 0; }
}
size_t strnlen(const char* s, size_t n) { size_t i = 0; while (i < n && s[i]) i++; return i; }
char* strncat(char* d, const char* s, size_t n)
{
    char* r = d; d += strlen(d);
    while (n-- && *s) *d++ = *s++;
    *d = 0; return r;
}

/* ---- ctype ---- */
int tolower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
int toupper(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }
int isspace(int c) { return c == ' ' || (c >= 9 && c <= 13); }
int isdigit(int c) { return c >= '0' && c <= '9'; }

/* ---- sc_vsnprintf: %s %c %d %i %u %x %X %p %%, width/zero padding, l/ll/z/h modifiers ---- */
#include <stdarg.h>
int sc_vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap)
{
    size_t n = 0;
#define PUT(ch) do { if (n + 1 < cap) buf[n] = (char)(ch); n++; } while (0)
    for (; *fmt; fmt++) {
        int zero = 0, left = 0, width = 0, lng = 0, neg = 0;
        char tmp[24]; int tl = 0; const char* s; unsigned long long v; int base = 10, upper = 0;
        if (*fmt != '%') { PUT(*fmt); continue; }
        fmt++;
        for (;; fmt++) { if (*fmt == '0') zero = 1; else if (*fmt == '-') left = 1; else break; }
        while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
        while (*fmt == 'l' || *fmt == 'z' || *fmt == 'h' || *fmt == 'j' || *fmt == 't') {
            if (*fmt == 'l' && lng) lng = 2; else if (*fmt == 'l') lng = 1; else if (*fmt == 'z' || *fmt == 'j' || *fmt == 't') lng = sizeof(size_t) == 8 ? 2 : 1;
            fmt++;
        }
        switch (*fmt) {
        case '%': PUT('%'); continue;
        case 'c': PUT(va_arg(ap, int)); continue;
        case 's': {
            size_t l, i; s = va_arg(ap, const char*); if (!s) s = "(null)"; l = strlen(s);
            if (!left) for (i = l; i < (size_t)width; i++) PUT(' ');
            for (i = 0; i < l; i++) PUT(s[i]);
            if (left) for (i = l; i < (size_t)width; i++) PUT(' ');
            continue; }
        case 'd': case 'i': {
            long long sv = lng == 2 ? va_arg(ap, long long) : (long long)va_arg(ap, long);
            if (lng == 0) sv = (int)sv;
            if (sv < 0) { neg = 1; v = (unsigned long long)(-sv); } else v = (unsigned long long)sv;
            break; }
        case 'u': v = lng == 2 ? va_arg(ap, unsigned long long) : (unsigned long)va_arg(ap, unsigned long);
                  if (lng == 0) v = (unsigned int)v; break;
        case 'p': v = (unsigned long long)(size_t)va_arg(ap, void*); base = 16; break;
        case 'X': upper = 1; /* fallthrough */
        case 'x': base = 16; v = lng == 2 ? va_arg(ap, unsigned long long) : (unsigned long)va_arg(ap, unsigned long);
                  if (lng == 0) v = (unsigned int)v; break;
        default: PUT('?'); continue;
        }
        if (v == 0) tmp[tl++] = '0';
        while (v) { int d = (int)(v % (unsigned)base); tmp[tl++] = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10); v /= (unsigned)base; }
        if (neg) tmp[tl++] = '-';
        { int pad = width - tl, i;
          if (!left && !zero) for (i = 0; i < pad; i++) PUT(' ');
          if (neg && zero) { PUT('-'); tl--; }
          if (!left && zero) for (i = 0; i < pad; i++) PUT('0');
          while (tl) PUT(tmp[--tl]);
          if (left) for (i = 0; i < pad; i++) PUT(' '); }
    }
    if (cap) buf[n < cap ? n : cap - 1] = 0;
    return (int)n;
#undef PUT
}

#ifdef DEBUG_WOLFSSL
/* Debug build only: wolfSSL references stdio; the output goes through the logging callback. */
int printf(const char* f, ...) { (void)f; return 0; }
int fprintf(void* fp, const char* f, ...) { (void)fp; (void)f; return 0; }
int fputs(const char* s, void* fp) { (void)s; (void)fp; return 0; }
int puts(const char* s) { (void)s; return 0; }
int putchar(int c) { return c; }
void* __iob_func(void) { static char dummy[3 * 64]; return dummy; }
void* __acrt_iob_func(unsigned i) { (void)i; return __iob_func(); }
int __mingw_vfprintf(void* fp, const char* f, va_list ap) { (void)fp; (void)f; (void)ap; return 0; }
int __mingw_vprintf(const char* f, va_list ap) { (void)f; (void)ap; return 0; }
int fflush(void* fp) { (void)fp; return 0; }
#endif
