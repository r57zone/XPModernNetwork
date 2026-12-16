/*
 * Language selection for the tools.
 * Languages: en, ru, zh-Hans, zh-Hant, es, pt-BR, fr, de, ja, ar, it, ko, tr
 * The language follows the Windows display language; English is the fallback.
 * Override: command line  -en  or  /lang:en  (en ru zhs zht es pt fr de ja ar it ko tr)
 */
#ifndef I18N_H
#define I18N_H
#include <windows.h>

enum { L_EN, L_RU, L_ZHS, L_ZHT, L_ES, L_PT, L_FR, L_DE, L_JA, L_AR, L_IT, L_KO, L_TR, L_COUNT };

static int g_lang = L_EN;

static int i18n_from_langid(LANGID id)
{
    switch (PRIMARYLANGID(id)) {
    case LANG_RUSSIAN:    return L_RU;
    case LANG_CHINESE: {
        WORD sub = SUBLANGID(id);              /* 1 = Taiwan, 3 = Hong Kong, 5 = Macao -> traditional */
        return (sub == 1 || sub == 3 || sub == 5) ? L_ZHT : L_ZHS;
    }
    case LANG_SPANISH:    return L_ES;
    case LANG_PORTUGUESE: return L_PT;
    case LANG_FRENCH:     return L_FR;
    case LANG_GERMAN:     return L_DE;
    case LANG_JAPANESE:   return L_JA;
    case LANG_ARABIC:     return L_AR;
    case LANG_ITALIAN:    return L_IT;
    case LANG_KOREAN:     return L_KO;
    case LANG_TURKISH:    return L_TR;
    default:              return L_EN;
    }
}

static int i18n_from_name(const WCHAR* s)
{
    static const WCHAR* const names[L_COUNT] = { L"en", L"ru", L"zhs", L"zht", L"es", L"pt", L"fr", L"de", L"ja", L"ar", L"it", L"ko", L"tr" };
    int i;
    for (i = 0; i < L_COUNT; i++) {
        const WCHAR* n = names[i]; const WCHAR* p = s;
        while (*n && *p == *n) { n++; p++; }
        if (!*n && (*p == 0 || *p == L' ')) return i;
    }
    return -1;
}

static void i18n_init(const WCHAR* cmdline)
{
    LANGID id;
    HMODULE k = GetModuleHandleA("kernel32.dll");
    LANGID (WINAPI *f)(void) = k ? (LANGID (WINAPI*)(void))GetProcAddress(k, "GetUserDefaultUILanguage") : NULL;
    const WCHAR* p;
    id = f ? f() : GetUserDefaultLangID();
    g_lang = i18n_from_langid(id);
    for (p = cmdline; *p; p++)
        if (p[0] == L'/' && p[1] == L'l' && p[2] == L'a' && p[3] == L'n' && p[4] == L'g' && p[5] == L':') {
            int l = i18n_from_name(p + 6);
            if (l >= 0) g_lang = l;
        }
        else if ((p[0] == L'-' || p[0] == L'/') && (p == cmdline || p[-1] == L' ')) {
            int l = i18n_from_name(p + 1);      /* short form: -en -ru -de ... */
            if (l >= 0) g_lang = l;
        }
}

#define I18N_RTL() (g_lang == L_AR)
/* MessageBox flags incl. right-to-left reading order for Arabic */
#define I18N_MB(f) ((f) | (I18N_RTL() ? (MB_RTLREADING | MB_RIGHT) : 0))
#endif
