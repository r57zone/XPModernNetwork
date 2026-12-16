/* Test helper: calls the local-CA exports of schannel.dll.
 * Usage: lca_test <dll>                      create the CA next to the DLL
 *        lca_test <dll> create|install|remove <file>   with an explicit file path */
#include <windows.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char** argv)
{
    HMODULE h = LoadLibraryA(argv[1]);
    DWORD t = GetTickCount();
    int rc;
    if (!h) { printf("cannot load dll\n"); return 2; }
    if (argc >= 4) {
        const char* fn = !strcmp(argv[2], "create") ? "WolfSchannelCreateLocalCAFile" :
                         !strcmp(argv[2], "install") ? "WolfSchannelInstallLocalCAFile" : "WolfSchannelRemoveLocalCAFile";
        int (WINAPI *f)(const char*) = (void*)GetProcAddress(h, fn);
        if (!f) { printf("export missing\n"); return 2; }
        rc = f(argv[3]);
    } else {
        int (WINAPI *f)(void) = (void*)GetProcAddress(h, "WolfSchannelCreateLocalCA");
        if (!f) { printf("export missing\n"); return 2; }
        rc = f();
    }
    printf("rc=%d (%lu ms)\n", rc, (unsigned long)(GetTickCount() - t));
    return rc;
}
