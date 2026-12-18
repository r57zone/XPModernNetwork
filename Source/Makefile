# schannel.dll (wolfSSL) for Windows XP and later
#
#   make ARCH=x86 WOLFSSL_DIR=../wolfssl             release DLL        -> build/x86/schannel.dll
#                                                    (logging is built in; switch it on with the registry value Debug)
#   make ARCH=x64 ...                                64-bit variant     -> build/x64/
#   make tools ARCH=x86                              CreateLocalCertificate.exe -> build/x86/
#   make debugtools ARCH=x86|x64                     diag.exe, sspi_test.exe -> build/<arch>/
#   make dist WOLFSSL_DIR=...                        complete dist/ tree (needs both cross compilers)
WOLFSSL_DIR ?= wolfssl
ARCH        ?= x86

ifeq ($(ARCH),x86)
CC       := i686-w64-mingw32-gcc
STRIP    := i686-w64-mingw32-strip
ARCHF    := -m32 -march=i586 -mtune=generic -fno-asynchronous-unwind-tables
# i586: also runs on old Pentium/AMD CPUs without SSE/CMOV
DLLENTRY := _DllMain@12
EXEENTRY := _start@0
OSVER    := 5
OSMIN    := 1
SUBVER   := 5.01
SEHF     := -Wl,--no-seh
else ifeq ($(ARCH),x64)
CC       := x86_64-w64-mingw32-gcc
STRIP    := x86_64-w64-mingw32-strip
ARCHF    := -m64 -mtune=generic
DLLENTRY := DllMain
EXEENTRY := start
OSVER    := 5
OSMIN    := 2
SUBVER   := 5.02
SEHF     :=
else
$(error ARCH must be x86 or x64)
endif

BUILD ?= build/$(ARCH)

CFLAGS  := $(ARCHF) -Os -ffunction-sections -fdata-sections \
           -fno-stack-protector -fno-ident \
           -fno-tree-loop-distribute-patterns -fno-builtin-memcpy -fno-builtin-memset \
           -D_CRTIMP= -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -DWIN32_LEAN_AND_MEAN \
           -DWOLFSSL_USER_SETTINGS -DBUILDING_WOLFSSL -Ischannel/include -I$(WOLFSSL_DIR) \
           -Wall -Wno-unused-function -Wno-unused-value -Wno-unused-variable
# Logging code is always built in; it is switched on at run time by the registry value Debug.
# WOLFDEBUG=1 additionally compiles in wolfSSL's own internal messages (bigger DLL, for developers).
CFLAGS += -DSC_DEBUG
ifeq ($(WOLFDEBUG),1)
CFLAGS += -DDEBUG_WOLFSSL
endif
LDFLAGS := $(filter -m32 -m64,$(ARCHF)) -shared -nostdlib -static-libgcc -Wl,--kill-at -Wl,--gc-sections \
           -Wl,--enable-stdcall-fixup -Wl,-e,$(DLLENTRY) \
           -Wl,--major-os-version=$(OSVER) -Wl,--minor-os-version=$(OSMIN) \
           -Wl,--major-subsystem-version=$(OSVER) -Wl,--minor-subsystem-version=$(OSMIN) \
           $(SEHF) -Wl,--dynamicbase -Wl,--nxcompat
LIBS    := -lgcc -lkernel32 -ladvapi32 -lcrypt32

# tools (no CRT)
TOOLF   := $(ARCHF) -Os -nostdlib -fno-stack-protector -fno-ident -D_CRTIMP= -D_WIN32_WINNT=0x0501
TOOLLD  := -Wl,-e,$(EXEENTRY) -Wl,--major-os-version=$(OSVER) -Wl,--minor-os-version=$(OSMIN) -static-libgcc -lgcc

WOLF_SRC := $(filter-out %/sniffer.c, $(wildcard $(WOLFSSL_DIR)/src/*.c)) \
            $(wildcard $(WOLFSSL_DIR)/wolfcrypt/src/*.c)
OWN_SRC  := schannel/src/schannel.c schannel/src/libc_min.c schannel/src/localca.c
OBJS     := $(patsubst %.c,$(BUILD)/%.o,$(notdir $(WOLF_SRC) $(OWN_SRC)))

vpath %.c $(WOLFSSL_DIR)/src $(WOLFSSL_DIR)/wolfcrypt/src schannel/src

all: $(BUILD)/schannel.dll

$(BUILD)/%.o: %.c schannel/include/user_settings.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

# version resource of the DLL (copyright, description)
ifeq ($(ARCH),x64)
DLLRC := x86_64-w64-mingw32-windres
else
DLLRC := i686-w64-mingw32-windres
endif

$(BUILD)/schannel.res.o: schannel/src/schannel.rc | $(BUILD)
	$(DLLRC) -O coff $< $@

$(BUILD)/schannel.dll: $(OBJS) $(BUILD)/schannel.res.o
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(BUILD)/schannel.res.o $(LIBS)
	$(STRIP) --strip-unneeded $@

$(BUILD):
	mkdir -p $(BUILD)

test: $(BUILD)/sspi_test.exe $(BUILD)/lca_test.exe

$(BUILD)/lca_test.exe: tests/lca_test.c | $(BUILD)
	$(CC) $(filter -m32 -m64,$(ARCHF)) -O1 -o $@ $<
	$(STRIP) --strip-unneeded $@

$(BUILD)/sspi_test.exe: tests/sspi_test.c | $(BUILD)
	$(CC) $(filter -m32 -m64,$(ARCHF)) -O1 -D_WIN32_WINNT=0x0501 -o $@ $< -lws2_32 -lcrypt32
	$(STRIP) --strip-unneeded $@

debugtools: $(BUILD)/diag.exe $(BUILD)/sspi_test.exe

$(BUILD)/diag.exe: tools/diag/diag.c | $(BUILD)
	$(CC) $(TOOLF) -o $@ $< $(TOOLLD) -Wl,--subsystem,console:$(SUBVER) \
	  -lkernel32 -luser32 -ladvapi32 -lwininet -lversion -lws2_32
	$(STRIP) --strip-unneeded $@

# GUI/console tools (x86 only, run on XP ... 11 incl. 64-bit Windows)
WINDRES := i686-w64-mingw32-windres
TC := tools/common
CL := tools/CreateLocalCertificate
tools: $(BUILD)/CreateLocalCertificate.exe

$(BUILD)/CreateLocalCertificate.res.o: $(CL)/CreateLocalCertificate.rc $(CL)/CreateLocalCertificate.manifest | $(BUILD)
	cd $(CL) && $(WINDRES) -O coff CreateLocalCertificate.rc $(CURDIR)/$@

# Console tool: includes the key generation of the DLL (wolfSSL + localca.c, no DLL needed)
LCT_OBJS := $(filter-out $(BUILD)/schannel.o,$(OBJS))
$(BUILD)/CreateLocalCertificate.exe: $(CL)/CreateLocalCertificate.c $(CL)/texts.h $(TC)/i18n.h $(BUILD)/CreateLocalCertificate.res.o $(OBJS) | $(BUILD)
	$(CC) $(CFLAGS) -D_WIN32_WINNT=0x0501 -I$(TC) -c $(CL)/CreateLocalCertificate.c -o $(BUILD)/CreateLocalCertificate.o
	$(CC) $(ARCHF) -nostdlib -static-libgcc -Wl,--gc-sections -Wl,-e,$(EXEENTRY) -Wl,--major-os-version=$(OSVER) \
	  -Wl,--minor-os-version=$(OSMIN) -Wl,--subsystem,console:$(SUBVER) -o $@ $(BUILD)/CreateLocalCertificate.o $(BUILD)/CreateLocalCertificate.res.o \
	  $(LCT_OBJS) -lgcc -lkernel32 -luser32 -ladvapi32 -lcrypt32
	$(STRIP) --strip-unneeded $@

clean:
	rm -rf build/$(ARCH) build/$(ARCH)-debug
.PHONY: all clean test tools debugtools
