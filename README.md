[![EN](https://user-images.githubusercontent.com/9499881/33184537-7be87e86-d096-11e7-89bb-f3286f752bc6.png)](https://github.com/r57zone/XPModernNetwork/) 
[![RU](https://user-images.githubusercontent.com/9499881/27683795-5b0fbac6-5cd8-11e7-929c-057833e01fb1.png)](https://github.com/r57zone/XPModernNetwork/blob/master/README.RU.md) 
← Choose language | Выберите язык

# XP Modern Network
An updated version of the Microsoft Unified Security Protocol Provider library (schannel.dll) for Windows XP, adding support for the modern TLS 1.3 encryption protocol. After replacing the library, internet applications will be able to access the internet as usual. Powered by [wolfSSL](https://www.wolfssl.com).

[![Screenshot IE6](https://github.com/user-attachments/assets/b15fc85a-59df-4101-80a4-86ff5a7ade5c)](https://github.com/user-attachments/assets/4f14c947-164e-47fe-8107-c9484c47aee6)
[![Screenshot IE8](https://github.com/user-attachments/assets/8f91ce5b-4d73-475f-8d83-4db6f79d7969)](https://github.com/user-attachments/assets/7dfd02e9-1d14-4079-85cc-73030a02e9fe)
[![Screenshot LiteCatalog](https://github.com/user-attachments/assets/561c7777-e8d9-4fee-9796-6c51c8187b13)](https://github.com/user-attachments/assets/5288e630-3918-4319-a8df-76c9b66b0d0e)

## Features
- TLS 1.2 / TLS 1.3 - support for modern secure communication protocols.
- Modern encryption algorithms - AES-GCM, ChaCha20.
- RSA and ECDSA - support for modern certificate types.
- Certificate verification - verification of certificate chains and server names.
- Root certificate updates - ability to download and install up-to-date root certificates directly in Windows XP.
- Schannel compatibility - uses the standard Windows SSPI interface.

## Installation
1. Download the `XP.Modern.Network.zip` archive and extract it.
2. Run `CreateLocalCertificate.exe`. The program will create a local Certificate Authority (CA) and save its private key to `schannel-localca.bin`, which is required for compatibility.
3. Back up the original `C:\Windows\System32\schannel.dll` file, for example, as `schannel_orig.dll`.
4. Boot from any Live CD.

   - For Windows XP x86, replace `schannel.dll` in `C:\Windows\System32\` and `C:\Windows\System32\dllcache\` with the 32-bit version from the archive.
   - For Windows XP x64, replace the 64-bit version in `C:\Windows\System32\` and `C:\Windows\System32\dllcache\`, and the 32-bit version in `C:\Windows\SysWOW64\` and `C:\Windows\SysWOW64\dllcache\`.

   Copy `schannel-localca.bin` to the corresponding system directories.

5. Boot into Windows XP and run `CertificatesUpdate.exe`. Click **Download Certificates**, wait for the download to complete, then click **Import Certificates**.

Enjoy one of the best and fastest operating systems ever made!



Warning! The schannel-localca.bin file contains the private key of the local Certificate Authority. Do not share it with third parties.

## Download
>Versions for x86/x64

**[Download](https://github.com/r57zone/XPModernNetwork/releases)**

## Debugging
If you encounter any problems:

1. Run `debug\debug-on.reg` to enable logging, then close your browser or restart your computer.
2. Run `debug\diag.exe`.
3. Create an [Issue](https://github.com/r57zone/XPModernNetwork/issues) describing the problem and specifying your Windows version and the application in which it occurred.
4. Attach the following files: `diag_log.txt` and `C:\schannel-wolfssl.log`.
5. Run `debug\debug-off.reg` to disable logging.

## How it works

* The DLL implements the **client side** of SSPI (InitializeSecurityContext, Encrypt/Decrypt, certificate
  queries, ...) on top of wolfSSL 5.9.4, built without a C runtime so that it loads on plain XP.
* Programs that ask for TLS 1.0 (as XP's WinINet does) get TLS 1.2/1.3 on the wire, but see the answers the
  old Schannel would give: protocol/cipher info, buffer layouts, and error codes.
* **Certificate validation:** wolfSSL checks the real server chain against the roots of the Windows `ROOT`
  store (plus an optional `schannel-roots.pem` next to the DLL).
* **File properties** of the DLLs show: Copyright r57zone & Claude, https://github.com/r57zone/XPModernNetwork.
* **Why a local certificate?** XP's `crypt32.dll` cannot verify ECDSA signatures, and WinINet/IE validate the
  server certificate themselves. So, after wolfSSL has accepted the chain, the program receives a
  replacement certificate with the same subject, validity and alternative names, signed (RSA/SHA-1) by a
  local CA. That CA is created on your PC with `CreateLocalCertificate.exe`.
* **Certificate errors are emulated.** If wolfSSL finds a problem in manual-validation mode (WinINet/IE), the
  handshake is not aborted. The program gets a replacement chain that makes XP report the same problem
  with the real names, so IE shows its usual warning dialog:

  | Problem on the server | What Windows XP reports |
  |---|---|
  | expired / not yet valid | "time invalid" (validity period is copied) |
  | unknown CA / self-signed | "untrusted root", chain shows the real certificate and issuer names |
  | broken signature | "signature not valid" |
  | wrong host name | host name check of WinINet/IE (subject and alternative names are copied) |

  In automatic-validation mode the DLL fails with the standard Schannel codes (for example
  `SEC_E_UNTRUSTED_ROOT` 0x80090325, `SEC_E_CERT_EXPIRED` 0x80090328, `SEC_E_WRONG_PRINCIPAL` 0x80090322).
* Not implemented: server side (`AcceptSecurityContext`), client certificates, session resumption,
  TLS 1.0/1.1.

## Credits
- [WolfSSL](https://www.wolfssl.com) - for the SSL/TLS library.
- [Claude AI](https://claude.ai) - for writing assistance.
- [ChatGPT](https://chatgpt.com) — for other assistance.

## Feedback
`r57zone@gmail.com`