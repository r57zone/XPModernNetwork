[![EN](https://user-images.githubusercontent.com/9499881/33184537-7be87e86-d096-11e7-89bb-f3286f752bc6.png)](https://github.com/r57zone/PodcastEasyAndroid/) 
[![RU](https://user-images.githubusercontent.com/9499881/27683795-5b0fbac6-5cd8-11e7-929c-057833e01fb1.png)](https://github.com/r57zone/PodcastEasyAndroid/blob/master/README.RU.md) 
← Choose language | Выберите язык

# XP Modern Network
An updated version of the Microsoft Unified Security Protocol Provider library (schannel.dll) for Windows XP, adding support for the modern TLS 1.3 encryption protocol. After replacing the library, internet applications will be able to access the internet as usual. Powered by Работает на базе [wolfSSL](https://www.wolfssl.com/).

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
2. Run `CreateLocalCertificate.exe`. The program will create a local Certificate Authority (CA) and save its private key in the `schannel-localca.bin` file, which is required for compatibility.
3. Back up the original `C:\Windows\system32\schannel.dll` file, for example, by renaming it to `schannel_orig.dll`.
4. Boot from any Live CD and replace `schannel.dll` in `C:\Windows\system32\` with the version from the archive (matching your OS architecture: x86/x64). Copy `schannel-localca.bin` to the same directory.
5. Boot into Windows XP and run `CertificatesUpdate.exe`. Click "Download certificates", wait for the download to complete, then click "Import certificates".

Enjoy one of the best and fastest operating systems!



Warning! The schannel-localca.bin file contains the private key of the local Certificate Authority. Do not share it with third parties.

## Download
>Versions for x86/x64

**[Download](https://github.com/r57zone/XPModernNetwork/releases)**

## Debugging
If you encounter any problems:

1. Replace schannel.dll with the debug version.
2. Run `diag.exe`.
3. Create an Issue describing the problem, specifying your Windows version and the application in which it occurred.
4. Attach the following files to your report: `diag.txt` and `C:\schannel-wolfssl.log`.

## Credits
- [WolfSSL](https://www.wolfssl.com) - for the SSL/TLS library.
- [Claude AI](https://claude.ai) - for writing assistance.
- [ChatGPT](https://chatgpt.com) — for other assistance.

## Feedback
`r57zone@gmail.com`