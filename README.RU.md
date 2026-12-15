[![EN](https://user-images.githubusercontent.com/9499881/33184537-7be87e86-d096-11e7-89bb-f3286f752bc6.png)](https://github.com/r57zone/XPModernNetwork/) 
[![RU](https://user-images.githubusercontent.com/9499881/27683795-5b0fbac6-5cd8-11e7-929c-057833e01fb1.png)](https://github.com/r57zone/XPModernNetwork/blob/master/README.RU.md) 
# XP Modern Network
Обновлённая библиотека Microsoft Unified Security Protocol Provider (schannel.dll) для Windows XP, добавляющая поддержку современного протокола шифрования TLS 1.3. После замены интернет-приложения смогут выходить в интернет как и прежде. Работает на базе [wolfSSL](https://www.wolfssl.com/).

[![Скриншот IE6](https://github.com/user-attachments/assets/b15fc85a-59df-4101-80a4-86ff5a7ade5c)](https://github.com/user-attachments/assets/4f14c947-164e-47fe-8107-c9484c47aee6)
[![Скриншот IE8](https://github.com/user-attachments/assets/8f91ce5b-4d73-475f-8d83-4db6f79d7969)](https://github.com/user-attachments/assets/7dfd02e9-1d14-4079-85cc-73030a02e9fe)
[![Скриншот LiteCatalog](https://github.com/user-attachments/assets/561c7777-e8d9-4fee-9796-6c51c8187b13)](https://github.com/user-attachments/assets/5288e630-3918-4319-a8df-76c9b66b0d0e)

## Возможности
- TLS 1.2 / TLS 1.3 - поддержка современных протоколов защищённого соединения.
- Современные алгоритмы шифрования - AES-GCM, ChaCha20.
- RSA и ECDSA - поддержка современных типов сертификатов.
- Проверка сертификатов - проверка цепочки доверия и имени сервера.
- Обновление корневых сертификатов - возможность загрузки и установки актуальных сертификатов непосредственно в Windows XP.
- Совместимость со Schannel - использование стандартного интерфейса SSPI Windows.

## Настройка
1. Загрузите архив `XP.Modern.Network.zip` и распакуйте его.
2. Запустите `CreateLocalCertificate.exe`. Программа создаст локальный центр сертификации и сохранит его закрытый ключ в файле `schannel-localca.bin`, необходимый для совместимости.
3. Сделайте резервную копию оригинального файла `C:\Windows\system32\schannel.dll`, например в `schannel_orig.dll`.
4. Загрузитесь с любого `Live CD` и замените `schannel.dll` в `C:\Windows\system32\` на версию из архива (в соответствии с разрядностью ОС x86/x64). Скопируйте туда же `schannel-localca.bin`.
5. Загрузите Windows XP и запустите `CertificatesUpdate.exe`. Нажмите «Скачать сертификаты», дождитесь завершения загрузки, затем нажмите «Импортировать сертификаты».

Наслаждайтесь одной из лучших и самых быстрых операционных систем!



Внимание! Файл `schannel-localca.bin` содержит закрытый ключ локального центра сертификации. Не передавайте его третьим лицам.

## Загрузка
>Версия для x86/x64

**[Загрузить](https://github.com/r57zone/XPModernNetwork/releases)**

## Отладка
При возникновении проблем:
1. Обновите `schannel.dll` на debug-версию.
2. Запустите `diag.exe`. 
3. Создайте [Issue](https://github.com/r57zone/XPModernNetwork/issues) и опишите проблему, указав используемую версию Windows и приложение, в котором она возникла.
4. Приложите к сообщению следующие файлы: `diag.txt`, `C:\schannel-wolfssl.log`.

## Благодарности
- [WolfSSL](https://www.wolfssl.com) - за библиотеку SSL/TLS.
- [Claude AI](https://claude.ai) - за помощь в написании.
- [ChatGPT](https://chatgpt.com) — за другую помощь.

## Обратная связь
`r57zone@gmail.com`