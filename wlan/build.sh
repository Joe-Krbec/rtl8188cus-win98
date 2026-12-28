#!/bin/bash
# Builds WLAN.EXE (needs clang, llvm-dlltool and lld-link)
set -e
cd "$(dirname "$0")"
mk(){ printf 'LIBRARY %s\nEXPORTS\n' $1 >$2.def; shift; n=$1; shift; printf '%s\n' "$@" >>$n.def; llvm-dlltool -m i386 -k -d $n.def -l $n.lib; }
mk KERNEL32.dll k LoadLibraryA@4 GetProcAddress@8 GetModuleHandleA@4 ExitProcess@4 Sleep@4 GetLastError@0 CreateFileA@28 WriteFile@20 FlushFileBuffers@4 CloseHandle@4 lstrlenA@4 lstrcpyA@8 lstrcatA@8 lstrcmpA@8 GetCommandLineA@0 CreateThread@24 GetTickCount@0 ReadFile@20 DeleteFileA@4 QueryPerformanceCounter@4 WaitForSingleObject@8
mk USER32.dll u wsprintfA RegisterClassA@4 CreateWindowExA@48 GetMessageA@16 TranslateMessage@4 DispatchMessageA@4 IsDialogMessageA@8 DefWindowProcA@16 PostQuitMessage@4 SendMessageA@16 SetWindowTextA@8 UpdateWindow@4 EnableWindow@8 LoadCursorA@8 SetCursor@4 PostMessageA@16 GetWindowTextA@12 ShowWindow@8 SetFocus@4
mk GDI32.dll g GetStockObject@4
clang $CF --target=i386-pc-windows-msvc -march=i586 -Os -ffreestanding -fno-builtin -Wall -Wno-incompatible-pointer-types -c wlan.c -o wlan.obj
lld-link /nologo /entry:start /subsystem:windows,4.0 /osversion:4.0 /safeseh:no /nodefaultlib /dynamicbase:no /nxcompat:no /out:WLAN.EXE wlan.obj k.lib u.lib g.lib
rm -f *.def *.lib *.obj
