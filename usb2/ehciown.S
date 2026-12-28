# EHCIOWN.COM: takes Intel EHCI controllers over from the BIOS before Windows starts (USBLEGSUP handoff)
.intel_syntax noprefix
.code16
.globl _start
_start:
 mov ebx,0x80000000        # bus 0, device 0, function 0
scan:
 mov eax,ebx
 call rd
 cmp ax,0x8086
 jne next
 lea eax,[ebx+8]
 call rd
 shr eax,8
 cmp eax,0x0c0320
 jne next
 lea eax,[ebx+0x68]
 call rd
 cmp al,1
 jne next
 mov dx,0xcff              # OS owned semaphore, byte access
 mov al,1
 out dx,al
 xor ax,ax
 mov es,ax
 mov cx,es:[0x46c]
wait1:
 lea eax,[ebx+0x68]
 call rd
 test eax,0x10000
 jz owned
 mov ax,es:[0x46c]
 sub ax,cx
 cmp ax,19                 # about one second
 jb wait1
 lea eax,[ebx+0x68]
 call rd
 mov dx,0xcfe              # no answer: clear the BIOS semaphore
 xor al,al
 out dx,al
 mov dx,offset m_forced
 jmp say
owned:
 mov dx,offset m_ok
say:
 push dx
 lea eax,[ebx+0x6c]
 call rd
 mov eax,0xe0000000        # no SMIs, clear pending ones
 mov dx,0xcfc
 out dx,eax
 pop dx
 mov ah,9
 int 0x21
next:
 add ebx,0x100
 cmp ebx,0x80010000
 jb scan
 mov ax,0x4c00
 int 0x21
rd:
 mov dx,0xcf8
 out dx,eax
 mov dl,0xfc
 in eax,dx
 ret
m_ok: .ascii "USB 2.0 controller taken over from the BIOS.\r\n$"
m_forced: .ascii "USB 2.0 controller taken over from the BIOS (forced).\r\n$"
