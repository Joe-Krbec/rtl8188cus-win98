# Functions Windows 98 SE lacks, and wrappers for the ones it implements differently.
.intel_syntax noprefix
.text
.set STACKS,16
.set STACK_SIZE,16384
.set WORK_ENTRIES,16
.macro VAR name, count        # entry point whose address is found at run time
t_\name:
 push \count
 push dword ptr [f_\name]
 jmp run_on_stack
.balign 4
f_\name: .long 0
.endm
.macro FIXED name, count      # entry point whose address convert.py redirects
.globl t_\name
t_\name:
 push \count
 .byte 0x68                   # push offset; written out because the assembler picks a 16 bit form
 .long o_\name
 jmp run_on_stack
.endm
.macro HOOK name, offset
 mov eax,[edx+\offset]
 test eax,eax
 jz 9f
 mov [f_\name],eax
 mov eax,offset t_\name
 mov [edx+\offset],eax
9:
.endm
.globl _start
_start:
.globl s_IoReuseIrp
s_IoReuseIrp:            # (Irp, Status)
 push esi
 mov esi,[esp+8]
 movzx eax,byte ptr [esi+0x27]
 push eax                # keep AllocationFlags
 movsx eax,byte ptr [esi+0x22]
 push eax
 movzx eax,word ptr [esi+2]
 push eax
 push esi
 call dword ptr [i_IoInitializeIrp]
 pop eax
 mov [esi+0x27],al
 mov eax,[esp+12]
 mov [esi+0x18],eax
 pop esi
 ret 8
.globl s_MmMapLockedPagesSpecifyCache
s_MmMapLockedPagesSpecifyCache:   # (Mdl, Mode, CacheType, Address, BugCheck, Priority)
 push dword ptr [esp+8]
 push dword ptr [esp+8]
 call dword ptr [i_MmMapLockedPages]
 ret 24
.globl s_NdisGetVersion
s_NdisGetVersion:
 mov eax,0x50000
 ret
.globl s_NdisMRegisterUnloadHandler
s_NdisMRegisterUnloadHandler:
 ret 8
.globl s_NdisInitializeString
s_NdisInitializeString:  # (PNDIS_STRING, PUCHAR)
 push ebp
 mov ebp,esp
 push ebx
 push esi
 push edi
 mov ebx,[ebp+8]
 xor eax,eax
 mov [ebx],eax
 mov [ebx+4],eax
 mov edi,[ebp+12]
 or ecx,-1
 repne scasb
 not ecx                 # length including the terminator
 lea esi,[ecx+ecx]
 push ecx
 push 0x38395752
 push esi
 lea eax,[ebx+4]
 push eax
 call dword ptr [i_NdisAllocateMemoryWithTag]
 pop ecx
 test eax,eax
 jnz 2f
 mov [ebx+2],si
 sub esi,2
 mov [ebx],si
 mov edi,[ebx+4]
 mov esi,[ebp+12]
 xor eax,eax
1: lodsb
 stosw
 dec ecx
 jnz 1b
2: pop edi
 pop esi
 pop ebx
 pop ebp
 ret 8
.globl s_NdisAllocatePacketPoolEx
s_NdisAllocatePacketPoolEx:   # the driver asks for 0 descriptors; Windows 98 takes that literally
 cmp dword ptr [esp+12],1024
 jae 1f
 mov dword ptr [esp+12],1024
1: jmp dword ptr [i_NdisAllocatePacketPoolEx]
.globl s_NdisAllocateBufferPool
s_NdisAllocateBufferPool:
 cmp dword ptr [esp+12],1024
 jae 1f
 mov dword ptr [esp+12],1024
1: jmp dword ptr [i_NdisAllocateBufferPool]
.globl s_NdisMInitializeTimer
s_NdisMInitializeTimer:       # (Timer, MiniportHandle, Function, Context); the driver uses a single function.
                              # The driver is deserialized. Windows 98 would still take the miniport lock for
                              # miniport timers and deadlock, so a plain timer is used.
 mov eax,[esp+12]
 mov [f_Timer],eax
 mov eax,offset timer_dpc
 push dword ptr [esp+16]
 push eax
 push dword ptr [esp+12]
 call dword ptr [i_NdisInitializeTimer]
 ret 16
timer_dpc:                    # Windows 98 calls timers at PASSIVE_LEVEL, XP drivers rely on DISPATCH_LEVEL
 cmp byte ptr [stopped],0
 jne 1f
 push ebx
 mov cl,2
 call dword ptr [i_KfRaiseIrql]
 mov bl,al
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 call t_Timer
 mov cl,bl
 call dword ptr [i_KfLowerIrql]
 pop ebx
1: ret 16
h_CheckForHang:               # Windows 98 calls this at PASSIVE_LEVEL on top of a blocked thread, where waiting
                              # fails. At DISPATCH_LEVEL the driver uses its non-blocking path.
 xor eax,eax
 cmp [stopped],al
 jne 1f
 push ebx
 mov cl,2
 call dword ptr [i_KfRaiseIrql]
 mov bl,al
 push dword ptr [esp+8]
 call t_CheckForHang
 mov cl,bl
 mov ebx,eax
 call dword ptr [i_KfLowerIrql]
 mov eax,ebx
 pop ebx
1: ret 4
.globl t_Shutdown
t_Shutdown:                   # The original handler waits, which is impossible here as well. Set the driver's own
                              # "stopped" and "removed" flags instead, so it neither queues nor touches anything.
 mov eax,[esp+4]
 mov byte ptr [stopped],1
 mov byte ptr [eax+0x8e1],1
 mov byte ptr [eax+0x8e2],1
 ret 4
.globl s_KeWaitForSingleObject
s_KeWaitForSingleObject:      # (Object, Reason, Mode, Alertable, Timeout)
                              # Windows 98 aborts every wait of a thread that is being terminated and returns -1.
                              # The driver would then free USB requests that are still in flight, so poll instead.
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 push dword ptr [esp+20]
 call dword ptr [i_KeWaitForSingleObject]
 cmp eax,-1
 je 1f
 ret 20
1: push ebx
 push esi
 push edi
 mov esi,[esp+16]             # object
 mov edi,200000               # no timeout: give up after 10 s
 mov eax,[esp+32]
 test eax,eax
 jz 2f
 mov eax,[eax]                # relative timeout in units of -100 ns
 neg eax
 xor edx,edx
 mov ecx,500
 div ecx
 mov edi,eax
2: pushfd
 cli
 mov ecx,[esi+4]              # signal state
 test ecx,ecx
 jle 4f
 mov al,[esi]
 cmp al,1                     # synchronization event: reset
 jne 3f
 mov dword ptr [esi+4],0
3: cmp al,5                   # semaphore: take one
 jne 5f
 dec dword ptr [esi+4]
5: popfd
 xor eax,eax
 jmp 6f
4: popfd
 mov eax,0x102                # STATUS_TIMEOUT
 dec edi
 js 6f
 push 50
 call dword ptr [i_KeStallExecutionProcessor]
 jmp 2b
6: pop edi
 pop esi
 pop ebx
 ret 20
.globl s_NdisMRegisterMiniport
s_NdisMRegisterMiniport:      # (Wrapper, Characteristics, Length)
 mov edx,[esp+8]
 mov eax,offset h_CheckForHang
 cmp [edx+0x08],eax
 je 1f
 mov ecx,[edx+0x08]
 mov [f_CheckForHang],ecx
 mov [edx+0x08],eax
 HOOK Halt 0x14
 HOOK Initialize 0x1c
 HOOK Query 0x24
 HOOK Reset 0x2c
 HOOK Send 0x30
 HOOK Set 0x34
 HOOK ReturnPacket 0x3c
 HOOK SendPackets 0x40
 mov eax,offset t_Shutdown
 mov [edx+0x68],eax
1: jmp dword ptr [i_NdisMRegisterMiniport]
.globl s_PsTerminateSystemThread
s_PsTerminateSystemThread:    # (Status); give the private stack back before the thread disappears
 mov edx,[esp+4]
 mov eax,esp
 sub eax,offset stacks
 cmp eax,STACKS*STACK_SIZE
 jae 1f
 shr eax,14
 cli
 mov esp,[saved_esp+eax*4]
 mov byte ptr [busy+eax],0
 sti
1: push edx
 call dword ptr [i_PsTerminateSystemThread]
 ret 4

# Windows 98 kernel stacks are only 4 KB, and timers and USB completions run on top of whatever thread happens to be
# active. The driver was written for 12 KB, so every call into it switches to a private stack.
run_on_stack:                 # [esp] function, [esp+4] argument count, [esp+8] return address, [esp+12] arguments
 push ebp
 mov ebp,esp
 push ebx
 push esi
 push edi
 mov esi,esp
 or ebx,-1
 mov eax,esp
 sub eax,offset stacks
 cmp eax,STACKS*STACK_SIZE
 jae 1f
 and eax,STACK_SIZE-1
 cmp eax,8192                 # already on a private stack with enough room left
 jae 4f
1: pushfd
 cli
 mov ebx,STACKS-1
2: cmp byte ptr [busy+ebx],0
 je 3f
 dec ebx
 jns 2b
 popfd                        # none free: stay
 jmp 4f
3: mov byte ptr [busy+ebx],1
 mov [saved_esp+ebx*4],esi
 popfd
 lea eax,[ebx+1]
 shl eax,14
 add eax,offset stacks
 mov esp,eax
4: mov ecx,[ebp+8]
5: test ecx,ecx
 jz 6f
 push dword ptr [ebp+12+ecx*4]
 dec ecx
 jmp 5b
6: call dword ptr [ebp+4]
 mov esp,esi
 test ebx,ebx
 js 7f
 mov byte ptr [busy+ebx],0
7: pop edi
 pop esi
 pop ebx
 mov ecx,[ebp+8]
 mov edx,[ebp+12]
 lea ecx,[ebp+16+ecx*4]
 mov ebp,[ebp]
 mov esp,ecx
 jmp edx
 VAR CheckForHang 1
 VAR Timer 4
 VAR Halt 1
 VAR Initialize 6
 VAR Query 6
 VAR Reset 2
 VAR Send 3
 VAR Set 6
 VAR ReturnPacket 2
 VAR SendPackets 3
 FIXED Complete1 3
 FIXED Complete2 3
 FIXED Complete3 3
 FIXED Complete4 3
 FIXED Complete5 3
.globl s_NdisScheduleWorkItem
s_NdisScheduleWorkItem:       # (Item); Item+4 is the routine, one entry in the table per different routine
 mov edx,[esp+4]
 mov eax,[edx+4]
 cmp eax,offset work_entries
 jb 1f
 cmp eax,offset work_entries+8*WORK_ENTRIES
 jb 5f
1: pushfd
 cli
 xor ecx,ecx
2: cmp [work_routines+ecx*4],eax
 je 4f
 cmp dword ptr [work_routines+ecx*4],0
 je 3f
 inc ecx
 cmp ecx,WORK_ENTRIES
 jb 2b
 popfd                        # table full: call it directly
 jmp 5f
3: mov [work_routines+ecx*4],eax
4: popfd
 lea eax,[work_entries+ecx*8]
 mov [edx+4],eax
5: jmp dword ptr [i_NdisScheduleWorkItem]
.balign 8
work_entries:
.set n,0
.rept WORK_ENTRIES
 .byte 0x68                   # push n
 .long n
 .byte 0xeb                   # jmp short run_work
 .byte (WORK_ENTRIES-1-n)*8+1
 nop
.set n,n+1
.endr
run_work:                     # [esp] table index, [esp+4] return address, [esp+8] item, [esp+12] context
 pop eax
 push 2
 push dword ptr [work_routines+eax*4]
 jmp run_on_stack
.balign 4
work_routines: .space WORK_ENTRIES*4
 FIXED Thread 1
.balign 4
saved_esp: .space STACKS*4
busy: .space STACKS
.balign 4
stopped: .long 0
.globl s_KeTickCount
s_KeTickCount: .long 0x5A3C19E7,0,0
.balign 16
stacks: .space STACKS*STACK_SIZE
