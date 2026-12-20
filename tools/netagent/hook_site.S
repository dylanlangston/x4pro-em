    .section .text,"ax",@progbits
    .align 4
    j .Lcode
    .byte 0
    .align 4
#ifndef AGENT_HOOK_ENTRY
#define AGENT_HOOK_ENTRY 0x423e4cc0
#endif
.Ltarget:
    .word AGENT_HOOK_ENTRY
.Lcode:
    l32r a9, .Ltarget
    jx a9
