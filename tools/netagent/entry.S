    .section .text.entry,"ax",@progbits
    .align 4
    .global agent_hook_entry
    .type agent_hook_entry,@function
agent_hook_entry:
    entry a1, 224
    call8 agent_hook_c
    l32r a8, .Lcanary_ptr
    l32i a9, a8, 0
    movi a12, 5
    l32r a10, .Lresume_pc
    jx a10

    .section .literal.agent_hook_entry,"a",@progbits
    .align 4
.Lcanary_ptr:
    .word 0x3fca411c
.Lresume_pc:
    .word 0x421a1237
