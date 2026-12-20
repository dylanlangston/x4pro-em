SECTIONS
{
    . = 0x423e4c30;
    .text : {
        *(.literal .literal.*)
        . = ALIGN(4);
        *(.text.entry)
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.xtensa.info)
        *(.debug*)
    }
}
