SECTIONS
{
    . = 0x421a1228;
    .text : {
        *(.text)
        *(.literal)
    }
    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.xtensa.info)
        *(.debug*)
    }
}
