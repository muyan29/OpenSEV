ENTRY(EntryPoint)

MEMORY
{
    FW (rwx) : ORIGIN = 0x0001b000, LENGTH = 0x00200000
}

SECTIONS
{
    . = ORIGIN(FW);
    .image_header : { KEEP(*(.image_header)) } > FW
    ASSERT(SIZEOF(.image_header) == 0x100, "firmware header must be 256 bytes")

    .text :
    {
        KEEP(*(.startup))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } > FW

    .data :
    {
        *(.data .data.*)
    } > FW

    .end_marker : { KEEP(*(.end_marker)) } > FW

    .image_tail :
    {
        __image_tail_start = .;
        KEEP(*(.image_tail))
        __image_tail_end = .;
    } > FW

    .init_once (NOLOAD) :
    {
        __init_once_start = .;
        *(init_once)
        __init_once_end = .;
    } > FW

    .bss (NOLOAD) :
    {
        __bss_start__ = .;
        *(.bss .bss.* COMMON)
        *(scratch_space)
        __bss_end__ = .;
    } > FW

    .temp_stack (NOLOAD) :
    {
        . = ALIGN(8);
        Image$$SEV_UAPP_TEMP_STACK$$ZI$$Base = .;
        . += 0x400;
        Image$$SEV_UAPP_TEMP_STACK$$ZI$$Limit = .;
    } > FW

    ASSERT(. <= 0x00048000, "firmware data exceeds Milan app stack window")
    .stack 0x00048000 (NOLOAD) :
    {
        . = ALIGN(8);
        Image$$SEV_UAPP_STACK$$ZI$$Base = .;
        . += 0x4000;
        Image$$SEV_UAPP_STACK$$ZI$$Limit = .;
    } > FW

    __firmware_exec_size = (ADDR(.data) + SIZEOF(.data)) - EntryPoint;
    __signed_payload_size = (LastBytes + 64) - EntryPoint;
    __image_total_size = __image_tail_end - Image$$SEV_UAPP_CODE$$Base;
    /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
