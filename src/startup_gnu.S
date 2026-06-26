.syntax unified
.cpu cortex-a5
.arm

#ifndef PSP_SEV_UAPP_FW_VERSION
#define PSP_SEV_UAPP_FW_VERSION 0x01013718
#endif

#ifndef PSP_SEV_UAPP_FW_SPL
#define PSP_SEV_UAPP_FW_SPL 0x0000000f
#endif

#ifndef PSP_SEV_UAPP_BL_VERSION
#define PSP_SEV_UAPP_BL_VERSION 0x00130044
#endif

#ifndef PSP_SEV_UAPP_FW_TYPE
#define PSP_SEV_UAPP_FW_TYPE 0x0000
#endif

#ifndef PSP_SEV_UAPP_HEADER_VERSION
#define PSP_SEV_UAPP_HEADER_VERSION 0x00
#endif

#ifndef PSP_SEV_UAPP_MEASUREMENT_OPTION
#define PSP_SEV_UAPP_MEASUREMENT_OPTION 0x01
#endif

.section .image_header, "a", %progbits
.global Image$$SEV_UAPP_CODE$$Base
Image$$SEV_UAPP_CODE$$Base:
    .space 16
    .ascii "$PS1"
    .word __signed_payload_size
    .space 52
    .word PSP_SEV_UAPP_FW_SPL
    .space 8
    .hword PSP_SEV_UAPP_FW_TYPE
    .byte PSP_SEV_UAPP_HEADER_VERSION
    .byte PSP_SEV_UAPP_MEASUREMENT_OPTION
    .space 4
    .word PSP_SEV_UAPP_FW_VERSION
    .word 0xffffffff
    .word 0x00000100
    .word __image_total_size
    .word 0
    .word __firmware_exec_size
    .word 0
    .byte 0x39
    .space 35
    .word PSP_SEV_UAPP_BL_VERSION
    .space 92

.section .startup, "ax", %progbits
.align 2
.global EntryPoint
.type EntryPoint, %function
EntryPoint:
    mov r4, r0
    mov r5, r1
    mov r6, r2
    mov r7, r3
    mov r3, #0
    cmp r7, #1
    bne 2f
    ldr r1, =__init_once_start
    ldr r2, =__bss_end__
1:  cmp r1, r2
    strcc r3, [r1], #4
    bcc 1b
2:  ldr sp, =Image$$SEV_UAPP_TEMP_STACK$$ZI$$Limit
    ldr r2, =allocate_stack
    blx r2
    mov sp, r0
    ldr lr, =3f
    ldr r12, =sev_uapp_entry
    mov r0, r4
    mov r1, r5
    mov r2, r6
    mov r3, r7
    blx r12
3:  b 3b
.size EntryPoint, .-EntryPoint

.section .end_marker, "a", %progbits
.balign 64
.global LastBytes
LastBytes:
    .fill 64, 1, 0x99

.section .image_tail, "a", %progbits
.global ImageTail
ImageTail:
    .fill 0x200, 1, 0x00
