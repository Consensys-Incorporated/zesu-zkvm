/* Jolt zkVM linker script.
 *
 * Jolt has no syscall for I/O or memory: the host and the guest agree on a memory map, which the
 * host derives from a `MemoryConfig` (common/src/jolt_device.rs, `MemoryLayout::try_new`) and the
 * guest has to reproduce. This file is the single definition of that configuration. The runner
 * reads the `__jolt_*` symbols below from the ELF, builds its `MemoryConfig` from them, and
 * refuses to run if the layout it derives differs from the addresses here.
 *
 *   I/O region   ends at 0x80000000; holds the input then the output, padded below to a power
 *                of two (in doublewords) of  input + output + 8  bytes
 *   program      0x80000000 .. end of .bss (must end on a doubleword)
 *   canary       128 bytes, write-protected
 *   stack        __jolt_stack_size, grows down from __stack_top
 *   heap         __jolt_heap_size
 */

OUTPUT_ARCH(riscv)
ENTRY(_start)

__jolt_max_input_size  = 0x00800000;   /* 8 MiB: the largest vector is 5.7 MiB */
__jolt_max_output_size = 0x00001000;
__jolt_stack_size      = 0x01000000;   /* 16 MiB */
__jolt_heap_size       = 0x3C000000;   /* 960 MiB: fills the 1 GiB RAM domain the rest implies */

/* next_pow2((0x800000 + 0x1000 + 8) / 8) * 8 = 0x1000000 below 0x80000000 */
__jolt_input_start  = 0x7F000000;
__jolt_input_end    = __jolt_input_start + __jolt_max_input_size;
__jolt_output_start = __jolt_input_end;
__jolt_output_end   = __jolt_output_start + __jolt_max_output_size;

SECTIONS {
    . = 0x80000000;

    /* One output section for all code: Jolt decodes every word of it (an undecodable word
     * rejects the ELF) and write-protects it. */
    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
        . = ALIGN(4);
    }

    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    }

    .data : ALIGN(8) {
        *(.data .data.*)
        PROVIDE(__global_pointer$ = . + 0x800);
        *(.sdata .sdata.*)
    }

    /* Last section; its end is Jolt's program_end and must be doubleword-aligned. */
    .bss : ALIGN(8) {
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
    }

    __stack_bottom = .;
    __stack_top    = __stack_bottom + 128 + __jolt_stack_size;
    __heap_start   = __stack_top;
    __heap_end     = __heap_start + __jolt_heap_size;

    /DISCARD/ : {
        *(.eh_frame .eh_frame.* .eh_frame_hdr)
        *(.note .note.*)
        *(.comment)
        *(.debug*)
    }
}
