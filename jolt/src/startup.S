/* Jolt guest entry point.
 * Placed in .text._start so the linker script's KEEP(*(.text._start)) puts it first, at
 * 0x80000000. Jolt starts with every register zero, so gp and sp are set here.
 *
 * main() (zesu) returns its status (0 success / 1 failure) in a0. jolt_exit() (jolt_host.zig)
 * ends the run: `jolt.success` for 0, `ebreak` (the public panic bit) otherwise.
 */
	.section .text._start,"ax",@progbits
	.global _start
	.type   _start, @function
_start:
	.option push
	.option norelax
	la   gp, __global_pointer$
	.option pop
	la   sp, __stack_top
	andi sp, sp, -16
	call jolt_init_heap
	call main
	call jolt_exit
	ebreak
	.size _start, . - _start
