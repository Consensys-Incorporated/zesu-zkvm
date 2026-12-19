/// Jolt guest ABI: the custom instructions a guest uses in place of syscalls.
///
/// Jolt has no ecall interface. Everything goes through instructions on two custom opcodes
/// (tracer/src/instruction/mod.rs and jolt-inlines/* in a16z/jolt):
///   custom-2 (0x5B)  the VM's own instructions: host I/O, halt
///   custom-0 (0x0B)  "inlines", Jolt's precompiles, R-type, selected by (funct3, funct7)
/// Inline operands are pointers in rs1/rs2 and must be 8-byte aligned: the inlines expand to
/// doubleword loads and stores, and Jolt's tracer rejects a misaligned access.
const JOLT_PRINT_CALL_ID: usize = 0x505249; // "PRI"
const JOLT_PRINT_STRING: usize = 1;

/// Print bytes on the host's stdout. Not part of what is proven beyond the cycle it takes.
pub inline fn print(s: []const u8) void {
    if (s.len == 0) return;
    asm volatile (".insn i 0x5B, 2, x0, x0, 0"
        :
        : [id] "{a0}" (JOLT_PRINT_CALL_ID),
          [ptr] "{a1}" (@intFromPtr(s.ptr)),
          [len] "{a2}" (s.len),
          [kind] "{a3}" (JOLT_PRINT_STRING),
        : .{ .memory = true });
}

/// End the run successfully (`jolt.success`).
pub inline fn success() noreturn {
    asm volatile (".insn i 0x5B, 3, x0, x0, 0");
    unreachable;
}

/// End the run as a failure: sets the public panic bit of the proof.
pub inline fn fail() noreturn {
    asm volatile ("ebreak");
    unreachable;
}

/// Keccak-f[1600] in place on 25 little-endian u64 lanes.
pub inline fn keccakF(state: *align(8) [25]u64) void {
    asm volatile (".insn r 0x0B, 0, 1, x0, a0, x0"
        :
        : [s] "{a0}" (@intFromPtr(state)),
        : .{ .memory = true });
}

/// XOR one 136-byte rate block into the state, then Keccak-f[1600]. One inline for both.
pub inline fn keccakAbsorbPermute(state: *align(8) [25]u64, block: *align(8) const [136]u8) void {
    asm volatile (".insn r 0x0B, 1, 1, x0, a0, a1"
        :
        : [s] "{a0}" (@intFromPtr(state)),
          [b] "{a1}" (@intFromPtr(block)),
        : .{ .memory = true });
}

/// SHA-256 compression. `state` is the 8 working words as native u32; `block` is the 64 message
/// bytes as they appear in the message (the inline reads them as big-endian words).
pub inline fn sha256Compress(state: *align(8) [8]u32, block: *align(8) const [64]u8) void {
    asm volatile (".insn r 0x0B, 0, 0, x0, a0, a1"
        :
        : [s] "{a0}" (@intFromPtr(state)),
          [b] "{a1}" (@intFromPtr(block)),
        : .{ .memory = true });
}
