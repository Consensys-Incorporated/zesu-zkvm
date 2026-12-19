/// zkVM I/O interface for Jolt.
///
/// Jolt's I/O is memory-mapped. The host places the input bytes in a read-only region below
/// 0x80000000 before the run, and whatever the guest stores in the output region is the public
/// output. The addresses come from the linker script (jolt.ld), which the runner checks against
/// the layout Jolt derives.
///
/// Both directions carry an 8-byte little-endian length first:
///   input   the .bin test vector as it is on disk (payload length, payload, padding)
///   output  the number of output bytes, then the bytes
/// The input needs it because the region reads as zeros past what the host supplied. The output
/// needs it because Jolt drops trailing zero bytes from the public output, so the SSZ result's
/// own length would be lost whenever it ends in a zero.
const std = @import("std");
const sys = @import("jolt_sys");

extern const __jolt_input_start: u8;
extern var __jolt_output_start: u8;
// The region ends, not the sizes: a size is a small absolute value, out of reach of the
// PC-relative addressing the guest is compiled with.
extern const __jolt_input_end: u8;
extern const __jolt_output_end: u8;

const header_len = 8;

var out_len: usize = 0;

/// Panic handler for the objects built here: print the message and end the run with `ebreak`.
/// Each object's root file must name it (`pub const panic = io.panic;`). Without one, the
/// default freestanding panic is `unimp`, a CSR write Jolt cannot decode: it would reject the
/// whole ELF, since it decodes every instruction before running any.
pub const panic = std.debug.FullPanic(struct {
    fn f(msg: []const u8, _: ?usize) noreturn {
        sys.print("panic: ");
        sys.print(msg);
        sys.print("\n");
        sys.fail();
    }
}.f);

pub fn printStr(s: []const u8) void {
    sys.print(s);
}

/// Hand out the input payload in place: it is already in guest memory, 8-byte aligned.
pub fn read_input(buf_ptr: *[*]const u8, buf_size: *usize) void {
    const base: [*]const u8 = @ptrCast(&__jolt_input_start);
    const max = @intFromPtr(&__jolt_input_end) - @intFromPtr(base);
    const len = std.mem.readInt(u64, base[0..header_len], .little);
    if (len > max - header_len) @panic("input length header exceeds the input region");
    buf_ptr.* = base + header_len;
    buf_size.* = len;
}

/// Append bytes to the public output and update its length header.
pub fn write_output(output: []const u8) void {
    const base: [*]u8 = @ptrCast(&__jolt_output_start);
    const max = @intFromPtr(&__jolt_output_end) - @intFromPtr(base);
    if (output.len > max - header_len - out_len) @panic("output exceeds the output region");
    @memcpy(base[header_len + out_len ..][0..output.len], output);
    out_len += output.len;
    std.mem.writeInt(u64, base[0..header_len], out_len, .little);
}
