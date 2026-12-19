/// Guest self-test: checks the Jolt-specific crypto paths on Jolt's VM, in a run short enough
/// to prove on a laptop (`make prove-selftest`).
///
/// It compares the inline-backed keccak256 and sha256 with std.crypto over lengths that cross
/// every block and alignment boundary, and runs one known-answer ecrecover and one BN254
/// addition through the same entry points zesu calls. The guest writes one byte to the output:
/// 1 = everything passed.
///
/// One pass is about 4.2M cycles. An input payload of one byte N repeats the tests N times, which
/// makes this the workload for sizing proofs: `make prove-selftest SELFTEST_REPEAT=15` is a 2^26
/// trace.
///
/// Build and run:  make selftest
const std = @import("std");
const io = @import("zkvm_io");
const accel = @import("accel_impl");

pub const panic = io.panic;

fn hashes() bool {
    var buf: [600]u8 align(8) = undefined;
    for (&buf, 0..) |*b, i| b.* = @truncate(i *% 131 +% 7);
    var ok = true;
    // Lengths around the SHA-256 (64) and Keccak (136) block sizes, at aligned and unaligned
    // starts: the inlines need 8-byte aligned blocks, so both the direct and the copy path run.
    for ([_]usize{ 0, 1, 55, 56, 63, 64, 65, 119, 135, 136, 137, 271, 272, 273, 500 }) |len| {
        for ([_]usize{ 0, 1, 4 }) |off| {
            const data = buf[off..][0..len];
            var got: [32]u8 = undefined;
            var want: [32]u8 = undefined;
            accel.keccak256(data, &got);
            std.crypto.hash.sha3.Keccak256.hash(data, &want, .{});
            if (!std.mem.eql(u8, &got, &want)) ok = false;
            accel.sha256(data, &got);
            std.crypto.hash.sha2.Sha256.hash(data, &want, .{});
            if (!std.mem.eql(u8, &got, &want)) ok = false;
        }
    }
    return ok;
}

fn ecrecover() bool {
    var msg: [32]u8 = undefined;
    var sig: [64]u8 = undefined;
    var want: [20]u8 = undefined;
    _ = std.fmt.hexToBytes(&msg, "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3") catch return false;
    _ = std.fmt.hexToBytes(sig[0..32], "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608") catch return false;
    _ = std.fmt.hexToBytes(sig[32..64], "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada") catch return false;
    _ = std.fmt.hexToBytes(&want, "7156526fbd7a3c72969b54f64e42c10fbb768c8a") catch return false;
    var pubkey: [64]u8 = undefined;
    if (!accel.ecrecover(&msg, &sig, 1, &pubkey)) return false;
    var h: [32]u8 = undefined;
    accel.keccak256(&pubkey, &h);
    return std.mem.eql(u8, &want, h[12..32]);
}

/// G + G = 2G on BN254 (EIP-196), against the known coordinates of 2G.
fn bn254Add() bool {
    var g: [64]u8 = @splat(0);
    g[31] = 1;
    g[63] = 2;
    var want: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(want[0..32], "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3") catch return false;
    _ = std.fmt.hexToBytes(want[32..64], "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4") catch return false;
    var got: [64]u8 = undefined;
    if (!accel.bn254_g1_add(&g, &g, &got)) return false;
    return std.mem.eql(u8, &got, &want);
}

const Test = struct { name: []const u8, run: *const fn () bool };
const tests = [_]Test{
    .{ .name = "keccak256/sha256 inlines", .run = hashes },
    .{ .name = "ecrecover", .run = ecrecover },
    .{ .name = "bn254 add", .run = bn254Add },
};

export fn main() c_int {
    var input: [*]const u8 = undefined;
    var input_len: usize = 0;
    io.read_input(&input, &input_len);
    const repeat: usize = if (input_len > 0) input[0] else 1;

    var all_ok = true;
    for (0..repeat) |pass| {
        for (tests) |t| {
            const ok = t.run();
            if (pass == 0) {
                io.printStr(t.name);
                io.printStr(if (ok) ": PASS\n" else ": FAIL\n");
            }
            if (!ok) all_ok = false;
        }
    }
    io.write_output(&[_]u8{@intFromBool(all_ok)});
    return if (all_ok) 0 else 1;
}
