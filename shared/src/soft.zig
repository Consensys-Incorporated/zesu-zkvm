/// Software field backend, for native `zig test` of the curve code.
///
/// A backend is a type with
///   limbs   : usize          number of u64 limbs of a field element
///   modulus : [limbs]u64     the prime, little-endian limbs
///   add/sub/mul(x: *[limbs]u64, y: *const [limbs]u64) void
///             in-place:  x = x op y  (mod modulus), canonical in and out
/// which is the shape of a zkVM's modular-arithmetic accelerators (e.g. Pico's FP_ADD / FP_SUB /
/// FP_MUL syscalls, which work in place on limb arrays), so the same curve code runs on the
/// accelerators in a guest and on this backend under `zig test`.
const std = @import("std");

pub fn Soft(comptime n: usize, comptime mod: [n]u64) type {
    const Int = @Int(.unsigned, n * 64);
    const Wide = @Int(.unsigned, n * 128);
    const p: Int = toInt(n, Int, mod);
    return struct {
        pub const limbs = n;
        pub const modulus = mod;

        pub fn add(x: *[n]u64, y: *const [n]u64) void {
            const a: Wide = toInt(n, Int, x.*);
            const b: Wide = toInt(n, Int, y.*);
            x.* = fromInt(n, Int, @intCast((a + b) % p));
        }
        pub fn sub(x: *[n]u64, y: *const [n]u64) void {
            const a: Wide = toInt(n, Int, x.*);
            const b: Wide = toInt(n, Int, y.*);
            x.* = fromInt(n, Int, @intCast((a + p - b) % p));
        }
        pub fn mul(x: *[n]u64, y: *const [n]u64) void {
            const a: Wide = toInt(n, Int, x.*);
            const b: Wide = toInt(n, Int, y.*);
            x.* = fromInt(n, Int, @intCast((a * b) % p));
        }
    };
}

/// Montgomery (CIOS) backend on u64 limbs with canonical in/out (mul = montmul(montmul(x, y), R²)).
/// ~50x faster than `Soft`'s wide `%`. Used by the native tests that need many multiplications
/// (the pairings) and by guests on a zkVM with no field accelerator for the modulus.
pub fn Mont(comptime n: usize, comptime mod: [n]u64) type {
    const n0inv: u64 = blk: {
        // -mod^-1 mod 2^64 by Newton iteration
        var inv: u64 = 1;
        for (0..6) |_| inv *%= 2 -% mod[0] *% inv;
        break :blk 0 -% inv;
    };
    const r2: [n]u64 = blk: {
        // 2^(2*64*n) mod p by repeated doubling of 1
        const W = @Int(.unsigned, n * 64 + 1);
        var pm: W = 0;
        var i: usize = n;
        while (i > 0) {
            i -= 1;
            pm = (pm << 64) | mod[i];
        }
        var x: W = 1;
        @setEvalBranchQuota(100_000);
        for (0..2 * 64 * n) |_| {
            x <<= 1;
            if (x >= pm) x -= pm;
        }
        var out: [n]u64 = undefined;
        for (0..n) |k| {
            out[k] = @truncate(x);
            x >>= 64;
        }
        break :blk out;
    };
    return struct {
        pub const limbs = n;
        pub const modulus = mod;

        fn geq(a: [n]u64, b: [n]u64) bool {
            var i: usize = n;
            while (i > 0) {
                i -= 1;
                if (a[i] != b[i]) return a[i] > b[i];
            }
            return true;
        }

        fn subMod(a: *[n]u64) void {
            var borrow: u64 = 0;
            for (0..n) |i| {
                const d1 = @subWithOverflow(a[i], mod[i]);
                const d2 = @subWithOverflow(d1[0], borrow);
                a[i] = d2[0];
                borrow = @as(u64, d1[1]) | d2[1];
            }
        }

        fn montmul(a: [n]u64, b: [n]u64) [n]u64 {
            var t: [n + 2]u64 = @splat(0);
            for (0..n) |i| {
                var carry: u64 = 0;
                for (0..n) |j| {
                    const v: u128 = @as(u128, a[j]) * b[i] + t[j] + carry;
                    t[j] = @truncate(v);
                    carry = @intCast(v >> 64);
                }
                const s1: u128 = @as(u128, t[n]) + carry;
                t[n] = @truncate(s1);
                t[n + 1] = @intCast(s1 >> 64);

                const m = t[0] *% n0inv;
                const v0: u128 = @as(u128, m) * mod[0] + t[0];
                carry = @intCast(v0 >> 64);
                for (1..n) |j| {
                    const v: u128 = @as(u128, m) * mod[j] + t[j] + carry;
                    t[j - 1] = @truncate(v);
                    carry = @intCast(v >> 64);
                }
                const s2: u128 = @as(u128, t[n]) + carry;
                t[n - 1] = @truncate(s2);
                t[n] = t[n + 1] + @as(u64, @intCast(s2 >> 64));
            }
            var out: [n]u64 = t[0..n].*;
            if (t[n] != 0 or geq(out, mod)) subMod(&out);
            return out;
        }

        pub fn mul(x: *[n]u64, y: *const [n]u64) void {
            x.* = montmul(montmul(x.*, y.*), r2);
        }

        pub fn add(x: *[n]u64, y: *const [n]u64) void {
            var carry: u64 = 0;
            for (0..n) |i| {
                const s1 = @addWithOverflow(x[i], y[i]);
                const s2 = @addWithOverflow(s1[0], carry);
                x[i] = s2[0];
                carry = @as(u64, s1[1]) | s2[1];
            }
            if (carry != 0 or geq(x.*, mod)) subMod(x);
        }

        pub fn sub(x: *[n]u64, y: *const [n]u64) void {
            var borrow: u64 = 0;
            for (0..n) |i| {
                const d1 = @subWithOverflow(x[i], y[i]);
                const d2 = @subWithOverflow(d1[0], borrow);
                x[i] = d2[0];
                borrow = @as(u64, d1[1]) | d2[1];
            }
            if (borrow != 0) {
                var carry: u64 = 0;
                for (0..n) |i| {
                    const s1 = @addWithOverflow(x[i], mod[i]);
                    const s2 = @addWithOverflow(s1[0], carry);
                    x[i] = s2[0];
                    carry = @as(u64, s1[1]) | s2[1];
                }
            }
        }
    };
}

fn toInt(comptime n: usize, comptime Int: type, l: [n]u64) Int {
    var r: Int = 0;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        r = (r << 64) | l[i];
    }
    return r;
}

fn fromInt(comptime n: usize, comptime Int: type, v: Int) [n]u64 {
    var r: [n]u64 = undefined;
    var t = v;
    for (0..n) |i| {
        r[i] = @truncate(t);
        t >>= 64;
    }
    return r;
}

test "soft backend arithmetic" {
    // BN254 base field prime
    const P: [4]u64 = .{ 0x3c208c16d87cfd47, 0x97816a916871ca8d, 0xb85045b68181585d, 0x30644e72e131a029 };
    const F = Soft(4, P);
    var a: [4]u64 = .{ P[0] - 5, P[1], P[2], P[3] }; // p - 5
    const b: [4]u64 = .{ P[0] - 7, P[1], P[2], P[3] }; // p - 7
    F.mul(&a, &b);
    try std.testing.expectEqual([4]u64{ 35, 0, 0, 0 }, a);
    var c: [4]u64 = .{ 3, 0, 0, 0 };
    const d: [4]u64 = .{ 5, 0, 0, 0 };
    F.sub(&c, &d);
    try std.testing.expectEqual([4]u64{ P[0] - 2, P[1], P[2], P[3] }, c);
}
