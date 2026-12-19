/// Jolt accel_impl: Jolt inlines for keccak256 and sha256; everything else is pure Zig from
/// ../shared, running as ordinary RV64IM.
///
/// Jolt (a16z/jolt main) has inlines for SHA-256, Keccak, BLAKE2/3, a 256-bit multiply, and
/// secp256k1 / P-256 field operations, but none for BN254 or BLS12-381. This first cut uses:
///   keccak256, sha256             Jolt inlines (jolt_sys.zig)
///   ecrecover, secp256k1/r1       std.crypto's curve code (shared/src/ecdsa_soft.zig)
///   bn254, bls12-381, KZG         shared curve code on its Montgomery software field (soft.Mont)
///   ripemd160, modexp, blake2f    shared pure Zig
/// Moving ECDSA onto Jolt's secp256k1 / P-256 field inlines is the obvious next step.
const std = @import("std");
const sys = @import("jolt_sys");
const crypto = @import("zkvm_crypto");
const ripemd160_impl = crypto.ripemd160;
const modexp_impl = crypto.modexp;
const blake2f_impl = crypto.blake2f;
const ecdsa = crypto.ecdsa_soft;

const Bn254 = crypto.bn254.Impl(crypto.soft.Mont(4, crypto.bn254.bn_p));
const Bls12381 = crypto.bls12_381.Impl(crypto.soft.Mont(6, crypto.bls12_381.P_LIMBS));

// ── Hashes ────────────────────────────────────────────────────────────────────

// Keccak-256 sponge constants (rate = 136 bytes, state = 25 lanes, output = 32 bytes).
const KECCAK_RATE: usize = 136;

pub fn keccak256(data: []const u8, output: *[32]u8) void {
    var state: [25]u64 align(8) = @splat(0);
    var block: [KECCAK_RATE]u8 align(8) = undefined;

    var remaining = data;
    while (remaining.len >= KECCAK_RATE) {
        // The inline loads the block as doublewords, so an unaligned one is copied first.
        if (@intFromPtr(remaining.ptr) % 8 == 0) {
            sys.keccakAbsorbPermute(&state, @alignCast(remaining[0..KECCAK_RATE]));
        } else {
            @memcpy(&block, remaining[0..KECCAK_RATE]);
            sys.keccakAbsorbPermute(&state, &block);
        }
        remaining = remaining[KECCAK_RATE..];
    }

    // Final partial block with Keccak pad10*1 (domain byte 0x01).
    @memset(&block, 0);
    @memcpy(block[0..remaining.len], remaining);
    block[remaining.len] ^= 0x01;
    block[KECCAK_RATE - 1] ^= 0x80;
    sys.keccakAbsorbPermute(&state, &block);

    // RV64 is little-endian, so the first four lanes are the digest bytes.
    @memcpy(output, std.mem.sliceAsBytes(state[0..4]));
}

const SHA256_IV: [8]u32 = .{
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

pub fn sha256(data: []const u8, output: *[32]u8) void {
    var h: [8]u32 align(8) = SHA256_IV;
    var block: [64]u8 align(8) = undefined;

    var remaining = data;
    while (remaining.len >= 64) {
        if (@intFromPtr(remaining.ptr) % 8 == 0) {
            sys.sha256Compress(&h, @alignCast(remaining[0..64]));
        } else {
            @memcpy(&block, remaining[0..64]);
            sys.sha256Compress(&h, &block);
        }
        remaining = remaining[64..];
    }

    // Final padded block(s): 0x80, zeros, 8-byte big-endian bit count.
    const bit_len: u64 = @as(u64, data.len) * 8;
    @memset(&block, 0);
    @memcpy(block[0..remaining.len], remaining);
    block[remaining.len] = 0x80;
    if (remaining.len >= 56) {
        sys.sha256Compress(&h, &block);
        @memset(&block, 0);
    }
    std.mem.writeInt(u64, block[56..64], bit_len, .big);
    sys.sha256Compress(&h, &block);

    for (h, 0..) |hv, i| std.mem.writeInt(u32, output[i * 4 ..][0..4], hv, .big);
}

// ── ECDSA ─────────────────────────────────────────────────────────────────────

pub fn ecrecover(msg: *const [32]u8, sig: *const [64]u8, recid: u8, output: *[64]u8) bool {
    return ecdsa.recoverSecp256k1(msg, sig, recid, output);
}

pub fn secp256k1_verify(msg: *const [32]u8, sig: *const [64]u8, pubkey: *const [64]u8, verified: *bool) void {
    verified.* = ecdsa.verifySecp256k1(msg, sig, pubkey);
}

pub fn secp256r1_verify(msg: *const [32]u8, sig: *const [64]u8, pubkey: *const [64]u8, verified: *bool) void {
    verified.* = ecdsa.verifySecp256r1(msg, sig, pubkey);
}

// ── Pure-Zig implementations ──────────────────────────────────────────────────

pub fn ripemd160(data: []const u8, output: *[32]u8) void {
    ripemd160_impl.ripemd160(data, output);
}

pub fn modexp(base: []const u8, exp: []const u8, modulus: []const u8, output: []u8) bool {
    return modexp_impl.modexp(base, exp, modulus, output);
}

pub fn blake2f(rounds: u32, h: *[64]u8, m: *const [128]u8, t: *const [16]u8, f: u8) bool {
    return blake2f_impl.blake2f(rounds, h, m, t, f);
}

// ── BN254 ─────────────────────────────────────────────────────────────────────

pub fn bn254_g1_add(p1: *const [64]u8, p2: *const [64]u8, result: *[64]u8) bool {
    return Bn254.g1AddBytes(p1, p2, result);
}

pub fn bn254_g1_mul(point: *const [64]u8, scalar_: *const [32]u8, result: *[64]u8) bool {
    return Bn254.g1MulBytes(point, scalar_, result);
}

pub fn bn254_pairing(pairs: anytype, verified: *bool) bool {
    return Bn254.pairingBytes(pairs, verified);
}

// ── BLS12-381 ─────────────────────────────────────────────────────────────────

pub fn kzg_point_eval(commitment: *const [48]u8, z: *const [32]u8, y: *const [32]u8, proof: *const [48]u8, verified: *bool) bool {
    return Bls12381.kzgPointEval(commitment, z, y, proof, verified);
}

pub fn bls12_g1_add(p1: *const [96]u8, p2: *const [96]u8, result: *[96]u8) bool {
    return Bls12381.g1Add(p1, p2, result);
}

pub fn bls12_g1_msm(pairs: anytype, result: *[96]u8) bool {
    return Bls12381.g1Msm(pairs, result);
}

pub fn bls12_g2_add(p1: *const [192]u8, p2: *const [192]u8, result: *[192]u8) bool {
    return Bls12381.g2Add(p1, p2, result);
}

pub fn bls12_g2_msm(pairs: anytype, result: *[192]u8) bool {
    return Bls12381.g2Msm(pairs, result);
}

pub fn bls12_pairing(pairs: anytype, verified: *bool) bool {
    return Bls12381.pairing(pairs, verified);
}

pub fn bls12_map_fp_to_g1(field_element: *const [48]u8, result: *[96]u8) bool {
    return Bls12381.mapFpToG1(field_element, result);
}

pub fn bls12_map_fp2_to_g2(field_element: *const [96]u8, result: *[192]u8) bool {
    return Bls12381.mapFp2ToG2(field_element, result);
}
