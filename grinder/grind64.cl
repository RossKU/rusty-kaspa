// Stwo Blake2sM31Channel proof-of-work grinding (stwo 7b211ed, core/channel/blake2s.rs):
//   prefixed = reduce_m31(H(POW_PREFIX u32 LE, [0;12], digest, n_bits u32 LE))   (host side)
//   res      = reduce_m31(H(prefixed, nonce u64 LE))                              (40-byte message)
//   accept iff trailing_zeros(u64(res word 1) << 32 | res word 0) >= n_bits  (stwo verify_pow_nonce, which
//   counts trailing zeros of the first 16 bytes; for n_bits >= 32 this needs word 0 == 0).
// 64-bit candidate space. Candidate index c (u64) = hi * 2^20 + lo, lo < 2^20 (the SIMD grinder's
// order, keeping both nonce words < P so the in-circuit verifier sees the same nonce).
// Each work item tries `per_item` consecutive candidates; the smallest hit offset within the launch (< 2^32) is kept
// with a 32-bit atomic_min (no 64-bit atomics needed).
#define P 0x7fffffffu
__constant uint IV[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                         0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
#define ROTR(x, n) rotate((uint)(x), (uint)(32 - (n)))
#define G(a, b, c, d, x, y)              \
    a = a + b + (x); d = ROTR(d ^ a, 16); \
    c = c + d;       b = ROTR(b ^ c, 12); \
    a = a + b + (y); d = ROTR(d ^ a, 8);  \
    c = c + d;       b = ROTR(b ^ c, 7);
// Message words: m0..m7 = prefixed digest, m8 = lo, m9 = hi, m10..15 = 0. Sigma schedule unrolled.
#define M(i) ((i) < 8 ? pd[(i)] : (i) == 8 ? lo : (i) == 9 ? hi : 0u)
#define ROUND(s0,s1,s2,s3,s4,s5,s6,s7,s8,s9,s10,s11,s12,s13,s14,s15) \
    G(v0, v4, v8, v12, M(s0), M(s1)); G(v1, v5, v9, v13, M(s2), M(s3));   \
    G(v2, v6, v10, v14, M(s4), M(s5)); G(v3, v7, v11, v15, M(s6), M(s7)); \
    G(v0, v5, v10, v15, M(s8), M(s9)); G(v1, v6, v11, v12, M(s10), M(s11)); \
    G(v2, v7, v8, v13, M(s12), M(s13)); G(v3, v4, v9, v14, M(s14), M(s15));

inline ulong words01(const uint pd[8], uint lo, uint hi) {
    uint h0 = IV[0] ^ 0x01010020u;
    uint v0 = h0, v1 = IV[1], v2 = IV[2], v3 = IV[3], v4 = IV[4], v5 = IV[5], v6 = IV[6], v7 = IV[7];
    uint v8 = IV[0], v9 = IV[1], v10 = IV[2], v11 = IV[3];
    uint v12 = IV[4] ^ 40u, v13 = IV[5], v14 = ~IV[6], v15 = IV[7];
    ROUND(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15)
    ROUND(14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3)
    ROUND(11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4)
    ROUND(7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8)
    ROUND(9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13)
    ROUND(2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9)
    ROUND(12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11)
    ROUND(13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10)
    ROUND(6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5)
    ROUND(10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0)
    uint w = h0 ^ v0 ^ v8;
    uint x = IV[1] ^ v1 ^ v9;
    // M31::reduce of a u32: x mod P.
    w = (w & P) + (w >> 31); w = (w & P) + (w >> 31); w = (w == P) ? 0u : w;
    x = (x & P) + (x >> 31); x = (x & P) + (x >> 31); x = (x == P) ? 0u : x;
    return ((ulong)x << 32) | (ulong)w;
}

__kernel void grind(__constant uint *pd_in, ulong start, uint per_item, ulong mask, __global volatile uint *best) {
    uint pd[8];
    for (int i = 0; i < 8; i++) pd[i] = pd_in[i];
    uint off0 = (uint)get_global_id(0) * per_item;
    for (uint k = 0; k < per_item; k++) {
        ulong c = start + off0 + k;
        ulong w = words01(pd, (uint)(c & 0xFFFFFul), (uint)(c >> 20));
        if ((w & mask) == 0ul) atomic_min(best, off0 + k);
    }
}
