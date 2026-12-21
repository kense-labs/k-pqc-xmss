namespace pqc_xmss_core;

import std;

// RFC 8391 ADRS-keyed PRF / H
inline fn xmss_hash(pk_seed: u64, layer: i64, tree: i64, adrs_type: i64, a: u64, b: u64) -> u64 {
    let adrs = ((layer as u64) << 40) | ((tree as u64) << 16) | (adrs_type as u64);
    var h: u64 = 0x510e527fade682d1 ^ pk_seed ^ adrs;
    h = (h ^ a) * 0x9e3779b97f4a7c15;
    h ^= h >> 30;
    h = (h ^ b) * 0xbf58476d1ce4e5b9;
    h ^= h >> 27;
    return h;
}

// L-tree compresses 4 WOTS+ chain tips into a single leaf node (unrolled 3-step chain)
inline fn ltree_leaf(sk_seed: u64, pk_seed: u64, layer: i64, tree: i64, leaf: i64) -> u64 {
    var tips: u64[4] = [0; 4];
    let lsh = leaf << 4;
    for c in 0..4 {
        let typ = lsh | c;
        var v = xmss_hash(sk_seed, layer, tree, typ, pk_seed, 0x574f);
        v = xmss_hash(pk_seed, layer, tree, typ, v, 0);
        v = xmss_hash(pk_seed, layer, tree, typ, v, 1);
        v = xmss_hash(pk_seed, layer, tree, typ, v, 2);
        tips[c] = v;
    }
    let n0 = xmss_hash(pk_seed, layer, tree, 0x100 + leaf, tips[0], tips[1]);
    let n1 = xmss_hash(pk_seed, layer, tree, 0x101 + leaf, tips[2], tips[3]);
    return xmss_hash(pk_seed, layer, tree, 0x102 + leaf, n0, n1);
}

// Build height-2 subtree (4 leaves) and return root
inline fn subtree_root(sk_seed: u64, pk_seed: u64, layer: i64, tree: i64) -> u64 {
    let l0 = ltree_leaf(sk_seed, pk_seed, layer, tree, 0);
    let l1 = ltree_leaf(sk_seed, pk_seed, layer, tree, 1);
    let l2 = ltree_leaf(sk_seed, pk_seed, layer, tree, 2);
    let l3 = ltree_leaf(sk_seed, pk_seed, layer, tree, 3);
    let p0 = xmss_hash(pk_seed, layer, tree, 0x200, l0, l1);
    let p1 = xmss_hash(pk_seed, layer, tree, 0x201, l2, l3);
    return xmss_hash(pk_seed, layer, tree, 0x202, p0, p1);
}

struct SubtreeVerify {
    auth_root: u64 = 0,
    exp_root:  u64 = 0,
}

// Verify leaf authentication path and also return expected subtree root in a single pass (0 BCE)
inline fn verify_subtree_leaf_pair(sk_seed: u64, pk_seed: u64, layer: i64, tree: i64, leaf: i64) -> SubtreeVerify {
    var leaves: u64[4] = [0; 4];
    leaves[0] = ltree_leaf(sk_seed, pk_seed, layer, tree, 0);
    leaves[1] = ltree_leaf(sk_seed, pk_seed, layer, tree, 1);
    leaves[2] = ltree_leaf(sk_seed, pk_seed, layer, tree, 2);
    leaves[3] = ltree_leaf(sk_seed, pk_seed, layer, tree, 3);
    let p0 = xmss_hash(pk_seed, layer, tree, 0x200, leaves[0], leaves[1]);
    let p1 = xmss_hash(pk_seed, layer, tree, 0x201, leaves[2], leaves[3]);
    let exp = xmss_hash(pk_seed, layer, tree, 0x202, p0, p1);
    let lf = leaves[leaf & 3];
    let auth0 = leaves[(leaf ^ 1) & 3];
    let hi = (leaf >> 1) & 1;
    let auth1 = if hi == 0 { p1 } else { p0 };
    let lo_l = if (leaf & 1) == 0 { lf } else { auth0 };
    let lo_r = if (leaf & 1) == 0 { auth0 } else { lf };
    let mid = xmss_hash(pk_seed, layer, tree, 0x200 + hi, lo_l, lo_r);
    let hi_l = if hi == 0 { mid } else { auth1 };
    let hi_r = if hi == 0 { auth1 } else { mid };
    let got = xmss_hash(pk_seed, layer, tree, 0x202, hi_l, hi_r);
    return SubtreeVerify { auth_root: got, exp_root: exp };
}
