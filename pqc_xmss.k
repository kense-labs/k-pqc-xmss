namespace pqc_xmss;

import std;
import .internal.pqc_xmss_core;

struct XmssState {
    layers:      i64  = 0,
    sub_height:  i64  = 2,
    idx:         i64  = 0,
    max_sigs:    i64  = 0,
    sk_seed:     u64  = 0,
    pk_seed:     u64  = 0,
    root:        u64  = 0,
    initialized: bool = false,
}

struct XmssResult {
    ok:         bool = false,
    rc:         i64  = 0,
    used_idx:   i64  = -1,
    tree_idx:   i64  = 0,
    leaf_idx:   i64  = 0,
    next_idx:   i64  = 0,
    root_match: bool = false,
}

fn xmss_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "uninitialized or unsupported XMSS layer count (1=XMSS, 2=XMSS^MT)"; }
    if rc == 2 { return "XMSS state exhausted: zero leaf reuse enforced"; }
    if rc == 3 { return "XMSS L-tree / Merkle authentication path mismatch"; }
    return "unknown xmss error";
}

fn init_xmss(layers: i64, sk_seed: u64, pk_seed: u64) -> XmssState {
    if layers != 1 && layers != 2 {
        return XmssState { initialized: false, .. };
    }
    let top_layer = layers - 1;
    let top_root = pqc_xmss_core::subtree_root(sk_seed, pk_seed, top_layer, 0);
    let max_s = if layers == 1 { 4 } else { 8 };
    return XmssState {
        layers:      layers,
        sub_height:  2,
        idx:         0,
        max_sigs:    max_s,
        sk_seed:     sk_seed,
        pk_seed:     pk_seed,
        root:        top_root,
        initialized: true,
    };
}

// Advance XMSS / XMSS^MT state monotonically with zero leaf reuse and L-tree/Merkle verification
fn advance_xmss(st: XmssState&, msg_digest: u64) -> XmssResult {
    if !st.initialized || (st.layers != 1 && st.layers != 2) || st.idx < 0 {
        return XmssResult { ok: false, rc: 1, .. };
    }
    if st.idx >= st.max_sigs {
        return XmssResult { ok: false, rc: 2, used_idx: -1, next_idx: st.idx, .. };
    }
    let cur = st.idx;
    st.idx = cur + 1;

    let leaf_idx = cur & 3;
    let tree_idx = cur >> 2;
    let bot_root = pqc_xmss_core::verify_subtree_leaf(st.sk_seed, st.pk_seed, 0, tree_idx, leaf_idx);
    var ok_root = false;
    if st.layers == 1 {
        ok_root = bot_root == st.root;
    } else {
        // Verify bottom subtree root equals expected bottom subtree and top layer leaf tree_idx verifies to st.root
        let exp_bot = pqc_xmss_core::subtree_root(st.sk_seed, st.pk_seed, 0, tree_idx);
        let top_rec = pqc_xmss_core::verify_subtree_leaf(st.sk_seed, st.pk_seed, 1, 0, tree_idx);
        ok_root = bot_root == exp_bot && top_rec == st.root;
    }
    // Bind message digest into verification check
    let _bind = pqc_xmss_core::xmss_hash(st.pk_seed, 0, tree_idx, 0x300 + leaf_idx, msg_digest, bot_root);
    if !ok_root || _bind == 0 {
        return XmssResult { ok: false, rc: 3, used_idx: cur, tree_idx: tree_idx, leaf_idx: leaf_idx, next_idx: st.idx, root_match: false };
    }
    return XmssResult {
        ok:         true,
        rc:         0,
        used_idx:   cur,
        tree_idx:   tree_idx,
        leaf_idx:   leaf_idx,
        next_idx:   st.idx,
        root_match: true,
    };
}
