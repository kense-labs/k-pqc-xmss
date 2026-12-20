import std;
import pqc_xmss from "..";

fn main() {
    // 01. XMSS^MT (2 layers, 8 signatures across 2 bottom trees)
    var st = pqc_xmss::init_xmss(2, 0x12345, 0x6789A);
    assert(st.initialized && st.max_sigs == 8);
    for i in 0..8 {
        let r = pqc_xmss::advance_xmss(st, 0xBEEF + (i as u64));
        assert(r.ok && r.rc == 0 && r.used_idx == i && r.tree_idx == (i >> 2) && r.leaf_idx == (i & 3) && r.root_match);
    }

    // 02. 9th call rejected with exhaustion diagnostic (zero reuse)
    let exh = pqc_xmss::advance_xmss(st, 0xDEAD);
    assert(!exh.ok && exh.rc == 2 && st.idx == 8);
    assert(pqc_xmss::xmss_diagnostic(exh.rc) == "XMSS state exhausted: zero leaf reuse enforced");

    // 03. Invalid layer count rejected; independent single-layer XMSS works
    var bad = pqc_xmss::init_xmss(4, 1, 2);
    let rb = pqc_xmss::advance_xmss(bad, 1);
    assert(!rb.ok && rb.rc == 1);
    var s1 = pqc_xmss::init_xmss(1, 0x11, 0x22);
    let r0 = pqc_xmss::advance_xmss(s1, 0x33);
    assert(r0.ok && r0.used_idx == 0 && r0.next_idx == 1);

    s1.root ^= 1;
    let rbad = pqc_xmss::advance_xmss(s1, 0x44);
    assert(!rbad.ok && rbad.rc == 3 && !rbad.root_match);
    assert(pqc_xmss::xmss_diagnostic(3) == "XMSS L-tree / Merkle authentication path mismatch");
    assert(pqc_xmss::xmss_diagnostic(99) == "unknown xmss error");
    print("E2E OK");
}
