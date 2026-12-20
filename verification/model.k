import std;
import pqc_xmss from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for layers in 0..4 {
        let valid_l = layers == 1 || layers == 2;
        let cap = if layers == 1 { 4 } else if layers == 2 { 8 } else { 0 };
        for start_i in 0..10 {
            var st = pqc_xmss::init_xmss(layers, 0x2000 + (idx as u64), 0x8000 + (layers as u64));
            if valid_l { st.idx = start_i; }
            let res = pqc_xmss::advance_xmss(st, 0x9000 + (idx as u64));
            let exp = valid_l && start_i < cap;
            let post = if exp {
                res.rc == 0 && res.used_idx == start_i && res.next_idx == start_i + 1 && st.idx == start_i + 1 && res.root_match
            } else if !valid_l {
                res.rc == 1
            } else {
                res.rc == 2 && st.idx == start_i && res.used_idx == -1
            };
            law(idx, exp, res.ok, post);
            idx += 1;
        }
    }
}
