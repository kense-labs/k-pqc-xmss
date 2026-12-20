# 有限域契约验证

- 实现提交 `526792907b7838551f03ae3c753427d72536ba5b`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为RFC 8391 XMSS / XMSS^MT 有状态梅克尔签名：WOTS+ 哈希链、L-tree 叶节点压缩、多层树索引分解及零叶复用状态推进校验。
- [独立判据及枚举](model.k) 生成 40 个观察值，期望为真的有 12 个，为假的有 28 个。
- 输入边界为多层配置 (0=非法/1=单层h2/2=双层MT-h2x2/3=非法) x 签名序号 idx (0..9) 共 40 组状态。
- 契约文件 SHA-256 为 `bf5ffa75e6e882ae91895e55bda76f217f135c411ede526cfb0eda25afd1f484`。

## 结果

```text
states: 79 generated, 40 distinct, 0 left on queue, depth 2
actions (times enabled): Done=39 Evaluate=39
VERDICT: PASS
states: 81 generated, 41 distinct, 0 left on queue, depth 2
actions (times enabled): Done=40 Evaluate=40
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if st.idx >= st.max_sigs {` 改为 `    if st.idx > st.max_sigs {` 后，第 14 号观察值出现反例。预期 0，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
