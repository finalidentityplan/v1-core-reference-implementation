# 核心测试向量

官网：[finalidentityplan.org](https://finalidentityplan.org)

`fip1-vectors.json` 由 `tests/gen_vectors` 生成，并由 `tests/test_vectors`
校验。

覆盖：

- 根熵 `K = 0`（35 个零字节）；
- 对应的 44 词助记词；
- 256 B `PK_set`；
- 固定有效期和 metadata 的证书；
- 证书 `H`；
- 确定性主动签名包和挑战包的 SHA-256。

公开 API `fip1_identity_sign` 和 `fip1_identity_respond` 是随机化的。
包哈希可复现，是因为 `tests/gen_vectors` 使用内部确定性测试钩子
（`slh_dsa_sign_deterministic` 和固定挑战 `r`）。测试钩子不是公开 API。

重新生成：

```sh
make vectors
```

JSON 是回归向量，不是生产密钥。`K = 0` 是公开值，绝不能用于真实身份。
