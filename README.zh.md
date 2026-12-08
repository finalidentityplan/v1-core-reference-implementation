# 最终身份计划 v1：核心参考实现

官网：[finalidentityplan.org](https://finalidentityplan.org)

本目录是最终身份计划的自包含核心参考实现，只实现核心协议：助记词、
密钥派生、四个 SLH-DSA 变体、证书、主动签名和挑战响应。

公钥库集成不在本库范围内。

## 构建与测试

```sh
git clone --recursive https://github.com/finalidentityplan/v1-core-reference-implementation
# 已有克隆：
git submodule update --init

make                # 生成 libfip1.a
make test           # API 自测 + K=0 确定性向量
make check-vectors  # 用本次构建的向量与 v1-core-spec 比对
make embed          # 从子模块重新生成 tests/fip1_vectors.h
make sanitize       # ASan + UBSan
```

需要 C11 编译器和 POSIX 随机源（`getrandom` 或 `/dev/urandom`）。

## 公开 API

唯一公开头文件是 [`include/fip1.h`](include/fip1.h)，共 17 个函数：

- 身份：创建、导入/导出原始熵、导入/导出助记词、销毁、签名、响应挑战；
- 证书：创建、导入、导出、查看信息、metadata 计数/读取、验证签名、
  验证挑战、销毁。

规范性规范、API 手册和测试向量位于独立的 spec 仓库：

https://github.com/finalidentityplan/v1-core-spec

该仓库以 git submodule 形式引用在 `spec/core-spec`，按提交固定版本。规范性
测试向量**不在本仓库复制**：构建时嵌入 `tests/fip1_vectors.h`，并由
`make check-vectors` 证明本次构建能逐字节复现它。

## 目录

```text
include/fip1.h          公开 API
internal/fip1_internal.h 私有结构和测试钩子
src/fip1.c              API 与协议组合
backend/slhdsa/         四个 SLH-DSA 后端（自包含副本）
backend/id/             44 词助记词后端
backend/slh_kdf.c       四槽 KDF
backend/secure_mem.c    擦除/内存锁定辅助
tests/                  API 与向量测试
spec/core-spec/         v1-core-spec 子模块（规范性向量）
```

## 已固定决策

- 保留 H，作为 128 B 证书哈希/索引：
  `H = MultiHash("FIP01CRT" || Z)`。
- 不引入 I，也不引入可选的 C。
- D 的 `PRF_msg` 使用 plain Skein，不是 HMAC-Skein。
- 证书 H 不进入签名；主动签名和挑战签名覆盖数据/域消息，包内 H 只与
  证书匹配。
- 公开 API 前缀为 `fip1_`；域字符串仍为 `FIP01CRT`、`FIP01SIG`、
  `FIP01CHA`。

## 安全说明

- 身份对象持有根秘密和四组私钥；销毁时会擦除，但调用方提供的熵/助记词
  缓冲区仍由调用方负责擦除。
- 证书不是自认证的。H 是索引，不是认证标签；仍需要登记或独立可信渠道。
- 证书有效期检查和挑战 nonce 重放管理不在本库范围内。
- 本实现没有形式化安全证明，也未经审计。

## 许可证

Copyright 2026 Final Identity Plan contributors。

采用 Apache License 2.0。见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。
