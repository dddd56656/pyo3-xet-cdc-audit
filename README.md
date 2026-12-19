# pyo3-xet-cdc-audit

离线、只读的 **FastCDC v2020 + BLAKE3** 内容定义分块（Content-Defined Chunking, CDC）与去重审计工具，通过 **PyO3 + maturin** 将 Rust 核心引擎暴露给 Python。

## 项目背景

[PyTorch、vLLM 与 Hugging Face 合作发布的 Xet 优化容器镜像博客](https://pytorch.org/blog/pytorch-and-vllm-partner-with-hugging-face-on-xet-optimized-container-images/)（2026-12-18）介绍了面向 AI/ML 镜像与大模型权重场景的内容定义分块去重实践。固定长度分块（Fixed-size Chunking）在文件头部发生哪怕数十字节的插入或偏移后，后续所有分块边界都会错位，导致跨版本哈希几乎全部失效；而 FastCDC 通过基于内容的滚动 Gear 哈希寻找切点，能够把改动局限于插入点附近。

本项目是一个**纯离线、只读**的本地分析与验证工具，用于量化对比固定分块与 FastCDC v2020 在字节偏移、文件版本差异以及多文件目录上的真实去重效果。

## 复用清单与职责划分

| 组件 | 版本 / 来源 | 角色分类 | 职责说明 |
| --- | --- | --- | --- |
| [`fastcdc`](https://docs.rs/fastcdc/latest/fastcdc/) | `5.0.0`（默认特性，无必选依赖） | 复用成熟库 | FastCDC v2020 内存切片分块（`FastCDC`）与流式文件分块（`StreamCDC`） |
| [`blake3`](https://docs.rs/blake3/latest/blake3/) | `1.8.9`（默认特性，MSVC `cc` 编译硬件加速实现） | 复用成熟库 | 分块内容 256-bit 哈希摘要（64 位小写十六进制字符串 / `[u8; 32]` 原始摘要） |
| [`pyo3`](https://docs.rs/pyo3/0.24.2/pyo3/) | `0.24.2`（可选依赖，经 `extension-module` 特性启用） | 复用成熟库 | Rust ↔ CPython ABI 绑定及 GIL 释放（`py.allow_threads`） |
| [`maturin`](https://www.maturin.rs/) | `1.16.0`（构建要求 `>=1.8,<2.0`） | 复用构建工具 | 混合 Rust/Python wheel 构建与 `pyproject.toml` 集成 |
| Python 标准库 | `argparse`、`json`、`pathlib`、`hashlib`、`os`、`stat`、`random`、`time`、`unittest` | 复用标准库 | CLI 参数解析、JSON 输出、只读安全遍历、纯 Python 基线对比与单元测试 |
| `src/core.rs`、`src/lib.rs`、`python/pyo3_xet_cdc_audit/` | 本项目 | 薄胶水与策略层 | 参数边界校验、文件/目录安全守卫、去重指标聚合、PyO3 接口封装与 JSON CLI |

> 说明：`Cargo.toml` 将 `pyo3` 设为可选依赖（`[features] extension-module = ["dep:pyo3", "pyo3/extension-module"]`），`pyproject.toml` 通过 `[tool.maturin] features = ["extension-module"]` 启用扩展构建。因此纯 Rust 单元测试 `cargo test --locked` 无需链接 `libpython` 即可独立运行。

## 核心 API 与语义

Python 包 `pyo3_xet_cdc_audit` 导出 5 个函数（执行分块与哈希期间均释放 GIL）：

1. `chunk_bytes(data, min_size=16384, avg_size=65536, max_size=262144)`：返回 `{offset, length, hash}` 列表。
2. `chunk_file(path, min_size=16384, avg_size=65536, max_size=262144, max_file_bytes=268435456)`：使用 `StreamCDC` 流式读取普通文件（拒绝符号链接、目录与超限文件）。
3. `fixed_chunk_bytes(data, chunk_size=65536)`：固定分块 BLAKE3 基线。
4. `compare_dedup(old_data, new_data, min_size=16384, avg_size=65536, max_size=262144)`：对比固定分块（`chunk_size = avg_size`）与 FastCDC 在 `old_data` → `new_data` 上的去重率与增量字节缩减。
   - 统计口径：`shared_bytes` 为 `new_data` 中命中 `old_data` 分块哈希集合的分块长度之和；`delta_bytes` 为未命中的分块长度之和；满足 `shared_bytes + delta_bytes == new_bytes`；`dedup_ratio = shared_bytes / new_bytes`（`new_bytes == 0` 时为 `0.0`）。
5. `audit_files(paths, min_size=16384, avg_size=65536, max_size=262144, max_file_bytes=268435456)`：跨文件只读流式去重报告（输出 `per_file`、`fixed`、`fastcdc` 及 `cdc_extra_savings_bytes`）。

### 参数边界校验

- FastCDC v2020 参数遵循 `fastcdc::v2020` 常量约束：`64 <= min_size <= 1_048_576`、`256 <= avg_size <= 4_194_304`、`1024 <= max_size <= 16_777_216`，且 `min_size <= avg_size <= max_size`，三者均须为偶数。
- 固定分块大小范围：`64 <= chunk_size <= 67_108_864`。
- 空输入 `b""` 或空文件合法，返回空列表与全零统计。

## 环境与实测结果

实测环境（Windows x86_64）：
- `rustc 1.93.0` / `cargo 1.93.0`（`stable-x86_64-pc-windows-msvc`）
- `uv 0.9.5`
- `maturin 1.16.0`
- `CPython 3.13.6`
- `Cargo.lock` 锁定 28 个 crate（`fastcdc 5.0.0`、`blake3 1.8.9` 默认特性、`pyo3 0.24.2`）

### 构建与测试命令（PowerShell）

```powershell
uv venv --python 3.13 .venv
$env:VIRTUAL_ENV = (Resolve-Path .venv).Path

cargo test --locked
maturin develop --release
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

实测结果：
- `cargo test --locked`：**5 passed, 0 failed, 0 ignored**（0.10s；doc-tests 0）
- `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`：**7 tests OK**（3.595s；覆盖空输入、分块连续性与确定性、偏移去重优势、文件校验与异常路径、参数边界、`audit_files` 与全部 CLI 子命令及敏感文件/符号链接跳过）

### CLI 子命令

安装后可通过 `xet-cdc-audit` 或 `python -m pyo3_xet_cdc_audit` 调用。退出码：`0` 正常、`1` 参数或 IO 错误、`2` 未达 `--fail-below-ratio` 阈值。

```powershell
# 1. 对单个文件做 FastCDC + BLAKE3 分块
xet-cdc-audit chunk path/to/file.bin --min 16384 --avg 65536 --max 262144

# 2. 对比两个版本文件（若 FastCDC dedup_ratio < 0.80 返回退出码 2）
xet-cdc-audit compare old.bin new.bin --min 4096 --avg 16384 --max 65536 --fail-below-ratio 0.80

# 3. 对目录做只读跨文件去重审计（跳过 .git/.venv/node_modules/target/__pycache__、符号链接及 .env/.env.*/*.pem/*.key/id_rsa*）
xet-cdc-audit audit-dir path/to/dir --max-files 200 --max-total-mb 256

# 4. 运行确定性合成数据偏移演示与单次计时
xet-cdc-audit demo --size-kb 1024 --insert-bytes 137 --insert-at 17 --min 4096 --avg 16384 --max 65536
```

### `demo` 实测输出摘要

使用默认参数（`seed=20261219`、`size_kb=1024`、`insert_bytes=137`、`insert_at=17`、`min=4096`、`avg=16384`、`max=65536`，`synthetic: true`）：

| 指标 | Fixed（16384 B） | FastCDC v2020（4096/16384/65536 B） |
| --- | ---: | ---: |
| `old_bytes` / `new_bytes` | 1,048,576 / 1,048,713 | 1,048,576 / 1,048,713 |
| `old_chunks` / `new_chunks` | 64 / 65 | 55 / 55 |
| `unique_bytes_union` | 2,097,289 | 1,073,634 |
| `shared_bytes` | 0 | 1,023,655 |
| `delta_bytes` | 1,048,713 | 25,058 |
| `dedup_ratio` | `0.0` (0.00%) | `0.9761059508178119` (97.61%) |

- 增量缩减：`delta_reduction_bytes = 1,023,655`（`delta_reduction_ratio = 0.9761059508178119`）
- 单次挂钟计时（对象：`new_data` = 1,048,713 B）：
  - PyO3 `FastCDC + BLAKE3`：`2.727 ms`（55 chunks，366.78 MiB/s）
  - 纯 Python `fixed-chunk + hashlib.sha256`：`7.754 ms`（65 chunks，128.98 MiB/s）
  - 单次挂钟比值：`2.84x`（注：单次合成数据计时受 CPU 缓存、睿频与操作系统调度影响，不构成跨平台通用基准。）

## 已核验参考资料

以下 URL 均在本轮构建时实测返回 HTTP `200`：

- [PyTorch and vLLM partner with Hugging Face on Xet-optimized container images](https://pytorch.org/blog/pytorch-and-vllm-partner-with-hugging-face-on-xet-optimized-container-images/)（HTTP 200）
- [Hugging Face Hub Xet 文档](https://huggingface.co/docs/hub/xet/index)（HTTP 200）
- [fastcdc docs.rs 文档](https://docs.rs/fastcdc/latest/fastcdc/)（HTTP 200）
- [nlfiedler/fastcdc-rs 源码仓库](https://github.com/nlfiedler/fastcdc-rs)（HTTP 200）
- [blake3 docs.rs 文档](https://docs.rs/blake3/latest/blake3/)（HTTP 200）
- [BLAKE3-team/BLAKE3 源码仓库](https://github.com/BLAKE3-team/BLAKE3)（HTTP 200）
- [PyO3 官网](https://pyo3.rs/) 与 [PyO3 0.24.2 docs.rs 文档](https://docs.rs/pyo3/0.24.2/pyo3/)（HTTP 200）
- [maturin 官方文档](https://www.maturin.rs/)（HTTP 200）
- [FastCDC 原论文页面（USENIX ATC '16）](https://www.usenix.org/conference/atc16/technical-sessions/presentation/xia)（HTTP 200）

## 局限性说明

- 仅做**纯离线**本地字节/文件分析与只读目录审计，不实现 Xet HTTP / CAS / xorb 网络协议或 Merkle/XORB 重建逻辑。
- 不支持容器镜像拉取、推送、解包 OCI layer 或连接远端镜像仓库。
- `compare_dedup` 将全部输入字节保留在内存中；文件级接口 `chunk_file` 与 `audit_files` 采用流式 `StreamCDC` 读取，但仍受 `max_file_bytes` / `--max-total-mb` 限制。
- `audit-dir` 对目标目录执行两遍只读扫描（固定分块一遍、FastCDC 一遍），避免一次性将大文件读入内存；若文件在扫描期间被并发修改导致长度变化，将显式报错退出。
- `demo` 中的计时为单次挂钟合成测量，受硬件指令集、缓存状态和调度影响，仅用于演示功能与量级，不应作为跨平台性能基准引用。
