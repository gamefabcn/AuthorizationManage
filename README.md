# Aegis Authorization & x64 Protection Suite (`AuthorizationManage`)

一套基于 **Rust** 构建的 **Windows x64 (`PE32+`) 软件授权管理、代码虚拟化与二进制深度分析** 工程套件，对标商业保护器（VMProtect / WinLicense / Enigma Protector）的授权与核心算法保护能力。

---

## 目录

1. [系统架构与模块总览](#1-系统架构与模块总览)
2. [环境准备](#2-环境准备)
3. [快速部署：在线授权服务端与 Web 控制台](#3-快速部署在线授权服务端与-web-控制台)
4. [实战一：离线 Ed25519 授权签发与 Signed CRL 吊销](#4-实战一离线-ed25519-授权签发与-signed-crl-吊销)
5. [实战二：x64 核心算法 L3 虚拟化与混淆](#5-实战二x64-核心算法-l3-虚拟化与混淆)
6. [实战三：Windows x64 C/C++ 客户端集成指南](#6-实战三windows-x64-cc-客户端集成指南)
7. [实战四：PE32+ (x64) 深度结构分析与 JSON 诊断](#7-实战四pe32-x64-深度结构分析与-json-诊断)
8. [服务端 REST API 参考](#8-服务端-rest-api-参考)
9. [生产安全建议与常见问题](#9-生产安全建议与常见问题)

---

## 1. 系统架构与模块总览

```text
aegis-pack/
├── crates/
│   ├── aegis-common/       # #![no_std] 共享协议：ChaCha20、LZSS、FNV-1a/CRC32、48指令 x64 VM ISA 与解释器
│   ├── aegis-license/      # Ed25519 密钥/授权签发、HWID 硬件指纹、Signed CRL、防时钟回拨与 C/C++ FFI (DLL)
│   ├── aegis-server/       # Axum + 内置 SQLite 在线授权服务端 + 单文件内嵌 Web 管理控制台
│   ├── aegis-vm/           # AEGIS_VM 标记扫描、iced-x86 x64 Lifter、常量拆分/基本块乱序混淆、.avm 编译器
│   ├── aegis-vm-runtime/   # 可显式链接的 L3 VM 运行时库 (Rust / C/C++ FFI / Windows x64 DLL)
│   ├── aegis-pe/           # PE32+ (x64) 深度解析、熵值与兼容性诊断、选择性 .rsrc 保留、DLL .edata 重定位
│   ├── aegis-sdk/          # C/C++ 头文件 (aegis_sdk.h / aegis_license.h / aegis_vm_runtime.h) 与 Rust 宏
│   └── aegis-cli/          # 统一命令行工具 `aegis-pack`
├── examples/win64-client/  # Windows x64 C 客户端集成完整示例与交叉构建脚本
├── tests/fixtures/         # Windows x64 EXE/DLL 测试样例源码
├── docs/design.md          # 详细架构设计文档
├── Dockerfile              # 服务端多阶段容器镜像
└── docker-compose.yml      # 一键部署配置
```

---

## 2. 环境准备

### 基础编译与测试（Linux / macOS / Windows）
- **Rust 工具链**（建议使用 `rustup` 安装最新稳定版）
- 验证全部模块测试：
  ```bash
  cargo test --workspace
  ```

### 如需在 Linux 下交叉编译 Windows x64 DLL 与示例 EXE
```bash
# 添加 Windows x64 GNU 编译目标
rustup target add x86_64-pc-windows-gnu

# Ubuntu / Debian 安装 MinGW-w64
sudo apt-get update && sudo apt-get install -y mingw-w64
```

---

## 3. 快速部署：在线授权服务端与 Web 控制台

`aegis-server` 内置 SQLite 数据库（无需单独安装 MySQL/PostgreSQL）和单文件内嵌 **Web 管理控制台**，支持授权签发、并发设备席位管控、在线心跳校验、设备解绑、即时吊销与 Signed CRL 下发。

### 方式 A：Docker Compose 一键生产部署（推荐）
```bash
cp .env.example .env
# 编辑 .env，将 AEGIS_ADMIN_TOKEN 修改为高强度随机密钥
docker compose up -d --build
```
启动后，浏览器直接访问 `http://<你的服务器IP>:8080/` 即可打开 **Aegis Authorization Console**。

> 持久化说明：SQLite 数据库（`/data/aegis_auth.db`）和自动生成的 Ed25519 私钥（`/data/vendor_private.key`）保存在 Docker 卷 `aegis_data` 中，容器重启不会丢失。

### 方式 B：直接运行二进制
```bash
cargo build --release -p aegis-server
AEGIS_ADMIN_TOKEN="请替换为强随机管理员密钥" \
  ./target/release/aegis-server \
  --bind 0.0.0.0:8080 \
  --db ./aegis_auth.db \
  --private-key ./vendor_private.key
```

### Web 管理控制台核心功能
1. **授权管理**：输入 `AEGIS_ADMIN_TOKEN` 解锁后，可查看所有授权统计、按状态/客户/HWID 筛选，点击 **“+ 签发新授权”** 可配置有效期/永久授权、最大设备席位、功能权限位图与 HWID 锁定，签发后一键复制或下载 `.lic` 文件。
2. **授权详情抽屉**：点击任一授权的 **“详情”**，可查看已激活设备清单并**强制解绑席位**、填写原因**吊销授权**，以及查看完整审计日志。
3. **签名吊销表 (CRL)**：查看并一键下载带 Ed25519 签名与单调递增序号的 `revoked-seqN.crl`，供离线客户端更新吊销名单。
4. **客户端激活测试台**：在浏览器内直接模拟客户端调用 `activate` / `heartbeat` / `deactivate` 接口，快速验证席位超限、解绑迁移与吊销拦截效果。

---

## 4. 实战一：离线 Ed25519 授权签发与 Signed CRL 吊销

适合**内网/离线环境**使用 `aegis-pack` CLI 完成全流程管理：

### 第 1 步：生成厂商 Ed25519 密钥对
```bash
cargo run --release -p aegis-cli -- license keygen --out-dir ./keys
```
将生成：
- `./keys/vendor_private.key`（**严格保密**，仅用于签发授权和 CRL，切勿打包进客户端）
- `./keys/vendor_public.key`（嵌入客户端 EXE/DLL 中用于验签，终端同时会打印 C/Rust 32 字节数组格式）

### 第 2 步：在目标客户机获取硬件指纹（HWID）
```bash
cargo run --release -p aegis-cli -- license hwid --verbose
# 输出示例：HWID: 311781bd-a5253593-35272070-fcdbd937-1b40abc6-58bd6933-fc69caf8-d825a4ec
```

### 第 3 步：签发授权文件（`.lic`）
```bash
cargo run --release -p aegis-cli -- license issue \
  --private-key ./keys/vendor_private.key \
  --id 10001 \
  --product com.acme.studio.x64 \
  --licensee "Acme Corp <ops@acme.com>" \
  --days 365 \
  --seats 5 \
  --features 0x0F \
  --hwid <客户机HWID> \
  --meta tier=enterprise \
  -o ./client.lic
```
> 提示：去掉 `--hwid` 即签发不锁机器的浮动授权；加上 `--perpetual` 即签发永不过期的永久授权。

### 第 4 步：签发 Signed CRL（防篡改吊销列表）
```bash
cargo run --release -p aegis-cli -- license issue-crl \
  --private-key ./keys/vendor_private.key \
  --sequence 1 \
  --revoked 10002,10003 \
  -o ./revoked.crl
```

### 第 5 步：校验授权（含功能位图、HWID 容错、CRL 序列号与时钟回拨检测）
```bash
cargo run --release -p aegis-cli -- license verify \
  --public-key ./keys/vendor_public.key \
  --product com.acme.studio.x64 \
  --license ./client.lic \
  --hwid-min-matches 3 \
  --require-features 0x03 \
  --crl ./revoked.crl \
  --min-crl-seq 1
```
> 硬件容错说明：`Hwid` 为 4 维度独立 64 位 SHA-256 槽位（CPU + OS `MachineGuid` + 主板 SMBIOS UUID + 系统盘序列号），`--hwid-min-matches 4` 为严格全匹配，`3` 表示允许用户更换单件硬件（如换固态硬盘）仍正常通过，同时拦截跨机复制。

---

## 5. 实战二：x64 核心算法 L3 虚拟化与混淆

将核心业务算法（如加密校验、特征计算、授权派生等）标记后编译为 **`.avm` v2 加固字节码包**：每次编译均随机生成 **48-Opcode 置换表 + 16 虚拟寄存器随机映射 + 常量拆分 + MBA 多态算术替换 + 基本块乱序 + 按 PC 位置动态滚动字节密钥 + ChaCha20 外层加密**。

### 第 1 步：在 C/C++（或 Rust）源码中标记保护区
引入 [`crates/aegis-sdk/include/aegis_sdk.h`](crates/aegis-sdk/include/aegis_sdk.h)（参考完整样例 [`tests/fixtures/sample_vm_algo.c`](tests/fixtures/sample_vm_algo.c)）：

```c
#include "aegis_sdk.h"

__declspec(dllexport)
uint32_t aegis_token_derive(uint32_t input, uint32_t rounds) {
    uint32_t acc;
    AEGIS_VM_START();
    __asm__ __volatile__("" : "+c"(input), "+d"(rounds) :: "memory");
    acc = input ^ 0xA5A55A5Au;
    for (uint32_t i = 0; i < rounds; ++i) {
        uint32_t rot = (acc << 7) | (acc >> 25);
        uint32_t alt = (acc >> 3) ^ 0x13579BDFu;
        acc = (i & 1u) ? (rot + alt) : (rot ^ alt);
        acc = ~acc + (i * 31u);
    }
    __asm__ __volatile__("" : "+a"(acc) :: "memory");
    AEGIS_VM_END();
    return acc;
}
```
> 未编译提取时，`AEGIS_VM_START()` / `AEGIS_VM_END()` 通过 `jmp short +14` 安全跳过标记，不影响原生编译调试。

### 第 2 步：编译为 Windows x64 DLL 并提取混淆 `.avm` 包
```bash
# 编译含标记的 x64 DLL
x86_64-w64-mingw32-gcc -O2 -shared -I crates/aegis-sdk/include \
  tests/fixtures/sample_vm_algo.c -o /tmp/sample_vm_algo.dll

# 扫描标记 -> iced-x86 反汇编 Lifting -> 常量拆分 & 基本块乱序混淆 -> 加密打包 .avm
cargo run --release -p aegis-cli -- vm-compile /tmp/sample_vm_algo.dll \
  --obfuscate -o /tmp/algo.avm --key-out /tmp/algo.key
```

### 第 3 步：使用 `vm-run` 验证虚拟机执行结果
```bash
cargo run --release -p aegis-cli -- vm-run /tmp/algo.avm \
  --key /tmp/algo.key --arg0 0x12345678 --arg1 16
# 预期输出：RAX: 0x00000000052d81be (86868414)
```

---

## 6. 实战三：Windows x64 C/C++ 客户端集成指南

项目提供了开箱即用的集成示例 [`examples/win64-client/main.c`](examples/win64-client/main.c)，演示客户端如何同时链接 **`aegis_license.dll`** 与 **`aegis_vm_runtime.dll`**：

### 一键构建 Windows x64 交付包
```bash
bash examples/win64-client/build_win64.sh
```
构建完成后，在 `dist/win64/` 目录下会生成：
- `aegis_license.dll`（Ed25519 验签 + HWID 采集库）
- `aegis_vm_runtime.dll`（L3 虚拟机字节码运行时库）
- `win64_client.exe`（示例客户端程序）

> 也可以直接在 GitHub 仓库的 **Actions** 页签下载由 CI 自动编译好的 `aegis-win64-bundle` 产物包。

### 在自己的 Windows x64 C/C++ 项目中接入
只需引入两个头文件：
- [`crates/aegis-sdk/include/aegis_license.h`](crates/aegis-sdk/include/aegis_license.h)
- [`crates/aegis-sdk/include/aegis_vm_runtime.h`](crates/aegis-sdk/include/aegis_vm_runtime.h)

最小调用示例：
```c
#include "aegis_license.h"
#include "aegis_vm_runtime.h"

// 1. 校验授权（Ed25519 公钥硬编码在客户端中）
AegisLicenseInfoC info = {0};
int32_t rc = aegis_verify_license(
    EMBEDDED_PUBKEY_32,
    "com.acme.studio.x64",
    armored_license_str,
    0x1ULL,             // 要求包含 Core 功能位
    last_seen_unix_ts,  // 可选：本地持久化的上次运行时间戳，防时钟回拨
    &info
);
if (rc != AEGIS_LIC_OK) {
    // 拒绝启动或降级为未授权模式
}

// 2. 验签通过后，调用 L3 虚拟机执行核心加密算法
uint64_t result = 0;
if (aegis_vm_run_u64(avm_bytes, avm_len, vm_key_32, arg0, arg1, 0, 0, &result) == AEGIS_VM_OK) {
    // 使用 result
}
```

---

## 7. 实战四：PE32+ (x64) 深度结构分析与 JSON 诊断

用于对任意 Windows x64 `EXE` / `DLL` 做发布前兼容性体检、熵值检测与目录分析：

```bash
# 基础概览（节区权限与 Shannon 熵值、导入/导出/重定位/.pdata/TLS 摘要、VM 标记、诊断告警）
cargo run --release -p aegis-cli -- inspect dist/win64/win64_client.exe

# 展开全部导入 API、导出符号与 TLS 回调地址
cargo run --release -p aegis-cli -- inspect dist/win64/aegis_license.dll --deep

# 导出结构化 JSON 诊断报告（便于接入 CI/CD 质量门禁）
cargo run --release -p aegis-cli -- inspect dist/win64/aegis_license.dll --json -o report.json
```

常见自动诊断码说明：
| 级别 | 诊断码 | 含义 |
| :--- | :--- | :--- |
| `CRIT` | `RWX_SECTION` | 节区同时具备可写+可执行权限，违反 W^X，易触发杀毒软件启发式误报 |
| `CRIT` | `DLL_MISSING_RELOC` | DLL 缺少 `.reloc` 重定位表，在 ASLR 重定位时将加载失败 |
| `WARN` | `HIGH_ENTROPY_SECTION` | 节区 Shannon 熵值 ≥ 7.2，存在高压缩或加密数据 |
| `WARN` | `CFG_ENABLED` | 开启了 Control Flow Guard，修改间接跳转时需同步维护 CFG 表 |
| `INFO` | `TLS_CALLBACKS_PRESENT` | 存在早于 `EntryPoint` 执行的静态 TLS 回调函数 |
| `INFO` | `OVERLAY_PRESENT` | PE 文件末尾携带附加数据（Overlay） |

---

## 8. 服务端 REST API 参考

所有管理端接口需携带请求头：`Authorization: Bearer <AEGIS_ADMIN_TOKEN>`。

| 方法与路径 | 鉴权 | 说明 |
| :--- | :--- | :--- |
| `GET /` | 公开 | Web 管理控制台首页 |
| `GET /health` | 公开 | 服务端健康状态、权威时间戳、Ed25519 公钥（Base64）与当前 CRL 序号 |
| `GET /api/v1/crl` | 公开 | 获取最新 Ed25519 签名吊销列表（`ACR1` PEM） |
| `POST /api/v1/client/activate` | 验签 | 客户端激活设备席位（支持 `client_nonce`，返回 Ed25519 `signed_receipt` 与会话绑定 `.avm` 密钥） |
| `POST /api/v1/client/heartbeat` | 验签 | 客户端定时心跳校验（刷新在线时间、签发新 `signed_receipt` 短期租约） |
| `POST /api/v1/client/deactivate` | 验签 | 客户端主动释放设备席位，用于换机迁移 |
| `POST /api/v1/admin/licenses` | Bearer | 签发并持久化新的 Ed25519 签名授权 |
| `GET /api/v1/admin/licenses` | Bearer | 查询所有已签发授权及当前激活席位数 |
| `GET /api/v1/admin/licenses/:id` | Bearer | 查看授权详情、已激活设备列表与审计日志 |
| `POST /api/v1/admin/licenses/:id/revoke` | Bearer | 吊销授权并自动递增 Signed CRL 序号 |
| `DELETE /api/v1/admin/licenses/:id/activations/:hwid` | Bearer | 管理员强制解绑指定设备席位 |
| `PUT /api/v1/admin/products/:product_id/vm-key` | Bearer | 注册或轮换指定产品的 32 字节 `.avm` 核心算法解密密钥（按会话掩码下发） |
| `GET /api/v1/admin/products` | Bearer | 列出已配置在线 `.avm` 密钥托管的产品列表（不回显明文密钥） |

---

## 9. 生产安全建议与常见问题

1. **私钥保管**：`vendor_private.key` 仅允许存放在离线签发机或受控的 `aegis-server` 宿主机（权限 `0600`），**绝对不要**提交到 Git 仓库或打包进客户端安装包（`.gitignore` 已默认屏蔽 `*.key`、`*.db`、`*.lic`、`.env`）。
2. **公网部署 HTTPS 与内置防爆破**：`aegis-server` 已内置滑动窗口按 IP 限流（管理端与客户端分级配额，超限返回 `429`）和全套安全响应头（`CSP` / `X-Frame-Options: DENY` / `nosniff` / `Cache-Control: no-store`）；公网部署请配合 [`deploy/Caddyfile`](deploy/Caddyfile) 自动启用 Let's Encrypt HTTPS 与 HSTS。
3. **防本地假服务端与 Patch 跳过（Challenge-Response + 在线密钥下发）**：
   - 客户端每次 `activate` / `heartbeat` 应发送随机 16 字节 `client_nonce`，并调用 `aegis_verify_receipt` 用内置公钥验签服务端返回的 `signed_receipt`（`ARC1`）。
   - 将 `.avm` 算法密钥托管在服务端（`PUT /api/v1/admin/products/:product_id/vm-key`），客户端本地不存密钥，仅在回执验签通过后于内存中解掩码拿到 32 字节密钥运行 `aegis_vm_run_u64`，彻底消除简单 Patch 跳转绕过。
4. **防止客户端改系统时间绕过过期**：
   - 在线模式：以 `signed_receipt` 中的服务端权威时间与短期租约 `lease_expires_at` 为准。
   - 离线模式：客户端持久化记录每次运行见过的最大时间戳 `last_seen_unix`，传入 `aegis_verify_license(..., last_seen_unix, ...)`，若检测到系统时间回拨将返回 `AEGIS_LIC_ERR_CLOCK_ROLLBACK (-7)`。
5. **防止离线 CRL 降级**：客户端持久化已接受过的最大 CRL `sequence`，验证新 CRL 时传入 `min_sequence`。
6. **自定义指令扩展**：若 `vm-compile` 提示某条 x64 指令暂未支持，可在 [`crates/aegis-common/src/vm_isa.rs`](crates/aegis-common/src/vm_isa.rs) 与 [`crates/aegis-vm/src/lifter.rs`](crates/aegis-vm/src/lifter.rs) 中按现有模式增量补充。
