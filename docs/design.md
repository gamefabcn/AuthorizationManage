# `aegis-pack` — Rust 商业级 Windows EXE/DLL 加壳保护工具设计文档与 MVP 实现计划

## Goal Description

设计并实现一个纯 Rust 技术栈的 Windows `PE32+ (x64)` 加壳保护工具原型 **`aegis-pack`**，参考 VMProtect / Themida / Enigma Protector 的分层架构，同时支持 **`EXE`** 与 **`DLL`** 目标文件，并在架构上预留 `x86 (PE32)` 抽象层以便后续平滑扩展。

MVP 原型将完整打通 **L1（高兼容压缩加密壳）+ L2（基础运行时对抗）+ L3 原型（SDK 标记 + 最小化自定义虚拟机）** 全链路，核心特性包括：
1. **高兼容 PE32+ 解析与重构**：完整处理重定位表（`.reloc`）、DLL 导出表（Export）、选择性资源保留（`.rsrc` 图标/Manifest/版本信息）、TLS 回调、x64 异常表（`.pdata`）、导入表（IAT）与 Overlay 附加数据。
2. **纯 Rust `#![no_std]` PIC Runtime Stub**：零 CRT 依赖、位置无关（RIP-relative），通过 `PEB->Ldr` + 哈希动态解析系统 API，严格遵循 **W^X** 内存权限（无 `RWX` 节区），集成基础反调试与完整性 CRC32 校验。
3. **L3 自定义 VM 原型**：提供 C/Rust SDK 标记宏（`AEGIS_VM_START` / `AEGIS_VM_END`），使用 `iced-x86` 反汇编标记区域并编译为**每次加壳随机化 Opcode 映射的字节码**，在运行时由 Stub 内的 `#![no_std]` 虚拟机解释执行。

---

## User Review Required

> [!IMPORTANT]
> **关键架构决策确认**
> 1. **Stub 编译与注入策略**：`aegis-stub` 将使用 `x86_64-pc-windows-gnu` 目标 + 自定义链接脚本编译为扁平 PIC 机器码（`.text` + `.rodata` 合并为单段二进制），通过 `build.rs` 或构建脚本打包进 `aegis-cli`。Stub 入口通过 RIP 相对寻址定位紧随其后的 `StubConfig` 元数据，天然支持 ASLR 与 DLL 重定位。
> 2. **压缩与加密算法**：为保证 Stub 保持极小体积且完全 `#![no_std]` 零堆分配，MVP 采用自研无依赖的 **LZSS 压缩 + ChaCha20 加密**（定义在共享 crate `aegis-common` 中，Packer 与 Stub 共用同一套实现，避免协议不一致）。
> 3. **L3 VM MVP 指令集边界**：MVP 阶段的 VM Lifting 聚焦于**整数运算、位运算、寄存器/栈数据搬运与基础条件/无条件跳转**（足以保护核心算法/校验逻辑），遇到不支持的复杂指令（如浮点/SIMD/外部 CALL）时给出明确诊断或自动回退/分块，后续迭代再逐步扩充指令覆盖率。
> 4. **环境依赖安装**：批准后，将在本机安装 `rustup target add x86_64-pc-windows-gnu` 以及 `mingw-w64`、`wine`（通过 `sudo apt-get`）用于交叉编译 Stub 与 Windows 测试样例并执行端到端运行验证。

---

## 系统架构与核心流程

### 1. 模块依赖架构

```mermaid
flowchart TD
    SDK["aegis-sdk (C头文件 / Rust 宏)"] -.标记字节序列.-> Target["原始 EXE / DLL (x64)"]
    Target --> CLI["aegis-cli (命令行入口 & 编排)"]
    CLI --> PE["aegis-pe (PE32+ 解析/分析/重构)"]
    CLI --> VM["aegis-vm (iced-x86 扫描/Lifting/字节码编译器)"]
    CLI --> Common["aegis-common (#![no_std] 共享 ABI/加密/压缩/VM ISA)"]
    PE --> Common
    VM --> Common
    Stub["aegis-stub (#![no_std] + global_asm! PIC Loader & VM)"] --> Common
    Stub -.编译为扁平 PIC 二进制.-> CLI
    CLI --> Output["受保护的 EXE / DLL (.aegis 节区)"]
```

### 2. 加壳后运行时启动时序（EXE 与 DLL 统一流程）

```mermaid
sequenceDiagram
    participant OS as Windows Loader
    participant Stub as aegis-stub (.aegis 节)
    participant Mem as 进程内存 (原始节区)
    participant Orig as 原始程序 (OEP / DllMain / Export)

    OS->>Stub: 跳转至新 EntryPoint (或 TLS 回调优先触发)
    Note over Stub: 1. 仅首次初始化 (原子标志防 DLL 重复解压)
    Stub->>Stub: 2. PEB->Ldr + FNV1a 哈希解析 Kernel32/Ntdll API
    Stub->>Stub: 3. 基础反调试检测 (BeingDebugged / NtGlobalFlag) & CRC32 校验
    Stub->>Mem: 4. VirtualProtect(RW) -> ChaCha20 解密 + LZSS 解压原始节区
    Stub->>Mem: 5. 根据 Delta 应用原始 .reloc 重定位表
    Stub->>Mem: 6. 重建原始 IAT (LoadLibraryA + GetProcAddress)
    Stub->>Mem: 7. 注册 x64 异常表 (RtlAddFunctionTable)
    Stub->>Mem: 8. VirtualProtect 还原各节原始权限 (RX / R / RW，严格 W^X)
    Stub->>Orig: 9. 触发原始 TLS 回调 (若有) -> 跳回 OEP / DllMain
    Orig->>Stub: 10. 执行到 VM_START 跳板 -> 进入 VM 解释器执行加密字节码 -> 返回 VM_END
```

---

## Proposed Changes

项目将创建在 `/home/antigravity/aegis-pack` 目录下，采用 Cargo Workspace 结构组织：

```text
aegis-pack/
├── Cargo.toml                  # Workspace 根目录
├── crates/
│   ├── aegis-common/           # #![no_std] 共享协议、算法与 VM ISA
│   ├── aegis-pe/               # PE32/PE32+ 解析器、分析器与重构器
│   ├── aegis-vm/               # L3 标记扫描、x64 反汇编 Lifting 与 VM 编译器
│   ├── aegis-stub/             # #![no_std] 纯 Rust PIC 运行时加载器 + VM 解释器
│   ├── aegis-cli/              # CLI 工具与加壳管线编排
│   └── aegis-sdk/              # 目标程序集成的 C/Rust 标记 SDK
├── scripts/
│   └── build_stub.sh           # 编译 aegis-stub 并提取扁平 PIC 二进制
└── tests/
    └── fixtures/               # Windows x64 测试用例 (EXE, DLL, Host, VM Demo)
```

---

### Component 1: Workspace 与 `aegis-common`（共享 `#![no_std]` 协议层）

Packer 与 Stub 共享完全一致的二进制 ABI 布局，避免手写偏移量出错。

#### [NEW] `Cargo.toml`
- 定义 workspace 成员（`aegis-common`, `aegis-pe`, `aegis-vm`, `aegis-cli`, `aegis-sdk`），将 `aegis-stub` 列为 `exclude`（因其使用独立目标 `x86_64-pc-windows-gnu` 与自定义链接脚本构建）。

#### [NEW] `crates/aegis-common/src/lib.rs`
- 声明 `#![no_std]`，导出核心模块：`abi`、`crypto`、`compress`、`hash`、`vm_isa`。

#### [NEW] `crates/aegis-common/src/abi.rs`
- 定义 `#[repr(C)]` 的 `StubConfig` 与 `PackedSectionDesc`：
  ```rust
  pub const STUB_CONFIG_MAGIC: u32 = 0x53474541; // "AEGS"

  #[repr(C)]
  #[derive(Clone, Copy)]
  pub struct StubConfig {
      pub magic: u32,
      pub flags: u32,                // BIT0: IS_DLL, BIT1: ANTI_DEBUG, BIT2: CHECK_CRC, BIT3: HAS_VM
      pub preferred_image_base: u64, // 原始 ImageBase，用于计算 ASLR Delta
      pub original_oep_rva: u32,
      pub original_import_rva: u32,
      pub original_import_size: u32,
      pub original_reloc_rva: u32,
      pub original_reloc_size: u32,
      pub original_tls_rva: u32,
      pub original_pdata_rva: u32,
      pub original_pdata_size: u32,
      pub section_count: u32,
      pub section_table_offset: u32, // 相对 StubConfig 的偏移
      pub vm_table_offset: u32,      // VM 字节码索引表偏移
      pub vm_count: u32,
      pub chacha_key: [u8; 32],
      pub chacha_nonce: [u8; 12],
      pub stub_code_crc32: u32,
  }

  #[repr(C)]
  #[derive(Clone, Copy)]
  pub struct PackedSectionDesc {
      pub virtual_address: u32,
      pub virtual_size: u32,
      pub raw_unpacked_size: u32,
      pub packed_data_offset: u32,   // 相对 StubConfig 的偏移
      pub packed_data_size: u32,
      pub characteristics: u32,      // 用于解压后恢复精确内存权限 (RX/R/RW)
      pub crc32: u32,
  }
  ```

#### [NEW] `crates/aegis-common/src/crypto.rs` & `compress.rs` & `hash.rs`
- `crypto.rs`：纯 `#![no_std]` **ChaCha20** 流加密实现（RFC 8439），支持就地加解密。
- `compress.rs`：纯 `#![no_std]` **LZSS** 压缩（Packer 侧，可放 `alloc` feature 下）与零分配解压（Stub 侧，仅需输入/输出切片）。
- `hash.rs`：编译期 `const fn fnv1a_32_ci`（大小写不敏感，用于 DLL 名匹配）与 `const fn fnv1a_32`（用于 API 名哈希）以及 `crc32` 校验。

#### [NEW] `crates/aegis-common/src/vm_isa.rs`
- 定义 L3 虚拟机的字节码指令集（基于虚拟寄存器 `VReg0..15` + 虚拟栈，支持随机化 Opcode 置换表 `opcode_map: [u8; 32]`）：
  - 数据移动：`VMovRegImm64`、`VMovRegReg`、`VLoadMem64`、`VStoreMem64`、`VPushReg`、`VPopReg`
  - 算术逻辑：`VAdd64`、`VSub64`、`VImul64`、`VXor64`、`VAnd64`、`VOr64`、`VShl64`、`VShr64`、`VNot64`、`VNeg64`
  - 比较与分支：`VCmp64`、`VTest64`、`VJmp`、`VJz`、`VJnz`、`VJl`、`VJge`、`VJg`、`VJle`
  - 控制：`VNop`、`VExit`（退出 VM 并恢复真实寄存器上下文与 RIP）。

---

### Component 2: `aegis-pe`（PE32+ 解析与重构引擎）

不依赖黑盒重打包库，基于 `goblin`（或轻量自研结构体）实现精确可控的 PE32+ 解析、目录分析与二进制重建，并定义 `PeArch` 枚举为未来 x86 留出接口。

#### [NEW] `crates/aegis-pe/src/types.rs`
- 定义 PE DOS/NT/OptionalHeader64/SectionHeader/DataDirectory 等 `#[repr(C)]` 结构与常量，封装 `PeArch::{X64, X86}` 抽象。

#### [NEW] `crates/aegis-pe/src/parser.rs`
- 解析完整 PE32+ 文件：验证 MZ/PE 签名、`IMAGE_FILE_MACHINE_AMD64`、识别 `EXE` vs `DLL`（`IMAGE_FILE_DLL`）、提取全部节区原始数据、全部 16 个 DataDirectory 以及文件末尾的 Overlay 数据。

#### [NEW] `crates/aegis-pe/src/resource.rs`
- 解析 `.rsrc` 资源目录树，实现**选择性资源提取与重建**：保留 `RT_ICON`、`RT_GROUP_ICON`、`RT_VERSION`、`RT_MANIFEST` 等 Windows 系统必需资源，生成紧凑的明文新 `.rsrc` 节。

#### [NEW] `crates/aegis-pe/src/export.rs` & `tls.rs`
- `export.rs`：针对 DLL，将原始导出目录（`IMAGE_EXPORT_DIRECTORY`、函数名表、序号表、地址表、Forwarder 字符串）完整搬迁并重定位 RVA 至新明文节（保留函数 RVA 指向原代码节；因 `DllMain(DLL_PROCESS_ATTACH)` 会先于任何导出函数执行，Stub 在 `DllMain` 阶段完成解密后，宿主调用导出函数即可直接无缝命中）。
- `tls.rs`：检测原 PE 是否存在 TLS 目录；若存在，在加壳后的 PE 中构造新的 TLS 目录，将第一个回调指向 Stub 的 `tls_init_entry`，确保在任何原始 TLS 回调执行前完成内存解密，再由 Stub 顺序调用原回调。

#### [NEW] `crates/aegis-pe/src/rebuilder.rs`
- 构建输出 PE：
  1. 保留原始各节的虚拟地址空间（`VirtualAddress` / `VirtualSize`），将其磁盘 `SizeOfRawData` 置为 `0`（或极小占位），属性设为可写以便 Stub 解密，节数据统一压缩加密后打包进 `.aegis` 节的 payload 中。
  2. 追加 `.aegis` 节（包含：Stub PIC 代码 + `StubConfig` + 加密后的节区数据 + 加密后的 VM 字节码表；**代码与数据分离权限或运行时 `VirtualProtect`，绝不使用 `RWX`**）。
  3. 追加保留的 `.rsrc`（若有）与 `.edata`（DLL 导出表，若有）以及极简伪装导入表（仅保留 `kernel32.dll` 的 `LoadLibraryA` / `GetProcAddress` 避免空导入表触发系统拒绝加载或杀软强启发告警）。
  4. 更新 `AddressOfEntryPoint`、`SizeOfImage`、`DataDirectory`（清空 `Security` / `BoundImport` / `Debug`，更新 `Resource` / `Export` / `TLS` / `Import`）、重算 PE `CheckSum`，并在文件末尾原样追加原始 Overlay 数据。

---

### Component 3: `aegis-vm` & `aegis-sdk`（L3 SDK 标记与自定义 VM 原型）

#### [NEW] `crates/aegis-sdk/include/aegis_sdk.h` & `crates/aegis-sdk/src/lib.rs`
- 提供 C 与 Rust 均可直接使用的标记宏：
  - `AEGIS_VM_START`：发射一段在未加壳时可安全无副作用执行的 16 字节唯一特征序列（例如 `jmp +14; .ascii "AEGIS_VM_START"`），保证原始程序不加壳也能正常运行！
  - `AEGIS_VM_END`：发射对应的 16 字节结束标记（`jmp +14; .ascii "AEGIS_VM_END__"`）。

#### [NEW] `crates/aegis-vm/src/scanner.rs`
- 扫描原始 PE 的可执行节区（如 `.text`），定位配对的 `AEGIS_VM_START` ~ `AEGIS_VM_END` 字节区间与对应 RVA。

#### [NEW] `crates/aegis-vm/src/lifter.rs` & `compiler.rs`
- 使用 `iced-x86` 反汇编标记区间内的 x64 指令序列。
- **Lifter**：将受支持的 x64 指令（`mov`, `add`, `sub`, `imul`, `xor`, `and`, `or`, `shl`, `shr`, `not`, `neg`, `cmp`, `test`, `jcc`, `jmp`, `lea` 简单形式等）翻译为 `aegis-common::vm_isa` IR，自动处理区间内相对跳转目标重映射。
- **Compiler**：为每个保护块生成随机化的 Opcode 映射表，序列化字节码并使用 ChaCha20 加密。
- **Patcher**：在原始 `.text` 的 `AEGIS_VM_START` 位置覆写跳板指令：
  ```asm
  push <vm_block_id>
  jmp  <stub_vm_entry_rva>   ; 相对跳转至 .aegis 节中的 VM 入口
  ; 剩余字节用随机花指令/INT3 填充，彻底抹除原始代码
  ```

---

### Component 4: `aegis-stub`（纯 Rust `#![no_std]` PIC 运行时加载器）

#### [NEW] `crates/aegis-stub/Cargo.toml` & `stub.ld`
- `#![no_std]` + `#![no_main]`，`panic = "abort"`，`opt-level = "s"`，`lto = true`。
- 自定义链接脚本 `stub.ld` 确保入口点 `_aegis_entry` 位于偏移 `0x0`，紧随 `.text*` 与 `.rodata*`，末尾导出符号 `_aegis_config_anchor` 供 Packer 拼接 `StubConfig` 与 Payload。

#### [NEW] `crates/aegis-stub/src/entry.rs`
- 使用 `core::arch::global_asm!` 编写 Windows x64 ABI 入口跳板：
  - `_aegis_entry`：保存参数寄存器（`rcx, rdx, r8` —— 对 `DllMain(hinstDLL, fdwReason, lpvReserved)` 至关重要！）、保存上下文、调用 Rust `stub_main(image_base, config_ptr)`、恢复寄存器并 `jmp rax` 跳回原始 OEP / `DllMain`。
  - `_aegis_tls_entry`：TLS 回调入口，提前触发解密初始化。
  - `_aegis_vm_entry`：保存全部通用寄存器（`rax..r15`）和 `rflags` 到栈上的 `VmContext` 结构，调用 Rust `vm_dispatch(ctx, vm_block_id, config_ptr)`，恢复上下文并跳转到 `AEGIS_VM_END` 之后的原指令继续执行。

#### [NEW] `crates/aegis-stub/src/peb.rs` & `loader.rs`
- `peb.rs`：通过 `gs:[0x60]` 读取 64 位 `PEB`，遍历 `InMemoryOrderModuleList`，用 `fnv1a_32_ci` 定位 `kernel32.dll` / `ntdll.dll`，解析导出表获取 `VirtualProtect`、`LoadLibraryA`、`GetProcAddress`、`RtlAddFunctionTable`、`ExitProcess` 等函数指针。
- `loader.rs`：
  - **幂等初始化**：使用静态原子状态（位于 `.aegis` 尾部可写数据页或通过 `VirtualProtect` 临时写入）确保 DLL 的多次 `DllMain` 调用（如 `THREAD_ATTACH`、`PROCESS_DETACH`）或 TLS + OEP 双触发时**只执行一次解密**。
  - **基础反调试**：检查 `PEB.BeingDebugged` 与 `PEB.NtGlobalFlag & 0x70`（可由 CLI 开关控制，方便测试）。
  - **节区还原**：`VirtualProtect` 设为 `PAGE_READWRITE` -> ChaCha20 解密 -> LZSS 解压 -> CRC32 校验 -> 按原始 `Characteristics` 恢复为 `PAGE_EXECUTE_READ` / `PAGE_READONLY` / `PAGE_READWRITE`（严格 W^X）。
  - **重定位 / IAT / `.pdata` 修复**：应用 `IMAGE_REL_BASED_DIR64`，填充原始 IAT（支持按名与按序号导入），调用 `RtlAddFunctionTable` 注册原异常表。

#### [NEW] `crates/aegis-stub/src/vm_interp.rs`
- 纯 `#![no_std]` 虚拟机解释器：根据 `vm_block_id` 定位加密字节码 -> 在栈上临时解密 -> 解码随机化 Opcode -> 在 `VmContext` 上解释执行 -> 更新 `rflags` 与目标 `rip`（指向 `AEGIS_VM_END` 后方）。

---

### Component 5: `aegis-cli` 与构建脚本

#### [NEW] `scripts/build_stub.sh`
- 使用 `cargo build --release --target x86_64-pc-windows-gnu` 编译 `aegis-stub`，再用 `x86_64-w64-mingw32-objcopy -O binary` 提取纯净的扁平 PIC 二进制 `stub_x64.bin` 及关键入口偏移量表（`_aegis_entry`、`_aegis_tls_entry`、`_aegis_vm_entry`）。

#### [NEW] `crates/aegis-cli/src/main.rs`
- 基于 `clap` 提供专业 CLI 接口：
  - `aegis-pack protect <input> -o <output> [--anti-debug] [--vm] [--no-compress] [--keep-overlay]`
  - `aegis-pack inspect <input>`（输出 PE 结构摘要、检测到的 `AEGIS_VM_START/END` 区域与兼容性提示）

---

## Verification Plan

### Automated Tests

1. **单元测试（纯 Rust，跨平台运行）**：
   ```bash
   cargo test --workspace
   ```
   - `aegis-common`：ChaCha20 加密/解密（对照 RFC 8439 测试向量）、LZSS 压缩/解压往返测试（空数据、高重复、随机高熵数据）、CRC32 与 FNV-1a 哈希测试。
   - `aegis-pe`：PE32+ 解析与重构结构完整性校验（验证节区对齐、`SizeOfImage`、CheckSum、`.rsrc` 保留、Export 表 RVA 正确性）。
   - `aegis-vm`：针对构造的 x64 汇编片段测试 `AEGIS_VM_START/END` 扫描、Lifting、随机 Opcode 编码及 VM 解释器执行结果与原生 x64 语义一致性比对。

2. **端到端 Windows x64 编译与 Wine 运行验证**：
   - 使用 `x86_64-w64-mingw32-gcc` / `g++` 编译 3 个真实 Windows x64 测试样例（存放在 `tests/fixtures/`）：
     1. **`sample_exe.exe`**：包含 ASLR、TLS 回调、C++ `try/catch` 异常、自定义资源以及被 `AEGIS_VM_START` / `AEGIS_VM_END` 保护的核心计算函数（例如密钥校验/斐波那契/哈希计算），验证加壳前与加壳后输出完全一致。
     2. **`sample_dll.dll`**：包含 `DllMain`、多个导出函数（含 VM 保护的导出函数）、ASLR 重定位与全局变量。
     3. **`dll_host.exe`**：同时测试**静态导入**与 **`LoadLibraryA` + `GetProcAddress` 动态加载**加壳后的 `sample_dll.dll`，校验导出函数返回值。
   - 执行加壳并验证：
     ```bash
     # 1. 构建 Stub 与 CLI
     ./scripts/build_stub.sh
     cargo build --release -p aegis-cli

     # 2. 对 EXE 和 DLL 加壳（开启压缩、加密与 L3 VM）
     ./target/release/aegis-pack protect tests/fixtures/bin/sample_exe.exe -o /tmp/sample_exe_packed.exe --vm
     ./target/release/aegis-pack protect tests/fixtures/bin/sample_dll.dll -o /tmp/sample_dll_packed.dll --vm

     # 3. 静态结构验证（确认无 RWX 节区、原代码已被加密/VM 抹除）
     ./target/release/aegis-pack inspect /tmp/sample_exe_packed.exe

     # 4. 在 Wine64 下端到端运行并比对退出码与 stdout
     WINEDEBUG=-all wine64 /tmp/sample_exe_packed.exe
     WINEDEBUG=-all wine64 tests/fixtures/bin/dll_host.exe /tmp/sample_dll_packed.dll
     ```

### Manual Verification
- 用户后续可将构建出的 `/tmp/sample_exe_packed.exe` 和 `/tmp/sample_dll_packed.dll` 拷贝至原生 Windows 10/11 环境运行，并使用 `PE-bear` / `Detect It Easy (DIE)` / `x64dbg` 检查节区属性、导入表、资源图标及 VM 保护区的反汇编效果。
