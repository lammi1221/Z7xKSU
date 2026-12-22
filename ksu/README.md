# 面向 OPPO Reno7 5G（PFJM10）的 KernelSU 3.3.2 移植

本目录是 KernelSU v3.3.2 针对本机内核 `5.4.254-qgki-gaa96eae94d32` 的移植，以运行时内核模块（late-load）加载，不改动 boot.img / 任何分区。

## 文件放置（重要）

`kernelsu.ko` 放在 `/data/local/tmp/` **根目录**（固定路径）：

```
/data/local/tmp/ghostlock54
/data/local/tmp/kernelsu.ko
```

KernelSU 加载逻辑已集成进 `ghostlock54` 本体，**不再需要任何 sh 脚本**。
`ghostlock54` 提权成功后自动：解析 `kallsyms_lookup_name` → `insmod` 模块 →
完成后提示手动打开 KernelSU Manager。

## 配合 GhostLock54 使用

- **当前版本（v7.0+）**：运行 `ghostlock54`（`-h/--help` 查看帮助），
  exploit 自动完成提权 + 加载模块，结束后提示手动打开 KernelSU Manager。在 Manager 里给需要的 app 授权后，
  任意已授权 app 的终端里 `su` 即可得到 `u:r:ksu:s0` 的 root shell。
- **v6.x 及以下**：`ghostlock54` 自动执行 `/data/local/tmp/load_ksu_54.sh`（脚本已从本仓库移除，仅历史发行版保留）。

模块是**运行时加载**，重启后需要重新跑一次加载流程（当前版本重新跑 `ghostlock54`）。

## 文件

| 文件 | 说明 |
|---|---|
| `kernelsu.ko` | 预编译模块（KSU_VERSION 32767，uapi 7） |
| `SUMMARY_5.4_KSU.md` | 完整移植记录（所有坑与修复，中文） |
| `src/` | 模块源码（派生自 KernelSU，GPL-2.0） |
| `build.sh` | 交叉编译脚本（需要配套内核源码树） |

## 加载行为（ghostlock54 内置）

1. 默认模式提权成功后释放内嵌的 `kernelsu.ko` 到 `/data/local/tmp/kernelsu.ko`
   （已存在则跳过，`-f` 覆盖）
2. `/sys/module/kernelsu` 已存在 → 跳过加载（不卸载、不杀进程）
3. 否则 `finit_module(fd, "kln=0x<runtime_text+0x368354> level=3")`，
   `kln` 由 exploit 泄漏的 text base 直接算出，不读 `/proc/kallsyms`、不需要 root shell
4. 加载失败时回退到一个临时 root shell，退出后按失败状态返回；成功后提示手动打开 KernelSU Manager

## 稳定性说明（重要）

- **5.4 模块支持同一 boot 内安全 rmmod / insmod 重载**：
  - syscall 钩子使用永久 CFI-slot gate（卸载时清空 fn、等待在途 wrapper 与 task_work 后恢复原 stub），
    修复了此前 `in_group_p` 访问已释放模块内存的卸载竞态。
  - root cred 的 `group_info` 改用内核 `init_groups`（取不到时回退 `groups_alloc(0)`），不再指向模块静态
    `root_groups`，修复卸载后 root shell 下一次 fork 在 `prepare_creds()` 中的 UAF panic。
  - 退出路径只注销真正注册过的 `sys_enter` tracepoint；5.4 不注册该 tracepoint，因此消除 `rmmod` 时的
    `tracepoint.c:321` WARNING。
  - 卸载前确保没有 KSU fd 持有者（KSU Manager、zygiskd 等），否则 `rmmod` 会因引用数非 0 返回 busy。
  - 同一 boot 内重载可复用当前 `kln`：

    ```sh
    rmmod kernelsu
    insmod /data/local/tmp/kernelsu.ko kln=0x... level=3
    ```

- OPLUS vendor 文本补丁（kill/printk NOP、branch bypass）在 rmmod 后不会还原；重装时 kill site 扫描不到会打印一次
  `ksu54: oplus_invoke_syscall kill site not found`，属预期，比较仍被跳过。要恢复厂商原始内核状态
  （含 SELinux 注入的 ksu 域）仍需重启；正常使用仍在重启后重新跑 `ghostlock54`。
- 旧版加载脚本（`kernelsu.sh` + `am force-stop/start`）已移除；当时关于 `am` 重定向的节奏
  教训保留在此仅作历史参考，当前由 `ghostlock54` 内部 `finit_module` 加载，不重启 Manager 进程。

## SELinux 模式

- 默认 `enforce`（加载成功后 `setenforce 1`）
- 需要保持当前模式时（如 exploit 破坏过 SELinux 状态、或不想强制）：

  ```sh
  /system/bin/insmod /data/local/tmp/kernelsu.ko kln=0x... level=3 permissive=1
  ```

- 强制模式下，`u:r:kernel:s0` 的 shell 不能执行 `/system/bin` 下的命令（会被拒绝终止）。规避方式：
  - **默认模式**：不依赖 exploit 原地 shell，直接用 KernelSU 的 `su` 拿 `u:r:ksu:s0`；
  - **`-s/--shell`**：exploit 不 setcon，保持 `u:r:kernel:s0`（提权阶段已切 permissive），直接起 root shell（不加载模块）；也可手动 `runcon u:r:shell:s0 sh 脚本`，或 `permissive=1` 加载模块。

## 关键实现（详见 SUMMARY_5.4_KSU.md）

- vendor 内核未导出 `kallsyms_lookup_name` / `security_load_policy` / `policydb_*` / `avtab_*` / `hashtab_*` 等 → 全部用 kln 地址 + 内联 asm `blr` 蹦床调用（同时绕过 KernelCFI）
- 通过永久 CFI-slot gate 挂钩 execve/execveat/newfstatat/faccessat/setresuid（`sys_call_table` 仍指向原 `.cfi_jt` stub，只改写 stub 的 B 跳板），规避 5.4 上 tracepoint 方案对 usap64 的崩溃，并支持安全卸载/重载
- 修复 `strncpy_from_user_nofault` 参数顺序（否则终端里 `su` 永远 not found）
- 5.4 原生 sepolicy 注入（`security_read_policy` → `policydb_read` → 加规则 → `policydb_write` → `security_load_policy`），真正生成 `u:r:ksu:s0` 域
- 绕开 ColorOS 隐藏内核反提权：`oplus_root_check_succ` 入口改 `ret`，`oplus_invoke_syscall` 的 kill/printk 改 NOP，并把 uid/euid/fsuid 比较总入口分支改为无条件跳过（全局生效，vendor 代码仍在但不可达）
- su 后端使用 Manager APK 目录下的 `lib/arm64/libksud.so`

## 许可

模块源码派生自 [KernelSU](https://github.com/tiann/KernelSU)（GPL-2.0），`src/` 下各文件保留上游 SPDX 头。按 GPL-2.0 分发。