# OPPO Reno7 5G（PFJM10）KernelSU 3.3.2 移植记录

本目录是 KernelSU v3.3.2 针对本机内核 `5.4.254-qgki-gaa96eae94d32` 的移植，
以运行时内核模块（late-load）方式加载，不改动 boot.img / 任何分区。

## 文件放置（重要）

三个文件统一放在 `/data/local/tmp/` **根目录**，不要放子目录，也不要放 `/storage/emulated/0/Download/`：

```
/data/local/tmp/ghostlock54
/data/local/tmp/kernelsu.ko
```

`ghostlock54` 内部直接解析 `kallsyms_lookup_name` 并加载
`/data/local/tmp/kernelsu.ko`（固定路径）。
旧文档里的 `/data/local/tmp/kernelsu/...` 子目录写法和 `/storage/emulated/0/Download/...`
写法均已废弃。

## 交付物

| 文件 | 说明 |
|---|---|
| `kernelsu.ko` | 预编译模块（KSU_VERSION 32767，uapi 7），放 `/data/local/tmp/` |
| `SUMMARY_5.4_KSU.md` | 本文件，移植全过程与踩坑记录 |
| `src/` | 模块源码（派生自 KernelSU，GPL-2.0） |
| `build.sh` | 交叉编译脚本（需要配套内核源码树） |

## 每次开机后的加载流程

- **当前版本**：直接跑 `ghostlock54`，exploit 提权成功后**内部直接**加载模块，
  你不需要手动拿 root shell、也不需要任何脚本。
  exploit 加载模块后提示手动打开 KernelSU Manager；在 Manager 里给需要的 app 授权，
  之后任意已授权 app 的终端里 `su` 即可得到 `u:r:ksu:s0` 的 root shell。

  ```sh
  adb shell -t /data/local/tmp/ghostlock54
  ```

- **`-s/--shell`**：`ghostlock54` 会原地弹出 `#` shell（不 setcon，保持 `u:r:kernel:s0`），
  但该模式**不加载 KernelSU**；要在 root shell 里手动加载模块，可在该 shell 内执行：

  ```sh
  insmod /data/local/tmp/kernelsu.ko kln=0x... level=3
  ```

> 需要 exploit 自带 root shell（不加载 KernelSU）时用 `ghostlock54 -s/--shell`；
> 默认模式以 KernelSU late-load 为主路径。

加载行为（全部由 `ghostlock54` 内置完成，无脚本）：
1. 默认模式提权成功后释放内嵌模块到 `/data/local/tmp/kernelsu.ko`
   （已存在则跳过，`-f` 覆盖）
2. 模块已加载（`/sys/module/kernelsu` 存在）→ 跳过（不卸载、不杀进程）
3. 否则 `finit_module`，参数 `kln=0x<runtime_text+0x368354> level=3`：
   `kln` 来自 exploit 的 text base 泄漏，不依赖 `/proc/kallsyms`，也不需要 root shell
4. 加载成功提示手动打开 KernelSU Manager；失败回退临时 root shell 并按失败状态返回

模块是运行时加载，**重启后需重新加载**（重新跑 `ghostlock54` 即可；
或 `ghostlock54 -s` 进 root shell 后手动 insmod）。

## 已验证功能

- 模块加载后：`ksu: applied kernelsu rules on 5.4`（sepolicy 注入成功）
- Manager 识别：`Crowning manager: uid=10264`（官方 3.3.2 APK 签名校验通过）
- Manager 获取 root：ksud 拿 fd → ioctl `GRANT_ROOT`(0x4b01) → escape → 执行 sh（uid 0）
- 已授权 app 终端里 `su` → `uid=0(root) context=u:r:ksu:s0`
- su 后端使用 **Manager APK 目录下的 `lib/arm64/libksud.so`**（不再依赖 /data/adb/ksud）
- 默认 `setenforce 1`（强制模式）；可用 `permissive=1` 参数保持当前模式
- 通过永久 CFI-slot gate 挂钩 execve(221)/execveat(281)/newfstatat(79)/faccessat(48)/setresuid(147)；`sys_call_table` 仍指向原 `.cfi_jt` stub
- 同 boot rmmod/insmod 重载：重载后 su 正常，OPLUS_ROOT_CHECK 日志计数 0

## 5.4 兼容实现要点

1. **符号解析**：vendor 内核未导出 `kallsyms_lookup_name` 等符号。加载时通过
   `kln=` 模块参数传入该函数地址（root 读 /proc/kallsyms 可得），模块内用
   内联 asm `blr` 蹦床调用（同时绕过 KernelCFI 的类型检查）。
2. **栈保护**：`-mstack-protector-guard=sysreg -reg=sp_el0 -offset=1624`
   （offset 来自 kheaders 的 asm-offsets.h），否则 TLS 读取会 panic。
3. **syscall 钩子**：5.4 上 tracepoint + ni-slot 分发方案会导致 usap64 崩溃，
   改为在 CFI jump slot 上安装永久 gate：sys_call_table 条目仍指向原 `.cfi_jt` stub，
   只把 stub 的 B 改跳到常驻 vmalloc gate；内部"调用原始 handler"时走
   `ksu54_orig_table` 快照，避免递归。卸载时等待在途 wrapper 后恢复 stub。
4. **39-bit VA**：页表遍历不处理内核镜像的 PGD 块映射，内核镜像地址改用
   `__pa_symbol()` 取物理地址后走 fixmap 写。
5. **rmmod 崩溃**：`free_module()` 在 sysfs kobject 已删除时崩溃，5.4 跳过
   `kobject_del(&THIS_MODULE->mkobj.kobj)`。
6. **ksud 路径**：加载时由 throne tracker 拿到 Manager base.apk 路径，
   推导 `<apk目录>/lib/arm64/libksud.so` 作为 su 后端；找不到则回退 /data/adb/ksud。
7. **kptr_restrict**：加载脚本临时置 1 解析地址（普通用户不可读、root 可读），
   若读到空值才临时降 0 再读，读完恢复 1。

## sepolicy 注入（生成 u:r:ksu:s0 域）

vendor 策略里没有 `ksu` 域。移植实现了 5.4 原生策略加载
（`selinux/rules54.c` + `selinux/ksu54_secops.c`）：

1. `security_read_policy` 读取当前策略
2. `policydb_read` 反序列化为 policydb
3. 应用 KSU 规则（`ksu_type`/`ksu_allow`/`ksu_typeattribute` 等），
   包括 `ksu`/`ksu_file` 类型、allow-all、以及 servicemanager/logd/system_server 等规则
4. `policydb_write` 序列化
5. `security_load_policy` 加载（内核自行完成 sidtab 转换、策略交换、AVC 重置与通知）

其中约 9 个策略内部函数（`hashtab_insert/search`、`avtab_*`、`ebitmap_*`、
`policydb_read/write`、`security_load_policy` 等）未导出，全部通过 `kln` + `blr`
解析调用；`sepolicy.c` 针对 5.4 的 filename_trans hashtab 布局做了适配。

## ColorOS 隐藏内核反提权（oplus_root_check）绕过

ColorOS 在 kernel 里内置了提权检测，检测到 app uid → 0 会直接杀进程
（这就是此前 Manager root "静默失败"的真正原因）：

- `oplus_root_check_succ`：格式化 payload、printk、kevent 上报（仅上报）
- `oplus_invoke_syscall`（替换 invoke_syscall 的 vendor 函数）：调用上报后
  `mov w0,#9; bl do_group_exit` 杀掉整个线程组

修复（`ksu54_patch_vendor_root_check()`，模块 init 时执行）：
1. 把 `oplus_root_check_succ` 入口补丁为 `ret`
2. 在 `oplus_invoke_syscall` 中定位 `mov w0,#9 + bl` 指令对，替换为两条 NOP
3. 把 kill 前的 `bl printk` 替换为 NOP，消除误报的 `[OPLUS_ROOT_CHECK]` 日志
4. 把 root 检查比较的总入口 `cbz w20,<return>` 改为无条件 `b <return>`：所有 syscall、
   所有 UID 都不再执行 `is_unlocked`、uid/euid/fsuid 比较与 do_group_exit（vendor 代码仍在但不可达）

补丁均通过 `ksu_patch_text`（fixmap + stop_machine）写入，并有回读校验。该文本补丁在模块
rmmod 后保留到重启；同一 boot 重装时 kill site 扫描不到会打印一次 `kill site not found`，属预期。

## sucompat 修复：终端里 `su` 显示 not found

现象：程序直接 exec `/system/bin/su` 能被重定向，但在终端（mksh/bash）里
输入 `su` 提示 "inaccessible or not found"。

原因：shell 先用 `newfstatat("/system/bin/su")` 检查命令是否存在，sucompat
的 stat/faccessat 钩子需要读路径，而 5.4 兼容层 `strncpy_from_user_nofault`
调 `strncpy_from_unsafe_user` 时**参数顺序传反了**（内核原型是
`(char *dst, const void __void *, long)`），读路径失败导致重定向从未发生。

修复：参数改为 `(dst, uaddr, count)`。修复后 stat → faccessat → execve
全链路都会重定向到 ksud，终端里 `su` 正常。

## SELinux 模式

- 模块默认在 init 末尾执行 `setenforce(1)`（强制模式）
- 若需要保持当前模式（例如 exploit 破坏过 SELinux 状态），加载时加：
  `insmod /data/local/tmp/kernelsu.ko kln=0x... level=3 permissive=1`
- 注意：SELinux 强制模式下，**`u:r:kernel:s0` 的 shell 不能执行 /system/bin
  下的命令**（会被拒绝并终止）。规避方式：
  - **默认模式**：不依赖 exploit 原地 shell，直接用 KernelSU 的 `su`
    拿 `u:r:ksu:s0` shell；
  - **`-s/--shell`**：exploit 不 setcon（保持 `u:r:kernel:s0`）并给出 root shell
    （不加载模块），或手动 `runcon u:r:shell:s0 sh 脚本`，或加载时用 `permissive=1`。

## 卸载 / 重载（5.4）

- 同 boot 内可以 `rmmod kernelsu` 后重新 `insmod`；支持安全卸载的修复包括：
  - 永久 CFI-slot gate + 卸载时等待在途 wrapper / task_work 后恢复原 stub；
  - root cred 的 `group_info` 使用内核 `init_groups`（fallback `groups_alloc(0)`），不再引用模块静态对象；
  - 只注销真正注册过的 `sys_enter` tracepoint，消除 rmmod 的 `tracepoint.c:321` WARNING。
- 卸载前需确认模块引用数归零：先强停 KSU Manager 等 ksu fd 持有者（`/proc/modules` 中 kernelsu 的 use count 为 0），否则 `rmmod` 返回 busy。重载复用当前 boot 的 `kln`。
- OPLUS vendor 文本补丁（kill/printk NOP、branch bypass）不会在 rmmod 时还原；要恢复厂商原始内核状态（含 SELinux 注入的 ksu 域）需重启。
- 历史 panic（已修）：直钩 syscall 卸载窗口的 `in_group_p` UAF；卸载后 KSU root shell fork 在 `prepare_creds()` 中访问已卸载模块的 `root_groups`。

## 已知问题 / 注意

- OPLUS vendor 文本补丁在 rmmod 后保留到重启，重装时 kill site 扫描不到属预期；完整恢复厂商状态需重启
- 不改任何分区 / boot.img（BL 锁状态下安全）
- ColorOS 弹出"安全警告"时不要点"立即重启"
- 首次使用前需在 Manager 里给需要的 app 授权