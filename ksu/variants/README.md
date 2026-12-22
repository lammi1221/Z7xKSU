# sucompat 两个版本（2026-12-23）

- `sucompat_z5_strict.c`：严格照抄版。
  来源：KernelSU v3.3.2 `kernel/feature/sucompat.c` 原文
  + `refs/A-z5/patches/sucompat-5.4-execve-fix.patch` 原补丁。
  与原文的唯一符号适配：`ksu_syscall_table_orig` → 本树快照名 `ksu_syscall_table`。
  `KSU_54` 条件由 `Makefile` 的 `ccflags-y += -DKSU_54` 打开。
  没有 `SUC_STEP` 埋点、没有 `ksu_call_orig_syscall` raw blr、
  没有跳过 `kern_path` 的 `ksu_ksud_present`；路径为 `/data/adb/ksud`。
- `sucompat_diag.c`：诊断测试版。
  路径替换已改为上游 `ksud_user_path()`；仍保留同步写盘的 `SUC_STEP`、
  用 raw blr 调 `__arm64_sys_execve`、以及跳过 init `kern_path` 的处理。

切换（在 ksu/ 目录执行）：

    ./variants/switch.sh strict   # 严格版
    ./variants/switch.sh diag     # 诊断版

两版都要求设备上存在 `/data/adb/ksud`。
