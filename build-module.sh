#!/bin/bash
# 在 CI 里构建 kernelsu.ko（5.4.210 holi 底座 + 伪造 vermagic）
# 目录假设：
#   $PWD/kernel     vivo 内核树
#   $PWD/ksu        本 KSU 模块源码（sukisu kernel/ 的内容）
#   $PWD/toolchain  clang-r383902b / aarch64-linux-android-4.9 / x86_64-linux-glibc2.17-4.8
set -euo pipefail

ROOT=${ROOT:-$PWD}
KERNEL_DIR=${KERNEL_DIR:-$ROOT/kernel}
KSU_DIR=${KSU_DIR:-$ROOT/ksu}
OUT=${OUT:-$ROOT/out}
TC=${TC:-$ROOT/toolchain}
KREL="5.4.281-qgki-g7c719d840c5e"

export PATH="$TC/clang-r383902b/bin:$TC/aarch64-linux-android-4.9/bin:$TC/x86_64-linux-glibc2.17-4.8/bin:$PATH"
export LC_ALL=C

# 原项目用 aarch64-linux-gnu-，但 AOSP 那份工具链只提供 aarch64-linux-android-*，
# 这里补一组别名，命令参数就能和原项目完全一致
TCBIN="$TC/aarch64-linux-android-4.9/bin"
if [ -d "$TCBIN" ]; then
  for t in as ld objcopy ar nm strip; do
    [ -e "$TCBIN/aarch64-linux-gnu-$t" ] || \
      ln -sf "aarch64-linux-android-$t" "$TCBIN/aarch64-linux-gnu-$t" 2>/dev/null || true
  done
fi

MAKE_ARGS=(
  O="$OUT" ARCH=arm64
  CROSS_COMPILE=aarch64-linux-gnu-
  CLANG_TRIPLE=aarch64-linux-gnu-
  CC=clang LD=ld.lld AR=llvm-ar NM=llvm-nm
  OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump STRIP=llvm-strip
)

echo "== [1/6] 生成配置"
cd "$KERNEL_DIR"

# 用真机 /sys/kernel/kheaders.tar.xz 覆盖 include/。
# vivo 5.4.281 给 rw_semaphore / mutex 加了 CONFIG_RSC_LOCK_BOOST 字段
# （struct inode 的 i_rwsem 因此 +0x10，struct module 的 param_lock +0x10 并因
# cacheline 对齐到 0x3c0），5.4.210 树没有这些东西，必须用真机头。
KH="$ROOT/kheaders.tar.xz"
if [ -f "$KH" ]; then
  echo "-- 应用真机 kheaders: $KH"
  KH_TMP="$(mktemp -d)"
  tar -xJf "$KH" -C "$KH_TMP"
  cp -a "$KH_TMP/include/." "$KERNEL_DIR/include/"
  cp -a "$KH_TMP/arch/arm64/include/." "$KERNEL_DIR/arch/arm64/include/"
  # O= 构建要求源码树干净；这两处由 objtree 重新生成，不能留在源码树里
  rm -rf "$KERNEL_DIR/include/config" "$KERNEL_DIR/arch/arm64/include/generated"
  rm -rf "$KH_TMP"
  # 保留 include/generated/autoconf.h（真机 config，含 5.4.210 Kconfig 不认识的
  # CONFIG_RSC_* / CONFIG_FCACHE_CTRL 等），源码 include 优先于 objtree include
  echo "-- kheaders overlay done"
else
  echo "!! 缺少 $KH，无法用 5.4.281 真机头编译，停止"
  exit 2
fi

# 源码包是 5.4.210，真机是 5.4.281：把 SUBLEVEL 改掉，vermagic 才能对上
sed -i 's/^SUBLEVEL = .*/SUBLEVEL = 281/' Makefile
grep -E '^(VERSION|PATCHLEVEL|SUBLEVEL) =' Makefile

mkdir -p "$OUT"

# 优先用真机 /proc/config.gz（user 版内核，无 lockdep），
# 否则退回 vivo 的 debug defconfig（会多出 LOCKDEP 等，符号与真机对不上）
if [ -f "$ROOT/z7x.config" ]; then
  echo "-- 使用真机 config"
  cp "$ROOT/z7x.config" "$OUT/.config"
  # 5.4.281 的 uapi binder.h 里有 CONFIG_RSC_* 的 #ifdef，210 的
  # headers_install.sh 泄漏检查会直接失败；模块编译不需要安装 uapi 头。
  scripts/config --file "$OUT/.config" -d HEADERS_INSTALL
  make "${MAKE_ARGS[@]}" olddefconfig
else
  echo "-- 使用 holi-qgki-debug_defconfig"
  make "${MAKE_ARGS[@]}" vendor/holi-qgki-debug_defconfig
fi

echo "== [2/6] 伪造 vermagic + 打开 CONFIG_KSU=m"
scripts/config --file "$OUT/.config" \
  -d LOCALVERSION_AUTO \
  --set-str LOCALVERSION "-qgki-g7c719d840c5e" \
  -e MODULES
grep -q '^CONFIG_KSU=' "$OUT/.config" || echo 'CONFIG_KSU=m' >> "$OUT/.config"

make "${MAKE_ARGS[@]}" olddefconfig

echo "-- 关键配置"
grep -E '^CONFIG_(CFI_CLANG|CFI_CLANG_SHADOW|SHADOW_CALL_STACK|LTO_CLANG|THINLTO|MODVERSIONS|KALLSYMS_ALL|KPROBES|MODULE_SIG|ARCH_HOLI)=' "$OUT/.config" || true

make "${MAKE_ARGS[@]}" modules_prepare -j"$(nproc)"

# modules_prepare 不生成 SELinux 的 flask.h / av_permissions.h。
# KSU 里 objsec.h 用 #include "flask.h" 找同目录，所以必须生成到源码目录。
echo "-- 生成 SELinux 头文件"
make "${MAKE_ARGS[@]}" scripts/selinux/genheaders -j"$(nproc)" || true
GEN="$OUT/scripts/selinux/genheaders/genheaders"
[ -x "$GEN" ] || GEN="$KERNEL_DIR/scripts/selinux/genheaders/genheaders"
if [ -x "$GEN" ]; then
  "$GEN" "$KERNEL_DIR/security/selinux/include/flask.h" \
         "$KERNEL_DIR/security/selinux/include/av_permissions.h"
  ls -l "$KERNEL_DIR/security/selinux/include/"*.h | head -5
else
  echo "genheaders 未生成，SELinux 相关源码可能编不过"
fi

echo "== [3/6] KERNELRELEASE = $(make O="$OUT" --no-print-directory -s kernelrelease)"
test "$(make O="$OUT" --no-print-directory -s kernelrelease)" = "$KREL" \
  || { echo "vermagic 版本不匹配，停止"; exit 3; }

echo "== [4/6] 编译模块"
cd "$KSU_DIR"
make -C "$KERNEL_DIR" \
  ARCH=arm64 CC=clang LD=ld.lld AR=llvm-ar NM=llvm-nm \
  OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump STRIP=llvm-strip \
  CROSS_COMPILE=aarch64-linux-gnu- CLANG_TRIPLE=aarch64-linux-gnu- \
  O="$OUT" M="$PWD/src/kernel" KSU54_KSU_VERSION=32767 CONFIG_KSU=m modules -j"$(nproc)"


echo "== [4b] 编译冒烟测试模块 testmod/tst.ko"
make -C "$KERNEL_DIR" \
  ARCH=arm64 CC=clang LD=ld.lld AR=llvm-ar NM=llvm-nm \
  OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump STRIP=llvm-strip \
  CROSS_COMPILE=aarch64-linux-gnu- CLANG_TRIPLE=aarch64-linux-gnu- \
  O="$OUT" M="$ROOT/testmod" modules -j"$(nproc)"
cp "$ROOT/testmod/tst.ko" "$ROOT/tst_ver.ko"
llvm-strip --strip-debug "$ROOT/tst_ver.ko" || true
cp "$ROOT/testmod/tst.ko" "$ROOT/tst.ko"
python3 "$ROOT/empty_versions.py" "$ROOT/tst.ko" || true
llvm-strip --strip-debug "$ROOT/tst.ko" || true
strings "$ROOT/tst.ko" | grep '^vermagic=' || true
ls -l "$ROOT/tst.ko"

echo "== [5/6] 清 __versions + strip"
KO="$KSU_DIR/src/kernel/kernelsu.ko"
[ -f "$KO" ] || { echo "没有产出 kernelsu.ko"; exit 4; }
python3 "$ROOT/empty_versions.py" "$KO"
llvm-strip --strip-debug "$KO" || true

echo "== [6/6] 校验"
strings "$KO" | grep '^vermagic=' || true
echo "-- 未定义符号清单（设备端需全部可解析）"
llvm-nm -u "$KO" | awk '{print $2}' | sort -u > "$ROOT/undef.txt"
wc -l < "$ROOT/undef.txt"
ls -l "$KO"
