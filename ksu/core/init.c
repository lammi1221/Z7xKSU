#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/moduleparam.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "hook/syscall_hook_manager.h"
#include "hook/lsm_hook.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "hook/syscall_hook.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/avc_spoof.h"
#include "feature/uts_spoof.h"
#include "feature/shell_su_adb_only.h"
#include "feature/module_blacklist.h"
#include "infra/symbol_resolver.h"
#include "preinit/preinit.h"
#include "extension/extension.h"

#include "infra/kprobe_lookup.h"
void ksu_mark(const char *msg);
#define KSU_STEP(x) do { ksu_mark(x); pr_info("KSUSTEP: %s\n", x); } while (0)

#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
#include <asm/cpufeature.h>
#include <linux/version.h>
#ifndef X86_FEATURE_INDIRECT_SAFE
#error "FATAL: Your kernel is missing the indirect syscall bypass patches!"
#endif
#endif

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. linegaeOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) &&                                                                                  \
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    /* Try to get a semi random initial value. */
    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\n"
        "bl ksu_setup_stack_chk_guard;\n"
        "mov x30, x19;\n"
        "b kernelsu_init;\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;
bool ksu_late_loaded;

#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

#ifdef MODULE
bool ksu_bundled = false;
module_param_named(bundled, ksu_bundled, bool, 0);
#endif

static char *spoof_release = NULL;
module_param(spoof_release, charp, 0);

static char *spoof_version = NULL;
module_param(spoof_version, charp, 0);

/* RMX3361: the exploit leaves SELinux permissive, and this build compiles out
 * the in-kernel policydb surgery (5.4 has no struct selinux_policy), so do not
 * flip the system back to enforcing behind the user's back. */
static bool ksu_force_enforce = false;
module_param_named(force_enforce, ksu_force_enforce, bool, 0);

/* Smoke-test switch: load the module without touching any kernel text
 * (no sys_call_table patch, no LSM slot patch, no avc spoof). Used to tell a
 * plain load problem apart from a hook-patching problem on a device where a
 * panic costs a full reboot. */
static bool ksu_init_completed;
static int ksu_noextra;
module_param_named(noextra, ksu_noextra, int, 0);

static int ksu_safe_mode;
module_param_named(safe, ksu_safe_mode, int, 0);
static bool ksu_hooks_inited;

int __init kernelsu_init(void)
{
    int ret;

    pr_info("welcome to KernelSU version " __stringify(KERNEL_SU_VERSION) ", package name " KSU_PACKAGE_NAME "\n");
#if defined(__x86_64__) && !defined(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER)
    // If the kernel has the hardening patch, X86_FEATURE_INDIRECT_SAFE must be set
    if (!boot_cpu_has(X86_FEATURE_INDIRECT_SAFE)) {
        pr_alert("*************************************************************");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("**                                                         **");
        pr_alert("**        X86_FEATURE_INDIRECT_SAFE is not enabled!        **");
        pr_alert("**      KernelSU will abort initialization to prevent      **");
        pr_alert("**                     kernel panic.                       **");
        pr_alert("**                                                         **");
        pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
        pr_alert("*************************************************************");
        return -ENOSYS;
    }
#endif

#ifdef MODULE
    ksu_late_loaded = (current->pid != 1);
#else
    ksu_late_loaded = false;
#endif

#ifdef CONFIG_KSU_DEBUG
    pr_alert("*************************************************************");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("**                                                         **");
    pr_alert("**         You are running KernelSU in DEBUG mode          **");
    pr_alert("**                                                         **");
    pr_alert("**     NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE NOTICE    **");
    pr_alert("*************************************************************");
#endif
    if (allow_shell) {
        pr_alert("shell is allowed at init!");
    }

    KSU_STEP("init: enter");
    ksu_kprobe_warmup();
    KSU_STEP("init: warmup done");
    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\n");
        return -ENOSYS;
    }

    KSU_STEP("init: creds ok");
    pr_info("initializing symbol resolver\n");
    ksu_init_symbol_resolver();
    KSU_STEP("init: resolver");

    if (ksu_safe_mode >= 2) {
        KSU_STEP("init: minimal mode, stop here");
        return 0;
    }

    ret = ksu_selinux_inode_init();
    if (ret) {
        put_cred(ksu_cred);
        ksu_cred = NULL;
        return ret;
    }

    if (spoof_release || spoof_version) {
        ksu_spoof_version(spoof_release, spoof_version);
    }

    if (ksu_safe_mode) {
        pr_info("SAFE MODE: no syscall table patch, no LSM hook patch\n");
    } else {
        KSU_STEP("init: kprobes begin");
        ksu_syscall_hook_init();
        KSU_STEP("init: kprobes done");
    }

    KSU_STEP("init: feature");
    ksu_feature_init();
    if (!ksu_noextra) {
        KSU_STEP("init: sulog");
        ksu_sulog_init();
        KSU_STEP("init: adb_root");
        ksu_adb_root_init();
    }
    ksu_lsm_hook_init();
    ksu_selinux_hide_init();
    /* avc_spoof installs a kprobe on slow_avc_audit, which runs on every
     * SELinux denial; on this vendor kernel that hangs the box (PMIC watchdog
     * reset) as soon as an app starts. Disabled for good. */
    pr_info("avc_spoof: disabled on this build\n");
    ksu_shell_su_adb_only_init();

    KSU_STEP("init: supercalls");
    ksu_supercalls_init();
    KSU_STEP("init: app_profile");
    ksu_app_profile_init();
    KSU_STEP("init: extension");
    ksu_extension_init();
    ksu_extension_register_all();
    KSU_STEP("init: extension registered");

    if (ksu_late_loaded) {
        pr_info("late load mode, skipping kprobe hooks\n");

        KSU_STEP("late: rules+sid");
        apply_kernelsu_rules();
        cache_sid();
        KSU_STEP("late: setup_ksu_cred");
        setup_ksu_cred();

        // Grant current process (ksud late-load) root
        // with KSU SELinux domain before enforcing SELinux, so it
        // can continue to access /data/app etc. after enforcement.
        KSU_STEP("late: escape_to_root_for_init");
        escape_to_root_for_init();

        KSU_STEP("late: allowlist");
        ksu_allowlist_init();
        KSU_STEP("late: allowlist init done");
        ksu_load_allow_list();
        KSU_STEP("late: allowlist loaded");
        ksu_dynamic_manager_load();
        KSU_STEP("late: dynamic manager done");

        if (!ksu_safe_mode) {
            ksu_syscall_hook_manager_init();
            KSU_STEP("late: hook manager done");
            ksu_hooks_inited = true;
        }

        ksu_throne_tracker_init();
        KSU_STEP("late: throne done");
        KSU_STEP("late: observer_init");
        ksu_observer_init();
        if (!ksu_noextra) {
            KSU_STEP("late: file_wrapper_init");
            ksu_file_wrapper_init();
        }

        ksu_boot_completed = true;
        KSU_STEP("late: track_throne");
        track_throne(false);
        KSU_STEP("late: track_throne done");


        KSU_STEP("late: feature_apply_forced");
        ksu_feature_apply_forced();
        KSU_STEP("late: extension_apply_forced");
        ksu_extension_apply_forced();

        if (ksu_force_enforce && !getenforce()) {
            pr_info("Permissive SELinux, enforcing\n");
            setenforce(true);
        } else {
            pr_info("leaving SELinux as-is (force_enforce=%d)\n", ksu_force_enforce);
        }

    } else {
        ksu_syscall_hook_manager_init();

        ksu_allowlist_init();

        ksu_throne_tracker_init();

        ksu_ksud_init();

        ksu_preinit_init();

        ksu_file_wrapper_init();
    }

    KSU_STEP("init: done");
    ksu_init_completed = true;
#ifdef MODULE
#ifndef CONFIG_KSU_DEBUG
    kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
#endif
    return 0;
}

void __exit kernelsu_exit(void)
{
    /* A partial init (safe=2, or an early abort) leaves most subsystems
     * uninitialised; tearing them down crashes the kernel, so leak instead. */
    if (!ksu_init_completed) {
        pr_info("partial init, skipping teardown\n");
        return;
    }

    KSU_STEP("exit: begin");

    // Phase 1: Stop all hooks first to prevent new callbacks
    if (ksu_hooks_inited)
        ksu_syscall_hook_manager_exit();

    ksu_supercalls_exit();

    if (!ksu_late_loaded) {
        ksu_ksud_exit();
        ksu_preinit_exit();
    }

    // Wait for any in-flight RCU readers (e.g. handler traversing allow_list)
    synchronize_rcu();

    // Phase 2: Now safe to release data structures
    ksu_observer_exit();

    ksu_throne_tracker_exit();

    ksu_allowlist_exit();

    ksu_shell_su_adb_only_exit();
    /* avc_spoof never initialised */
    ksu_selinux_hide_exit();
    ksu_lsm_hook_exit();
    ksu_adb_root_exit();
    ksu_sulog_exit();
    ksu_feature_exit();
    ksu_module_blacklist_exit();
    ksu_extension_exit();

    put_cred(ksu_cred);
}

#if NEED_OWN_STACKPROTECTOR
module_init(kernelsu_init_early);
#else
module_init(kernelsu_init);
#endif
module_exit(kernelsu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("weishu");
MODULE_DESCRIPTION("Android KernelSU");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
