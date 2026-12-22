/* 5.4 SELinux hide.
 *
 * KernelSU 上游的 selinux_hide 依赖 5.6+ 的 selinux_policy 指针替换；本 vendor
 * 5.4 内核的 policydb 内嵌在 selinux_ss 里，没有该包装。这里改用：
 *   1. 模块 init（apply_kernelsu_rules() 之前）用 security_read_policy() 序列化
 *      当前策略，再用 policydb_read() 解析成独立的"干净" policydb
 *   2. kprobe context_struct_compute_av：App 的 AV 计算重定向到干净策略
 *   3. kretprobe security_context_to_sid：干净策略里不存在的 type 返回 -EINVAL
 *   4. kretprobe selinux_kernel_status_page：返回固定 sequence/policyload 的假页
 * root/ksud/Manager 自身豁免；KSU 新增的 ksu 类型超出干净策略范围时自动退回 live。
 *
 * 非导出符号统一走 ksu54_blr()（绕过 KernelCFI）。
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/cred.h>
#include <linux/ptrace.h>
#include <linux/gfp.h>
#include <linux/mm.h>

#include "klog.h"
#include "include/ksu54_syms.h"
#include <security.h>
#include "ss/context.h"
#include "ss/policydb.h"
#include "policy/feature.h"
#include "manager/manager_identity.h"
#include "uapi/feature.h"

#ifdef KSU_54

static void *clean_blob;
static size_t clean_blob_len;
static struct policydb *clean_policydb;
static unsigned int clean_types;

static int av_hook_mode;
static bool av_hook_active;
static struct kprobe av_kp;

static bool ctx_hook_active;
static struct kretprobe ctx2sid_krp;

static bool status_hook_active;
static struct kretprobe status_krp;
static struct page *fake_status_page;

static bool sid_hook_active;
static struct kretprobe sid2ctx_krp;

static bool polread_hook_active;
static struct kretprobe readpolicy_krp;

static bool wctx_active;
static bool wacc_active;
static struct kretprobe wctx_krp;
static struct kretprobe wacc_krp;

static void *hide54_sym(const char *name)
{
    return (void *)ksu54_lookup_sym(name);
}

/* 在 init 时解析一次；kprobe 上下文不能调用 kallsyms_lookup_name（有 mutex） */
static unsigned long g_hashtab_search;

/* root / ksud / Manager 自身不受隐藏逻辑影响 */
static bool is_exempt_process(void)
{
    uid_t u = current_uid().val;

    if (u < 10000)
        return true;
    if (!strcmp(current->comm, "ksud"))
        return true;
    if (ksu_is_manager_appid_valid() && u == ksu_get_manager_appid())
        return true;
    return false;
}

/* 用 ksu54_blr 调非导出的 hashtab_search（绕过 KernelCFI） */
static void *hide54_hashtab_search(void *h, const char *key)
{
    if (!g_hashtab_search)
        return NULL;
    return (void *)ksu54_blr(g_hashtab_search, (unsigned long)h,
                             (unsigned long)key, 0, 0, 0);
}

static int hide54_feature_get(u64 *value)
{
    *value = (av_hook_active && av_hook_mode >= 2 && status_hook_active &&
              ctx_hook_active && sid_hook_active && polread_hook_active &&
              wctx_active && wacc_active) ? 1 : 0;
    return 0;
}

static int install_av_hook(void);
static int install_ctx_hook(void);
static int install_status_hook(void);
static int install_sid_hook(void);
static int install_polread_hook(void);
static int install_writeop_hook(void);


static void create_fake_status_page(void);

static void uninstall_all_hooks(void)
{
    av_hook_mode = 0;
    if (av_hook_active) { unregister_kprobe(&av_kp); av_hook_active = false; }
    if (status_hook_active) { unregister_kretprobe(&status_krp); status_hook_active = false; }
    if (ctx_hook_active) { unregister_kretprobe(&ctx2sid_krp); ctx_hook_active = false; }
    if (sid_hook_active) { unregister_kretprobe(&sid2ctx_krp); sid_hook_active = false; }
    if (polread_hook_active) { unregister_kretprobe(&readpolicy_krp); polread_hook_active = false; }
    if (wctx_active) { unregister_kretprobe(&wctx_krp); wctx_active = false; }
    if (wacc_active) { unregister_kretprobe(&wacc_krp); wacc_active = false; }
}

static int hide54_feature_set(u64 value)
{
    int rc = 0;

    if (value) {
        av_hook_mode = 2;
        create_fake_status_page();
        rc = install_av_hook();
        if (!rc) rc = install_status_hook();
        if (!rc) rc = install_ctx_hook();
        if (!rc) rc = install_sid_hook();
        if (!rc) rc = install_polread_hook();
        if (!rc) rc = install_writeop_hook();
        if (rc) {
            uninstall_all_hooks();
            return rc;
        }
    } else {
        uninstall_all_hooks();
    }
    return 0;
}

static const struct ksu_feature_handler selinux_hide54_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = hide54_feature_get,
    .set_handler = hide54_feature_set,
};

/* ---------------- AV 重定向 ---------------- */

static int av_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
    struct policydb *clean = clean_policydb;
    struct context *sc, *tc;
    u16 tclass;

    if (!clean || !av_hook_active || is_exempt_process())
        return 0;

    sc = (struct context *)(unsigned long)regs->regs[1];
    tc = (struct context *)(unsigned long)regs->regs[2];
    tclass = (u16)regs->regs[3];

    /* KSU 新增的 ksu 类型超出干净策略范围，退回 live */
    if (sc && sc->type > clean->p_types.nprim)
        return 0;
    if (tc && tc->type > clean->p_types.nprim)
        return 0;
    if (tclass > clean->p_classes.nprim)
        return 0;

    if (av_hook_mode >= 2)
        regs->regs[0] = (unsigned long)clean;
    return 0;
}

static int install_av_hook(void)
{
    int ret;

    if (av_hook_active)
        return 0;
    memset(&av_kp, 0, sizeof(av_kp));
    av_kp.symbol_name = "context_struct_compute_av";
    av_kp.pre_handler = av_pre_handler;
    ret = register_kprobe(&av_kp);
    if (ret) {
        pr_err("selinux_hide54: register_kprobe(context_struct_compute_av) failed: %d\n", ret);
        return ret;
    }
    av_hook_active = true;
    pr_info("selinux_hide54: AV redirect kprobe installed\n");
    return 0;
}

/* ---------------- context_to_sid 拦截 ---------------- */

struct ctx2sid_data {
    u32 *sid;
    bool reject;
};

static int ctx_type_of(const char *ctx, u32 len, char *out, size_t outsz)
{
    u32 i, colons = 0, tstart = 0, tend = 0;

    for (i = 0; i < len && i < 255; i++) {
        if (ctx[i] == ':') {
            colons++;
            if (colons == 2)
                tstart = i + 1;
            if (colons == 3) {
                tend = i;
                break;
            }
        }
    }
    if (colons < 3)
        return -EINVAL;
    if (tend <= tstart || tend - tstart >= outsz)
        return -EINVAL;
    memcpy(out, ctx + tstart, tend - tstart);
    out[tend - tstart] = 0;
    return 0;
}

static int ctx2sid_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ctx2sid_data *d = (struct ctx2sid_data *)ri->data;
    char type[64];
    const char *ctx;
    u32 len;

    d->reject = false;
    d->sid = (u32 *)(unsigned long)regs->regs[3];
    if (!clean_policydb || is_exempt_process())
        return 0;

    ctx = (const char *)(unsigned long)regs->regs[1];
    len = (u32)regs->regs[2];
    if (!ctx || !len)
        return 0;
    if (len > 255)
        len = 255;   /* ctx_type_of 只需前缀里的 user:role:type */

    if (ctx_type_of(ctx, len, type, sizeof(type)))
        return 0;

    if (!hide54_hashtab_search((void *)clean_policydb->p_types.table, type))
        d->reject = true;
    return 0;
}

static int ctx2sid_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ctx2sid_data *d = (struct ctx2sid_data *)ri->data;

    if (d->reject) {
        if (d->sid)
            *d->sid = 0;
        regs->regs[0] = (unsigned long)(-22); /* -EINVAL */
    }
    return 0;
}

static int install_ctx_hook(void)
{
    int ret;

    if (ctx_hook_active)
        return 0;
    memset(&ctx2sid_krp, 0, sizeof(ctx2sid_krp));
    ctx2sid_krp.kp.symbol_name = "security_context_to_sid";
    ctx2sid_krp.entry_handler = ctx2sid_entry;
    ctx2sid_krp.handler = ctx2sid_ret;
    ctx2sid_krp.data_size = sizeof(struct ctx2sid_data);
    ctx2sid_krp.maxactive = 64;
    ret = register_kretprobe(&ctx2sid_krp);
    if (ret) {
        pr_err("selinux_hide54: register_kretprobe(security_context_to_sid) failed: %d\n", ret);
        return ret;
    }
    ctx_hook_active = true;
    return 0;
}

/* ---------------- selinuxfs context/access 写入拦截 ----------------
 *
 * 不能替换 write_op 表项（模块与内核 CFI 哈希不同）。用 kprobe 真实符号，
 * 只在请求里出现干净策略没有的 type（如 ksu）时对 App 返回 -EACCES。
 */

struct wop_data {
    bool reject;
};

static void wop_check_ctx(const char *ctx, size_t len, struct wop_data *d)
{
    char type[64];

    if (d->reject || !ctx || !len)
        return;
    if (ctx_type_of(ctx, len, type, sizeof(type)))
        return;
    if (!hide54_hashtab_search((void *)clean_policydb->p_types.table, type))
        d->reject = true;
}

static int wctx_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct wop_data *d = (struct wop_data *)ri->data;

    d->reject = false;
    if (!clean_policydb || is_exempt_process())
        return 0;
    wop_check_ctx((const char *)(unsigned long)regs->regs[1],
                  (size_t)regs->regs[2], d);
    return 0;
}

static bool is_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static int wacc_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct wop_data *d = (struct wop_data *)ri->data;
    const char *buf = (const char *)(unsigned long)regs->regs[1];
    size_t len = (size_t)regs->regs[2];
    size_t i = 0, start;

    d->reject = false;
    if (!clean_policydb || is_exempt_process() || !buf || !len)
        return 0;

    /* 格式: "scontext tcontext tclass"，按空白分词 */
    while (i < len && is_ws(buf[i]))
        i++;
    start = i;
    while (i < len && !is_ws(buf[i]))
        i++;
    wop_check_ctx(buf + start, i - start, d);

    while (i < len && is_ws(buf[i]))
        i++;
    start = i;
    while (i < len && !is_ws(buf[i]))
        i++;
    wop_check_ctx(buf + start, i - start, d);
    return 0;
}

static int wop_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct wop_data *d = (struct wop_data *)ri->data;

    if (d->reject)
        regs->regs[0] = (unsigned long)(-13); /* -EACCES */
    return 0;
}

static int install_one_retprobe(struct kretprobe *krp, const char *sym,
                                kretprobe_handler_t entry,
                                kretprobe_handler_t ret)
{
    int rc;

    memset(krp, 0, sizeof(*krp));
    krp->kp.symbol_name = sym;
    krp->entry_handler = entry;
    krp->handler = ret;
    krp->data_size = entry ? sizeof(struct wop_data) : 0;
    krp->maxactive = entry ? 32 : 16;
    rc = register_kretprobe(krp);
    if (rc) {
        pr_err("selinux_hide54: register_kretprobe(%s) failed: %d\n", sym, rc);
        return rc;
    }
    return 0;
}

static int install_writeop_hook(void)
{
    if (!wctx_active) {
        if (install_one_retprobe(&wctx_krp,
                "sel_write_context$031334d55f457188185b705571d134bf",
                wctx_entry, wop_ret))
            return -ENOENT;
        wctx_active = true;
    }
    if (!wacc_active) {
        if (install_one_retprobe(&wacc_krp,
                "sel_write_access$031334d55f457188185b705571d134bf",
                wacc_entry, wop_ret))
            return -ENOENT;
        wacc_active = true;
    }
    return 0;
}

/* ---------------- sid_to_context 拦截 ---------------- */

struct sid2ctx_data {
    char **ctx;
    u32 *len;
};

static int sid2ctx_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sid2ctx_data *d = (struct sid2ctx_data *)ri->data;

    d->ctx = (char **)(unsigned long)regs->regs[2];
    d->len = (u32 *)(unsigned long)regs->regs[3];
    return 0;
}

static int sid2ctx_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct sid2ctx_data *d = (struct sid2ctx_data *)ri->data;
    char type[64];
    char *ctx;

    if ((long)regs->regs[0] != 0 || !clean_policydb || is_exempt_process())
        return 0;
    if (!d->ctx || !(ctx = *d->ctx) || !d->len || !*d->len)
        return 0;
    if (ctx_type_of(ctx, *d->len, type, sizeof(type)))
        return 0;
    if (hide54_hashtab_search((void *)clean_policydb->p_types.table, type))
        return 0;

    /* 干净策略里没有这个 type（如 ksu），对 App 隐藏。
     * 释放内核字符串并置 NULL：调用方若在错误路径 kfree 也是 kfree(NULL)。 */
    kfree(ctx);
    *d->ctx = NULL;
    *d->len = 0;
    regs->regs[0] = (unsigned long)(-22); /* -EINVAL */
    return 0;
}

static int install_sid_hook(void)
{
    int ret;

    if (sid_hook_active)
        return 0;
    memset(&sid2ctx_krp, 0, sizeof(sid2ctx_krp));
    sid2ctx_krp.kp.symbol_name = "security_sid_to_context";
    sid2ctx_krp.entry_handler = sid2ctx_entry;
    sid2ctx_krp.handler = sid2ctx_ret;
    sid2ctx_krp.data_size = sizeof(struct sid2ctx_data);
    sid2ctx_krp.maxactive = 64;
    ret = register_kretprobe(&sid2ctx_krp);
    if (ret) {
        pr_err("selinux_hide54: register_kretprobe(security_sid_to_context) failed: %d\n", ret);
        return ret;
    }
    sid_hook_active = true;
    return 0;
}

/* ---------------- policy 读取隐藏 ---------------- */

struct readpol_data {
    void **data;
    size_t *len;
};

static int readpol_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readpol_data *d = (struct readpol_data *)ri->data;

    d->data = (void **)(unsigned long)regs->regs[1];
    d->len = (size_t *)(unsigned long)regs->regs[2];
    return 0;
}

static int readpol_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct readpol_data *d = (struct readpol_data *)ri->data;

    if ((long)regs->regs[0] != 0 || !clean_blob || is_exempt_process())
        return 0;
    if (!d->data || !*d->data || !d->len || !*d->len)
        return 0;

    /* kretprobe 处于原子上下文，不能 vmalloc/vfree 睡眠：
     * 直接覆盖内核已分配的缓冲区（live 长度 >= 干净长度），只改长度。
     * 若干净策略反而更大，说明状态异常，保持原样不替换。 */
    if (clean_blob_len > *d->len)
        return 0;
    memcpy(*d->data, clean_blob, clean_blob_len);
    *d->len = clean_blob_len;
    return 0;
}

static int install_polread_hook(void)
{
    int ret;

    if (polread_hook_active)
        return 0;
    memset(&readpolicy_krp, 0, sizeof(readpolicy_krp));
    readpolicy_krp.kp.symbol_name = "security_read_policy";
    readpolicy_krp.entry_handler = readpol_entry;
    readpolicy_krp.handler = readpol_ret;
    readpolicy_krp.data_size = sizeof(struct readpol_data);
    readpolicy_krp.maxactive = 32;
    ret = register_kretprobe(&readpolicy_krp);
    if (ret) {
        pr_err("selinux_hide54: register_kretprobe(security_read_policy) failed: %d\n", ret);
        return ret;
    }
    polread_hook_active = true;
    return 0;
}

/* ---------------- 伪造状态页 ---------------- */

struct status_data {
    struct selinux_state *state;
};

static int status_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    ((struct status_data *)ri->data)->state =
        (struct selinux_state *)(unsigned long)regs->regs[0];
    return 0;
}

static int status_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct status_data *d = (struct status_data *)ri->data;

    /* 只对 App 伪造；root/ksud/Manager 拿真实状态页 */
    if (av_hook_mode >= 2 && fake_status_page && !is_exempt_process()) {
        if (d->state) {
            struct selinux_kernel_status *st = page_address(fake_status_page);
            st->enforcing = enforcing_enabled(d->state) ? 1 : 0;
        }
        regs->regs[0] = (unsigned long)fake_status_page;
    }
    return 0;
}

static void create_fake_status_page(void)
{
    struct selinux_kernel_status *st;

    if (fake_status_page)
        return;
    fake_status_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!fake_status_page)
        return;
    st = page_address(fake_status_page);
    st->version = 1;
    st->sequence = 1;
    st->enforcing = 1;
    st->policyload = 0;
    st->deny_unknown = 0;
}

static int install_status_hook(void)
{
    int ret;

    if (status_hook_active)
        return 0;
    memset(&status_krp, 0, sizeof(status_krp));
    status_krp.kp.symbol_name = "selinux_kernel_status_page";
    status_krp.entry_handler = status_entry;
    status_krp.handler = status_ret_handler;
    status_krp.data_size = sizeof(struct status_data);
    status_krp.maxactive = 32;
    ret = register_kretprobe(&status_krp);
    if (ret) {
        pr_err("selinux_hide54: register_kretprobe(selinux_kernel_status_page) failed: %d\n", ret);
        return ret;
    }
    status_hook_active = true;
    return 0;
}

/* ---------------- 捕获干净策略 ---------------- */

void ksu_selinux_hide_init(void)
{
    struct selinux_state *state = hide54_sym("selinux_state");
    void *read_policy = hide54_sym("security_read_policy");
    void *pdb_read = hide54_sym("policydb_read");
    void *pdb_destroy = hide54_sym("policydb_destroy");
    void *vfree_fn = hide54_sym("vfree");
    void *data = NULL;
    size_t len = 0;
    struct policydb *p;
    struct policy_file pf;
    int ret;

    if (!state || !read_policy || !pdb_read || !pdb_destroy || !vfree_fn) {
        pr_err("selinux_hide54: missing symbols state=%p read=%p pdb_read=%p destroy=%p vfree=%p\n",
               state, read_policy, pdb_read, pdb_destroy, vfree_fn);
        return;
    }

    ret = (int)ksu54_blr((unsigned long)read_policy, (unsigned long)state,
                         (unsigned long)&data, (unsigned long)&len, 0, 0);
    if (ret || !data || !len) {
        pr_err("selinux_hide54: security_read_policy failed ret=%d data=%p len=%zu\n",
               ret, data, len);
        return;
    }

    p = kzalloc(sizeof(*p), GFP_KERNEL);
    if (!p) {
        pr_err("selinux_hide54: no memory for policydb\n");
        ksu54_blr((unsigned long)vfree_fn, (unsigned long)data, 0, 0, 0, 0);
        return;
    }

    pf.data = data;
    pf.len = len;
    ret = (int)ksu54_blr((unsigned long)pdb_read, (unsigned long)p,
                         (unsigned long)&pf, 0, 0, 0);
    if (ret) {
        pr_err("selinux_hide54: policydb_read failed ret=%d\n", ret);
        ksu54_blr((unsigned long)pdb_destroy, (unsigned long)p, 0, 0, 0, 0);
        kfree(p);
        ksu54_blr((unsigned long)vfree_fn, (unsigned long)data, 0, 0, 0, 0);
        return;
    }

    clean_blob = data;
    clean_blob_len = len;
    clean_policydb = p;
    clean_types = p->p_types.nprim;

    g_hashtab_search = ksu54_lookup_sym("hashtab_search");
    if (!g_hashtab_search)
        pr_err("selinux_hide54: hashtab_search not found\n");

    pr_info("selinux_hide54: captured clean policy: %zu bytes, %u types, %u classes\n",
            clean_blob_len, clean_types, p->p_classes.nprim);

    if (ksu_register_feature_handler(&selinux_hide54_handler))
        pr_err("selinux_hide54: feature handler register failed\n");
}

void ksu_selinux_hide_exit(void)
{
    void *pdb_destroy = hide54_sym("policydb_destroy");
    void *vfree_fn = hide54_sym("vfree");

    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
    if (av_hook_active) { unregister_kprobe(&av_kp); av_hook_active = false; }
    if (status_hook_active) { unregister_kretprobe(&status_krp); status_hook_active = false; }
    if (ctx_hook_active) { unregister_kretprobe(&ctx2sid_krp); ctx_hook_active = false; }
    if (sid_hook_active) { unregister_kretprobe(&sid2ctx_krp); sid_hook_active = false; }
    if (polread_hook_active) { unregister_kretprobe(&readpolicy_krp); polread_hook_active = false; }
    if (wctx_active) { unregister_kretprobe(&wctx_krp); wctx_active = false; }
    if (wacc_active) { unregister_kretprobe(&wacc_krp); wacc_active = false; }
    if (fake_status_page) { __free_page(fake_status_page); fake_status_page = NULL; }
    if (clean_policydb) {
        if (pdb_destroy)
            ksu54_blr((unsigned long)pdb_destroy, (unsigned long)clean_policydb, 0, 0, 0, 0);
        kfree(clean_policydb);
        clean_policydb = NULL;
    }
    if (clean_blob) {
        if (vfree_fn)
            ksu54_blr((unsigned long)vfree_fn, (unsigned long)clean_blob, 0, 0, 0, 0);
        clean_blob = NULL;
        clean_blob_len = 0;
    }
}

void ksu_selinux_hide_drop_backup_if_unused(void) { }
void ksu_selinux_hide_handle_second_stage(void) { }
void ksu_selinux_hide_handle_post_fs_data(void) { }

#endif /* KSU_54 */
