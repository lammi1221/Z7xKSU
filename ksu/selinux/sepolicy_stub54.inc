/* 5.4 status: the in-kernel policydb editing code in sepolicy_modern.inc needs
 * the post-5.5 SELinux policy split (struct selinux_policy, filename_trans
 * keys, policydb->policy_mutex...). 5.4 has none of that, so policy injection
 * is compiled out. Nothing else in the module depends on it: with SELinux
 * permissive (set by the exploit) no extra allow rules are required.
 */
#include <linux/types.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/printk.h>
#include <linux/version.h>

#include "sepolicy.h"
#include "klog.h" // IWYU pragma: keep

struct selinux_policy; /* opaque on 5.4 */

void *ksu_kvrealloc_compat(const void *p, size_t oldsize, size_t newsize, gfp_t flags)
{
    void *newp;

    if (oldsize >= newsize)
        return (void *)p;
    newp = kvmalloc(newsize, flags);
    if (!newp)
        return NULL;
    memcpy(newp, p, oldsize);
    kvfree(p);
    return newp;
}

bool ksu_type(struct policydb *db, const char *name, const char *attr)
{
    return false;
}

bool ksu_attribute(struct policydb *db, const char *name)
{
    return false;
}

bool ksu_permissive(struct policydb *db, const char *type)
{
    return false;
}

bool ksu_enforce(struct policydb *db, const char *type)
{
    return false;
}

bool ksu_typeattribute(struct policydb *db, const char *type, const char *attr)
{
    return false;
}

bool ksu_exists(struct policydb *db, const char *type)
{
    return false;
}

bool ksu_set_original_types(struct policydb *db, struct policydb *orig_db, u32 policy_generation)
{
    return false;
}

bool ksu_advance_original_types(struct policydb *db, struct policydb *old_db, u32 old_policy_generation,
                                u32 policy_generation)
{
    return false;
}

int ksu_type_is_original(struct policydb *db, u32 policy_generation, u32 type_value)
{
    return -1;
}

bool ksu_allow(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return false;
}

bool ksu_deny(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return false;
}

bool ksu_auditallow(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return false;
}

bool ksu_dontaudit(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *perm)
{
    return false;
}

bool ksu_allowxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return false;
}

bool ksu_auditallowxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return false;
}

bool ksu_dontauditxperm(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *range)
{
    return false;
}

bool ksu_type_transition(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def,
                         const char *obj)
{
    return false;
}

bool ksu_type_change(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def)
{
    return false;
}

bool ksu_type_member(struct policydb *db, const char *src, const char *tgt, const char *cls, const char *def)
{
    return false;
}

bool ksu_genfscon(struct policydb *db, const char *fs_name, const char *path, const char *ctx)
{
    return false;
}

void ksu_destroy_sepolicy(struct selinux_policy *pol)
{
}

struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol)
{
    return NULL;
}
