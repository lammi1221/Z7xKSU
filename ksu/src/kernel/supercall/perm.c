#include <linux/types.h>

#include "supercall/internal.h"
#include "manager/manager_identity.h"
#include "policy/allowlist.h"
#include "util.h"
#include "objsec.h"

bool only_manager(void)
{
    return is_manager();
}

bool only_root(void)
{
    return current_uid().val == 0;
}

#ifdef KSU_54
/* 5.4: avc_has_perm() takes an explicit selinux_state and is not exported, so
 * call it through kln with the runtime state pointer. */
bool require_load_policy_perm(void)
{
    static unsigned long fn;
    unsigned long state = (unsigned long)ksu54_selinux_state;

    if (!fn)
        fn = ksu54_lookup_sym("avc_has_perm");
    if (!fn || !state)
        return false;
    return ksu54_blr6((void *)fn, state, current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY,
                      SECURITY__LOAD_POLICY, 0) == 0;
}
#else
bool require_load_policy_perm(void)
{
    return ksu_avc_has_perm_compat(current_sid(), SECINITSID_SECURITY, SECCLASS_SECURITY, SECURITY__LOAD_POLICY,
                                   NULL) == 0;
}
#endif

bool manager_or_root(void)
{
    return current_uid().val == 0 || is_manager();
}

bool always_allow(void)
{
    return true;
}

bool allowed_for_su(void)
{
    return is_manager() || ksu_is_allow_uid_for_current(current_uid().val);
}
