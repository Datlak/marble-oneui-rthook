#!/usr/bin/env python3
"""
Apply upstream simonpunk/susfs4ksu (gki-android12-5.10) 10_enable_susfs_for_ksu.patch
cleanly onto tungtx57-pixel/WaguriSU@main.

Only 3 files have minor context drift vs upstream KernelSU:
  - kernel/core/init.c
  - kernel/hook/setuid_hook.c
  - kernel/runtime/ksud_integration.c
And kernel/Kbuild needs hook/arm64/patch_memory.o kept because WaguriSU's
feature/mount_hide.c includes hook/patch_memory.h.
"""
import pathlib
import subprocess
import sys


ALLOWED_REJ = {
    "kernel/core/init.c.rej",
    "kernel/hook/setuid_hook.c.rej",
    "kernel/runtime/ksud_integration.c.rej",
}

INIT_C_CONTENT = """#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/moduleparam.h>
#include <linux/susfs.h>

#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"
#include "runtime/ksud.h"
#include "runtime/ksud_boot.h"
#include "feature/sulog.h"
#include "supercall/supercall.h"
#include "ksu.h"
#include "infra/file_wrapper.h"
#include "selinux/selinux.h"
#include "feature/adb_root.h"
#include "feature/selinux_hide.h"
#include "feature/avc_spoof.h"
#include "feature/uts_spoof.h"
#include "feature/module_blacklist.h"
#include "feature/shell_su_adb_only.h"
#include "infra/symbol_resolver.h"
#include "preinit/preinit.h"
#include "hook/setuid_hook.h"
#include "feature/sucompat.h"
#include "extension/extension.h"

// workaround for A12-5.10 kernel
// Some third-party kernel (e.g. lineageOS) uses wrong toolchain, which supports
// CC_HAVE_STACKPROTECTOR_SYSREG while gki's toolchain doesn't.
// Therefore, ksu lkm, which uses gki toolchain, requires this __stack_chk_guard,
// while those third-party kernel can't provide.
// Thus, we manually provide it instead of using kernel's
#if defined(CONFIG_STACKPROTECTOR) && \\
    (defined(CONFIG_ARM64) && defined(MODULE) && !defined(CONFIG_STACKPROTECTOR_PER_TASK))
#include <linux/stackprotector.h>
#include <linux/random.h>
unsigned long __stack_chk_guard __ro_after_init __attribute__((visibility("hidden")));

__attribute__((no_stack_protector)) void __init ksu_setup_stack_chk_guard()
{
    unsigned long canary;

    get_random_bytes(&canary, sizeof(canary));
    canary ^= LINUX_VERSION_CODE;
    canary &= CANARY_MASK;
    __stack_chk_guard = canary;
}

__attribute__((naked)) int __init kernelsu_init_early(void)
{
    asm("mov x19, x30;\\n"
        "bl ksu_setup_stack_chk_guard;\\n"
        "mov x30, x19;\\n"
        "b kernelsu_init;\\n");
}
#define NEED_OWN_STACKPROTECTOR 1
#else
#define NEED_OWN_STACKPROTECTOR 0
#endif

struct cred *ksu_cred;

#ifdef CONFIG_KSU_DEBUG
bool allow_shell = true;
#else
bool allow_shell = false;
#endif
module_param(allow_shell, bool, 0);

bool ksu_no_custom_rc = false;
module_param_named(norc, ksu_no_custom_rc, bool, 0);

static char *spoof_release = NULL;
module_param(spoof_release, charp, 0);

static char *spoof_version = NULL;
module_param(spoof_version, charp, 0);

static int ksu_touch_boost_tries = 0;
static struct delayed_work ksu_touch_boost_work;

static void ksu_touch_boost_fn(struct work_struct *work)
{
    const struct cred *saved;
    struct file *fp;
    loff_t pos = 0;
    ssize_t ret = -ENOENT;

    if (!ksu_cred)
        return;

    saved = override_creds(ksu_cred);
    fp = filp_open("/sys/class/touch/touch_dev/bump_sample_rate", O_WRONLY, 0);
    if (!IS_ERR(fp)) {
        ret = kernel_write(fp, "1\\n", 2, &pos);
        filp_close(fp, NULL);
    } else {
        ret = PTR_ERR(fp);
    }
    revert_creds(saved);

    if (ret > 0) {
        pr_info("marble touch 480Hz bump_sample_rate=1 applied (ret=%zd)\\n", ret);
        return;
    }

    if (++ksu_touch_boost_tries < 15) {
        schedule_delayed_work(&ksu_touch_boost_work, msecs_to_jiffies(5000));
    } else {
        pr_warn("marble touch 480Hz bump_sample_rate write failed after 15 tries (last ret=%zd)\\n", ret);
    }
}

int __init kernelsu_init(void)
{
    int ret;

    pr_info("welcome to KernelSU version " __stringify(KERNEL_SU_VERSION) ", package name " KSU_PACKAGE_NAME "\\n");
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

    ksu_cred = prepare_creds();
    if (!ksu_cred) {
        pr_err("prepare cred failed!\\n");
        return -ENOSYS;
    }

    pr_info("initializing symbol resolver\\n");
    ksu_init_symbol_resolver();

    ret = ksu_selinux_inode_init();
    if (ret) {
        put_cred(ksu_cred);
        ksu_cred = NULL;
        return ret;
    }

    if (spoof_release || spoof_version) {
        ksu_spoof_version(spoof_release, spoof_version);
    }

#ifdef CONFIG_KSU_SUSFS
    susfs_init();
#endif

    ksu_feature_init();

    ksu_supercalls_init();

    ksu_sucompat_init();

    ksu_setuid_hook_init();

    ksu_sulog_init();

    ksu_adb_root_init();

    ksu_selinux_hide_init();

    ksu_avc_spoof_init();

    ksu_shell_su_adb_only_init();

    ksu_extension_init();
    ksu_extension_register_all();

    ksu_allowlist_init();

    ksu_throne_tracker_init();

    ksu_ksud_init();

    ksu_preinit_init();

    ksu_file_wrapper_init();

    INIT_DELAYED_WORK(&ksu_touch_boost_work, ksu_touch_boost_fn);
    schedule_delayed_work(&ksu_touch_boost_work, msecs_to_jiffies(15000));

    return 0;
}

void __exit kernelsu_exit(void)
{
    ksu_supercalls_exit();

    ksu_ksud_exit();

    ksu_preinit_exit();

    // Wait for any in-flight RCU readers (e.g. handler traversing allow_list)
    synchronize_rcu();

    // Phase 2: Now safe to release data structures
    ksu_observer_exit();

    ksu_throne_tracker_exit();

    ksu_allowlist_exit();

    ksu_shell_su_adb_only_exit();

    ksu_avc_spoof_exit();

    ksu_selinux_hide_exit();

    ksu_adb_root_exit();

    ksu_sulog_exit();

    ksu_feature_exit();

    ksu_module_blacklist_exit();

    ksu_extension_exit();

    cancel_delayed_work_sync(&ksu_touch_boost_work);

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
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
"""

SETUID_HOOK_CONTENT = """#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/susfs_def.h>
#include "selinux/selinux.h"

#include "policy/allowlist.h"
#include "hook/setuid_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "feature/kernel_umount.h"
#include "feature/mount_hide.h"

extern u32 susfs_zygote_sid;
extern u32 susfs_zygote_next_sid;
extern void disable_seccomp(void);
extern struct work_struct susfs_extra_works;

static inline void ksu_handle_extra_susfs_work(void)
{
    if (work_pending(&susfs_extra_works))
        return;

    schedule_work(&susfs_extra_works);
}

static int handle_zygote_setresuid(uid_t ruid)
{
    // Check if spawned process is isolated service first, and force to do umount if so
    if (is_isolated_process(ruid)) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        goto do_umount;
    }

    // - Since ksu manager app uid is excluded in allow_list_arr, so ksu_uid_should_umount(manager_uid)
    //   will always return true, that's why we need to explicitly check if new_uid belongs to
    //   ksu manager.
    // - Disable seccomp restriction for KSU manager since running with "su" will disable seccomp anyway
    if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(ruid))) {
        disable_seccomp();
        pr_info("install fd for manager: %d\\n", ruid);
        ksu_install_fd();
        return 0;
    }

    // - Check if spawned process is normal user app and needs to be umounted
    // - Now app_profile for webview_zygote is available in KernelSU manager
    if (likely(is_appuid(ruid) && ksu_uid_should_umount(ruid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        goto do_umount;
    }

    // Disable seccomp restriction for root allowed apps since running with "su" will disable seccomp anyway
    if (ksu_is_allow_uid_for_current(ruid)) {
        disable_seccomp();
        return 0;
    }

    // Process not umounted but also root not allowed
    susfs_set_current_proc_no_su();
    return 0;

do_umount:
    {
        // Handle kernel umount
        ksu_handle_umount(current_uid().val, ruid);

        // Handle extra susfs work
        ksu_handle_extra_susfs_work();
    }

    return 0;
}

static int handle_zygote_next_setresuid(uid_t ruid)
{
    // Check if spawned process is isolated service first, and force to do umount if so
    if (is_isolated_process(ruid)) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        susfs_set_current_proc_umounted_for_zygote_next();
        goto do_susfs_work;
    }

    if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(ruid))) {
        disable_seccomp();
        pr_info("install fd for manager: %d\\n", ruid);
        ksu_install_fd();
        return 0;
    }

    if (likely(is_appuid(ruid) && ksu_uid_should_umount(ruid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        susfs_set_current_proc_umounted_for_zygote_next();
        goto do_susfs_work;
    }

    if (ksu_is_allow_uid_for_current(ruid)) {
        disable_seccomp();
        return 0;
    }

    susfs_set_current_proc_no_su();
    return 0;

do_susfs_work:
    {
        // Do not umount here as we are in init namespace now
        ksu_handle_extra_susfs_work();
    }

    return 0;
}

int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
    uid_t cur_uid = current_uid().val;

    if (cur_uid != 0)
        return 0;

    // We only interest in process spawned by zygote or zygote_next
    if (susfs_is_sid_equal(current_cred(), susfs_zygote_sid))
        return handle_zygote_setresuid(ruid);

    if (susfs_is_sid_equal(current_cred(), susfs_zygote_next_sid))
        return handle_zygote_next_setresuid(ruid);

    return 0;
}

void __init ksu_setuid_hook_init(void)
{
    ksu_kernel_umount_init();
    ksu_mount_hide_init();
}

void __exit ksu_setuid_hook_exit(void)
{
    pr_info("ksu_core_exit\\n");
    ksu_kernel_umount_exit();
    ksu_mount_hide_exit();
}
"""

KSUD_OLD_FUNC = """void ksu_handle_execveat_ksud(const char *path, struct user_arg_ptr *argv)
{
    static const char app_process[] = "/system/bin/app_process";
    static bool first_zygote = true;

    /* This applies to versions Android 10+ */
    static const char system_bin_init[] = "/system/bin/init";
    static bool init_second_stage_executed = false;

    // https://cs.android.com/android/platform/superproject/+/android-16.0.0_r2:system/core/init/main.cpp;l=77
    if (unlikely(!memcmp(path, system_bin_init, sizeof(system_bin_init) - 1) && argv)) {
        char buf[16];
        if (!init_second_stage_executed && check_argv(*argv, 1, "second_stage", buf, sizeof(buf))) {
            pr_info("/system/bin/init second_stage executed\\n");
            ksu_preinit_release();
            ksu_selinux_hide_handle_second_stage();
            apply_kernelsu_rules();
            cache_sid();
            setup_ksu_cred();
            // after apply_kernelsu_rules, so that selinux_hide has its sepolicy backup
            ksu_feature_apply_forced();
            // Not earlier: a blocked module failing to load in first stage
            // init is fatal, ksuinit uses modules.blocklist for that instead.
            ksu_module_blacklist_apply();
            init_second_stage_executed = true;
        }
    }

    if (unlikely(first_zygote && !memcmp(path, app_process, sizeof(app_process) - 1) && argv)) {
        char buf[16];
        if (check_argv(*argv, 1, "-Xzygote", buf, sizeof(buf))) {
            pr_info("exec zygote, /data prepared, second_stage: %d\\n", init_second_stage_executed);
            ksu_preinit_release();
            on_post_fs_data();
            first_zygote = false;
            ksu_stop_ksud_execve_hook();
        }
    }
}"""

KSUD_NEW_FUNC = """extern int ksu_handle_execveat_init(struct filename *filename, struct user_arg_ptr *argv_user, struct user_arg_ptr *envp_user);

// IMPORTANT NOTE: the call from execve_handler_pre WON'T provided correct value for envp and flags in GKI version
int ksu_handle_execveat_ksud(int *fd, struct filename **filename_ptr,
                             struct user_arg_ptr *argv,
                             struct user_arg_ptr *envp, int *flags)
{
    struct filename *filename;
    static const char app_process[] = "/system/bin/app_process";

    /* This applies to versions Android 10+ */
    static const char system_bin_init[] = "/system/bin/init";

    if (!filename_ptr)
        return 0;

    filename = *filename_ptr;
    if (IS_ERR(filename)) {
        return 0;
    }

    if (static_branch_unlikely(&is_init_second_stage_not_executed)) {
        // https://cs.android.com/android/platform/superproject/+/android-16.0.0_r2:system/core/init/main.cpp;l=77
        if (unlikely(!memcmp(filename->name, system_bin_init, sizeof(system_bin_init) - 1) && argv)) {
            char buf[16];
            if (check_argv(*argv, 1, "second_stage", buf, sizeof(buf))) {
                pr_info("/system/bin/init second_stage executed\\n");
                ksu_preinit_release();
                ksu_selinux_hide_handle_second_stage();
                apply_kernelsu_rules();
                cache_sid();
                setup_ksu_cred();
                // after apply_kernelsu_rules, so that selinux_hide has its sepolicy backup
                ksu_feature_apply_forced();
                // Not earlier: a blocked module failing to load in first stage
                // init is fatal, ksuinit uses modules.blocklist for that instead.
                ksu_module_blacklist_apply();
                static_branch_disable(&is_init_second_stage_not_executed);
            }
        }
    }

    if (static_branch_unlikely(&is_first_zygote)) {
        if (unlikely(!memcmp(filename->name, app_process, sizeof(app_process) - 1) && argv)) {
            char buf[16];
            if (check_argv(*argv, 1, "-Xzygote", buf, sizeof(buf))) {
                pr_info("exec zygote, /data prepared, second_stage: %d\\n", !static_key_enabled(&is_init_second_stage_not_executed));
                ksu_preinit_release();
                on_post_fs_data();
                static_branch_disable(&is_first_zygote);
            }
        }
    }

    return 0;
}"""


def main() -> None:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <waguri_dir> <10_enable_susfs_for_ksu.patch>")
        sys.exit(1)

    waguri = pathlib.Path(sys.argv[1]).resolve()
    patch_file = pathlib.Path(sys.argv[2]).resolve()

    with patch_file.open("rb") as pf:
        res = subprocess.run(
            ["patch", "-p1", "--no-backup-if-mismatch", "--forward"],
            cwd=waguri,
            stdin=pf,
            capture_output=True,
            text=True,
        )

    print(res.stdout)
    if res.stderr:
        print(res.stderr, file=sys.stderr)

    rejs = sorted(p.relative_to(waguri).as_posix() for p in waguri.rglob("*.rej"))
    print(f"[*] Reject files after patch: {rejs}")
    unexpected = set(rejs) - ALLOWED_REJ
    if unexpected:
        raise RuntimeError(f"Unexpected .rej files: {sorted(unexpected)}")

    # 1. Replace kernel/core/init.c
    init_c = waguri / "kernel" / "core" / "init.c"
    init_c.write_text(INIT_C_CONTENT, encoding="utf-8")
    (waguri / "kernel" / "core" / "init.c.rej").unlink(missing_ok=True)
    print("[+] Resolved kernel/core/init.c")

    # 2. Replace kernel/hook/setuid_hook.c
    setuid_c = waguri / "kernel" / "hook" / "setuid_hook.c"
    setuid_c.write_text(SETUID_HOOK_CONTENT, encoding="utf-8")
    (waguri / "kernel" / "hook" / "setuid_hook.c.rej").unlink(missing_ok=True)
    print("[+] Resolved kernel/hook/setuid_hook.c")

    # 3. Patch kernel/runtime/ksud_integration.c
    ksud_c = waguri / "kernel" / "runtime" / "ksud_integration.c"
    ksud_src = ksud_c.read_text(encoding="utf-8")
    if KSUD_OLD_FUNC not in ksud_src:
        raise RuntimeError("KSUD_OLD_FUNC anchor not found in kernel/runtime/ksud_integration.c")
    ksud_src = ksud_src.replace(KSUD_OLD_FUNC, KSUD_NEW_FUNC, 1)

    rc_old = (
        '    "on property:sys.boot_completed=1\\n"\n'
        '    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " boot-completed\\n"'
    )
    rc_new = (
        '    "on property:sys.boot_completed=1\\n"\n'
        '    "    write /sys/class/touch/touch_dev/bump_sample_rate 1\\n"\n'
        '    "    exec u:r:" KERNEL_SU_DOMAIN ":s0 root -- " KSUD_PATH " boot-completed\\n"'
    )
    if rc_old not in ksud_src:
        raise RuntimeError("KERNEL_SU_RC boot_completed anchor not found in kernel/runtime/ksud_integration.c")
    ksud_src = ksud_src.replace(rc_old, rc_new, 1)

    ksud_c.write_text(ksud_src, encoding="utf-8")
    (waguri / "kernel" / "runtime" / "ksud_integration.c.rej").unlink(missing_ok=True)
    print("[+] Resolved kernel/runtime/ksud_integration.c (+480Hz boot_completed rc hook)")

    # 4. Keep hook/arm64/patch_memory.o in kernel/Kbuild for WaguriSU feature/mount_hide.c
    kbuild = waguri / "kernel" / "Kbuild"
    kb_src = kbuild.read_text(encoding="utf-8")
    if "hook/arm64/patch_memory.o" not in kb_src:
        anchor = "kernelsu-objs += hook/setuid_hook.o"
        if anchor not in kb_src:
            raise RuntimeError(f"Anchor '{anchor}' not found in kernel/Kbuild")
        kb_src = kb_src.replace(
            anchor,
            anchor + "\nifeq ($(CONFIG_ARM64),y)\nkernelsu-objs += hook/arm64/patch_memory.o\nendif",
            1,
        )
        kbuild.write_text(kb_src, encoding="utf-8")
        print("[+] Restored hook/arm64/patch_memory.o in kernel/Kbuild")

    # 5. Final assertions
    leftover_rejs = list(waguri.rglob("*.rej"))
    if leftover_rejs:
        raise RuntimeError(f"Leftover .rej files: {leftover_rejs}")

    kcfg_src = (waguri / "kernel" / "Kconfig").read_text(encoding="utf-8")
    assert "config KSU_SUSFS\n" in kcfg_src, "config KSU_SUSFS missing in Kconfig"
    assert "config KSU_SUSFS_PRIORITY_UID_FILTER" in kcfg_src, "PRIORITY_UID_FILTER missing in Kconfig"
    assert "hook/arm64/patch_memory.o" in kbuild.read_text(encoding="utf-8"), "patch_memory.o missing in Kbuild"
    assert "bump_sample_rate" in init_c.read_text(encoding="utf-8"), "bump_sample_rate missing in core/init.c"
    assert "bump_sample_rate" in ksud_c.read_text(encoding="utf-8"), "bump_sample_rate missing in ksud_integration.c"
    print("[+] All assertions passed (0 .rej, Kconfig SuSFS v2.4.0 present, patch_memory.o retained, dual 480Hz touch boost active)")


if __name__ == "__main__":
    main()
