#!/usr/bin/env python3
"""
Apply KMI-safe BORE 5.1.0 (CFS) CPU Scheduler onto android12-5.10 (5.10-ksun).

Preserves android12-5.10 KABI for prebuilt vendor_boot / vendor_dlkm .ko modules
and RTkernel.ko by placing the heap pointer inside struct sched_entity via:
  ANDROID_KABI_USE(1, struct sched_burst *bore);

Fixes over raw iljasrb/bronco-shinobu-kernel 5.10 port (aligned with official
firelzrd/bore-scheduler 0001-linux6.1.y-bore5.1.0.patch):
  1. Clang 23 Full LTO type parity: u8 __read_mostly in fair.c matching extern u8 in sysctl.c.
  2. Official BORE 5.1.0 dequeue_task_fair() sleep burst reset (restart_burst on task_sleep).
  3. Runtime sched_bore=0 toggle in update_burst_score() + removed unused scale_slice().
  4. Safe smp_store_release/smp_load_acquire publication of p->se.bore on ARM64.
"""
import pathlib
import sys


def replace_once(path: pathlib.Path, old: str, new: str, label: str) -> None:
    src = path.read_text(encoding="utf-8")
    count = src.count(old)
    if count != 1:
        raise RuntimeError(
            f"[{path}] anchor '{label}' matched {count} times (expected 1)"
        )
    path.write_text(src.replace(old, new, 1), encoding="utf-8", newline="\n")
    print(f"[+] {path.name}: {label}")


def patch_sched_h(root: pathlib.Path) -> None:
    p = root / "include" / "linux" / "sched.h"
    src = p.read_text(encoding="utf-8")
    if "CONFIG_SCHED_BORE" in src:
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "struct sched_entity {",
        """#ifdef CONFIG_SCHED_BORE
struct sched_burst {
\tu64\t\t\t\tburst_time;
\tu8\t\t\t\tprev_burst_penalty;
\tu8\t\t\t\tcurr_burst_penalty;
\tu8\t\t\t\tburst_penalty;
\tu8\t\t\t\tburst_score;
\tu8\t\t\t\tchild_burst;
\tu32\t\t\t\tchild_burst_cnt;
\tu64\t\t\t\tchild_burst_last_cached;
};
extern void sched_bore_free(struct task_struct *p);
#endif // CONFIG_SCHED_BORE

struct sched_entity {""",
        "add struct sched_burst",
    )

    replace_once(
        p,
        "\tstruct sched_avg\t\tavg;\n#endif\n\n\tANDROID_KABI_RESERVE(1);\n\tANDROID_KABI_RESERVE(2);",
        """\tstruct sched_avg\t\tavg;
#endif

#ifdef CONFIG_SCHED_BORE
\tANDROID_KABI_USE(1, struct sched_burst *bore);
#else
\tANDROID_KABI_RESERVE(1);
#endif
\tANDROID_KABI_RESERVE(2);""",
        "ANDROID_KABI_USE(1, struct sched_burst *bore)",
    )


def patch_kconfig(root: pathlib.Path) -> None:
    p = root / "init" / "Kconfig"
    if "config SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "config SCHED_AUTOGROUP",
        """config SCHED_BORE
\tbool "Burst-Oriented Response Enhancer"
\tdefault y
\thelp
\t  In Desktop and Mobile computing, one might prefer interactive
\t  tasks to keep responsive no matter what they run in the background.

\t  Enabling this kernel feature modifies the scheduler to discriminate
\t  tasks by their burst time (runtime since it last went sleeping or
\t  yielding state) and prioritize those that run less bursty.
\t  Such tasks usually include window compositor, widgets backend,
\t  terminal emulator, video playback, games and so on.
\t  With a little impact to scheduling fairness, it may improve
\t  responsiveness especially under heavy background workload.

\t  If unsure, say Y here.

config SCHED_AUTOGROUP""",
        "add config SCHED_BORE",
    )


def patch_fork_c(root: pathlib.Path) -> None:
    p = root / "kernel" / "fork.c"
    if "CONFIG_SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "void free_task(struct task_struct *tsk)\n{",
        """void free_task(struct task_struct *tsk)
{
#ifdef CONFIG_SCHED_BORE
\tsched_bore_free(tsk);
#endif""",
        "free_task sched_bore_free",
    )

    replace_once(
        p,
        "\terr = arch_dup_task_struct(tsk, orig);",
        """\terr = arch_dup_task_struct(tsk, orig);
#ifdef CONFIG_SCHED_BORE
\ttsk->se.bore = NULL; /* do not inherit parent's heap BORE state pointer (freed via free_task) */
#endif""",
        "dup_task_struct clear bore",
    )


def patch_core_c(root: pathlib.Path) -> None:
    p = root / "kernel" / "sched" / "core.c"
    if "CONFIG_SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "int wake_up_state(struct task_struct *p, unsigned int state)\n{\n\treturn try_to_wake_up(p, state, 0);\n}",
        """int wake_up_state(struct task_struct *p, unsigned int state)
{
\treturn try_to_wake_up(p, state, 0);
}

#ifdef CONFIG_SCHED_BORE
extern u8   sched_burst_fork_atavistic;
extern uint sched_burst_cache_lifetime;

static struct sched_burst init_task_bore;

void sched_bore_free(struct task_struct *p)
{
\tstruct sched_burst *b = READ_ONCE(p->se.bore);

\tWRITE_ONCE(p->se.bore, NULL);
\tif (b && b != &init_task_bore)
\t\tkfree(b);
}

static void __init sched_init_bore(void)
{
\tinit_task.se.bore = &init_task_bore;
}

static inline void sched_fork_bore(struct task_struct *p)
{
\t/* per-task BORE state is allocated in sched_post_fork_bore() (sleepable);
\t * __sched_fork() also runs from init_idle() under rq-lock where a
\t * GFP_KERNEL alloc would sleep-in-atomic. bore stays NULL until then. */
}

static u32 count_child_tasks(struct task_struct *p)
{
\tstruct task_struct *child;
\tu32 cnt = 0;

\tlist_for_each_entry(child, &p->children, sibling)
\t\tcnt++;
\treturn cnt;
}

static inline bool task_is_inheritable(struct task_struct *p)
{
\treturn (p->sched_class == &fair_sched_class);
}

static inline bool child_burst_cache_expired(struct task_struct *p, u64 now)
{
\tstruct sched_burst *b = READ_ONCE(p->se.bore);
\tu64 expiration_time;

\tif (!b)
\t\treturn true;
\texpiration_time = b->child_burst_last_cached + sched_burst_cache_lifetime;
\treturn ((s64)(expiration_time - now) < 0);
}

static void __update_child_burst_cache(
\tstruct task_struct *p, u32 cnt, u32 sum, u64 now)
{
\tstruct sched_burst *b = READ_ONCE(p->se.bore);
\tu8 avg = 0;

\tif (!b)
\t\treturn;
\tif (cnt)
\t\tavg = sum / cnt;
\tb->child_burst = max(avg, b->burst_penalty);
\tb->child_burst_cnt = cnt;
\tb->child_burst_last_cached = now;
}

static inline void update_child_burst_direct(struct task_struct *p, u64 now)
{
\tstruct task_struct *child;
\tu32 cnt = 0;
\tu32 sum = 0;

\tlist_for_each_entry(child, &p->children, sibling) {
\t\tstruct sched_burst *cb;

\t\tif (!task_is_inheritable(child))
\t\t\tcontinue;
\t\tcb = READ_ONCE(child->se.bore);
\t\tif (!cb)
\t\t\tcontinue;
\t\tcnt++;
\t\tsum += cb->burst_penalty;
\t}

\t__update_child_burst_cache(p, cnt, sum, now);
}

static inline u8 __inherit_burst_direct(struct task_struct *p, u64 now)
{
\tstruct task_struct *parent = p->real_parent;
\tstruct sched_burst *pb = READ_ONCE(parent->se.bore);

\tif (!pb)
\t\treturn 0;
\tif (child_burst_cache_expired(parent, now))
\t\tupdate_child_burst_direct(parent, now);

\treturn pb->child_burst;
}

static void update_child_burst_topological(
\tstruct task_struct *p, u64 now, u32 depth, u32 *acnt, u32 *asum)
{
\tstruct task_struct *child, *dec;
\tu32 cnt = 0, dcnt = 0;
\tu32 sum = 0;

\tlist_for_each_entry(child, &p->children, sibling) {
\t\tstruct sched_burst *db;

\t\tdec = child;
\t\twhile ((dcnt = count_child_tasks(dec)) == 1)
\t\t\tdec = list_first_entry(&dec->children, struct task_struct, sibling);

\t\tdb = READ_ONCE(dec->se.bore);
\t\tif (!dcnt || !depth) {
\t\t\tif (!task_is_inheritable(dec) || !db)
\t\t\t\tcontinue;
\t\t\tcnt++;
\t\t\tsum += db->burst_penalty;
\t\t\tcontinue;
\t\t}
\t\tif (!db)
\t\t\tcontinue;
\t\tif (!child_burst_cache_expired(dec, now)) {
\t\t\tcnt += db->child_burst_cnt;
\t\t\tsum += (u32)db->child_burst * db->child_burst_cnt;
\t\t\tcontinue;
\t\t}
\t\tupdate_child_burst_topological(dec, now, depth - 1, &cnt, &sum);
\t}

\t__update_child_burst_cache(p, cnt, sum, now);
\t*acnt += cnt;
\t*asum += sum;
}

static inline u8 __inherit_burst_topological(struct task_struct *p, u64 now)
{
\tstruct task_struct *anc = p->real_parent;
\tstruct sched_burst *ab;
\tu32 cnt = 0, sum = 0;

\twhile (anc->real_parent != anc && count_child_tasks(anc) == 1)
\t\tanc = anc->real_parent;

\tab = READ_ONCE(anc->se.bore);
\tif (!ab)
\t\treturn 0;
\tif (child_burst_cache_expired(anc, now))
\t\tupdate_child_burst_topological(
\t\t\tanc, now, sched_burst_fork_atavistic - 1, &cnt, &sum);

\treturn ab->child_burst;
}

static inline u8 inherit_burst_value(struct task_struct *p)
{
\tu8 burst_cache;
\tu64 now = ktime_get_ns();

\tread_lock(&tasklist_lock);
\tburst_cache = likely(sched_burst_fork_atavistic) ?
\t\t__inherit_burst_topological(p, now) :
\t\t__inherit_burst_direct(p, now);
\tread_unlock(&tasklist_lock);

\treturn burst_cache;
}

static void sched_post_fork_bore(struct task_struct *p)
{
\tstruct sched_burst *b = kzalloc(sizeof(struct sched_burst), GFP_KERNEL);

\tif (!b)
\t\treturn;
\tif (p->sched_class == &fair_sched_class) {
\t\tu8 burst_cache = inherit_burst_value(p);

\t\tb->prev_burst_penalty = burst_cache;
\t\tb->burst_penalty = burst_cache;
\t}
\tsmp_store_release(&p->se.bore, b);
}
#endif // CONFIG_SCHED_BORE""",
        "add BORE lifecycle and inheritance helpers",
    )

    replace_once(
        p,
        "\tp->se.vruntime\t\t\t= 0;\n\tINIT_LIST_HEAD(&p->se.group_node);",
        """\tp->se.vruntime\t\t\t= 0;
#ifdef CONFIG_SCHED_BORE
\tsched_fork_bore(p);
#endif // CONFIG_SCHED_BORE
\tINIT_LIST_HEAD(&p->se.group_node);""",
        "__sched_fork hook",
    )

    replace_once(
        p,
        "void sched_post_fork(struct task_struct *p)\n{\n\tuclamp_post_fork(p);\n}",
        """void sched_post_fork(struct task_struct *p)
{
#ifdef CONFIG_SCHED_BORE
\tsched_post_fork_bore(p);
#endif // CONFIG_SCHED_BORE
\tuclamp_post_fork(p);
}""",
        "sched_post_fork hook",
    )

    replace_once(
        p,
        "#ifdef CONFIG_SMP\n\tBUG_ON(&dl_sched_class + 1 != &stop_sched_class);\n#endif",
        """#ifdef CONFIG_SMP
\tBUG_ON(&dl_sched_class + 1 != &stop_sched_class);
#endif

#ifdef CONFIG_SCHED_BORE
\tsched_init_bore();
\tprintk(KERN_INFO "BORE (Burst-Oriented Response Enhancer) CPU Scheduler modification 5.1.0 by Masahito Suzuki\\n");
#endif // CONFIG_SCHED_BORE""",
        "sched_init banner and init_task_bore",
    )


def patch_debug_c(root: pathlib.Path) -> None:
    p = root / "kernel" / "sched" / "debug.c"
    if "CONFIG_SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "#ifdef CONFIG_NUMA_BALANCING\n\tSEQ_printf(m, \" %d %d\", task_node(p), task_numa_group_id(p));\n#endif",
        """#ifdef CONFIG_SCHED_BORE
\t{
\t\tstruct sched_burst *b = READ_ONCE(p->se.bore);

\t\tSEQ_printf(m, " %2d", b ? b->burst_score : 0);
\t}
#endif // CONFIG_SCHED_BORE
#ifdef CONFIG_NUMA_BALANCING
\tSEQ_printf(m, " %d %d", task_node(p), task_numa_group_id(p));
#endif""",
        "print_task burst_score",
    )


def patch_fair_c(root: pathlib.Path) -> None:
    p = root / "kernel" / "sched" / "fair.c"
    if "CONFIG_SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        " *  Adaptive scheduling granularity, math enhancements by Peter Zijlstra\n *  Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra\n */",
        """ *  Adaptive scheduling granularity, math enhancements by Peter Zijlstra
 *  Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
 *
 *  Burst-Oriented Response Enhancer (BORE) CPU Scheduler
 *  Copyright (C) 2021-2024 Masahito Suzuki <firelzrd@gmail.com>
 */""",
        "add BORE copyright header",
    )

    replace_once(
        p,
        "const_debug unsigned int sysctl_sched_migration_cost\t= 500000UL;",
        """const_debug unsigned int sysctl_sched_migration_cost\t= 500000UL;

#ifdef CONFIG_SCHED_BORE
/* 5.10: task_of() is defined later in this file (both FAIR_GROUP_SCHED
 * variants); forward-declare it for the BORE helpers above them. */
static inline struct task_struct *task_of(struct sched_entity *se);

u8   __read_mostly sched_bore                   = 1;
u8   __read_mostly sched_burst_smoothness_long  = 1;
u8   __read_mostly sched_burst_smoothness_short = 0;
u8   __read_mostly sched_burst_fork_atavistic   = 2;
u8   __read_mostly sched_burst_penalty_offset   = 22;
uint __read_mostly sched_burst_penalty_scale    = 1280;
uint __read_mostly sched_burst_cache_lifetime   = 60000000;

#define MAX_BURST_PENALTY (39U << 2)

static inline u32 log2plus1_u64_u32f8(u64 v)
{
\tu32 msb = fls64(v);
\ts32 excess_bits = msb - 9;
\tu8 fractional = (0 <= excess_bits) ? v >> excess_bits : v << -excess_bits;

\treturn msb << 8 | fractional;
}

static inline u32 calc_burst_penalty(u64 burst_time)
{
\tu32 greed, tolerance, penalty, scaled_penalty;

\tgreed = log2plus1_u64_u32f8(burst_time);
\ttolerance = sched_burst_penalty_offset << 8;
\tpenalty = max(0, (s32)greed - (s32)tolerance);
\tscaled_penalty = penalty * sched_burst_penalty_scale >> 16;

\treturn min(MAX_BURST_PENALTY, scaled_penalty);
}

static void update_burst_score(struct sched_entity *se)
{
\tstruct sched_burst *b;
\tstruct task_struct *p;
\tu8 prio, prev_prio, new_prio;

\tif (!entity_is_task(se))
\t\treturn;
\tb = smp_load_acquire(&se->bore);
\tif (!b)
\t\treturn;
\tp = task_of(se);
\tprio = p->static_prio - MAX_RT_PRIO;
\tprev_prio = min(39, prio + b->burst_score);

\tb->burst_score = likely(sched_bore) ? (b->burst_penalty >> 2) : 0;

\tnew_prio = min(39, prio + b->burst_score);
\tif (new_prio != prev_prio) {
\t\tstruct load_weight lw = {
\t\t\t.weight = scale_load(sched_prio_to_weight[new_prio]),
\t\t\t.inv_weight = sched_prio_to_wmult[new_prio],
\t\t};
\t\treweight_task(p, &lw);
\t}
}

static void update_burst_penalty(struct sched_entity *se)
{
\tstruct sched_burst *b = smp_load_acquire(&se->bore);

\tif (!b)
\t\treturn;
\tb->curr_burst_penalty = calc_burst_penalty(b->burst_time);
\tb->burst_penalty = max(b->prev_burst_penalty, b->curr_burst_penalty);
\tupdate_burst_score(se);
}

static inline u32 binary_smooth(u32 new, u32 old)
{
\tint increment = new - old;

\treturn (0 <= increment) ?
\t\told + (increment >> (int)sched_burst_smoothness_long) :
\t\told - (-increment >> (int)sched_burst_smoothness_short);
}

static void restart_burst(struct sched_entity *se)
{
\tstruct sched_burst *b = smp_load_acquire(&se->bore);

\tif (!b)
\t\treturn;
\tb->burst_penalty = b->prev_burst_penalty =
\t\tbinary_smooth(b->curr_burst_penalty, b->prev_burst_penalty);
\tb->curr_burst_penalty = 0;
\tb->burst_time = 0;
\tupdate_burst_score(se);
}
#endif // CONFIG_SCHED_BORE""",
        "add BORE tunables and helpers (u8 parity, runtime toggle)",
    )

    replace_once(
        p,
        "\tcurr->vruntime += calc_delta_fair(delta_exec, curr);",
        """#ifdef CONFIG_SCHED_BORE
\t{
\t\tstruct sched_burst *b = smp_load_acquire(&curr->bore);

\t\tif (b) {
\t\t\tb->burst_time += delta_exec;
\t\t\tupdate_burst_penalty(curr);
\t\t}
\t}
\tcurr->vruntime += max(1ULL, calc_delta_fair(delta_exec, curr));
#else // !CONFIG_SCHED_BORE
\tcurr->vruntime += calc_delta_fair(delta_exec, curr);
#endif // CONFIG_SCHED_BORE""",
        "update_curr burst accounting",
    )

    replace_once(
        p,
        "\tutil_est_dequeue(&rq->cfs, p);\n\n\tfor_each_sched_entity(se) {",
        """\tutil_est_dequeue(&rq->cfs, p);
#ifdef CONFIG_SCHED_BORE
\tif (task_sleep) {
\t\tcfs_rq = cfs_rq_of(se);
\t\tif (cfs_rq->curr == se)
\t\t\tupdate_curr(cfs_rq);
\t\trestart_burst(se);
\t}
#endif // CONFIG_SCHED_BORE

\tfor_each_sched_entity(se) {""",
        "dequeue_task_fair sleep restart_burst",
    )

    replace_once(
        p,
        """\t/*
\t * Are we the only task in the tree?
\t */
\tif (unlikely(rq->nr_running == 1))
\t\treturn;

\tclear_buddies(cfs_rq, se);

\tif (curr->policy != SCHED_BATCH) {
\t\tupdate_rq_clock(rq);
\t\t/*
\t\t * Update run-time statistics of the 'current'.
\t\t */
\t\tupdate_curr(cfs_rq);
\t\t/*
\t\t * Tell update_rq_clock() that we've just updated,
\t\t * so we don't do microscopic update in schedule()
\t\t * and double the fastpath cost.
\t\t */
\t\trq_clock_skip_update(rq);
\t}""",
        """\t/*
\t * Are we the only task in the tree?
\t */
#if !defined(CONFIG_SCHED_BORE)
\tif (unlikely(rq->nr_running == 1))
\t\treturn;

\tclear_buddies(cfs_rq, se);
#endif // CONFIG_SCHED_BORE

\tupdate_rq_clock(rq);
\t/*
\t * Update run-time statistics of the 'current'.
\t */
\tupdate_curr(cfs_rq);
#ifdef CONFIG_SCHED_BORE
\trestart_burst(se);
\tif (unlikely(rq->nr_running == 1))
\t\treturn;

\tclear_buddies(cfs_rq, se);
#endif // CONFIG_SCHED_BORE
\t/*
\t * Tell update_rq_clock() that we've just updated,
\t * so we don't do microscopic update in schedule()
\t * and double the fastpath cost.
\t */
\trq_clock_skip_update(rq);""",
        "yield_task_fair restart_burst",
    )

    replace_once(
        p,
        "\t\tse->vruntime = curr->vruntime;\n\t}\n\tplace_entity(cfs_rq, se, 1);",
        """\t\tse->vruntime = curr->vruntime;
\t}
#ifdef CONFIG_SCHED_BORE
\tupdate_burst_score(se);
#endif // CONFIG_SCHED_BORE
\tplace_entity(cfs_rq, se, 1);""",
        "task_fork_fair update_burst_score",
    )


def patch_sysctl_c(root: pathlib.Path) -> None:
    p = root / "kernel" / "sysctl.c"
    if "CONFIG_SCHED_BORE" in p.read_text(encoding="utf-8"):
        print(f"[=] {p.name}: already patched")
        return

    replace_once(
        p,
        "static const int cap_last_cap = CAP_LAST_CAP;",
        """static const int cap_last_cap = CAP_LAST_CAP;

#ifdef CONFIG_SCHED_BORE
extern u8   sched_bore;
extern u8   sched_burst_smoothness_long;
extern u8   sched_burst_smoothness_short;
extern u8   sched_burst_fork_atavistic;
extern u8   sched_burst_penalty_offset;
extern uint sched_burst_penalty_scale;
extern uint sched_burst_cache_lifetime;
static int __maybe_unused three          = 3;
static int __maybe_unused sixty_four     = 64;
static int __maybe_unused maxval_12_bits = 4095;
#endif // CONFIG_SCHED_BORE""",
        "add BORE extern decls",
    )

    replace_once(
        p,
        "static struct ctl_table kern_table[] = {",
        """static struct ctl_table kern_table[] = {
#ifdef CONFIG_SCHED_BORE
\t{
\t\t.procname\t= "sched_bore",
\t\t.data\t\t= &sched_bore,
\t\t.maxlen\t\t= sizeof(u8),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_dou8vec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= SYSCTL_ONE,
\t},
\t{
\t\t.procname\t= "sched_burst_smoothness_long",
\t\t.data\t\t= &sched_burst_smoothness_long,
\t\t.maxlen\t\t= sizeof(u8),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_dou8vec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= SYSCTL_ONE,
\t},
\t{
\t\t.procname\t= "sched_burst_smoothness_short",
\t\t.data\t\t= &sched_burst_smoothness_short,
\t\t.maxlen\t\t= sizeof(u8),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_dou8vec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= SYSCTL_ONE,
\t},
\t{
\t\t.procname\t= "sched_burst_fork_atavistic",
\t\t.data\t\t= &sched_burst_fork_atavistic,
\t\t.maxlen\t\t= sizeof(u8),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_dou8vec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= &three,
\t},
\t{
\t\t.procname\t= "sched_burst_penalty_offset",
\t\t.data\t\t= &sched_burst_penalty_offset,
\t\t.maxlen\t\t= sizeof(u8),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_dou8vec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= &sixty_four,
\t},
\t{
\t\t.procname\t= "sched_burst_penalty_scale",
\t\t.data\t\t= &sched_burst_penalty_scale,
\t\t.maxlen\t\t= sizeof(uint),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_douintvec_minmax,
\t\t.extra1\t\t= SYSCTL_ZERO,
\t\t.extra2\t\t= &maxval_12_bits,
\t},
\t{
\t\t.procname\t= "sched_burst_cache_lifetime",
\t\t.data\t\t= &sched_burst_cache_lifetime,
\t\t.maxlen\t\t= sizeof(uint),
\t\t.mode\t\t= 0644,
\t\t.proc_handler = proc_douintvec,
\t},
#endif // CONFIG_SCHED_BORE""",
        "add BORE sysctl entries",
    )


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <kernel_dir>")
        sys.exit(1)

    root = pathlib.Path(sys.argv[1]).resolve()
    patch_sched_h(root)
    patch_kconfig(root)
    patch_fork_c(root)
    patch_core_c(root)
    patch_debug_c(root)
    patch_fair_c(root)
    patch_sysctl_c(root)

    # Final sanity assertions
    sched_h = (root / "include" / "linux" / "sched.h").read_text(encoding="utf-8")
    fair_c = (root / "kernel" / "sched" / "fair.c").read_text(encoding="utf-8")
    sysctl_c = (root / "kernel" / "sysctl.c").read_text(encoding="utf-8")
    core_c = (root / "kernel" / "sched" / "core.c").read_text(encoding="utf-8")

    assert "ANDROID_KABI_USE(1, struct sched_burst *bore);" in sched_h
    assert "u8   __read_mostly sched_bore" in fair_c
    assert "bool __read_mostly sched_bore" not in fair_c
    assert "scale_slice" not in fair_c
    assert "if (task_sleep)" in fair_c and "restart_burst(se);" in fair_c
    assert "extern u8   sched_bore;" in sysctl_c
    assert "smp_store_release(&p->se.bore, b);" in core_c
    print("[+] All BORE 5.1.0 KMI-safe assertions passed!")


if __name__ == "__main__":
    main()
