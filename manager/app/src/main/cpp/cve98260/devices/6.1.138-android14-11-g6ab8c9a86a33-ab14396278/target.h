/*
 * devices/6.1.138-android14-11-g6ab8c9a86a33-ab14396278/target.h
 *
 * 画像来源：/sdcard/ksu/vmlinux（未 strip 的 ELF，40,247,968 字节）
 *   Linux version 6.1.138-android14-11-g6ab8c9a86a33-ab14396278
 *   build-user@build-host，clang 17.0.2 / LLD 17.0.2，
 *   #1 SMP PREEMPT Wed Nov  5 15:47:39 UTC 2025
 * 结构偏移取自同一 ELF 的 .BTF（pahole 1.25），符号地址取 .symtab（nm -n），
 * 三个代码地址取 aarch64-linux-gnu-objdump 反汇编。
 *
 * 与 6.1.134-android14-11-o-g5b336363ebad 的关系：同一 KMI 家族，结构布局
 * 完全一致（cred 176/uid@4、k_itimer 0x108、task_struct 0x12c0、cred@0x838），
 * 但所有地址整体不同 —— 换过构建，不能交叉使用。
 *
 * 未实测项：TARGET_PAGE_OFFSET。它不是链接期常量（由 bootloader 给的
 * memstart_addr 决定，nm 里没有对应符号），本表填的是同平台（4K 页、
 * 39-bit VA、PHYS_OFFSET=0x40000000）的推算值。第一次在这台设备上跑之前
 * 必须先实测校正：
 *   adb shell /data/local/tmp/98260 --lmap-only
 * 只认打印「（实测）」的那行；若打印「未命中，退回画像默认值」，说明真实基址
 * 落在 SCAN_START..LMAP_END 之外，改窗口重编，不要照抄本表。
 *
 * 约定：所有内核地址都是「静态链接地址」，运行时一律 slide_addr(link) =
 * link + g_slide。写 0 表示「本画像不带这个符号」，用到时由调用方拒绝。
 */
#define TARGET_RELEASE            "6.1.138-android14-11-g6ab8c9a86a33-ab14396278"

/* 39-bit VA：链接基址 0xffffffc008000000 落在 39-bit 布局的 MODULES 区，
 * 48-bit 布局下 _text 会在 0xffff0000... 附近。slide 窗口按它算出：
 * [BIT(VA_BITS-3), +mask]，见 98260.c 的 GK_SLIDE_MIN/MAX。 */
#define TARGET_VA_BITS            39

/* 未实测，推算值：page_offset = 0xffffff8000000000 - PHYS_OFFSET(0x40000000)。
 * 用前按文件头部的命令实测覆盖。 */
#define TARGET_PAGE_OFFSET        UINT64_C(0xffffff7fc0000000)

/* do_timer_create @ 0xffffffc008191fe4，分配 k_itimer 的
 *   ffffffc008192088: bl ffffffc00834e7e8 <kmem_cache_alloc>
 *   ffffffc00819208c: cbz x0, ...            <- 返回地址（无 bti，紧跟那条）
 * 偏移 = +0xA8，与本家族其它画像一致。 */
#define TARGET_TIMER_LINK         UINT64_C(0xffffffc00819208c)  /* do_timer_create+0xA8 */

/* prepare_creds @ 0xffffffc0080e44e0：
 *   ffffffc0080e4500: bl ffffffc00834e7e8 <kmem_cache_alloc>
 *   ffffffc0080e4504: mov x19, x0            <- 返回地址
 * 注意历史上这个值出现过「反汇编 ...504 但 by_site 只在 ...500 命中」的情形
 * （raw trace 记的是前一次相邻调用的返回地址）。第一次跑 --cred-only 若
 * by_site=0 而 by_pid 有值，把本值减 4 重编。 */
#define TARGET_CRED_LINK          UINT64_C(0xffffffc0080e4504)

/* 6.6 之后 SELinux 状态收进 struct selinux_state，enforcing 是第 0 个字段
 * （BTF 确认 bool enforcing @0），写 8 字节零即关 enforcing 并顺带清
 * checkreqprot/initialized/policycap —— 与旧内核写 selinux_enforcing 等价。 */
#define TARGET_SELINUX_LINK       UINT64_C(0xffffffc00a2293d0)  /* selinux_state */

#define TARGET_INIT_CRED_LINK     UINT64_C(0xffffffc00a001a68)  /* init_cred */
#define TARGET_USER_NS            UINT64_C(0xffffffc00a0004b0)  /* init_user_ns */
#define TARGET_ROOT_USER          UINT64_C(0xffffffc00a000740)  /* root_user */
#define TARGET_GROUPS             UINT64_C(0xffffffc00a001a60)  /* init_groups */
#define TARGET_UCOUNTS            UINT64_C(0xffffffc00a001fc8)  /* init_ucounts */

/* dup_task_struct（独立函数，不再内联进 copy_process）@ 0xffffffc0080ab62c：
 *   ffffffc0080ab67c: bl ffffffc00834f19c <kmem_cache_alloc_node>
 *   ffffffc0080ab680: mov x19, x0            <- 返回地址
 * 注意是 alloc_node（不是 alloc），且 6.1.134 上它在 copy_process 体内，
 * 这台已经拆成独立函数。 */
#define TARGET_TASK_ALLOC_LINK    UINT64_C(0xffffffc0080ab680)

#define TARGET_KPTR_LINK          UINT64_C(0xffffffc009fed038)  /* kptr_restrict */
/* sysctl_perf_event_paranoid @ ...b5bc 未 8 字节对齐，向下取整到 ...b5b8，
 * 那正好是 sysctl_unprivileged_bpf_disabled（两块拼成一个 8 字节槽，写零
 * 同时放宽 perf 与解禁非特权 BPF，都不是破坏性方向）。 */
#define TARGET_PARANOID_LINK      UINT64_C(0xffffffc009fdb5b8)
#define TARGET_PANIC_LINK         UINT64_C(0xffffffc009ffb9e8)  /* panic_on_oops */

/* BTF：struct task_struct { real_cred @2088, cred @2104 }，size 4800 */
#define TARGET_TASK_CRED          0x838
#define TARGET_TASK_STRUCT_SIZE   0x12c0
/* BTF：struct k_itimer { ... union it @120; it.real.timer 即 hrtimer，其首成员
 * 是 timerqueue_node node }，size 264 */
#define TARGET_KITIMER_NODE       0x78
#define TARGET_KITIMER_SIZE       0x108

/* BTF：struct cred size=176，usage 是 4 字节 atomic_t，故 uid@4；
 * caps 40..72、security@120、user@128、user_ns@136、ucounts@144、
 * group_info@152，与 6.1.134 完全一致。 */
#define TARGET_CRED_SIZE          176
#define TARGET_CRED_UID           4
#define TARGET_CRED_CAP_INH       40
#define TARGET_CRED_CAP_PERM      48
#define TARGET_CRED_CAP_EFF       56
#define TARGET_CRED_CAP_BSET      64
#define TARGET_CRED_CAP_AMB       72
#define TARGET_CRED_OFF_SECURITY  120
#define TARGET_CRED_OFF_USER      128
#define TARGET_CRED_OFF_USER_NS   136
#define TARGET_CRED_OFF_UCOUNTS   144
#define TARGET_CRED_OFF_GROUPS    152
