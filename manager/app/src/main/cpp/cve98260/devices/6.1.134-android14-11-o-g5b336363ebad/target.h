/*
 * devices/6.1.134-android14-11-o-g5b336363ebad/target.h
 *
 * 真机画像：小米/Redmi 6.1.134-android14-11-o-g5b336363ebad（arm64, 39-bit VA）。
 * 来源：boot.img 解出的 vmlinux（nm + 反汇编）与 raw trace 实测，2026-11-21 验证。
 *
 * 约定：所有内核地址都是「静态链接地址」，运行时一律 slide_addr(link) =
 * link + g_slide。写 0 表示「本画像不带这个符号」，用到时由调用方拒绝而不是
 * 猜一个地址。
 */
#define TARGET_RELEASE            "6.1.134-android14-11-o-g5b336363ebad"

/* 本画像的 VA_BITS_MIN，固定死（39-bit VA）。slide 窗口按它算出：
 * [BIT(VA_BITS-3), +mask]，见 98260.c 的 GK_SLIDE_MIN/MAX。不开放命令行
 * 开关，换机器用别的 VA 宽度时改这张表重编。 */
#define TARGET_VA_BITS            39

/* 线性映射基址（加物理地址用）：page_offset = 直接映射基址 - PHYS_OFFSET。
 * 本机 oops 现场的两条硬证据：
 *   dmesg: "PHYS_OFFSET: 0x40000000"、"Kernel Offset ... from 0xffffffc008000000"
 *   slab 指针: 0xffffff8014195600（cred）、0xffffff81a804eac8（k_itimer）
 * 直接映射从 0xffffff8000000000 起（低 1GB 是空洞），所以
 *   page_offset = 0xffffff8000000000 - 0x40000000 = 0xffffff7fc0000000。
 * 旧值 0xffffff7f80000000 对应 PHYS_OFFSET=0x80000000，在这个镜像上整整
 * 低了 1GB —— pfn -> KVA 全部落到别的物理页，E1/E3 永远写不中。 */
#define TARGET_PAGE_OFFSET        UINT64_C(0xffffff7fc0000000)
#define TARGET_TIMER_LINK         UINT64_C(0xffffffc008585590)  /* do_timer_create+0xA8 */
/* prepare_creds() 的 kmem_cache_alloc call_site 减 slide 的实测值。
 * vmlinux 里同一指令的相邻偏移是 ...694，差 4；用 ...690 才能 by_site 命中。 */
#define TARGET_CRED_LINK          UINT64_C(0xffffffc008046690)
#define TARGET_SELINUX_LINK       UINT64_C(0xffffffc00a25afd8)  /* selinux_enforcing */
#define TARGET_INIT_CRED_LINK     UINT64_C(0xffffffc00a032028)
#define TARGET_USER_NS            UINT64_C(0xffffffc00a030a70)  /* init_user_ns */
#define TARGET_ROOT_USER          UINT64_C(0xffffffc00a030d00)  /* root_user */
#define TARGET_GROUPS             UINT64_C(0xffffffc00a032020)  /* init_groups */
#define TARGET_UCOUNTS            UINT64_C(0xffffffc00a032588)  /* init_ucounts */
#define TARGET_TASK_ALLOC_LINK    UINT64_C(0xffffffc0083c7780)  /* copy_process */

#define TARGET_KPTR_LINK          UINT64_C(0xffffffc00a01d5f8)  /* kptr_restrict */
/* sysctl_perf_event_paranoid @ ...ba7c 本身不是 8 字节对齐；前 4 字节是
 * sysctl_unprivileged_bpf_disabled，两者拼成下面这个 8 字节槽，写零同时
 * 清 paranoid 与解禁非特权 BPF（都是放宽方向，无功能破坏）。 */
#define TARGET_PARANOID_LINK      UINT64_C(0xffffffc00a00ba78)
#define TARGET_PANIC_LINK         UINT64_C(0xffffffc00a02bfa8)  /* panic_on_oops */

#define TARGET_TASK_CRED          0x838
#define TARGET_TASK_STRUCT_SIZE   0x12c0
#define TARGET_KITIMER_NODE       0x78
#define TARGET_KITIMER_SIZE       0x108

/* android14-11 / 6.1.x 的 struct cred：size=176、uid@4（不是 6.6 的 @8）、
 * caps 40..72、security@120、user@128、ns@136、ucounts@144、groups@152。 */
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
