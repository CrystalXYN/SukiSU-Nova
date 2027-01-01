/*
 * devices/6.1.162-android14-11-gddab21e1a7ae-ab16416853/target.h
 *
 * 真机画像：6.1.162-android14-11-gddab21e1a7ae-ab16416853（arm64, 39-bit VA）。
 *
 * 来源：boot.img（67,108,864 B，sha256
 * 0cfc7d3d75adbd4d2edd88b1898df5d45767c7b3d60391ca1ea87c64f066f947）
 * 与同批 vmlinux.elf（40,573,008 B，sha256
 * 435f90642d432661b90c7dadf64dd47d0e8e140c4f9f699b7fff1df2ebf60a0f）。
 * 结构体偏移用 BTF（pahole）复核，符号与 call site 用 nm + objdump 取，
 * 2026-12-19 生成，尚未在真机跑过。
 *
 * 约定：所有内核地址都是「静态链接地址」，运行时一律 slide_addr(link) =
 * link + g_slide。写 0 表示「本画像不带这个符号」，用到时由调用方拒绝而不是
 * 猜一个地址。
 */
#define TARGET_RELEASE            "6.1.162-android14-11-gddab21e1a7ae-ab16416853"

/* 本画像的 VA_BITS_MIN，固定死（39-bit VA）。slide 窗口按它算出：
 * [BIT(VA_BITS-3), +mask]，见 98260.c 的 GK_SLIDE_MIN/MAX。 */
#define TARGET_VA_BITS            39

/* 线性映射基址（加物理地址用）：page_offset = 直接映射基址 - PHYS_OFFSET。
 *
 * 这个值是**推算的，必须实测校正**：沿用本仓库另几张 6.1 表的口径
 * 0xffffff7fc0000000（隐含 PHYS_OFFSET=0x40000000）。上机第一件事：
 * 跑 `98260 --lmap-only`，看 score 与隐含 PHYS_OFFSET，和 dmesg 的
 * "PHYS_OFFSET: 0x..." 对一遍，不一致就改这里或命令行 --page-offset。 */
#define TARGET_PAGE_OFFSET        UINT64_C(0xffffff7fc0000000)

/* do_timer_create(): `bl kmem_cache_alloc`（0x819285c）的返回地址
 * 0x8192860（`cbz x0, ...`）。分配的 cache 参数 w1=0xdc0。 */
#define TARGET_TIMER_LINK         UINT64_C(0xffffffc008192860)

/* prepare_creds(): `bl kmem_cache_alloc`（0x80e48f0）的返回地址
 * 0x80e48f4（`mov x19, x0`），随后 `mov w2, #0xb0`（176）即 cred 大小。 */
#define TARGET_CRED_LINK          UINT64_C(0xffffffc0080e48f4)

/* selinux_state 本体；enforcing 是它的第 0 字节。真机 check-target 打印的
 * target 会等于 selinux_state-7。 */
#define TARGET_SELINUX_LINK       UINT64_C(0xffffffc00a26c448)
#define TARGET_INIT_CRED_LINK     UINT64_C(0xffffffc00a0418e8)
#define TARGET_USER_NS            UINT64_C(0xffffffc00a040330)  /* init_user_ns */
#define TARGET_ROOT_USER          UINT64_C(0xffffffc00a0405c0)  /* root_user */
#define TARGET_GROUPS             UINT64_C(0xffffffc00a0418e0)  /* init_groups */
#define TARGET_UCOUNTS            UINT64_C(0xffffffc00a041e48)  /* init_ucounts */

/* dup_task_struct(): `bl kmem_cache_alloc_node`（0x80ab864）的返回地址
 * 0x80ab868（`mov x19, x0`）。6.1.162 上 copy_process 调用的是独立的
 * dup_task_struct，不是 copy_process 内联的分配（同 6.1.138）。 */
#define TARGET_TASK_ALLOC_LINK    UINT64_C(0xffffffc0080ab868)

#define TARGET_KPTR_LINK          UINT64_C(0xffffffc00a02ce78)  /* kptr_restrict */
/* sysctl_perf_event_paranoid @ ...3bc 本身不是 8 字节对齐；前 4 字节是
 * sysctl_unprivileged_bpf_disabled @ ...3b8，两者拼成下面这个 8 字节槽，
 * 写零同时清 paranoid 与解禁非特权 BPF（都是放宽方向，无功能破坏）。 */
#define TARGET_PARANOID_LINK      UINT64_C(0xffffffc00a01b3b8)
#define TARGET_PANIC_LINK         UINT64_C(0xffffffc00a03b828)  /* panic_on_oops */

#define TARGET_TASK_CRED          0x838
#define TARGET_TASK_STRUCT_SIZE   0x12c0
#define TARGET_KITIMER_NODE       0x78
#define TARGET_KITIMER_SIZE       0x108

/* android14-11 / 6.1.x 的 struct cred：size=176、uid@4（不是 6.6 的 @8）、
 * caps 40..72、security@120、user@128、ns@136、ucounts@144、groups@152。
 * 本画像这 6 个偏移与 6.1.134 那张表逐字节相同（BTF 实测）。 */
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
