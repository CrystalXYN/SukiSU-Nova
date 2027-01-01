/*
 * devices/6.1.157-android14-11-o-gc2dad16af736/target.h
 *
 * 真机画像：OPPO/一加 ColorOS 16（component-ota 2026-07-30 包）出厂
 * 6.1.157-android14-11-o-gc2dad16af736（arm64, 39-bit VA）。
 *
 * 来源：OTA 直链 --ota_boot_extract--> boot.img（64 MiB，sha256
 * 487f6c387059c14e8aa88f86934c696246eceeb9bd143659f29a1edad495412c）
 * --bootimg_to_profile--> 结构体偏移与 timer/selinux/cred 符号，
 * --vmlinux-to-elf--> vmlinux.elf 后 nm + objdump 取 sysctl 与 call site，
 * 再用 adapt.py 独立复核一遍（两套工具 8/8 一致）。2026-12-13 生成，
 * 尚未在真机跑过（缺这一台的设备）。
 *
 * 约定：所有内核地址都是「静态链接地址」，运行时一律 slide_addr(link) =
 * link + g_slide。写 0 表示「本画像不带这个符号」，用到时由调用方拒绝而不是
 * 猜一个地址。
 */
#define TARGET_RELEASE            "6.1.157-android14-11-o-gc2dad16af736"

/* 本画像的 VA_BITS_MIN，固定死（39-bit VA）。slide 窗口按它算出：
 * [BIT(VA_BITS-3), +mask]，见 98260.c 的 GK_SLIDE_MIN/MAX。不开放命令行
 * 开关，换机器用别的 VA 宽度时改这张表重编。 */
#define TARGET_VA_BITS            39

/* 线性映射基址（加物理地址用）：page_offset = 直接映射基址 - PHYS_OFFSET。
 *
 * 这个值是**推算的，必须实测校正**：bootimg_to_profile 对 page_offset 只给
 * SM8750 默认值（0xffffff7f80000000 隐含 PHYS_OFFSET=0x80000000），它不从
 * 镜像里推 PHYS_OFFSET。这里沿用本仓库另两张 6.1 表的口径
 * 0xffffff7fc0000000（隐含 PHYS_OFFSET=0x40000000）。
 *
 * 上机第一件事：跑 `98260 --lmap-only`，看 score 与隐含 PHYS_OFFSET，
 * 和 dmesg 的 "PHYS_OFFSET: 0x..." 对一遍，不一致就改这里或命令行
 * --page-offset。pfn -> KVA 整体偏 1GiB 的话 E1/E3 会永远写不中，
 * 表现为每轮 page_miss。 */
#define TARGET_PAGE_OFFSET        UINT64_C(0xffffff7fc0000000)

/* do_timer_create(): `bl kmem_cache_alloc`（0x859c1d8）的返回地址
 * 0x859c1dc（`cbz x0, ...`）。分配的 cache 参数 w1=0xdc0。 */
#define TARGET_TIMER_LINK         UINT64_C(0xffffffc00859c1dc)

/* prepare_creds(): `bl kmem_cache_alloc`（0x8040d68）的返回地址
 * 0x8040d6c（`mov x19, x0`），随后 `mov w2, #0xb0`（176）即 cred 大小。
 * 注意 bootimg_to_profile 输出的 cred_link 是 0x8040d70（它取 +8 而不是
 * +4），by_site 会差 4 命中不了；这里用返回地址本身。 */
#define TARGET_CRED_LINK          UINT64_C(0xffffffc008040d6c)

/* selinux_state 本体；enforcing 是它的第 0 字节。真机 check-target 打印的
 * target 会等于 selinux_state-7。 */
#define TARGET_SELINUX_LINK       UINT64_C(0xffffffc00a27d0a8)
#define TARGET_INIT_CRED_LINK     UINT64_C(0xffffffc00a052068)
#define TARGET_USER_NS            UINT64_C(0xffffffc00a050ab0)  /* init_user_ns */
#define TARGET_ROOT_USER          UINT64_C(0xffffffc00a050d40)  /* root_user */
#define TARGET_GROUPS             UINT64_C(0xffffffc00a052060)  /* init_groups */
#define TARGET_UCOUNTS            UINT64_C(0xffffffc00a0525c8)  /* init_ucounts */

/* copy_process(): `bl kmem_cache_alloc_node`（0x83cde88）的返回地址
 * 0x83cde8c（`cbz x0, ...`）。
 *
 * 两张 6.1.157 表之间只有这一处不同：本包（07-30 构建）的 copy_process 在
 * 0x83cdd2c，比 11-16 那份（0x83cdf7c）整体前移 0x250，其余 7 个符号地址
 * 逐字节相同。也就是说同 release 尾巴、不同提交的两个包**不能混用表**。 */
#define TARGET_TASK_ALLOC_LINK    UINT64_C(0xffffffc0083cde8c)

#define TARGET_KPTR_LINK          UINT64_C(0xffffffc00a03d638)  /* kptr_restrict */
/* sysctl_perf_event_paranoid @ ...a7c 本身不是 8 字节对齐；前 4 字节是
 * sysctl_unprivileged_bpf_disabled，两者拼成下面这个 8 字节槽，写零同时
 * 清 paranoid 与解禁非特权 BPF（都是放宽方向，无功能破坏）。 */
#define TARGET_PARANOID_LINK      UINT64_C(0xffffffc00a02ba78)
#define TARGET_PANIC_LINK         UINT64_C(0xffffffc00a04bfe8)  /* panic_on_oops */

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
