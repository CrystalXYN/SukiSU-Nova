/*
 * devices/6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k/target.h
 *
 * 画像来源：6.6.118-android15-8 的 vmlinux（nm + 反汇编）与 struct cred BTF 布局。
 * 与 6.1.134 的差别不只是地址：struct cred 布局不同（size=184、uid@8），
 * build_stream_pattern() 按 TARGET_CRED_UID 自动选分支。
 *
 * 这份画像不带 kptr_restrict / perf_event_paranoid / panic_on_oops 三个
 * .data 符号（当初没从 boot.img 里取），故写 0。--poke-kptr / --poke-panic
 * 在它上面会直接报「画像没有这个符号」而不是猜一个地址去写。
 */
#define TARGET_RELEASE            "6.6.118-android15-8-g9bc34d5b0c79-abogki537459655-4k"

#define TARGET_VA_BITS            39

#define TARGET_PAGE_OFFSET        UINT64_C(0xffffff7f80000000)
#define TARGET_TIMER_LINK         UINT64_C(0xffffffc0801a4dfc)  /* do_timer_create+0xA8 */
#define TARGET_CRED_LINK          UINT64_C(0xffffffc0800e4074)  /* prepare_creds */
#define TARGET_SELINUX_LINK       UINT64_C(0xffffffc08239c620)  /* selinux_enforcing */
#define TARGET_INIT_CRED_LINK     UINT64_C(0x0000000000000000)  /* 画像不带 */
#define TARGET_USER_NS            UINT64_C(0xffffffc08216f450)  /* init_user_ns */
#define TARGET_ROOT_USER          UINT64_C(0xffffffc08216f6e0)  /* root_user */
#define TARGET_GROUPS             UINT64_C(0xffffffc082170c40)  /* init_groups */
#define TARGET_UCOUNTS            UINT64_C(0xffffffc0821711b0)  /* init_ucounts */
#define TARGET_TASK_ALLOC_LINK    UINT64_C(0x0000000000000000)  /* 未知 */

#define TARGET_KPTR_LINK          UINT64_C(0x0000000000000000)  /* 画像不带 */
#define TARGET_PARANOID_LINK      UINT64_C(0x0000000000000000)
#define TARGET_PANIC_LINK         UINT64_C(0x0000000000000000)

#define TARGET_TASK_CRED          0x820
#define TARGET_TASK_STRUCT_SIZE   0x12c0
#define TARGET_KITIMER_NODE       0x78
#define TARGET_KITIMER_SIZE       0x108

/* android15-8 / 6.6.x 的 struct cred：size=184、uid@8、caps 48..80、
 * security@128、user@136、ns@144、ucounts@152、groups@160。 */
#define TARGET_CRED_SIZE          184
#define TARGET_CRED_UID           8
#define TARGET_CRED_CAP_INH       48
#define TARGET_CRED_CAP_PERM      56
#define TARGET_CRED_CAP_EFF       64
#define TARGET_CRED_CAP_BSET      72
#define TARGET_CRED_CAP_AMB       80
#define TARGET_CRED_OFF_SECURITY  128
#define TARGET_CRED_OFF_USER      136
#define TARGET_CRED_OFF_USER_NS   144
#define TARGET_CRED_OFF_UCOUNTS   152
#define TARGET_CRED_OFF_GROUPS    160
