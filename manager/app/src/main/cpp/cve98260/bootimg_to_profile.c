/*
 * bootimg_to_profile.c — 从 Android boot.img 反推内核 profile（独立单文件 C 版）
 *
 * 这是 APK 侧 Kotlin 解析链的等价移植：
 *   app/src/main/kotlin/com/GhostKey/app/data/ota/BootImageParser.kt
 *   app/src/main/kotlin/com/GhostKey/app/data/ota/KallsymsExtractor.kt
 *   app/src/main/kotlin/com/GhostKey/app/data/ota/ImgToProfile.kt
 *   app/src/main/kotlin/com/GhostKey/app/data/HoconSupport.kt (render)
 *
 * 流水线（与 BootImageParser.parse / ImgToProfile.toProfileDocument 一一对应）：
 *   boot.img(v3/v4) / gzip / raw arm64 Image
 *     → 解包 + LZ4-legacy / gzip 解压 → 未压缩 arm64 Image
 *     → linux_banner → kernel release
 *     → BTF 段 → task_struct / cred / k_itimer 结构偏移与 cred 完整布局
 *     → kallsyms 自洽闭合链 → 7 个目标符号 + copy_process + image_base
 *     → HOCON profile（stdout 或 -o），字段名/顺序/数值格式与 APK 完全一致
 *
 * 编译（唯一外部依赖是系统 zlib，用于 gzip 内核；NDK 同样自带）：
 *   gcc -O2 -std=c11 -Wall -Wextra -Werror -D_GNU_SOURCE \
 *       bootimg_to_profile.c -o bootimg_to_profile -lz
 *   aarch64-linux-android31-clang -O2 -std=c11 -Wall -Wextra -Werror \
 *       bootimg_to_profile.c -o bootimg_to_profile -lz
 *
 * 用法：
 *   ./bootimg_to_profile boot.img > profile.conf
 *   ./bootimg_to_profile -o profile.conf --name my_boot.img -v boot.img
 *   ./bootimg_to_profile --raw Image            # 直接喂未压缩 Image
 *   ./bootimg_to_profile --no-kallsyms boot.img # 只出 BTF 字段，快速自检
 *   ./bootimg_to_profile --strict boot.img      # 缺必填字段时返回非 0
 *
 * 说明：
 *   - 所有诊断信息走 stderr，HOCON 走 stdout，便于直接重定向。
 *   - 地址按有符号十进制输出（与 Kotlin Long.toString 一致，如
 *     page_offset = -551903297536），高位地址的位模式保持不变。
 *   - 未覆盖项与 Kotlin 版相同：不解析 ramdisk/dtb/vendor_boot、
 *     不从 xbl_config.img 恢复物理加载基址（page_offset 用 SM8750 默认值）。
 *   - 本工具只读镜像字节，不需要 root、不访问设备运行时内存。
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

/* ============================ 全局开关 ============================ */

static int g_verbose;
static int g_strict;
static int g_no_kallsyms;
static int g_force_raw;
static uint64_t g_task_alloc_override; /* --task-alloc-link 显式注入 call site 地址 */
static uint64_t g_lookup;              /* --lookup：查地址落在哪个 kallsyms 符号 */
static const char *g_export_json;      /* --export-json：机器可读结果，供 boot2profile.py 回填 */
static const char *g_btf_dump;         /* --btf：打印指定结构的 BTF 成员偏移（诊断用） */
static const char *g_find;             /* --find：按子串列出 kallsyms 符号（诊断改名/缺失） */

#define VLOG(fmt, ...) do { if (g_verbose) fprintf(stderr, "[v] " fmt "\n", ##__VA_ARGS__); } while (0)
#define WARN(fmt, ...) fprintf(stderr, "[!] " fmt "\n", ##__VA_ARGS__)
#define MAX_IMAGE (256U * 1024U * 1024U)   /* 与 Kotlin LZ4_MAX_IMAGE 一致 */

/* ============================ 字节工具 ============================ */

/* 全部带边界检查：越界返回 0（等价于 Kotlin 版候选校验失败） */
static inline uint16_t gu16(const uint8_t *d, size_t n, size_t o)
{
    if (o > n || n - o < 2) return 0;
    return (uint16_t)((uint16_t)d[o] | ((uint16_t)d[o + 1] << 8));
}

static inline uint32_t gu32(const uint8_t *d, size_t n, size_t o)
{
    if (o > n || n - o < 4) return 0;
    return (uint32_t)d[o] | ((uint32_t)d[o + 1] << 8) |
           ((uint32_t)d[o + 2] << 16) | ((uint32_t)d[o + 3] << 24);
}

static inline uint64_t gu64(const uint8_t *d, size_t n, size_t o)
{
    uint64_t v = 0;
    int k;
    if (o > n || n - o < 8) return 0;
    for (k = 7; k >= 0; k--) v = (v << 8) | (uint64_t)d[o + (size_t)k];
    return v;
}

/** 子数组搜索（memchr 加速首字节），返回字节偏移，未找到返回 -1。 */
static long find_bytes(const uint8_t *d, size_t n,
                       const uint8_t *sub, size_t m, size_t from)
{
    size_t i = from;
    if (m == 0) return (long)(i <= n ? i : n);
    while (i <= n && n - i >= m) {
        const uint8_t *p = memchr(d + i, sub[0], n - i - m + 1);
        size_t k;
        if (!p) return -1;
        k = (size_t)(p - d);
        if (memcmp(d + k, sub, m) == 0) return (long)k;
        i = k + 1;
    }
    return -1;
}

/** 在 [from, limit) 内找 NUL，返回绝对偏移；未找到返回 -1。 */
static long find_nul(const uint8_t *d, size_t n, long from, long limit)
{
    const uint8_t *p;
    if (from < 0) from = 0;
    if (limit > (long)n) limit = (long)n;
    if (from >= limit) return -1;
    p = memchr(d + (size_t)from, 0, (size_t)(limit - from));
    return p ? (long)(p - d) : -1;
}

/* 可增长缓冲（LZ4 / gzip 共用） */
struct buf {
    uint8_t *p;
    size_t   size;
    size_t   cap;
};

static int buf_ensure(struct buf *b, size_t extra)
{
    size_t need, cap;
    uint8_t *np;
    if (extra > MAX_IMAGE || b->size > MAX_IMAGE - extra) return -1;
    need = b->size + extra;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : (1U << 20);
    while (cap < need) {
        if (cap > MAX_IMAGE / 2) { cap = need; break; }
        cap *= 2;
    }
    if (cap > MAX_IMAGE) cap = MAX_IMAGE;
    np = realloc(b->p, cap);
    if (!np) return -1;
    b->p = np;
    b->cap = cap;
    return 0;
}

static int buf_write(struct buf *b, const uint8_t *src, size_t len)
{
    if (buf_ensure(b, len)) return -1;
    memcpy(b->p + b->size, src, len);
    b->size += len;
    return 0;
}

static int buf_put(struct buf *b, uint8_t c)
{
    if (buf_ensure(b, 1)) return -1;
    b->p[b->size++] = c;
    return 0;
}

/* ============================ SHA-256（自包含） ============================ */

static const uint32_t SHA_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(uint32_t st[8], const uint8_t block[64])
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | (uint32_t)block[i * 4 + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA_K[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha256_hex(const uint8_t *data, size_t len, char out[65])
{
    uint32_t st[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    uint8_t tail[128], digest[32];
    size_t i, total, rem;
    uint64_t bits = (uint64_t)len * 8U;

    total = ((len + 8) / 64 + 1) * 64;
    rem = total - len;
    memset(tail, 0, sizeof(tail));
    tail[0] = 0x80;
    for (i = 0; i < 8; i++) tail[rem - 1 - i] = (uint8_t)(bits >> (8 * i));
    for (i = 0; i + 64 <= len; i += 64) sha256_transform(st, data + i);
    /* 末尾 data[len..] + tail 拼成 1~2 个块 */
    {
        size_t last = len - i;
        uint8_t blk[128];
        size_t tlen = (last + rem <= 64) ? 64 : 128;
        memcpy(blk, data + i, last);
        memcpy(blk + last, tail, tlen - last);
        sha256_transform(st, blk);
        if (tlen == 128) sha256_transform(st, blk + 64);
    }
    for (i = 0; i < 8; i++) {
        digest[i * 4]     = (uint8_t)(st[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(st[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(st[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)st[i];
    }
    for (i = 0; i < 32; i++) sprintf(out + i * 2, "%02x", (unsigned)digest[i]);
    out[64] = '\0';
}

/* ============================ LZ4-legacy ============================ */

/*
 * 帧 = magic(4) + 重复[ u32 块长度(小端) + 块数据 ]。
 * 必须逐块解压再拼接：内核镜像常被切成 5~6 块，把首块之后的全部字节
 * 当成一个 block 会让 kallsyms 整段丢失（Kotlin 版踩过的坑）。
 */
static int lz4_block(const uint8_t *src, size_t n, struct buf *out)
{
    size_t si = 0;
    while (si < n) {
        uint32_t token = src[si++];
        size_t lit_len = token >> 4;
        size_t match_len;
        size_t off;
        size_t i;
        if (lit_len == 15) {
            uint32_t b;
            do {
                if (si >= n) return -1;
                b = src[si++];
                lit_len += b;
            } while (b == 255 && si < n);
        }
        if (lit_len > n - si) return -1;
        if (buf_write(out, src + si, lit_len)) return -1;
        si += lit_len;
        if (si >= n) break;                 /* 末尾序列只有 literals */
        if (n - si < 2) return -1;
        off = (size_t)src[si] | ((size_t)src[si + 1] << 8);
        si += 2;
        if (off == 0 || off > out->size) return -1;
        match_len = (token & 0x0F) + 4;
        if (match_len == 19) {
            uint32_t b;
            do {
                if (si >= n) return -1;
                b = src[si++];
                match_len += b;
            } while (b == 255 && si < n);
        }
        /* 重叠 match 必须按当前写出位置逐字节前向复制 */
        for (i = 0; i < match_len; i++) {
            if (buf_put(out, out->p[out->size - off])) return -1;
        }
    }
    return 0;
}

static uint8_t *lz4_legacy(const uint8_t *k, size_t kn, size_t *outn)
{
    struct buf out = { NULL, 0, 0 };
    size_t pos = 4;                       /* 跳过 02 21 4C 18 */
    int nblk = 0;
    if (kn < 8) goto fail;
    while (pos + 4 <= kn) {
        size_t bsz = gu32(k, kn, pos);
        pos += 4;
        if (bsz == 0) break;
        if (bsz > kn - pos) bsz = kn - pos;
        if (bsz == 0) break;
        if (lz4_block(k + pos, bsz, &out)) goto fail;
        nblk++;
        pos += bsz;
    }
    if (out.size == 0) goto fail;
    *outn = out.size;
    VLOG("LZ4-legacy: %zu 块数据 -> %zu 字节（%d 个块）", kn, out.size, nblk);
    return out.p;
fail:
    free(out.p);
    return NULL;
}

/* ============================ gzip ============================ */

static uint8_t *gzip_decode(const uint8_t *p, size_t n, size_t *outn)
{
    z_stream zs;
    struct buf out = { NULL, 0, 0 };
    uint8_t chunk[64 * 1024];
    int rc;

    memset(&zs, 0, sizeof(zs));
    zs.next_in = (Bytef *)p;
    zs.avail_in = (uInt)(n > UINT_MAX ? UINT_MAX : n);
    if (inflateInit2(&zs, 15 + 32) != Z_OK) return NULL;   /* 自动识别 gzip/zlib */
    for (;;) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
            inflateEnd(&zs);
            free(out.p);
            return NULL;
        }
        {
            size_t got = sizeof(chunk) - zs.avail_out;
            if (got && buf_write(&out, chunk, got)) {
                inflateEnd(&zs); free(out.p); return NULL;
            }
        }
        if (rc == Z_STREAM_END) break;
        if (rc == Z_BUF_ERROR && zs.avail_in == 0) break;
        if (zs.avail_in == 0 && zs.avail_out != 0) break;
    }
    inflateEnd(&zs);
    if (out.size == 0) { free(out.p); return NULL; }
    *outn = out.size;
    VLOG("gzip: %zu -> %zu 字节", n, out.size);
    return out.p;
}

/* ============================ 解包 boot.img ============================ */

static const uint8_t ANDROID_MAGIC[8] = { 'A','N','D','R','O','I','D','!' };
static const uint8_t LZ4_MAGIC[4]     = { 0x02, 0x21, 0x4C, 0x18 };
static const uint8_t GZIP_MAGIC[3]    = { 0x1F, 0x8B, 0x08 };
static const uint8_t ARM64_MAGIC[4]   = { 'A','R','M','d' };

static int has_prefix(const uint8_t *d, size_t n, const uint8_t *p, size_t m, size_t off)
{
    return off <= n && n - off >= m && memcmp(d + off, p, m) == 0;
}

static uint8_t *decode_kernel_image(const uint8_t *raw, size_t rn, size_t *outn)
{
    const uint8_t *k;
    size_t kn;

    if (!g_force_raw && has_prefix(raw, rn, ANDROID_MAGIC, 8, 0)) {
        uint32_t ksize, hsize, ver;
        size_t start;
        if (rn < 44) { WARN("Android boot header 不完整"); return NULL; }
        ksize = gu32(raw, rn, 8);
        hsize = gu32(raw, rn, 20);
        ver   = gu32(raw, rn, 40);
        if (ver != 3 && ver != 4) {
            WARN("不支持的 boot header 版本 %u（仅支持 v3/v4）", ver);
            return NULL;
        }
        start = ((size_t)hsize + 4095U) / 4096U * 4096U;
        if (start > rn || ksize > rn - start) {
            WARN("kernel 段超出 boot.img 范围 (start=%zu size=%u total=%zu)", start, ksize, rn);
            return NULL;
        }
        k = raw + start;
        kn = (size_t)ksize;
        VLOG("boot v%u: header_size=%u kernel_size=%u kernel_off=%zu", ver, hsize, ksize, start);
    } else if (!g_force_raw && has_prefix(raw, rn, GZIP_MAGIC, 3, 0)) {
        k = raw; kn = rn;
        VLOG("输入为 gzip Image");
        return gzip_decode(k, kn, outn);
    } else {
        k = raw; kn = rn;
        if (g_force_raw && has_prefix(raw, rn, ANDROID_MAGIC, 8, 0))
            WARN("--raw 作用于 Android boot.img：已跳过头解析，输出将是残缺画像");
        if (!g_force_raw && (rn < 64 || !has_prefix(raw, rn, ARM64_MAGIC, 4, 56))) {
            WARN("输入既不是 Android boot.img，也不是 arm64 Image（--raw 可强制跳过校验）");
            return NULL;
        }
        VLOG("输入为未压缩 arm64 Image (%zu 字节)", kn);
        {
            uint8_t *copy = malloc(kn ? kn : 1);
            if (!copy) return NULL;
            memcpy(copy, k, kn);
            *outn = kn;
            return copy;
        }
    }

    if (has_prefix(k, kn, LZ4_MAGIC, 4, 0)) {
        uint8_t *r = lz4_legacy(k, kn, outn);
        if (r) return r;
        WARN("LZ4-legacy 解压失败");
        return NULL;
    }
    if (has_prefix(k, kn, GZIP_MAGIC, 3, 0))
        return gzip_decode(k, kn, outn);

    VLOG("kernel 段未压缩 (%zu 字节)", kn);
    {
        uint8_t *copy = malloc(kn ? kn : 1);
        if (!copy) return NULL;
        memcpy(copy, k, kn);
        *outn = kn;
        return copy;
    }
}

/* ============================ linux_banner → release ============================ */

static const char LINUX_MARKER[] = "Linux version ";

static int extract_release(const uint8_t *img, size_t n, char *out, size_t cap)
{
    size_t from = 0;
    for (;;) {
        long i = find_bytes(img, n, (const uint8_t *)LINUX_MARKER,
                            sizeof(LINUX_MARKER) - 1, from);
        size_t s, j;
        if (i < 0) break;
        s = (size_t)i + sizeof(LINUX_MARKER) - 1;
        j = s;
        while (j < n && img[j] != 0 && img[j] != '\r' && img[j] != '\n' && img[j] != ' ') j++;
        from = j > s ? j : s + 1;
        /* 只接受数字开头；否则是 linux_proc_banner 的格式串 */
        if (j > s && img[s] >= '0' && img[s] <= '9') {
            size_t len = j - s;
            if (len >= cap) len = cap - 1;
            memcpy(out, img + s, len);
            out[len] = '\0';
            return 0;
        }
        if ((size_t)i + 1 <= from) continue;
    }
    return -1;
}

/* ============================ BTF ============================ */

#define BTF_MAGIC      0xEB9FU
#define KIND_STRUCT    4
#define KIND_UNION     5

struct btf_member { const char *name; uint64_t bitoff; };
struct btf_type {
    const char *name;
    int kind;
    uint32_t size;
    struct btf_member *mem;
    size_t nmem;
};
struct btf {
    const uint8_t *d;
    size_t n, base, body, str_off, type_len;
    struct btf_type *types;
    size_t ntypes, captypes;
};

static const char *btf_string(struct btf *b, uint32_t off)
{
    size_t start = b->body + b->str_off + (size_t)off;
    long e;
    if (start >= b->n) return "";
    e = find_nul(b->d, b->n, (long)start, (long)b->n);
    if (e < 0) return "";
    return (const char *)(b->d + start);   /* image 内已 NUL 结尾 */
}

static int btf_payload(int kind)
{
    switch (kind) {
    case 1:  return 4;    /* INT */
    case 3:  return 12;   /* ARRAY */
    case 14: return 4;    /* VAR */
    default: return 0;
    }
}

static int btf_add_type(struct btf *b, struct btf_type t)
{
    if (b->ntypes == b->captypes) {
        size_t nc = b->captypes ? b->captypes * 2 : 256;
        struct btf_type *np = realloc(b->types, nc * sizeof(*np));
        if (!np) return -1;
        b->types = np; b->captypes = nc;
    }
    b->types[b->ntypes++] = t;
    return 0;
}

static long find_btf(const uint8_t *d, size_t n)
{
    static const uint8_t needle[4] = { 0x9F, 0xEB, 0x01, 0x00 };
    size_t idx = 0;
    long best = -1;
    uint32_t best_len = 0;
    for (;;) {
        long i = find_bytes(d, n, needle, 4, idx);
        uint32_t magic, hdr_len, type_off, type_len, str_off, str_len;
        if (i < 0) break;
        idx = (size_t)i + 1;
        if ((size_t)i + 24 > n) continue;
        magic    = gu16(d, n, (size_t)i);
        hdr_len  = gu32(d, n, (size_t)i + 4);
        type_off = gu32(d, n, (size_t)i + 8);
        type_len = gu32(d, n, (size_t)i + 12);
        str_off  = gu32(d, n, (size_t)i + 16);
        str_len  = gu32(d, n, (size_t)i + 20);
        if (magic == BTF_MAGIC && hdr_len == 24 &&
            type_len >= 1 && type_len < (64U << 20) &&
            str_len  >= 1 && str_len  < (16U << 20) &&
            (size_t)i + hdr_len + type_len + str_len <= n &&
            type_off == 0 && str_off == type_len && type_len > best_len) {
            best = i;
            best_len = type_len;
        }
    }
    return best;
}

static int btf_parse(struct btf *b, const uint8_t *d, size_t n, long base)
{
    size_t pos, end;
    memset(b, 0, sizeof(*b));
    b->d = d; b->n = n; b->base = (size_t)base;
    b->body = (size_t)base + 24;
    b->str_off = gu32(d, n, (size_t)base + 16);
    b->type_len = gu32(d, n, (size_t)base + 12);
    pos = b->body + gu32(d, n, (size_t)base + 8);
    end = pos + b->type_len;
    if (end > n) end = n;

    while (pos + 12 <= end) {
        uint32_t name_off = gu32(d, n, pos);
        uint32_t info = gu32(d, n, pos + 4);
        uint32_t size = gu32(d, n, pos + 8);
        int kind = (int)((info >> 24) & 0x1F);
        uint32_t vlen = info & 0xFFFF;
        int kflag = (int)(info >> 31);
        struct btf_type t;
        uint32_t m;
        memset(&t, 0, sizeof(t));
        t.name = btf_string(b, name_off);
        t.kind = kind;
        t.size = size;
        pos += 12;
        if (kind == KIND_STRUCT || kind == KIND_UNION) {
            if (vlen) {
                t.mem = calloc(vlen, sizeof(*t.mem));
                if (!t.mem) return -1;
            }
            for (m = 0; m < vlen; m++) {
                uint32_t mn = gu32(d, n, pos);
                uint32_t mo = gu32(d, n, pos + 8);
                pos += 12;
                if (pos > end + 12) break;
                if (m < vlen) {
                    t.mem[m].name = btf_string(b, mn);
                    t.mem[m].bitoff = kflag ? (uint64_t)(mo & 0xFFFFFFU) : (uint64_t)mo;
                }
            }
            t.nmem = vlen;
        } else if (kind == 13 || kind == 6) {          /* FUNCPROTO / ENUM */
            pos += 8 * (size_t)vlen;
        } else if (kind == 12 || kind == 15) {         /* ENUM64 / DATASEC */
            pos += 12 * (size_t)vlen;
        } else {
            pos += (size_t)btf_payload(kind);
        }
        if (btf_add_type(b, t)) { free(t.mem); return -1; }
        if (pos > end) break;
    }
    VLOG("BTF: base=%#lx type_len=%zu str_off=%zu types=%zu",
         (unsigned long)base, b->type_len, b->str_off, b->ntypes);
    return 0;
}

static void btf_free(struct btf *b)
{
    size_t i;
    for (i = 0; i < b->ntypes; i++) free(b->types[i].mem);
    free(b->types);
    memset(b, 0, sizeof(*b));
}

static const struct btf_type *btf_find_struct(const struct btf *b, const char *name)
{
    size_t i;
    for (i = 0; i < b->ntypes; i++)
        if (b->types[i].kind == KIND_STRUCT && strcmp(b->types[i].name, name) == 0)
            return &b->types[i];
    return NULL;
}

static int btf_struct_size(const struct btf *b, const char *name, uint64_t *out)
{
    const struct btf_type *t = btf_find_struct(b, name);
    if (!t) return -1;
    *out = t->size;
    return 0;
}

static int btf_member_off(const struct btf *b, const char *sname,
                          const char *mname, uint64_t *out)
{
    const struct btf_type *t = btf_find_struct(b, sname);
    size_t i;
    if (!t) return -1;
    for (i = 0; i < t->nmem; i++)
        if (t->mem[i].name && strcmp(t->mem[i].name, mname) == 0) {
            *out = t->mem[i].bitoff / 8;
            return 0;
        }
    return -1;
}

/* ============================ kallsyms ============================ */

#define KS_OFFSET_LIMIT  0x3000000ULL
#define KS_MAX_TOKEN_LEN 200
#define KS_MAX_TOKEN_TABLE_LEN 4096
#define KS_MIN_MARKERS   64
#define KS_MAX_TAIL_LEN  65536
#define KS_MARKERS_SPAN  (6 * 1024 * 1024)
#define KS_NUM_MIN       20000
#define KS_NUM_MAX       400000
#define KS_HIT_TARGETS   7

/* 前 7 个是 Kotlin 判定成功的目标，顺序不可动（hit 只数这 7 个）。
 * 第 8 个给 6.6.x 的 task_alloc_link；其后是 43499 GLK1 画像需要的符号，
 * 含别名（kallsyms 名字随 build 变化），全部只用于 --export-json 导出，
 * 不参与命中判定。 */
enum {
    KS_DO_TIMER_CREATE = 0, KS_PREPARE_CREDS, KS_SELINUX_STATE,
    KS_INIT_USER_NS, KS_ROOT_USER, KS_INIT_GROUPS, KS_INIT_UCOUNTS,
    KS_COPY_PROCESS,
    KS_INIT_TASK, KS_INIT_CRED, KS_EMPTY_ZERO_PAGE, KS_ROOT_TASK_GROUP,
    KS_SELINUX_ENFORCING, KS_SELINUX_BLOB_SIZES,
    KS_SECURITY_HOOK_HEADS, KS_SECURITY_HOOK_HEADS_ARR,
    KS_NFULNL_LOGGER, KS_NFULNL_LOGGER_ARR,
    KS_LOGGERS, KS_RANDOM_BOOT_ID, KS_SYSCTL_BOOTID, KS_BOOT_ID,
    KS_NTARGETS
};

static const char *const KS_TARGETS[KS_NTARGETS] = {
    "do_timer_create", "prepare_creds", "selinux_state",
    "init_user_ns", "root_user", "init_groups", "init_ucounts",
    "copy_process",
    "init_task", "init_cred", "empty_zero_page", "root_task_group",
    "selinux_enforcing", "selinux_blob_sizes",
    "security_hook_heads", "security_hook_heads_arr",
    "nfulnl_logger", "nfulnl_logger_arr",
    "loggers", "random_boot_id", "sysctl_bootid", "boot_id",
};
static size_t ks_tlen[KS_NTARGETS];

struct ks_tokens { const char *s[256]; int len[256]; };

struct ks_result {
    int ok;
    uint64_t base;
    int num_syms;
    int hit;
    uint64_t addr[KS_NTARGETS];
    int isset[KS_NTARGETS];
    int ambig[KS_NTARGETS];
    uint64_t near_addr;      /* --lookup: <= 目标地址的最近符号 */
    char near_name[256];
};

struct marker_list { long start; int *v; int n; };
struct names_cand { long names_start; long num_pos; int num_syms; int *markers; int nmarkers; };
struct off_cand { long off; uint64_t base; };

static int is_kernel_addr(uint64_t v) { return (v >> 40) == 0xFFFFFFULL; }

/* kallsyms_names 记录：首字节最高位为 1 时长度占两字节 */
static long ks_next_record(const uint8_t *d, size_t n, long p)
{
    uint32_t b0;
    long len, hdr;
    if (p < 0 || (size_t)p >= n) return -1;
    b0 = d[p];
    if (b0 & 0x80) {
        if (p + 1 >= (long)n) return -1;
        len = (long)(b0 & 0x7F) | ((long)d[p + 1] << 7);
        hdr = 2;
    } else {
        len = (long)b0;
        hdr = 1;
    }
    if (len < 1) return -1;
    if (p + hdr + len > (long)n) return -1;
    return p + hdr + len;
}

static long ks_walk(const uint8_t *d, size_t n, long p, int k)
{
    int i;
    for (i = 0; i < k; i++) {
        p = ks_next_record(d, n, p);
        if (p < 0) return -1;
    }
    return p;
}

/* 由 token_index 反推 token_table 起点 */
static long derive_token_table(const uint8_t *d, size_t n, long index_start)
{
    long last_off = (long)gu16(d, n, (size_t)index_start + 2 * 255);
    long from = index_start - last_off - 32;
    long to = index_start - last_off;
    long table;
    if (from < 0) from = 0;
    for (table = from; table <= to; table++) {
        long q = table;
        int ok = 1, k;
        for (k = 0; k < 256; k++) {
            long e;
            if (table + (long)gu16(d, n, (size_t)index_start + 2 * k) != q) { ok = 0; break; }
            e = find_nul(d, n, q, q + KS_MAX_TOKEN_LEN + 1);
            if (e < 0) { ok = 0; break; }
            q = e + 1;
        }
        if (ok && q - table >= 400 && q - table <= KS_MAX_TOKEN_TABLE_LEN) return table;
    }
    return -1;
}

/* 全镜像搜 kallsyms_token_index：256 个严格递增 u16、首项 0、步长 1..65 */
static int anchor_token_tables(const uint8_t *d, size_t n, long *out, int cap)
{
    int cnt = 0;
    size_t i = 0;
    while (i + 512 < n && cnt < cap) {
        if (d[i] != 0 || d[i + 1] != 0) { i++; continue; }
        {
            int shift;
            for (shift = 0; shift <= 1 && cnt < cap; shift++) {
                long cand = (long)i + shift;
                int ok = 1, k, j;
                long prev = 0, table;
                if ((cand & 1) || cand + 512 > (long)n) continue;
                for (k = 1; k < 256; k++) {
                    long v = (long)gu16(d, n, (size_t)cand + 2 * k);
                    long dv = v - prev;
                    if (dv < 1 || dv > 65) { ok = 0; break; }
                    prev = v;
                }
                if (!ok) continue;
                table = derive_token_table(d, n, cand);
                if (table < 0) continue;
                for (j = 0; j < cnt; j++) if (out[j] == table) break;
                if (j == cnt) out[cnt++] = table;
            }
        }
        i++;
    }
    return cnt;
}

static int read_tokens(const uint8_t *d, size_t n, long table, struct ks_tokens *tk)
{
    long p = table;
    int k;
    for (k = 0; k < 256; k++) {
        long e = find_nul(d, n, p, p + KS_MAX_TOKEN_LEN + 1);
        if (e < 0 || e - p > KS_MAX_TOKEN_LEN) return -1;
        tk->s[k] = (const char *)(d + p);
        tk->len[k] = (int)(e - p);
        p = e + 1;
    }
    return 0;
}

static void marker_free(struct marker_list *m) { free(m->v); m->v = NULL; m->n = 0; }

/* 从 end（不含）往前读严格递增 u32，直到读到 0 */
static int walk_back_markers(const uint8_t *d, size_t n, long end, struct marker_list *out)
{
    long p = end - 4;
    int *vals = NULL;
    int cnt = 0, cap = 0, i;
    if (end > (long)n) return -1;
    if (p < 0) return -1;
    for (;;) {
        uint32_t v;
        if (p < 0 || cnt >= 4096) break;
        v = gu32(d, n, (size_t)p);
        if (cnt == cap) {
            int nc = cap ? cap * 2 : 256;
            int *np = realloc(vals, (size_t)nc * sizeof(int));
            if (!np) { free(vals); return -1; }
            vals = np; cap = nc;
        }
        if (v == 0) { vals[cnt++] = 0; break; }
        if (cnt > 0 && v >= (uint32_t)vals[cnt - 1]) { free(vals); return -1; }
        if (v > 40000000U) { free(vals); return -1; }
        vals[cnt++] = (int)v;
        p -= 4;
    }
    if (cnt < KS_MIN_MARKERS || vals[cnt - 1] != 0) { free(vals); return -1; }
    for (i = 0; i < cnt / 2; i++) {
        int t = vals[i]; vals[i] = vals[cnt - 1 - i]; vals[cnt - 1 - i] = t;
    }
    out->start = end - 4L * cnt;
    out->v = vals;
    out->n = cnt;
    return 0;
}

static int markers_candidates(const uint8_t *d, size_t n, long table,
                              struct marker_list *out, int cap)
{
    static const int pads[7] = { 0, 4, 8, 12, 16, 20, 24 };
    int cnt = 0, i;
    long lo, p;

    for (i = 0; i < 7 && cnt < cap; i++) {
        long end = table - pads[i];
        struct marker_list m;
        int j;
        if (end < 4) continue;
        memset(&m, 0, sizeof(m));
        if (walk_back_markers(d, n, end, &m)) continue;
        for (j = 0; j < cnt; j++) if (out[j].start == m.start) break;
        if (j == cnt) out[cnt++] = m; else marker_free(&m);
    }
    if (cnt) return cnt;

    lo = table - KS_MARKERS_SPAN;
    if (lo < 4) lo = 4;
    p = table - 4;
    while (p >= lo && cnt < cap) {
        uint32_t v1, v2, v3;
        if ((size_t)p + 16 > n || gu32(d, n, (size_t)p) != 0) { p -= 4; continue; }
        v1 = gu32(d, n, (size_t)p + 4);
        v2 = gu32(d, n, (size_t)p + 8);
        v3 = gu32(d, n, (size_t)p + 12);
        if (v1 >= 256 && v1 <= 40000 && v2 > v1 && v2 <= 80000 &&
            v3 > v2 && v3 <= 120000) {
            int *vals = NULL, vc = 0, vcap = 0, j;
            long q = p;
            long prev = -1;
            while (q + 4 <= (long)n && vc < 4096) {
                uint32_t v = gu32(d, n, (size_t)q);
                if (prev >= 0 && v <= (uint32_t)prev) break;
                if (v > 40000000U) break;
                if (vc == vcap) {
                    int nc = vcap ? vcap * 2 : 256;
                    int *np = realloc(vals, (size_t)nc * sizeof(int));
                    if (!np) break;
                    vals = np; vcap = nc;
                }
                vals[vc++] = (int)v;
                prev = (long)v;
                q += 4;
            }
            if (vc >= KS_MIN_MARKERS) {
                for (j = 0; j < cnt; j++) if (out[j].start == p) break;
                if (j == cnt) {
                    out[cnt].start = p; out[cnt].v = vals; out[cnt].n = vc; cnt++;
                } else free(vals);
            } else free(vals);
        }
        p -= 4;
    }
    return cnt;
}

static int verify_all_groups(const uint8_t *d, size_t n, long start,
                             const int *markers, int nm)
{
    int i;
    for (i = 0; i < nm - 1; i++) {
        long p = ks_walk(d, n, start + markers[i], 256);
        if (p < 0 || p != start + markers[i + 1]) return 0;
    }
    return 1;
}

static int names_candidates(const uint8_t *d, size_t n, long markers_start,
                            const struct marker_list *m0,
                            struct names_cand *out, int cap)
{
    static const int dds[4] = { 4, 8, 12, 16 };
    int cnt = 0, k;
    int tgt;
    if (m0->n < 2) return 0;
    tgt = m0->v[1] - m0->v[0];
    if (tgt <= 0) return 0;

    for (k = 0; k <= 2 && cnt == 0; k++) {
        int mm = m0->n - k;
        long last_guess, hi, lo, start;
        if (mm < 8) continue;
        last_guess = m0->v[mm - 1];
        hi = markers_start - last_guess + 64;
        lo = markers_start - last_guess - KS_MAX_TAIL_LEN;
        if (hi > (long)n - 1) hi = (long)n - 1;
        if (lo < 0) lo = 0;
        if (hi < lo) continue;
        for (start = lo; start <= hi && cnt < cap; start++) {
            long p256 = ks_walk(d, n, start, 256);
            long num_pos = -1;
            int num_syms = 0, di, m;
            long end;
            if (p256 < 0 || p256 - start != tgt) continue;
            for (di = 0; di < 4; di++) {
                long np = start - dds[di];
                uint32_t v;
                if (np < 4) continue;
                v = gu32(d, n, (size_t)np);
                if (v < KS_NUM_MIN || v > KS_NUM_MAX) continue;
                m = (int)((v + 255) / 256);
                if (m <= m0->n && m0->n - m <= 2) {
                    num_pos = np; num_syms = (int)v; break;
                }
            }
            if (num_pos < 0) continue;
            m = (num_syms + 255) / 256;
            if (m < 2) continue;
            if (!verify_all_groups(d, n, start, m0->v, m)) continue;
            end = ks_walk(d, n, start, num_syms);
            if (end < 0 || end < markers_start - 8 || end > markers_start) continue;
            {
                int *mk = malloc((size_t)m * sizeof(int));
                if (!mk) continue;
                memcpy(mk, m0->v, (size_t)m * sizeof(int));
                out[cnt].names_start = start;
                out[cnt].num_pos = num_pos;
                out[cnt].num_syms = num_syms;
                out[cnt].markers = mk;
                out[cnt].nmarkers = m;
                cnt++;
            }
        }
    }
    return cnt;
}

static int ascending_at(const uint8_t *d, size_t n, long off, int num)
{
    uint64_t limit = KS_OFFSET_LIMIT;
    uint64_t last;
    int i;
    if (off < 0 || (uint64_t)off + 4ULL * (uint64_t)num > (uint64_t)n) return 0;
    if ((uint64_t)n * 2ULL > limit) limit = (uint64_t)n * 2ULL;
    last = gu32(d, n, (size_t)off);
    if (last >= limit) return 0;
    for (i = 1; i < num; i++) {
        uint64_t v = gu32(d, n, (size_t)off + 4 * (size_t)i);
        if (v < last || v >= limit) return 0;
        last = v;
    }
    return last > 0;
}

static int offsets_candidates(const uint8_t *d, size_t n, long num_pos,
                              int num_syms, long token_index,
                              struct off_cand *out, int cap)
{
    static const int pbs[4] = { 8, 12, 16, 4 };
    static const int pads[4] = { 0, 4, 8, 12 };
    int cnt = 0, i, j;
    long end, q;

    for (i = 0; i < 4; i++) {
        long bpos = num_pos - pbs[i];
        uint64_t base;
        if (bpos < 8 || bpos + 8 > (long)n) continue;
        base = gu64(d, n, (size_t)bpos);
        if (!is_kernel_addr(base)) continue;
        for (j = 0; j < 4 && cnt < cap; j++) {
            long off = bpos - pads[j] - 4L * num_syms;
            if (off < 0 || !is_kernel_addr(base)) continue;
            if (!ascending_at(d, n, off, num_syms)) continue;
            out[cnt].off = off; out[cnt].base = base; cnt++;
        }
        for (j = 0; j < 4 && cnt < cap; j++) {
            long off = num_pos - pads[j] - 4L * num_syms;
            long after;
            uint64_t b2;
            if (off < 0) continue;
            after = off + 4L * num_syms;
            if (after + 8 > (long)n) continue;
            b2 = gu64(d, n, (size_t)after);
            if (!is_kernel_addr(b2) || !ascending_at(d, n, off, num_syms)) continue;
            out[cnt].off = off; out[cnt].base = b2; cnt++;
        }
        break;      /* Kotlin 版命中第一个有效 base 后 break */
    }

    end = token_index + 0x40000;
    if (end > (long)n) end = (long)n;
    q = token_index;
    while (q + 4L * num_syms + 24 <= end) {
        uint64_t hit = 0;
        for (j = 0; j < 4; j++) {
            uint64_t b = gu64(d, n, (size_t)(q + 4L * num_syms + pads[j]));
            if (is_kernel_addr(b)) { hit = b; break; }
        }
        if (hit && ascending_at(d, n, q, num_syms)) {
            out[cnt].off = q; out[cnt].base = hit; cnt++;
            break;
        }
        if (cnt) break;
        q += 4;
    }

    /* 兜底：全镜像找长度正好 num_syms 的非降串 */
    if (cnt == 0) {
        uint64_t limit = KS_OFFSET_LIMIT;
        size_t cells = n / 4, ci = 0;
        if ((uint64_t)n * 2ULL > limit) limit = (uint64_t)n * 2ULL;
        while (ci < cells && cnt < cap) {
            uint64_t v = gu32(d, n, ci * 4);
            size_t cj;
            if (v >= limit) { ci++; continue; }
            cj = ci + 1;
            {
                uint64_t last = v;
                while (cj < cells) {
                    uint64_t w = gu32(d, n, cj * 4);
                    if (w < last || w >= limit) break;
                    last = w; cj++;
                }
                if (cj - ci == (size_t)num_syms) {
                    long off = (long)(ci * 4);
                    for (j = 0; j < 4; j++) {
                        long bp = off + 4L * num_syms + pads[j];
                        uint64_t b;
                        if (bp + 8 > (long)n) continue;
                        b = gu64(d, n, (size_t)bp);
                        if (is_kernel_addr(b) && ascending_at(d, n, off, num_syms)) {
                            out[cnt].off = off; out[cnt].base = b; cnt++;
                            break;
                        }
                    }
                }
                ci = cj;
            }
        }
    }
    return cnt;
}

/* token 索引序列 → 符号名（含首字符类型），写入栈缓冲 */
static int ks_decode_name(const uint8_t *d, size_t n, size_t off, int len,
                          const struct ks_tokens *tk, char *out, size_t cap)
{
    size_t o = 0;
    int k;
    if ((size_t)len > n - off) return -1;
    for (k = 0; k < len; k++) {
        int ti = d[off + (size_t)k];
        int tl = tk->len[ti];
        if (tl < 0 || o + (size_t)tl >= cap) return -1;
        memcpy(out + o, tk->s[ti], (size_t)tl);
        o += (size_t)tl;
    }
    out[o] = '\0';
    return (int)o;
}

static int ks_build(const uint8_t *d, size_t n, long offsets_off, int num_syms,
                    uint64_t base, const struct ks_tokens *tk,
                    long names_start, long markers_start, struct ks_result *r)
{
    long p = names_start;
    int i;
    memset(r, 0, sizeof(*r));
    if (!is_kernel_addr(base)) return -1;
    if (offsets_off < 0 || (uint64_t)offsets_off + 4ULL * num_syms > (uint64_t)n) return -1;
    for (i = 0; i < num_syms; i++) {
        uint32_t b0 = (p >= 0 && (size_t)p < n) ? d[p] : 0;
        int len;
        char namebuf[4096];
        int nlen;
        if (b0 & 0x80) {
            if (p + 1 >= (long)n) return -1;
            len = (int)(b0 & 0x7F) | ((int)d[p + 1] << 7);
            p += 2;
        } else {
            len = (int)b0;
            p += 1;
        }
        if (len < 1 || p + len > (long)n) return -1;
        nlen = ks_decode_name(d, n, (size_t)p, len, tk, namebuf, sizeof(namebuf));
        if (nlen < 0) return -1;
        p += len;
        if (nlen >= 2) {
            const char *nm = namebuf + 1;
            int nl = nlen - 1, t;
            uint64_t addr = base + gu32(d, n, (size_t)offsets_off + 4 * (size_t)i);
            if (g_find && strstr(nm, g_find))
                fprintf(stderr, "[find] 0x%016" PRIx64 "  %.*s\n", addr, nl, nm);
            if (g_lookup && addr <= g_lookup && addr > r->near_addr) {
                r->near_addr = addr;
                snprintf(r->near_name, sizeof(r->near_name), "%.*s", nl, nm);
            }
            for (t = 0; t < KS_NTARGETS; t++) {
                if ((size_t)nl != ks_tlen[t] || memcmp(nm, KS_TARGETS[t], (size_t)nl) != 0)
                    continue;
                if (r->isset[t]) {
                    if (r->addr[t] != addr) r->ambig[t] = 1;
                } else {
                    r->isset[t] = 1;
                    r->addr[t] = addr;
                }
                break;
            }
        }
    }
    /* names 走完必须落在 markers 起点（允许 0..8 字节对齐填充） */
    if (p < markers_start - 8 || p > markers_start) return -1;
    r->ok = 1;
    r->base = base;
    r->num_syms = num_syms;
    for (i = 0; i < KS_HIT_TARGETS; i++)
        if (r->isset[i] && !r->ambig[i]) r->hit++;
    return 0;
}

/* -------- 兜底：旧启发式（KallsymsExtractor.legacyExtract） -------- */

static int legacy_longest(const uint8_t *d, size_t n, long *off_out, int *num_out)
{
    uint64_t limit = KS_OFFSET_LIMIT;
    size_t cells = n / 4, i = 0;
    long best_off = 0;
    int best_cnt = 0;
    if ((uint64_t)n * 2ULL > limit) limit = (uint64_t)n * 2ULL;
    while (i < cells) {
        uint64_t v = gu32(d, n, i * 4), last;
        size_t j;
        if (v >= limit) { i++; continue; }
        j = i + 1; last = v;
        while (j < cells) {
            uint64_t w = gu32(d, n, j * 4);
            if (w < last || w >= limit) break;
            last = w; j++;
        }
        if (last > 0 && (int)(j - i) > best_cnt) {
            best_off = (long)(i * 4); best_cnt = (int)(j - i);
        }
        i = j;
    }
    if (best_cnt < 1000) return -1;
    *off_out = best_off; *num_out = best_cnt;
    return 0;
}

static long legacy_find_token_table(const uint8_t *d, size_t n, long hint)
{
    long search_from = hint - 8 * 1024 * 1024;
    long seg = 0, run_start = -1;
    int run = 0;
    if (search_from < 0) search_from = 0;
    while (seg < (long)n) {
        long e = find_nul(d, n, seg, (long)n);
        long seg_end = (e < 0) ? (long)n : e;
        long len = seg_end - seg;
        int acceptable = (len >= 1 && len <= KS_MAX_TOKEN_LEN);
        long k;
        if (acceptable) {
            for (k = seg; k < seg_end; k++) {
                int c = d[k];
                if (c < 0x20 || c >= 0x7F) { acceptable = 0; break; }
            }
        }
        if (seg >= search_from && acceptable) {
            if (run == 0) run_start = seg;
            run++;
        } else {
            if (run == 256) return run_start;
            run = 0;
        }
        seg = seg_end + 1;
    }
    return (run == 256) ? run_start : -1;
}

static int legacy_try_base(const uint8_t *d, size_t n, long off, int num, uint64_t *out)
{
    static const int deltas[7] = { 0, 4, 8, 12, 16, 24, 32 };
    long raw = off + 4L * num;
    int i;
    for (i = 0; i < 7; i++) {
        long c = raw + deltas[i];
        uint64_t v;
        if (c + 8 > (long)n) continue;
        v = gu64(d, n, (size_t)c);
        if (is_kernel_addr(v)) { *out = v; return 0; }
    }
    return -1;
}

static int legacy_extract(const uint8_t *d, size_t n, struct ks_result *best)
{
    long offsets_off = 0;
    int num_syms = 0;
    long table, markers_start, names_start;
    struct ks_tokens tk;
    struct marker_list mk;
    uint64_t base;
    int expected, window;
    long end_pos;
    memset(&mk, 0, sizeof(mk));

    if (legacy_longest(d, n, &offsets_off, &num_syms)) return -1;
    table = legacy_find_token_table(d, n, offsets_off);
    if (table < 0 || read_tokens(d, n, table, &tk)) return -1;

    expected = (num_syms + 255) / 256;
    window = 4 * 1024 * 1024;
    if (3 * num_syms + 65536 < window) window = 3 * num_syms + 65536;
    {
        long lo = table - window;
        if (lo < 0) lo = 0;
        end_pos = table & ~3L;
        markers_start = -1;
        while (end_pos >= lo) {
            uint32_t last_val;
            if (end_pos < 4) break;
            last_val = gu32(d, n, (size_t)end_pos - 4);
            if (last_val >= 1 && last_val <= 4000000U) {
                int *vals = NULL, vc = 0, vcap = 0;
                long p = end_pos - 4;
                long prev = -1;
                while (p - 4 >= 0 && vc <= expected) {
                    uint32_t v = gu32(d, n, (size_t)p);
                    if (prev >= 0 && v >= (uint32_t)prev) break;
                    if (vc == vcap) {
                        int nc = vcap ? vcap * 2 : 256;
                        int *np = realloc(vals, (size_t)nc * sizeof(int));
                        if (!np) break;
                        vals = np; vcap = nc;
                    }
                    vals[vc++] = (int)v;
                    prev = (long)v;
                    p -= 4;
                }
                if (vc >= 2 && vals[vc - 1] == 0) {
                    int a, ok = 1;
                    for (a = 0; a < vc / 2; a++) {
                        int t = vals[a]; vals[a] = vals[vc - 1 - a]; vals[vc - 1 - a] = t;
                    }
                    for (a = 1; a < vc; a++) if (vals[a] <= vals[a - 1]) { ok = 0; break; }
                    if (ok && vals[0] == 0 && abs(vc - expected) <= 1) {
                        markers_start = end_pos - 4L * vc;
                        mk.v = vals; mk.n = vc; mk.start = markers_start;
                        break;
                    }
                }
                free(vals);
            }
            end_pos -= 4;
        }
    }
    if (markers_start < 0 || mk.n < 2) { marker_free(&mk); return -1; }

    {
        int tgt = mk.v[1] - mk.v[0];
        long last = mk.v[mk.n - 1];
        long lo = markers_start - last - KS_MAX_TAIL_LEN;
        long hi = markers_start - last + 64;
        long s;
        if (lo < 0) lo = 0;
        if (hi > (long)n - 1) hi = (long)n - 1;
        names_start = -1;
        for (s = lo; s <= hi; s++) {
            long p = ks_walk(d, n, s, 256);
            if (p >= 0 && p - s == tgt && verify_all_groups(d, n, s, mk.v, mk.n)) {
                names_start = s; break;
            }
        }
    }
    if (names_start < 0 || legacy_try_base(d, n, offsets_off, num_syms, &base)) {
        marker_free(&mk); return -1;
    }
    {
        int rc = ks_build(d, n, offsets_off, num_syms, base, &tk,
                          names_start, markers_start, best);
        marker_free(&mk);
        if (rc || !best->ok) return -1;
    }
    VLOG("kallsyms: legacy 兜底命中 num_syms=%d hit=%d", best->num_syms, best->hit);
    return 0;
}

/* -------- 主入口：自洽闭合链 -------- */

static int kallsyms_extract(const uint8_t *d, size_t n, struct ks_result *best)
{
    long tables[8];
    int ntables, ti;
    struct ks_result cur;
    int best_hit = -1, stop_all = 0;

    memset(best, 0, sizeof(*best));
    ntables = anchor_token_tables(d, n, tables, 8);
    VLOG("kallsyms: token_index 候选 %d 个", ntables);

    for (ti = 0; ti < ntables && !stop_all; ti++) {
        struct ks_tokens tk;
        long token_index;
        struct marker_list mks[3];
        int nmk, mi;
        memset(mks, 0, sizeof(mks));
        if (read_tokens(d, n, tables[ti], &tk)) continue;
        {
            size_t used = 0;
            int k;
            for (k = 0; k < 256; k++) used += (size_t)tk.len[k] + 1;
            token_index = tables[ti] + (long)used;
        }
        nmk = markers_candidates(d, n, tables[ti], mks, 3);
        VLOG("kallsyms: table=%#lx markers 候选 %d", (unsigned long)tables[ti], nmk);
        for (mi = 0; mi < nmk && !stop_all; mi++) {
            struct names_cand ncs[4];
            int nn, ni, rest;
            memset(ncs, 0, sizeof(ncs));
            nn = names_candidates(d, n, mks[mi].start, &mks[mi], ncs, 4);
            for (ni = 0; ni < nn && !stop_all; ni++) {
                struct off_cand ocs[64];
                int no, oi;
                no = offsets_candidates(d, n, ncs[ni].num_pos,
                                        ncs[ni].num_syms, token_index, ocs, 64);
                for (oi = 0; oi < no; oi++) {
                    if (ks_build(d, n, ocs[oi].off, ncs[ni].num_syms, ocs[oi].base,
                                 &tk, ncs[ni].names_start, mks[mi].start, &cur))
                        continue;
                    if (cur.hit > best_hit) {
                        best_hit = cur.hit;
                        *best = cur;
                    }
                    if (cur.hit == KS_HIT_TARGETS) { stop_all = 1; break; }
                }
            }
            for (rest = 0; rest < nn; rest++) free(ncs[rest].markers);
        }
        for (mi = 0; mi < nmk; mi++) marker_free(&mks[mi]);
    }

    if (best->ok && best_hit >= 1) {
        VLOG("kallsyms: num_syms=%d base=%#" PRIx64 " hit=%d/7",
             best->num_syms, best->base, best->hit);
        return 0;
    }
    if (legacy_extract(d, n, best) == 0) return 0;
    WARN("kallsyms 提取失败（token 表 %d 个，最佳命中 %d）", ntables, best_hit < 0 ? 0 : best_hit);
    return -1;
}

static uint64_t ks_addr(const struct ks_result *r, int idx)
{
    if (idx < 0 || idx >= KS_NTARGETS || !r->isset[idx] || r->ambig[idx]) return 0;
    return r->addr[idx];
}

/* ============================ profile 字段表 ============================ */

enum {
    O_TASK_CRED, O_TASK_STRUCT_SIZE, O_CRED_UID, O_CRED_SIZE,
    O_CRED_CAP_INHERITABLE, O_CRED_CAP_PERMITTED, O_CRED_CAP_EFFECTIVE,
    O_CRED_CAP_BSET, O_CRED_CAP_AMBIENT,
    O_CRED_SECURITY, O_CRED_USER, O_CRED_USER_NS, O_CRED_UCOUNTS, O_CRED_GROUPS,
    O_KITIMER_SIZE,
    O_TIMER_LINK, O_CRED_LINK, O_SELINUX_LINK,
    O_USER_NS, O_ROOT_USER, O_GROUPS, O_UCOUNTS,
    O_TASK_ALLOC_LINK, O_KITIMER_NODE,
    O_COUNT
};

static const char *const OFF_KEYS[O_COUNT] = {
    "task_cred", "task_struct_size", "cred_uid", "cred_size",
    "cred_cap_inheritable", "cred_cap_permitted", "cred_cap_effective",
    "cred_cap_bset", "cred_cap_ambient",
    "cred_security", "cred_user", "cred_user_ns", "cred_ucounts", "cred_groups",
    "kitimer_size",
    "timer_link", "cred_link", "selinux_link",
    "user_ns", "root_user", "groups", "ucounts",
    "task_alloc_link", "kitimer_node",
};

static int64_t off_val[O_COUNT];
static int     off_set[O_COUNT];

static void set_off(int i, uint64_t v)
{
    off_val[i] = (int64_t)v;
    off_set[i] = 1;
}

/* ---- BTF 全成员：--export-json 用（HOCON 只消费上面 off_val 的子集） ----
 * 统一 JSON 的 offsets.task_struct 有 15 个成员，GLK1 画像全都要；
 * HOCON 只要 cred/size 两个，所以这里单独收一份完整的。 */
static const char *const TS_MEMBERS[] = {
    "prio", "normal_prio", "sched_task_group", "pi_lock", "pi_waiters",
    "pi_top_task", "pi_blocked_on", "pid", "tgid", "atomic_flags",
    "real_cred", "cred", "comm", "tasks", "seccomp",
};
#define TS_N ((int)(sizeof(TS_MEMBERS) / sizeof(TS_MEMBERS[0])))
static const char *const CRED_MEMBERS[] = {
    "usage", "uid", "cap_inheritable", "cap_permitted", "cap_effective",
    "cap_bset", "cap_ambient", "security", "user", "user_ns", "ucounts",
    "group_info",
};
#define CRED_N ((int)(sizeof(CRED_MEMBERS) / sizeof(CRED_MEMBERS[0])))

static int64_t btf_ts[TS_N];
static int     btf_ts_set[TS_N];
static int64_t btf_cred[CRED_N];
static int     btf_cred_set[CRED_N];
static int64_t btf_ts_size = -1, btf_cred_size = -1, btf_kitimer_size = -1;

/* Profile.kt REQUIRED_NUMERIC 对应的字段 */
static const int REQUIRED_IDX[] = {
    O_TIMER_LINK, O_CRED_LINK, O_SELINUX_LINK,
    O_USER_NS, O_ROOT_USER, O_GROUPS, O_UCOUNTS,
    O_TASK_CRED, O_TASK_STRUCT_SIZE, O_CRED_UID, O_KITIMER_NODE,
};

/* ============================ HOCON 输出 ============================ */

static void hocon_string(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        switch (*s) {
        case '\\': fputs("\\\\", f); break;
        case '"':  fputs("\\\"", f); break;
        case '\n': fputs("\\n", f); break;
        case '\t': fputs("\\t", f); break;
        default:   fputc(*s, f); break;
        }
    }
    fputc('"', f);
}

static int emit_profile(FILE *f, const char *release, const char *src_name,
                        const char *sha256_hex, const char *notes,
                        int64_t page_offset)
{
    int i, missing = 0;
    fprintf(f, "{\n");
    fprintf(f, "  release = "); hocon_string(f, release); fprintf(f, "\n");
    fprintf(f, "  vuln_type = \"cve-2026-98260\"\n");
    fprintf(f, "  recommend_shizuku = 1\n");
    fprintf(f, "  page_offset = %" PRId64 "\n", page_offset);
    fprintf(f, "  offset = {\n");
    for (i = 0; i < O_COUNT; i++) {
        if (!off_set[i]) continue;
        fprintf(f, "    %s = %" PRId64 "\n", OFF_KEYS[i], off_val[i]);
    }
    fprintf(f, "  }\n");
    fprintf(f, "  _source = "); hocon_string(f, src_name); fprintf(f, "\n");
    if (sha256_hex && *sha256_hex) {
        fprintf(f, "  _image_sha256 = "); hocon_string(f, sha256_hex); fprintf(f, "\n");
    }
    if (notes && *notes) {
        fprintf(f, "  _img_notes = "); hocon_string(f, notes); fprintf(f, "\n");
    }
    fprintf(f, "}\n");

    for (i = 0; i < (int)(sizeof(REQUIRED_IDX) / sizeof(REQUIRED_IDX[0])); i++) {
        if (!off_set[REQUIRED_IDX[i]]) {
            WARN("缺少必填字段 offset.%s", OFF_KEYS[REQUIRED_IDX[i]]);
            missing++;
        }
    }
    if (fflush(f)) { WARN("写 HOCON 失败: %s", strerror(errno)); return -1; }
    return missing;
}

/* -------- 机器可读导出：供 tools/boot2profile.py 回填统一 JSON --------
 * 只输出「从镜像里真的解析出来」的量；kernel 常量、exploit tuning 等运行参数
 * 不从镜像推断，由编排脚本从最相近的模板条目继承。 */
static void json_string(FILE *f, const char *s) { hocon_string(f, s); }

static int emit_boot_json(FILE *f, const char *release, const char *sha256_hex,
                          const char *source, const char *notes,
                          int64_t page_offset, const struct ks_result *ks,
                          const struct btf *bt)
{
    int i, first;
    uint64_t se_off = 0, se_addr = 0;
    fprintf(f, "{\n");
    fprintf(f, "  \"release\": "); json_string(f, release); fprintf(f, ",\n");
    fprintf(f, "  \"image_sha256\": "); json_string(f, sha256_hex); fprintf(f, ",\n");
    fprintf(f, "  \"source\": "); json_string(f, source); fprintf(f, ",\n");
    fprintf(f, "  \"notes\": "); json_string(f, notes); fprintf(f, ",\n");
    fprintf(f, "  \"image_base\": \"0x%" PRIx64 "\",\n", ks->base);
    fprintf(f, "  \"page_offset\": \"0x%" PRIx64 "\",\n", (uint64_t)page_offset);
    fprintf(f, "  \"kallsyms\": {\"num_syms\": %d, \"hit\": %d},\n",
            ks->num_syms, ks->hit);

    /* 原始符号地址（链接期绝对地址，未加 KASLR）。
     * 新版内核把 enforcing 并入 selinux_state 首成员、不再导出独立符号；
     * 仅当 BTF 能确证该成员偏移时按 selinux_state+off 合成，否则留空，
     * 让编排脚本报缺而不是猜一个地址。 */
    fprintf(f, "  \"symbols\": {\n");
    first = 1;
    for (i = 0; i < KS_NTARGETS; i++) {
        uint64_t a = 0;
        if (ks->isset[i] && !ks->ambig[i]) {
            a = ks->addr[i];
        } else if (i == KS_SELINUX_ENFORCING) {
            uint64_t st = ks_addr(ks, KS_SELINUX_STATE);
            if (st && bt && !btf_member_off(bt, "selinux_state", "enforcing", &se_off)) {
                se_addr = st + se_off;
                a = se_addr;
                VLOG("selinux_enforcing 无独立符号 => selinux_state+%" PRIu64
                     " = 0x%" PRIx64 " (BTF)", se_off, se_addr);
            }
        }
        if (!a) continue;
        fprintf(f, "%s    ", first ? "" : ",\n");
        json_string(f, KS_TARGETS[i]);
        fprintf(f, ": \"0x%" PRIx64 "\"", a);
        first = 0;
    }
    fprintf(f, "\n  },\n");
    if (se_addr)
        fprintf(f, "  \"derived_symbols\": {\"selinux_enforcing\": "
                "\"selinux_state+%" PRIu64 " (BTF enforcing offset)\"},\n", se_off);
    else
        fprintf(f, "  \"derived_symbols\": {},\n");

    /* BTF 结构偏移（完整成员表） */
    fprintf(f, "  \"offsets\": {\n");
    fprintf(f, "    \"task_struct\": {\n");
    first = 1;
    for (i = 0; i < TS_N; i++) {
        if (!btf_ts_set[i]) continue;
        fprintf(f, "%s      ", first ? "" : ",\n");
        json_string(f, TS_MEMBERS[i]);
        fprintf(f, ": %" PRId64, btf_ts[i]);
        first = 0;
    }
    if (btf_ts_size >= 0) {
        fprintf(f, "%s      \"size\": %" PRId64, first ? "" : ",\n", btf_ts_size);
        first = 0;
    }
    fprintf(f, "\n    },\n");

    fprintf(f, "    \"cred\": {\n");
    first = 1;
    for (i = 0; i < CRED_N; i++) {
        if (!btf_cred_set[i]) continue;
        fprintf(f, "%s      ", first ? "" : ",\n");
        json_string(f, CRED_MEMBERS[i]);
        fprintf(f, ": %" PRId64, btf_cred[i]);
        first = 0;
    }
    if (btf_cred_size >= 0) {
        fprintf(f, "%s      \"size\": %" PRId64, first ? "" : ",\n", btf_cred_size);
        first = 0;
    }
    fprintf(f, "\n    },\n");

    fprintf(f, "    \"k_itimer\": {\n      \"node\": %" PRId64,
            off_set[O_KITIMER_NODE] ? off_val[O_KITIMER_NODE] : 0x78);
    if (btf_kitimer_size >= 0)
        fprintf(f, ",\n      \"size\": %" PRId64, btf_kitimer_size);
    fprintf(f, "\n    }\n  },\n");

    /* 98260 HOCON 语义字段（含 call site） */
    fprintf(f, "  \"hocon\": {\n");
    first = 1;
    for (i = 0; i < O_COUNT; i++) {
        if (!off_set[i]) continue;
        fprintf(f, "%s    ", first ? "" : ",\n");
        json_string(f, OFF_KEYS[i]);
        fprintf(f, ": %" PRId64, off_val[i]);
        first = 0;
    }
    fprintf(f, "\n  }\n}\n");
    return fflush(f) ? -1 : 0;
}

/* ============================ 帮助 / main ============================ */

static void print_help(const char *prog)
{
    printf(
        "用法: %s [选项] <boot.img|Image.gz|Image>\n"
        "\n"
        "  从 Android boot.img 反推内核 profile，输出 HOCON 到 stdout（或 -o）。\n"
        "  等价于 APK 侧 BootImageParser / KallsymsExtractor / ImgToProfile。\n"
        "\n"
        "选项:\n"
        "  -o FILE          把 HOCON 写入 FILE 而不是 stdout\n"
        "  --name NAME      _source 字段里的镜像名（默认取输入文件 basename）\n"
        "  --raw            强制按未压缩 arm64 Image 处理，跳过 boot 头/magic 校验\n"
        "  --no-kallsyms    跳过符号表提取，只输出 BTF 结构偏移（快速自检）\n"
        "  --task-alloc-link ADDR\n"
        "                   显式写入 offset.task_alloc_link（已知正确 call site，如\n"
        "                   0xffffffc0083c7780）；覆盖 6.6.x 的自动 +0x140 推算\n"
        "  --export-json FILE\n"
        "                   额外输出机器可读 JSON（完整 BTF 成员 + 全部 kallsyms 符号 +\n"
        "                   image_base/call site），供 tools/boot2profile.py 回填统一 profile\n"
        "  --btf STRUCT    打印该结构的全部 BTF 成员偏移（诊断 SELinux 等布局）\n"
        "  --lookup ADDR    -v 下打印该地址落在哪个 kallsyms 符号内及偏移\n"
        "  --find SUBSTR    列出名字含 SUBSTR 的全部 kallsyms 符号（诊断符号改名/缺失）\n"
        "  --strict         缺必填字段时返回非 0（默认仍输出部分 profile）\n"
        "  --xbl-config FILE  从 xbl_config.img 的 FDT 恢复 PHYS_OFFSET（page_offset）\n"
        "  --uefi FILE        从 uefi.img 内存表的 NOMAP 项恢复 PHYS_OFFSET\n"
        "  --vendor-boot FILE 从 vendor_boot.img 的 kernel_addr 恢复 PHYS_OFFSET（MediaTek）\n"
        "  -v               详细诊断输出到 stderr\n"
        "  -h, --help       显示本帮助\n"
        "\n"
        "支持: Android boot header v3/v4、LZ4-legacy（多块）、gzip、raw arm64 Image。\n"
        "输出字段与数值格式（有符号十进制）与 APK 导入 boot.img 生成的 profile 一致。\n"
        "编译需系统 zlib: gcc -O2 -Wall -Wextra -Werror %s -o bootimg_to_profile -lz\n",
        prog, "bootimg_to_profile.c");
}

static uint8_t *read_file(const char *path, size_t *n)
{
    FILE *f = fopen(path, "rb");
    struct buf b = { NULL, 0, 0 };
    uint8_t chunk[64 * 1024];
    size_t got;
    if (!f) { WARN("打不开 %s: %s", path, strerror(errno)); return NULL; }
    while ((got = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (buf_write(&b, chunk, got)) { WARN("文件过大或内存不足"); fclose(f); free(b.p); return NULL; }
    }
    if (ferror(f)) { WARN("读取失败: %s", strerror(errno)); fclose(f); free(b.p); return NULL; }
    fclose(f);
    if (b.size == 0) { WARN("文件为空"); free(b.p); return NULL; }
    *n = b.size;
    return b.p;
}

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}


/* ===================== 附加映射文件：xbl_config / uefi / vendor_boot =====================
 * 98260 profile 的 page_offset 需要 PHYS_OFFSET（DRAM 基址）：
 *   page_offset = 0xffffff8000000000 - PHYS_OFFSET
 * 默认值沿用 SM8750 的 0x80000000；选择附加映射文件时从以下来源恢复：
 *   - xbl_config.img：FDT memorymap 中 NOMAP/Kernel 节点 reg 的 NOMAP base
 *   - uefi.img：文本内存表中的 "<base>, <size>, "NOMAP"" 项
 *   - vendor_boot.img：MediaTek kernel_addr，若低 20 位为 0x80000 则 DRAM base = kernel_addr - 0x80000
 */
static uint32_t sidecar_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t sidecar_be64(const uint8_t *p)
{
    return ((uint64_t)sidecar_be32(p) << 32) | (uint64_t)sidecar_be32(p + 4);
}

static size_t align4(size_t v) { return (v + 3U) & ~(size_t)3U; }

struct fdt_candidate {
    uint64_t nomap_base, nomap_size, kernel_base, kernel_size;
};

struct fdt_node {
    char path[320];
    uint32_t parent_ac, parent_sc, child_ac, child_sc;
    char label[40];
    int has_label;
    uint8_t reg[32];
    uint32_t reg_len;
    int has_reg;
};

static int parse_fdt_at(const uint8_t *d, size_t n, size_t pos,
                        struct fdt_candidate *out)
{
    uint32_t total, struct_off, strings_off, version, last_version;
    uint32_t strings_size, struct_size, token;
    size_t struct_start, struct_end, strings_start, strings_end, p;
    struct fdt_node stack[32];
    int depth = 0, terminated = 0;
    int nomap_count = 0, kernel_count = 0;
    struct fdt_candidate cand;
    memset(&cand, 0, sizeof(cand));

    if (pos + 40 > n) return -1;
    if (sidecar_be32(d + pos) != 0xD00DFEEDU) return -1;
    total = sidecar_be32(d + pos + 4);
    struct_off = sidecar_be32(d + pos + 8);
    strings_off = sidecar_be32(d + pos + 12);
    version = sidecar_be32(d + pos + 20);
    last_version = sidecar_be32(d + pos + 24);
    strings_size = sidecar_be32(d + pos + 32);
    struct_size = sidecar_be32(d + pos + 36);
    if (version < 16 || last_version > 17) return -1;
    if (total < 40 || (size_t)total > n - pos) return -1;
    if (struct_off > total || struct_size > total - struct_off) return -1;
    if (strings_off > total || strings_size > total - strings_off) return -1;
    struct_start = pos + struct_off;
    struct_end = struct_start + struct_size;
    strings_start = pos + strings_off;
    strings_end = strings_start + strings_size;

    p = struct_start;
    while (p + 4 <= struct_end) {
        token = sidecar_be32(d + p);
        if (token == 1U) { /* FDT_BEGIN_NODE */
            size_t nul = p + 4;
            const char *name;
            struct fdt_node *nd;
            if (depth >= (int)(sizeof(stack) / sizeof(stack[0]))) return -1;
            while (nul < struct_end && d[nul] != 0) nul++;
            if (nul >= struct_end) return -1;
            name = (const char *)(d + p + 4);
            nd = &stack[depth];
            memset(nd, 0, sizeof(*nd));
            if (depth == 0) {
                if (name[0] == '\0') snprintf(nd->path, sizeof(nd->path), "/");
                else snprintf(nd->path, sizeof(nd->path), "/%s", name);
                nd->parent_ac = 2; nd->parent_sc = 1;
            } else {
                struct fdt_node *par = &stack[depth - 1];
                snprintf(nd->path, sizeof(nd->path), "%s/%s", par->path, name);
                nd->parent_ac = par->child_ac;
                nd->parent_sc = par->child_sc;
            }
            nd->child_ac = 2; nd->child_sc = 1;
            depth++;
            p = align4(nul + 1);
        } else if (token == 2U) { /* FDT_END_NODE */
            struct fdt_node nd;
            if (depth <= 0) return -1;
            nd = stack[--depth];
            if (strstr(nd.path, "/memorymap/") && nd.has_label && nd.has_reg &&
                (strcmp(nd.label, "NOMAP") == 0 || strcmp(nd.label, "Kernel") == 0)) {
                uint32_t ac = nd.parent_ac, sc = nd.parent_sc;
                uint64_t base, size;
                if ((ac != 1 && ac != 2) || (sc != 1 && sc != 2) ||
                    nd.reg_len != (ac + sc) * 4U) return -1;
                base = (ac == 1) ? (uint64_t)sidecar_be32(nd.reg)
                                 : sidecar_be64(nd.reg);
                size = (sc == 1) ? (uint64_t)sidecar_be32(nd.reg + ac * 4U)
                                 : sidecar_be64(nd.reg + ac * 4U);
                if ((base & 0xFFFU) != 0 || size == 0) return -1;
                if (strcmp(nd.label, "NOMAP") == 0) {
                    cand.nomap_base = base; cand.nomap_size = size; nomap_count++;
                } else {
                    cand.kernel_base = base; cand.kernel_size = size; kernel_count++;
                }
            }
            p += 4;
        } else if (token == 3U) { /* FDT_PROP */
            uint32_t sz, nameoff;
            const char *pname;
            size_t ns, ne;
            struct fdt_node *nd;
            if (depth <= 0 || p + 12 > struct_end) return -1;
            sz = sidecar_be32(d + p + 4);
            nameoff = sidecar_be32(d + p + 8);
            if (nameoff >= strings_size || (size_t)sz > struct_end - (p + 12)) return -1;
            ns = strings_start + nameoff;
            if (ns >= strings_end) return -1;
            ne = ns;
            while (ne < strings_end && d[ne] != 0) ne++;
            if (ne >= strings_end) return -1;
            pname = (const char *)(d + ns);
            nd = &stack[depth - 1];
            if (strcmp(pname, "#address-cells") == 0 && sz == 4) {
                nd->child_ac = sidecar_be32(d + p + 12);
            } else if (strcmp(pname, "#size-cells") == 0 && sz == 4) {
                nd->child_sc = sidecar_be32(d + p + 12);
            } else if ((strcmp(pname, "MemLabel") == 0 || strcmp(pname, "mem-label") == 0) && sz > 0) {
                size_t copy = sz < sizeof(nd->label) - 1 ? sz : sizeof(nd->label) - 1;
                size_t j;
                for (j = 0; j < copy && d[p + 12 + j] != 0; j++) nd->label[j] = (char)d[p + 12 + j];
                nd->label[j] = '\0';
                nd->has_label = 1;
            } else if (strcmp(pname, "reg") == 0 && sz <= sizeof(nd->reg)) {
                memcpy(nd->reg, d + p + 12, sz);
                nd->reg_len = sz;
                nd->has_reg = 1;
            }
            p = align4(p + 12 + sz);
        } else if (token == 4U) { /* FDT_NOP */
            p += 4;
        } else if (token == 9U) { /* FDT_END */
            terminated = 1;
            break;
        } else {
            return -1;
        }
    }
    if (!terminated || nomap_count != 1 || kernel_count != 1) return -1;
    *out = cand;
    return 0;
}

static int parse_xbl_phys(const char *path, uint64_t *phys_offset)
{
    size_t n = 0, pos;
    uint8_t *d = read_file(path, &n);
    struct fdt_candidate valid;
    int have = 0;
    if (!d) return -1;
    for (pos = 0; pos + 40 <= n; pos++) {
        struct fdt_candidate c;
        if (!(d[pos] == 0xD0 && d[pos + 1] == 0x0D && d[pos + 2] == 0xFE && d[pos + 3] == 0xED)) continue;
        if (parse_fdt_at(d, n, pos, &c) != 0) continue;
        if (have && memcmp(&valid, &c, sizeof(valid)) != 0) {
            free(d);
            WARN("xbl_config FDT 存在冲突的内存映射");
            return -1;
        }
        valid = c;
        have = 1;
    }
    free(d);
    if (!have) {
        WARN("xbl_config FDT 里没有唯一的 NOMAP/Kernel 内存映射");
        return -1;
    }
    *phys_offset = valid.nomap_base;
    VLOG("xbl_config: NOMAP base=%#" PRIx64 " Kernel load=%#" PRIx64,
         valid.nomap_base, valid.kernel_base);
    return 0;
}

static int parse_hex_token(const char *start, const char *end, uint64_t *out)
{
    char tmp[40];
    size_t len;
    char *ep = NULL;
    while (start < end && (*start == ' ' || *start == '\t')) start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) end--;
    if (end - start < 3 || start[0] != '0' || (start[1] != 'x' && start[1] != 'X')) return -1;
    len = (size_t)(end - start);
    if (len >= sizeof(tmp)) return -1;
    memcpy(tmp, start, len); tmp[len] = '\0';
    *out = strtoull(tmp + 2, &ep, 16);
    return (ep && *ep == '\0') ? 0 : -1;
}

static int parse_uefi_phys(const char *path, uint64_t *phys_offset)
{
    size_t n = 0, pos = 0;
    uint8_t *d = read_file(path, &n);
    uint64_t bases[16];
    size_t nb = 0;
    const char needle[] = "\"NOMAP\"";
    if (!d) return -1;
    while (pos + sizeof(needle) - 1 <= n) {
        if (memcmp(d + pos, needle, sizeof(needle) - 1) == 0) {
            size_t wstart = pos > 96 ? pos - 96 : 0;
            char w[128];
            size_t wlen = pos - wstart, a, b;
            uint64_t base = 0, size = 0;
            memcpy(w, d + wstart, wlen); w[wlen] = '\0';
            a = wlen;
            while (a > 0 && (w[a - 1] == ' ' || w[a - 1] == '\t' || w[a - 1] == '\r' || w[a - 1] == '\n')) a--;
            if (a > 0 && w[a - 1] == ',') a--;
            b = a;
            while (b > 0 && w[b - 1] != ',') b--;
            if (b > 0 && parse_hex_token(w + b, w + a, &size) == 0) {
                a = b - 1;
                b = a;
                while (b > 0 && w[b - 1] != ',' && w[b - 1] != '\n') b--;
                if (parse_hex_token(w + b, w + a, &base) == 0) {
                    size_t k; int dup = 0;
                    for (k = 0; k < nb; k++) if (bases[k] == base) dup = 1;
                    if (!dup && nb < sizeof(bases) / sizeof(bases[0])) bases[nb++] = base;
                }
            }
            pos += sizeof(needle) - 1;
        } else {
            pos++;
        }
    }
    free(d);
    if (nb == 0) { WARN("uefi 内存表里没有 NOMAP 基址项"); return -1; }
    if (nb > 1) { WARN("uefi 内存表里 NOMAP 基址冲突"); return -1; }
    *phys_offset = bases[0];
    VLOG("uefi: NOMAP base=%#" PRIx64, bases[0]);
    return 0;
}

static int parse_vendor_boot_phys(const char *path, uint64_t *phys_offset)
{
    size_t n = 0;
    uint8_t *d = read_file(path, &n);
    uint32_t hdr_ver, kernel_addr, low;
    if (!d) return -1;
    if (n < 20 || memcmp(d, "VNDRBOOT", 8) != 0) {
        free(d);
        WARN("不是 vendor_boot.img（缺少 VNDRBOOT magic）");
        return -1;
    }
    hdr_ver = (uint32_t)d[8] | ((uint32_t)d[9] << 8) | ((uint32_t)d[10] << 16) | ((uint32_t)d[11] << 24);
    kernel_addr = (uint32_t)d[16] | ((uint32_t)d[17] << 8) | ((uint32_t)d[18] << 16) | ((uint32_t)d[19] << 24);
    free(d);
    if (hdr_ver < 3) { WARN("vendor_boot header_version=%u（需要 >=3）", hdr_ver); return -1; }
    low = kernel_addr & 0xFFFFFU;
    if (low == 0x80000U) {
        *phys_offset = (uint64_t)kernel_addr - 0x80000ULL;
        VLOG("vendor_boot: kernel_addr=%#x -> DRAM base=%#" PRIx64, kernel_addr, *phys_offset);
        return 0;
    }
    WARN("vendor_boot kernel_addr=%#x 低 20 位不是 0x80000，无法唯一确定 PHYS_OFFSET", kernel_addr);
    return -1;
}

int main(int argc, char **argv)
{
    const char *in = NULL, *out_path = NULL, *name = NULL;
    const char *xbl_path = NULL, *uefi_path = NULL, *vendor_boot_path = NULL;
    uint64_t phys_offset = 0x80000000ULL;
    const char *phys_source = "SM8750 default";
    uint8_t *raw = NULL, *img = NULL;
    size_t rn = 0, in_n = 0;
    char release[256], sha[65], source[512], notes[1024];
    char *hocon_name;
    FILE *out = stdout;
    int i, rc = 1, missing = 0;
    long btf_off;
    struct btf bt;
    struct ks_result ks;
    int64_t page_offset;
    uint64_t v;

    memset(&bt, 0, sizeof(bt));
    memset(&ks, 0, sizeof(ks));
    for (i = 0; i < KS_NTARGETS; i++) ks_tlen[i] = strlen(KS_TARGETS[i]);
    snprintf(source, sizeof(source), "%s", "boot.img");
    notes[0] = '\0';
    release[0] = '\0';

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help") || !strcmp(a, "-?")) {
            print_help(argv[0]); return 0;
        } else if (!strcmp(a, "-v")) {
            g_verbose = 1;
        } else if (!strcmp(a, "--raw")) {
            g_force_raw = 1;
        } else if (!strcmp(a, "--no-kallsyms")) {
            g_no_kallsyms = 1;
        } else if (!strcmp(a, "--task-alloc-link") && i + 1 < argc) {
            g_task_alloc_override = strtoull(argv[++i], NULL, 0);
        } else if (!strcmp(a, "--export-json") && i + 1 < argc) {
            g_export_json = argv[++i];
        } else if (!strcmp(a, "--btf") && i + 1 < argc) {
            g_btf_dump = argv[++i];
        } else if (!strcmp(a, "--find") && i + 1 < argc) {
            g_find = argv[++i];
        } else if (!strcmp(a, "--lookup") && i + 1 < argc) {
            g_lookup = strtoull(argv[++i], NULL, 0);
        } else if (!strcmp(a, "--strict")) {
            g_strict = 1;
        } else if (!strcmp(a, "--xbl-config") && i + 1 < argc) {
            xbl_path = argv[++i];
        } else if (!strcmp(a, "--uefi") && i + 1 < argc) {
            uefi_path = argv[++i];
        } else if (!strcmp(a, "--vendor-boot") && i + 1 < argc) {
            vendor_boot_path = argv[++i];
        } else if (!strcmp(a, "-o") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (!strcmp(a, "--name") && i + 1 < argc) {
            name = argv[++i];
        } else if (a[0] == '-') {
            WARN("未知参数: %s（用 -h 查看帮助）", a);
            return 1;
        } else if (!in) {
            in = a;
        } else {
            WARN("只能指定一个输入文件");
            return 1;
        }
    }
    if (!in) { print_help(argv[0]); return 1; }

    raw = read_file(in, &rn);
    if (!raw) return 1;
    VLOG("输入 %s: %zu 字节", in, rn);
    if (name) snprintf(source, sizeof(source), "%s", name);
    else snprintf(source, sizeof(source), "%s", base_name(in));

    /* 1. 解包 */
    img = decode_kernel_image(raw, rn, &in_n);
    if (!img) { WARN("解包失败"); goto out; }
    VLOG("内核镜像: %zu 字节", in_n);
    if (in_n > MAX_IMAGE) { WARN("内核镜像超过安全上限"); goto out; }

    /* 2. release */
    if (extract_release(img, in_n, release, sizeof(release))) {
        sha256_hex(img, in_n, sha);
        snprintf(release, sizeof(release), "unknown-%.8s", sha);
        snprintf(notes, sizeof(notes), "未提取到内核版本（linux_banner 缺失）");
        WARN("%s", notes);
    } else {
        VLOG("release = %s", release);
    }
    sha256_hex(img, in_n, sha);
    VLOG("image_sha256 = %s", sha);

    /* 3. BTF */
    btf_off = find_btf(img, in_n);
    if (btf_off < 0) {
        snprintf(notes + strlen(notes), sizeof(notes) - strlen(notes),
                 "%s未在内核镜像中找到 BTF 段，结构偏移缺失",
                 notes[0] ? "; " : "");
        WARN("未找到 BTF 段");
    } else if (btf_parse(&bt, img, in_n, btf_off)) {
        WARN("BTF 解析失败");
    } else {
        if (!btf_struct_size(&bt, "task_struct", &v)) {
            set_off(O_TASK_STRUCT_SIZE, v);
            btf_ts_size = (int64_t)v;
            VLOG("BTF task_struct.size = %" PRIu64, v);
            if (!btf_member_off(&bt, "task_struct", "cred", &v)) set_off(O_TASK_CRED, v);
        }
        if (!btf_member_off(&bt, "cred", "uid", &v)) set_off(O_CRED_UID, v);
        if (!btf_struct_size(&bt, "k_itimer", &v)) {
            set_off(O_KITIMER_SIZE, v);
            btf_kitimer_size = (int64_t)v;
        }
        if (!btf_struct_size(&bt, "cred", &v)) {
            set_off(O_CRED_SIZE, v);
            btf_cred_size = (int64_t)v;
        }
        /* 完整成员表：只喂 --export-json，不改 HOCON 语义 */
        for (i = 0; i < TS_N; i++)
            if (!btf_member_off(&bt, "task_struct", TS_MEMBERS[i], &v)) {
                btf_ts[i] = (int64_t)v; btf_ts_set[i] = 1;
            }
        for (i = 0; i < CRED_N; i++)
            if (!btf_member_off(&bt, "cred", CRED_MEMBERS[i], &v)) {
                btf_cred[i] = (int64_t)v; btf_cred_set[i] = 1;
            }
        {
            static const struct { const char *m; int k; } cred_map[] = {
                { "cap_inheritable", O_CRED_CAP_INHERITABLE },
                { "cap_permitted",   O_CRED_CAP_PERMITTED },
                { "cap_effective",   O_CRED_CAP_EFFECTIVE },
                { "cap_bset",        O_CRED_CAP_BSET },
                { "cap_ambient",     O_CRED_CAP_AMBIENT },
                { "security",        O_CRED_SECURITY },
                { "user",            O_CRED_USER },
                { "user_ns",         O_CRED_USER_NS },
                { "ucounts",         O_CRED_UCOUNTS },
                { "group_info",      O_CRED_GROUPS },
            };
            size_t j;
            for (j = 0; j < sizeof(cred_map) / sizeof(cred_map[0]); j++)
                if (!btf_member_off(&bt, "cred", cred_map[j].m, &v))
                    set_off(cred_map[j].k, v);
        }
        if (g_btf_dump) {
            const struct btf_type *t = btf_find_struct(&bt, g_btf_dump);
            if (!t) {
                WARN("BTF: 找不到结构 %s", g_btf_dump);
            } else {
                size_t j;
                fprintf(stderr, "[btf] %s size=%u members=%zu\n",
                        t->name, t->size, t->nmem);
                for (j = 0; j < t->nmem; j++)
                    fprintf(stderr, "  %-34s %" PRIu64 "\n",
                            t->mem[j].name ? t->mem[j].name : "?",
                            t->mem[j].bitoff / 8);
            }
        }
    }

    /* 4. kallsyms */
    if (!g_no_kallsyms) {
        if (kallsyms_extract(img, in_n, &ks) == 0) {
            v = ks_addr(&ks, 0); if (v) set_off(O_TIMER_LINK, v + 0xA8ULL);
            v = ks_addr(&ks, 1); if (v) set_off(O_CRED_LINK,  v + 0x24ULL);
            v = ks_addr(&ks, 2); if (v) set_off(O_SELINUX_LINK, v);
            v = ks_addr(&ks, 3); if (v) set_off(O_USER_NS, v);
            v = ks_addr(&ks, 4); if (v) set_off(O_ROOT_USER, v);
            v = ks_addr(&ks, 5); if (v) set_off(O_GROUPS, v);
            v = ks_addr(&ks, 6); if (v) set_off(O_UCOUNTS, v);
            v = ks_addr(&ks, 7);
            if (v) VLOG("copy_process = %#" PRIx64 " (+0x140 = %#" PRIx64 ")",
                        v, (uint64_t)(v + 0x140ULL));
            /* APK 侧仅对 6.6.x 用 copy_process+0x140；其它内核的 call site 偏移
             * 各版本不同（本镜像实测 +0x198），不能套用，故默认不写该字段 */
            if (strncmp(release, "6.6.", 4) == 0 && v)
                set_off(O_TASK_ALLOC_LINK, (uint64_t)(v + 0x140ULL));
            if (g_task_alloc_override)
                set_off(O_TASK_ALLOC_LINK, g_task_alloc_override);
            if (g_lookup && ks.near_addr)
                VLOG("lookup %#" PRIx64 " => %s+%#" PRIx64, g_lookup,
                     ks.near_name, g_lookup - ks.near_addr);
            VLOG("image_base = %#" PRIx64, ks.base);
        } else {
            snprintf(notes + strlen(notes), sizeof(notes) - strlen(notes),
                     "%skallsyms 提取失败", notes[0] ? "; " : "");
        }
    }

    /* 5. 常量字段 + 附加映射文件恢复 PHYS_OFFSET */
    if (xbl_path || uefi_path || vendor_boot_path) {
        int ok = 0;
        if (xbl_path) {
            if (parse_xbl_phys(xbl_path, &phys_offset) == 0) { ok = 1; phys_source = "xbl_config FDT"; }
            else WARN("xbl_config 解析失败，尝试其它附加映射文件");
        }
        if (!ok && uefi_path) {
            if (parse_uefi_phys(uefi_path, &phys_offset) == 0) { ok = 1; phys_source = "uefi memory map"; }
            else WARN("uefi 解析失败，尝试其它附加映射文件");
        }
        if (!ok && vendor_boot_path) {
            if (parse_vendor_boot_phys(vendor_boot_path, &phys_offset) == 0) { ok = 1; phys_source = "vendor_boot header"; }
            else WARN("vendor_boot 解析失败");
        }
        if (!ok) {
            WARN("附加映射文件都未能恢复 PHYS_OFFSET，拒绝生成可能错误的 page_offset");
            goto out;
        }
        fprintf(stderr, "[info] PHYS_OFFSET=%#" PRIx64 "（来源：%s）\n", phys_offset, phys_source);
    }
    page_offset = (int64_t)(0xFFFFFF8000000000ULL - phys_offset);
    set_off(O_KITIMER_NODE, 0x78ULL);

    /* 6. 输出 */
    hocon_name = malloc(strlen(source) + 8);
    if (!hocon_name) goto out;
    snprintf(hocon_name, strlen(source) + 8, "img:%s", source);
    if (out_path) {
        out = fopen(out_path, "w");
        if (!out) { WARN("打不开输出文件 %s: %s", out_path, strerror(errno)); free(hocon_name); goto out; }
    }
    missing = emit_profile(out, release, hocon_name, sha, notes, page_offset);
    free(hocon_name);
    if (out != stdout) fclose(out);
    out = NULL;

    if (g_export_json) {
        FILE *jf = fopen(g_export_json, "w");
        if (!jf) {
            WARN("打不开 JSON 输出 %s: %s", g_export_json, strerror(errno));
            rc = 1; goto out;
        }
        if (emit_boot_json(jf, release, sha, source, notes, page_offset, &ks, &bt)) {
            WARN("写 JSON 失败"); fclose(jf); rc = 1; goto out;
        }
        fclose(jf);
        VLOG("机器可读结果 -> %s", g_export_json);
    }

    if (missing) WARN("profile 不完整：缺 %d 个必填字段（可在设置页补齐）", missing);
    else VLOG("profile 字段完整");
    rc = (missing && g_strict) ? 3 : 0;

out:
    if (out && out != stdout) fclose(out);
    btf_free(&bt);
    free(raw);
    if (img && img != raw) free(img);
    return rc;
}
