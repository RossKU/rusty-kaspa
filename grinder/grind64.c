// Proof-of-work grinder for the Stwo Blake2s-M31 channel, up to 63 bits (two-word rule).
// OpenCL backend (any OpenCL 1.2 device: AMD ROCm, NVIDIA, Intel, Mesa rusticl, pocl) and a
// multi-threaded CPU backend. Searches nonces in the order of Stwo's SIMD grinder
// (candidate c = hi * 2^20 + lo, nonce = hi << 32 | lo) and verifies every hit on the CPU.
//
// Build:  cc -O3 -o grind64 grind64.c -lOpenCL -lpthread          (OpenCL + CPU backends)
//         cc -O3 -DNO_OPENCL -o grind64-cpu grind64.c -lpthread    (CPU backend only)
//
// Usage:  grind64 list                                  OpenCL platforms and devices
//         grind64 solve <digest_hex|zero> <bits>        prints "nonce=<u64>" (Stwo's STWO_GRIND_CMD protocol)
//         grind64 check <digest_hex|zero> <bits>        solve + a CPU cross-check of the smallest nonce (bits <= 22)
//         grind64 rate <seconds>                        hash rate and expected grinding times
//
// Environment:
//   GRIND_BACKEND      opencl | cpu (default opencl; the -DNO_OPENCL build is always cpu)
//   GRIND_PLATFORM     OpenCL platform index (see `list`; default: first platform with a matching device)
//   GRIND_DEVICE       device index within that platform (default 0)
//   GRIND_DEVICE_TYPE  gpu | cpu | all (default gpu)
//   GRIND_CL           kernel source (default grind64.cl next to the binary)
//   GRIND_LAUNCH_MS    target time per kernel launch in ms (default 250)
//   GRIND_THREADS      CPU backend threads (default: all online CPUs)
//   GRIND_STATE_DIR    checkpoint directory: the search position is saved every GRIND_SAVE_S seconds
//                      (default 30) and found nonces are cached, so an interrupted or repeated grind
//                      for the same digest and bits resumes instead of starting from zero.
//   GRIND_PROGRESS_S   progress line interval on stderr (default 60)
#ifndef NO_OPENCL
#define CL_TARGET_OPENCL_VERSION 120
#include <CL/cl.h>
#endif
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define P 0x7fffffffu
// Candidates c < LIMIT keep hi = c >> 20 below P.
#define LIMIT (((uint64_t)P - 1) << 20)
static const uint32_t IV[8] = {0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                               0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u};
static const uint8_t SIGMA[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
#define GG(a, b, c, d, x, y)                                                                       \
    v[a] += v[b] + (x); v[d] = rotr(v[d] ^ v[a], 16); v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 12); \
    v[a] += v[b] + (y); v[d] = rotr(v[d] ^ v[a], 8);  v[c] += v[d]; v[b] = rotr(v[b] ^ v[c], 7);
static inline uint32_t red(uint32_t x) { x = (x & P) + (x >> 31); x = (x & P) + (x >> 31); return x == P ? 0 : x; }
// Single-block Blake2s-256 of `len` <= 64 bytes given as 16 little-endian words; output reduced mod P.
static inline void blake2s_words(const uint32_t m[16], uint32_t len, uint32_t out[8], int nout) {
    uint32_t v[16], h0 = IV[0] ^ 0x01010020u;
    v[0] = h0;
    for (int i = 1; i < 8; i++) v[i] = IV[i];
    for (int i = 0; i < 8; i++) v[i + 8] = IV[i];
    v[12] ^= len;
    v[14] = ~v[14];
    for (int r = 0; r < 10; r++) {
        const uint8_t *s = SIGMA[r];
        GG(0, 4, 8, 12, m[s[0]], m[s[1]]); GG(1, 5, 9, 13, m[s[2]], m[s[3]]);
        GG(2, 6, 10, 14, m[s[4]], m[s[5]]); GG(3, 7, 11, 15, m[s[6]], m[s[7]]);
        GG(0, 5, 10, 15, m[s[8]], m[s[9]]); GG(1, 6, 11, 12, m[s[10]], m[s[11]]);
        GG(2, 7, 8, 13, m[s[12]], m[s[13]]); GG(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < nout; i++) out[i] = red((i ? IV[i] : h0) ^ v[i] ^ v[i + 8]);
}
static void blake2s_m31(const uint8_t *msg, size_t len, uint32_t out[8]) {
    uint8_t blk[64] = {0};
    uint32_t m[16];
    memcpy(blk, msg, len);
    for (int i = 0; i < 16; i++) m[i] = blk[4 * i] | blk[4 * i + 1] << 8 | blk[4 * i + 2] << 16 | (uint32_t)blk[4 * i + 3] << 24;
    blake2s_words(m, (uint32_t)len, out, 8);
}
static void prefixed_digest(const uint8_t digest[32], uint32_t bits, uint32_t pd[8]) {
    uint8_t b[52] = {0};
    uint32_t prefix = 0x12345678u;  // POW_PREFIX
    memcpy(b, &prefix, 4);
    memcpy(b + 16, digest, 32);
    memcpy(b + 48, &bits, 4);
    blake2s_m31(b, 52, pd);
}
static inline uint64_t words01(const uint32_t pd[8], uint32_t lo, uint32_t hi) {
    uint32_t m[16] = {0}, out[2];
    memcpy(m, pd, 32);
    m[8] = lo;
    m[9] = hi;
    blake2s_words(m, 40, out, 2);
    return ((uint64_t)out[1] << 32) | out[0];
}
static uint64_t to_nonce(uint64_t c) { return ((c >> 20) << 32) | (c & 0xFFFFF); }
static int pow_ok(const uint32_t pd[8], uint64_t nonce, uint32_t bits) {
    uint64_t w = words01(pd, (uint32_t)nonce, (uint32_t)(nonce >> 32));
    return (w & ((1ull << bits) - 1)) == 0;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }
static double envf(const char *k, double d) { const char *v = getenv(k); return v && *v ? atof(v) : d; }
static double expected_work(uint32_t bits) { return bits >= 32 ? (double)(1ull << (bits - 1)) : (double)(1ull << bits); }

// ------------------------------------------------------------------ backends
// search(start, want) scans candidates [start, start + n) with n >= want (backend-chosen) and returns
// the smallest hit in that range or UINT64_MAX; *done gets n.
typedef uint64_t (*search_fn)(uint64_t start, uint64_t want, uint64_t mask, uint64_t *done);
static uint32_t PD[8];

// CPU backend: threads take 2^16-candidate chunks of the range.
static int n_threads = 1;
struct cpu_job { uint64_t start, n, mask; volatile uint64_t next, best; pthread_mutex_t mu; };
static struct cpu_job JOB;
static void *cpu_worker(void *arg) {
    (void)arg;
    const uint64_t chunk = 1 << 16;
    for (;;) {
        uint64_t c0 = __atomic_fetch_add(&JOB.next, chunk, __ATOMIC_RELAXED);
        if (c0 >= JOB.n || c0 > __atomic_load_n(&JOB.best, __ATOMIC_RELAXED)) break;
        uint64_t end = c0 + chunk < JOB.n ? c0 + chunk : JOB.n;
        for (uint64_t k = c0; k < end; k++) {
            uint64_t c = JOB.start + k;
            if ((words01(PD, (uint32_t)(c & 0xFFFFF), (uint32_t)(c >> 20)) & JOB.mask) == 0) {
                pthread_mutex_lock(&JOB.mu);
                if (k < JOB.best) JOB.best = k;
                pthread_mutex_unlock(&JOB.mu);
                break;
            }
        }
    }
    return NULL;
}
static uint64_t cpu_search(uint64_t start, uint64_t want, uint64_t mask, uint64_t *done) {
    JOB.start = start; JOB.n = want; JOB.mask = mask; JOB.next = 0; JOB.best = UINT64_MAX;
    pthread_t th[1024];
    for (int i = 0; i < n_threads; i++) pthread_create(&th[i], NULL, cpu_worker, NULL);
    for (int i = 0; i < n_threads; i++) pthread_join(th[i], NULL);
    *done = want;
    return JOB.best == UINT64_MAX ? UINT64_MAX : start + JOB.best;
}

#ifndef NO_OPENCL
#define CK(x) do { cl_int e_ = (x); if (e_) { fprintf(stderr, "grind64: %s -> OpenCL error %d\n", #x, e_); exit(1); } } while (0)
static cl_context ctx; static cl_command_queue q; static cl_kernel kern; static cl_device_id dev;
static cl_mem pd_buf, best_buf;
static const uint32_t PER_ITEM = 256;
static size_t global_items = 1 << 14;
static cl_device_type want_type(void) {
    const char *t = getenv("GRIND_DEVICE_TYPE");
    if (!t || !*t || !strcmp(t, "gpu")) return CL_DEVICE_TYPE_GPU;
    if (!strcmp(t, "cpu")) return CL_DEVICE_TYPE_CPU;
    return CL_DEVICE_TYPE_ALL;
}
static int cl_list(void) {
    cl_platform_id pls[16]; cl_uint npl = 0;
    if (clGetPlatformIDs(16, pls, &npl) != CL_SUCCESS || npl == 0) { printf("no OpenCL platforms (is an ICD installed? see clinfo)\n"); return 1; }
    for (cl_uint i = 0; i < npl; i++) {
        char pn[256] = ""; clGetPlatformInfo(pls[i], CL_PLATFORM_NAME, sizeof pn, pn, NULL);
        printf("platform %u: %s\n", i, pn);
        cl_device_id ds[16]; cl_uint nd = 0;
        if (clGetDeviceIDs(pls[i], CL_DEVICE_TYPE_ALL, 16, ds, &nd) != CL_SUCCESS) continue;
        for (cl_uint j = 0; j < nd; j++) {
            char dn[256] = ""; cl_device_type t; cl_uint cu = 0;
            clGetDeviceInfo(ds[j], CL_DEVICE_NAME, sizeof dn, dn, NULL);
            clGetDeviceInfo(ds[j], CL_DEVICE_TYPE, sizeof t, &t, NULL);
            clGetDeviceInfo(ds[j], CL_DEVICE_MAX_COMPUTE_UNITS, sizeof cu, &cu, NULL);
            printf("  device %u: %s [%s, %u compute units]\n", j, dn, t & CL_DEVICE_TYPE_GPU ? "GPU" : t & CL_DEVICE_TYPE_CPU ? "CPU" : "other", cu);
        }
    }
    return 0;
}
static void cl_init(const char *argv0) {
    cl_platform_id pls[16]; cl_uint npl = 0; cl_int e;
    CK(clGetPlatformIDs(16, pls, &npl));
    const char *ps = getenv("GRIND_PLATFORM"), *dsel = getenv("GRIND_DEVICE");
    int found = 0;
    for (cl_uint i = 0; i < npl && !found; i++) {
        if (ps && *ps && (cl_uint)atoi(ps) != i) continue;
        cl_device_id ds[16]; cl_uint nd = 0;
        if (clGetDeviceIDs(pls[i], want_type(), 16, ds, &nd) != CL_SUCCESS || nd == 0) continue;
        cl_uint j = dsel && *dsel ? (cl_uint)atoi(dsel) : 0;
        if (j >= nd) { fprintf(stderr, "grind64: GRIND_DEVICE=%u but platform %u has %u matching devices\n", j, i, nd); exit(1); }
        dev = ds[j]; found = 1;
    }
    if (!found) { fprintf(stderr, "grind64: no matching OpenCL device (run `grind64 list`; GRIND_DEVICE_TYPE=%s)\n", getenv("GRIND_DEVICE_TYPE") ? getenv("GRIND_DEVICE_TYPE") : "gpu"); exit(1); }
    char name[256] = ""; clGetDeviceInfo(dev, CL_DEVICE_NAME, sizeof name, name, NULL);
    fprintf(stderr, "grind64: OpenCL device %s\n", name);
    ctx = clCreateContext(NULL, 1, &dev, NULL, NULL, &e); CK(e);
    q = clCreateCommandQueue(ctx, dev, 0, &e); CK(e);
    char path[4096];
    const char *env = getenv("GRIND_CL");
    if (env && *env) snprintf(path, sizeof path, "%s", env);
    else {
        snprintf(path, sizeof path, "%s", argv0);
        char *slash = strrchr(path, '/');
        if (slash) strcpy(slash + 1, "grind64.cl"); else strcpy(path, "grind64.cl");
    }
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "grind64: cannot open kernel %s (set GRIND_CL)\n", path); exit(1); }
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    char *src = malloc(n + 1); if (fread(src, 1, n, f) != (size_t)n) exit(1); src[n] = 0; fclose(f);
    cl_program prog = clCreateProgramWithSource(ctx, 1, (const char **)&src, NULL, &e); CK(e);
    e = clBuildProgram(prog, 1, &dev, "", NULL, NULL);
    if (e) { static char log[1 << 16]; clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG, sizeof log, log, NULL); fprintf(stderr, "%s\n", log); exit(1); }
    kern = clCreateKernel(prog, "grind", &e); CK(e);
    pd_buf = clCreateBuffer(ctx, CL_MEM_READ_ONLY, 32, NULL, &e); CK(e);
    best_buf = clCreateBuffer(ctx, CL_MEM_READ_WRITE, 4, NULL, &e); CK(e);
}
static uint64_t cl_launch(uint64_t start, uint64_t mask) {
    uint32_t best = UINT32_MAX;
    uint32_t per_item = PER_ITEM;
    CK(clEnqueueWriteBuffer(q, best_buf, CL_TRUE, 0, 4, &best, 0, NULL, NULL));
    CK(clSetKernelArg(kern, 0, sizeof pd_buf, &pd_buf)); CK(clSetKernelArg(kern, 1, 8, &start));
    CK(clSetKernelArg(kern, 2, 4, &per_item)); CK(clSetKernelArg(kern, 3, 8, &mask));
    CK(clSetKernelArg(kern, 4, sizeof best_buf, &best_buf));
    size_t local = 256, global = global_items;
    CK(clEnqueueNDRangeKernel(q, kern, 1, NULL, &global, &local, 0, NULL, NULL));
    CK(clEnqueueReadBuffer(q, best_buf, CL_TRUE, 0, 4, &best, 0, NULL, NULL));
    return best == UINT32_MAX ? UINT64_MAX : start + best;
}
// Launch size adapts so that one launch takes about GRIND_LAUNCH_MS (at most 2^31 candidates).
static uint64_t cl_search(uint64_t start, uint64_t want, uint64_t mask, uint64_t *done) {
    (void)want;
    double t0 = now();
    uint64_t hit = cl_launch(start, mask);
    double dt = now() - t0, target = envf("GRIND_LAUNCH_MS", 250) / 1000;
    *done = (uint64_t)PER_ITEM * global_items;
    if (dt < target / 2 && global_items < (1u << 23)) global_items *= 2;
    else if (dt > target * 2 && global_items > 256) global_items /= 2;
    return hit;
}
static void cl_set_pd(void) { CK(clEnqueueWriteBuffer(q, pd_buf, CL_TRUE, 0, 32, PD, 0, NULL, NULL)); }
#endif

static search_fn init_backend(const char *argv0) {
    const char *b = getenv("GRIND_BACKEND");
    long nc = sysconf(_SC_NPROCESSORS_ONLN);
    n_threads = (int)envf("GRIND_THREADS", nc > 0 ? nc : 1);
    if (n_threads < 1) n_threads = 1;
    if (n_threads > 1024) n_threads = 1024;
#ifndef NO_OPENCL
    if (!b || !*b || !strcmp(b, "opencl")) {
        cl_init(argv0);
        cl_set_pd();
        return cl_search;
    }
#else
    (void)argv0;
#endif
    if (b && *b && strcmp(b, "cpu")) { fprintf(stderr, "grind64: unknown GRIND_BACKEND=%s\n", b); exit(2); }
    fprintf(stderr, "grind64: CPU backend, %d threads\n", n_threads);
    return cpu_search;
}

// ------------------------------------------------------------------ checkpoints
static char state_path[4096], nonce_path[4096];
static void state_paths(const char *digest_hex, uint32_t bits) {
    const char *d = getenv("GRIND_STATE_DIR");
    state_path[0] = nonce_path[0] = 0;
    if (!d || !*d) return;
    snprintf(state_path, sizeof state_path, "%s/%s_%u.next", d, digest_hex, bits);
    snprintf(nonce_path, sizeof nonce_path, "%s/%s_%u.nonce", d, digest_hex, bits);
}
static uint64_t read_u64(const char *path, int *ok) {
    unsigned long long v = 0; *ok = 0;
    if (!path[0]) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (fscanf(f, "%llu", &v) == 1) *ok = 1;
    fclose(f);
    return v;
}
static void write_u64(const char *path, uint64_t v) {
    if (!path[0]) return;
    char tmp[4200]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "%llu\n", (unsigned long long)v);
    fclose(f);
    rename(tmp, path);
}

static void parse_digest(const char *s, uint8_t digest[32], char hex[65]) {
    memset(digest, 0, 32);
    if (strcmp(s, "zero")) {
        if (strlen(s) != 64) { fprintf(stderr, "grind64: digest must be 64 hex chars\n"); exit(2); }
        for (int i = 0; i < 32; i++) sscanf(s + 2 * i, "%2hhx", &digest[i]);
    }
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", digest[i]);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: grind64 list | solve <digest|zero> <bits> | check <digest|zero> <bits> | rate <seconds>\n"); return 2; }
    if (!strcmp(argv[1], "list")) {
#ifndef NO_OPENCL
        return cl_list();
#else
        printf("built without OpenCL (CPU backend only)\n");
        return 0;
#endif
    }
    if ((!strcmp(argv[1], "check") || !strcmp(argv[1], "solve")) && argc >= 4) {
        uint8_t digest[32]; char hex[65];
        parse_digest(argv[2], digest, hex);
        uint32_t bits = (uint32_t)atoi(argv[3]);
        if (bits < 1 || bits > 63) { fprintf(stderr, "grind64: 1 <= bits <= 63\n"); return 2; }
        uint64_t mask = (1ull << bits) - 1;
        prefixed_digest(digest, bits, PD);
        state_paths(hex, bits);
        int ok;
        uint64_t cached = read_u64(nonce_path, &ok);
        if (ok && pow_ok(PD, cached, bits)) {
            fprintf(stderr, "grind64: bits=%u cached nonce %llu from %s\n", bits, (unsigned long long)cached, nonce_path);
            printf("nonce=%llu\n", (unsigned long long)cached);
            return 0;
        }
        search_fn search = init_backend(argv[0]);
        uint64_t start = read_u64(state_path, &ok);
        if (ok) fprintf(stderr, "grind64: bits=%u resuming at candidate %llu (%s)\n", bits, (unsigned long long)start, state_path);
        else start = 0;
        const uint64_t start0 = start;
        double t0 = now(), last_save = t0, last_prog = t0;
        double save_s = envf("GRIND_SAVE_S", 30), prog_s = envf("GRIND_PROGRESS_S", 60), ew = expected_work(bits);
        fprintf(stderr, "grind64: bits=%u digest=%s expected work 2^%.0f candidates\n", bits, hex, bits >= 32 ? bits - 1.0 : (double)bits);
        uint64_t hit = UINT64_MAX;
        const uint64_t cpu_want = (uint64_t)n_threads << 20;
        while (hit == UINT64_MAX && start < LIMIT) {
            uint64_t done = 0;
            hit = search(start, cpu_want, mask, &done);
            start += done;
            double t = now();
            if (hit == UINT64_MAX && t - last_save >= save_s) { write_u64(state_path, start); last_save = t; }
            if (t - last_prog >= prog_s) {
                double rate = (start - start0) / (t - t0);
                fprintf(stderr, "grind64: bits=%u searched %.3g candidates (%.1f%% of the expected work), %.1f MH/s, %.0f s elapsed, expected total %.1f h\n",
                        bits, (double)start, 100.0 * start / ew, rate / 1e6, t - t0, ew / rate / 3600);
                last_prog = t;
            }
        }
        if (hit == UINT64_MAX) { fprintf(stderr, "grind64: no nonce found below the candidate limit\n"); return 1; }
        double dt = now() - t0;
        uint64_t nonce = to_nonce(hit);
        int good = pow_ok(PD, nonce, bits);
        fprintf(stderr, "grind64: bits=%u candidate=%llu nonce=%llu cpu_ok=%d time=%.3fs rate=%.1f MH/s\n", bits,
                (unsigned long long)hit, (unsigned long long)nonce, good, dt, (start - start0) / (dt > 0 ? dt : 1) / 1e6);
        if (!strcmp(argv[1], "check") && bits <= 22) {
            uint64_t c = 0;
            while (c <= hit && !pow_ok(PD, to_nonce(c), bits)) c++;
            fprintf(stderr, "grind64: CPU scan smallest candidate=%llu match=%d\n", (unsigned long long)c, c == hit);
            if (c != hit) good = 0;
        }
        if (good) {
            write_u64(nonce_path, nonce);
            if (state_path[0]) unlink(state_path);
        }
        printf("nonce=%llu\n", (unsigned long long)nonce);
        return good ? 0 : 1;
    }
    if (!strcmp(argv[1], "rate") && argc >= 3) {
        double secs = atof(argv[2]);
        uint8_t digest[32] = {0};
        prefixed_digest(digest, 63, PD);
        search_fn search = init_backend(argv[0]);
        uint64_t mask = UINT64_MAX >> 1, start = 1ull << 40, done = 0, total = 0;
        const uint64_t cpu_want = (uint64_t)n_threads << 18;
        for (int i = 0; i < 4; i++) search(start, cpu_want, mask, &done);  // warm-up and launch sizing
        double t0 = now();
        while (now() - t0 < secs) { search(start, cpu_want, mask, &done); start += done; total += done; }
        double dt = now() - t0, rate = total / dt;
        printf("RATE %.1f MH/s (%llu hashes in %.2f s)\n", rate / 1e6, (unsigned long long)total, dt);
        for (int b = 32; b <= 52; b += 4)
            printf("  expected time for a %d-bit pow (2^%d hashes): %.2f h\n", b, b - 1, (double)(1ull << (b - 1)) / rate / 3600);
        printf("  expected time for a 47-bit pow (2^46 hashes): %.2f h\n", (double)(1ull << 46) / rate / 3600);
        return 0;
    }
    fprintf(stderr, "grind64: bad arguments\n");
    return 2;
}
