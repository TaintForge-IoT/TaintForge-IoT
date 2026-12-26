#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <elf.h>
#include <ctype.h>
#include <qemu-plugin.h>
#include <capstone/capstone.h>
#include <sys/socket.h>
#include <sys/wait.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <arpa/inet.h>
#include <inttypes.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "dta.h"
#include "trace.h"
#include "dse.h"
#include "dcfg.h"
#include "ir_runtime.h"
#include "ir_concolic.h"

static TfConcolic *g_concolic;
#include "runtime_diag.h"
#include "qemu_flags_contract.h"
#include "qemu_loaded_image.h"
#include "qemu_plugin_compat.h"
#include "dta_scalar.h"
#include "dta_stream.h"
#include "arm_oep.h"
#include "arm_branch.h"
#include "elf_image.h"
#include "phase1_io.h"
#include "process_event.h"
#include "phase1_retire.h"
#include "phase1_resources.h"

static TfRuntimeDiag g_runtime_diag;

static bool phase1_flags_receipt(const char *receipt) {
    int fd = tf_qemu_loaded_image_fd((const void *)qemu_plugin_register_vcpu_init_cb);
    if (fd < 0) {
        fputs("[REG] cannot identify the loaded QEMU executable\n", stderr);
        return false;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    bool valid = tf_qemu_flags_receipt_check(receipt, path, stderr);
    close(fd);
    return valid;
}
static TfPhase1Io g_phase1;
static TfRetire g_retire = {.fd = -1};
static qemu_plugin_id_t g_plugin_id;
static bool g_released, g_exported;
static uint64_t g_fork_seq;
static int64_t g_fork_syscall;
static uint32_t g_fork_flags, g_fork_child_settid;
static bool g_fork_done, g_fork_child, g_child_observation_pending;
static bool g_unsupported_fork_mapping, g_fork_memory_unknown;
static uint64_t g_released_pages, g_released_bitmaps, g_released_register_buffers;
static uint64_t g_explicitly_wiped_bytes;

/* Retain the child's actual wait status across a guest waitpid. Both sides
 * of fork can hand off its pidfd: the child may die before its first callback
 * or be automatically reaped before the parent callback. */
static int replay_socket;
static bool replay_forked;
static bool replay_arm;

static void replay_syscall(qemu_plugin_id_t id, unsigned cpu, int64_t num,
                           uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                           uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8) {
    (void)id; (void)cpu; (void)a3; (void)a4;
    (void)a5; (void)a6; (void)a7; (void)a8;
    bool transition = replay_arm ? (num == 2 || num == 11 || num == 120 || num == 190 ||
                                    num == 387 || num == 435) : process_transition_i386(num);
    bool private_fork = replay_arm ? (num == 2 || (num == 120 && a1 == 17 && !a2)) :
                                     private_fork_i386(num, a1, a2);
    if (num == 57 || num == 66 || (transition && (replay_forked || !private_fork))) {
        tf_process_event(replay_socket, '!', num, 0);
        _exit(125);
    }
    if ((num == 1 || num == (replay_arm ? 248 : 252)) && !tf_process_event(replay_socket, 'X', a1 & 255U, 0))
        _exit(125);
}

static void replay_syscall_ret(qemu_plugin_id_t id, unsigned cpu, int64_t num, int64_t ret) {
    (void)id; (void)cpu;
    if ((num == 2 || num == 120) && ret >= 0) {
        replay_forked = true;
        if (!tf_process_event(replay_socket, ret ? 'F' : 'C', ret, ret ? (pid_t)ret : getpid()))
            _exit(125);
    }
}

static int replay_install(qemu_plugin_id_t id, const qemu_info_t *info, const char *fd_arg) {
    char *end;
    long fd = strtol(fd_arg, &end, 10);
    if (end == fd_arg || *end || fd < 3 || fd > INT_MAX ||
        !info || !info->target_name || info->system_emulation ||
        (strcmp(info->target_name, "i386") && strcmp(info->target_name, "arm")))
        return -1;
    replay_arm = !strcmp(info->target_name, "arm");
    replay_socket = (int)fd;
    if (!tf_process_event(replay_socket, 'S', 0, 0))
        return -1;
    const TfQemuPluginCallbacks callbacks = {.syscall = replay_syscall, .syscall_ret = replay_syscall_ret};
    tf_qemu_register_callbacks(id, &callbacks);
    return 0;
}

static bool phase1_admit(void) {
    if (g_retire.state != TF_RETIRE_OFF &&
        (getpid() != g_phase1.owner || __atomic_load_n(&g_phase1.profile_lost, __ATOMIC_ACQUIRE)))
        tf_retire_abort(91, "unsupported_process_or_thread_profile");
    return !g_released && tf_phase1_active(&g_phase1);
}
static void phase1_invalidate(uint64_t address, uint32_t generation, const char *reason);
static void stage_clear_producers(void);
static void stage_invalidate_mapping_range(uint64_t address, uint64_t size);

/* Opt-in diagnostic consumer. Existing DSE verdict/scoring is independent. */
static IrRuntime g_ir_runtime;
static bool g_ir_enabled;
static FILE *g_ir_report;
static uint64_t g_ir_start_pc, g_ir_probe_pc;
static bool g_ir_has_start, g_ir_has_probe;
static bool g_x86_flags_verified;
static bool g_x86_es_verified;
/* Optional capability supplied by the QEMU x86 flag-observation patch.
 * Without it, flag snapshots remain unavailable to DSE, REP and IR replay. */
extern bool qemu_plugin_taintforge_x86_flags_v1(void) __attribute__((weak));
static unsigned g_ir_vcpus;
static uint32_t g_trace_capacity = 256U * 1024U;
static size_t g_ir_source_history_bytes = 8U * 1024U * 1024U;
static bool g_dta_cmlb_enabled;
static bool g_dta_shadow_stats;
static bool g_dse_control_pruning_enabled = true;
static bool g_dse_check_enabled = true;

static bool trace_archive_enabled(void) {
    return g_dse_check_enabled || g_ir_enabled;
}

static bool dse_plugin_options(int argc, char **argv) {
    g_dse_control_pruning_enabled = true;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i];
        if (strncmp(arg, "dse-", 4))
            continue;
        if (!strcmp(arg, "dse-control-pruning=on"))
            g_dse_control_pruning_enabled = true;
        else if (!strcmp(arg, "dse-control-pruning=off"))
            g_dse_control_pruning_enabled = false;
        else if (!strcmp(arg, "dse-check=on"))
            g_dse_check_enabled = true;
        else if (!strcmp(arg, "dse-check=off"))
            g_dse_check_enabled = false;
        else {
            fprintf(stderr, "[DSE] invalid option: %s\n", arg);
            return false;
        }
    }
    dse_set_control_pruning(g_dse_control_pruning_enabled);
    return true;
}

static bool dta_shadow_options(int argc, char **argv) {
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i], *eq = strchr(arg, '=');
        size_t key = eq ? (size_t)(eq - arg) : strlen(arg);
        bool *option = NULL;
        if (key == sizeof("dta-cmlb") - 1 && !memcmp(arg, "dta-cmlb", key))
            option = &g_dta_cmlb_enabled;
        else if (key == sizeof("dta-shadow-stats") - 1 && !memcmp(arg, "dta-shadow-stats", key))
            option = &g_dta_shadow_stats;
        else
            continue;
        if (eq && !strcmp(eq + 1, "on"))
            *option = true;
        else if (eq && !strcmp(eq + 1, "off"))
            *option = false;
        else {
            fprintf(stderr, "[DTA] invalid option: %s\n", arg);
            return false;
        }
    }
    return true;
}

static void dta_shadow_report(ShadowMemory *shadow) {
    ShadowStats stats;
    if (!shadow_get_stats(shadow, &stats))
        return;
    if (!stats.knowledge_valid)
        fprintf(
            stderr,
            "[DTA] shadow knowledge lost; memory provenance is UNKNOWN until runtime recreation\n");
    if (!g_dta_shadow_stats)
        return;
    fprintf(stderr,
            "[DTA-SHADOW] {\"cmlb\":%s,\"knowledge_valid\":%s,"
            "\"page_count\":%zu,\"page_bytes\":%zu,\"cmlb_bytes\":%zu",
            stats.cmlb_enabled ? "true" : "false", stats.knowledge_valid ? "true" : "false",
            stats.page_count, stats.page_bytes, stats.cmlb_bytes);
#define SHADOW_REPORT(field) fprintf(stderr, ",\"" #field "\":%" PRIu64, stats.field)
    SHADOW_REPORT(read_calls);
    SHADOW_REPORT(read_bytes);
    SHADOW_REPORT(write_calls);
    SHADOW_REPORT(write_bytes);
    SHADOW_REPORT(hash_lookups);
    SHADOW_REPORT(hash_probes);
    SHADOW_REPORT(cmlb_probes);
    SHADOW_REPORT(cmlb_hits);
    SHADOW_REPORT(cmlb_misses);
    SHADOW_REPORT(cmlb_full_hits);
    SHADOW_REPORT(cmlb_fills);
    SHADOW_REPORT(cmlb_invalidations);
    SHADOW_REPORT(cmlb_collisions);
    SHADOW_REPORT(cmlb_flushes);
    SHADOW_REPORT(clean_store_skips);
    SHADOW_REPORT(semantic_failures);
    SHADOW_REPORT(cache_alloc_failures);
#undef SHADOW_REPORT
    fprintf(stderr, "}\n");
}

static bool ir_plugin_u64(const char *text, uint64_t maximum, uint64_t *out) {
    if (!text || !*text || *text == '-' || *text == '+' || g_ascii_isspace(*text))
        return false;
    char *end = NULL;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 0);
    if (errno || !end || *end || n > maximum)
        return false;
    *out = n;
    return true;
}

static bool ir_plugin_options(int argc, char **argv) {
    IrRuntimeOptions options = ir_runtime_default_options();
    const char *path = g_phase1.enabled ? g_phase1.ir_path : "ir_runtime.jsonl";
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i];
        if (strncmp(arg, "ir-", 3))
            continue; /* Preserve legacy non-IR options. */
        const char *eq = strchr(arg, '=');
        if (!eq)
            goto invalid;
        size_t key = (size_t)(eq - arg);
        const char *value = eq + 1;
        uint64_t n = 0;
#define IR_OPTION(name) (key == sizeof(name) - 1 && !memcmp(arg, name, key))
        if (IR_OPTION("ir-check")) {
            if (!strcmp(value, "on"))
                g_ir_enabled = true;
            else if (!strcmp(value, "off"))
                g_ir_enabled = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-flat-memory")) {
            if (!strcmp(value, "on"))
                options.replay.x86.flat32_ram = true;
            else if (!strcmp(value, "off"))
                options.replay.x86.flat32_ram = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-tls32")) {
            if (!strcmp(value, "on"))
                options.replay.x86.tls32_ram = true;
            else if (!strcmp(value, "off"))
                options.replay.x86.tls32_ram = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-observed-munmap")) {
            if (!strcmp(value, "on"))
                options.replay.observed_munmap = true;
            else if (!strcmp(value, "off"))
                options.replay.observed_munmap = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-observed-mprotect")) {
            if (!strcmp(value, "on"))
                options.replay.observed_mprotect = true;
            else if (!strcmp(value, "off"))
                options.replay.observed_mprotect = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-observed-files")) {
            if (!strcmp(value, "on"))
                options.replay.observed_files = true;
            else if (!strcmp(value, "off"))
                options.replay.observed_files = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-observed-proc-exe")) {
            if (!strcmp(value, "on")) options.replay.observed_proc_exe = true;
            else if (!strcmp(value, "off")) options.replay.observed_proc_exe = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-proc-exe-boundary")) {
            if (!strcmp(value, "on")) options.replay.observed_proc_exe_boundary = true;
            else if (!strcmp(value, "off")) options.replay.observed_proc_exe_boundary = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-memfd-boundary")) {
            if (!strcmp(value, "on")) options.replay.observed_memfd_boundary = true;
            else if (!strcmp(value, "off")) options.replay.observed_memfd_boundary = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-set-thread-area")) {
            if (!strcmp(value, "on")) options.replay.observed_set_thread_area = true;
            else if (!strcmp(value, "off")) options.replay.observed_set_thread_area = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-mov-gs")) {
            if (!strcmp(value, "on")) options.replay.observed_mov_gs = true;
            else if (!strcmp(value, "off")) options.replay.observed_mov_gs = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-set-tid-address")) {
            if (!strcmp(value, "on")) options.replay.observed_set_tid_address = true;
            else if (!strcmp(value, "off")) options.replay.observed_set_tid_address = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-sigprocmask")) {
            if (!strcmp(value, "on")) options.replay.observed_sigprocmask = true;
            else if (!strcmp(value, "off")) options.replay.observed_sigprocmask = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-sigaction")) {
            if (!strcmp(value, "on")) options.replay.observed_sigaction = true;
            else if (!strcmp(value, "off")) options.replay.observed_sigaction = false;
            else goto invalid;
        } else if (IR_OPTION("ir-observed-stdio")) {
            if (!strcmp(value, "on")) options.replay.observed_stdio = true;
            else if (!strcmp(value, "off")) options.replay.observed_stdio = false;
            else goto invalid;
        } else if (IR_OPTION("ir-xmm-movq")) {
            if (!strcmp(value, "on")) options.replay.x86.movq_xmm_memory = true;
            else if (!strcmp(value, "off")) options.replay.x86.movq_xmm_memory = false;
            else goto invalid;
        } else if (IR_OPTION("ir-sse2-dwords")) {
            if (!strcmp(value, "on")) options.replay.x86.sse2_dwords = true;
            else if (!strcmp(value, "off")) options.replay.x86.sse2_dwords = false;
            else goto invalid;
        } else if (IR_OPTION("ir-lock-or32")) {
            if (!strcmp(value, "on")) options.replay.x86.lock_or32 = true;
            else if (!strcmp(value, "off")) options.replay.x86.lock_or32 = false;
            else goto invalid;
        } else if (IR_OPTION("ir-ssa")) {
            if (!strcmp(value, "on"))
                options.trace_ssa = true;
            else if (!strcmp(value, "off"))
                options.trace_ssa = false;
            else
                goto invalid;
        } else if (IR_OPTION("ir-ssa-work")) {
            if (!ir_plugin_u64(value, UINT64_C(128000000), &n))
                goto invalid;
            options.analysis.work = n;
        } else if (IR_OPTION("ir-ssa-bytes")) {
            if (!ir_plugin_u64(value, 512U * 1024U * 1024U, &n))
                goto invalid;
            options.analysis.bytes = (size_t)n;
        } else if (IR_OPTION("ir-inputs")) {
            if (!ir_plugin_u64(value, UINT64_C(0x1000000), &n))
                goto invalid;
            options.replay.inputs.inputs = (uint32_t)n;
        } else if (IR_OPTION("ir-input-bytes")) {
            if (!ir_plugin_u64(value, 256U * 1024U * 1024U, &n))
                goto invalid;
            options.replay.inputs.bytes = (size_t)n;
        } else if (IR_OPTION("ir-input-work")) {
            if (!ir_plugin_u64(value, UINT64_C(128000000), &n))
                goto invalid;
            options.replay.inputs.work = n;
        } else if (IR_OPTION("ir-source-bytes")) {
            if (!ir_plugin_u64(value, 64U * 1024U * 1024U, &n))
                goto invalid;
            options.sources.bytes = (size_t)n;
        } else if (IR_OPTION("ir-source-history-bytes")) {
            if (!ir_plugin_u64(value, 64U * 1024U * 1024U, &n))
                goto invalid;
            g_ir_source_history_bytes = (size_t)n;
        } else if (IR_OPTION("ir-source-work")) {
            if (!ir_plugin_u64(value, UINT64_C(32000000), &n))
                goto invalid;
            options.sources.work = n;
        } else if (IR_OPTION("ir-window")) {
            if (!ir_plugin_u64(value, IR_RUNTIME_MAX_WINDOW, &n) || !n)
                goto invalid;
            options.window_steps = (uint32_t)n;
        } else if (IR_OPTION("ir-max-checks")) {
            if (!ir_plugin_u64(value, IR_RUNTIME_MAX_CHECKS, &n) || !n)
                goto invalid;
            options.max_checks = (uint32_t)n;
        } else if (IR_OPTION("ir-capture-bytes")) {
            if (!ir_plugin_u64(value, 256U * 1024U * 1024U, &n) || !n)
                goto invalid;
            options.capture_bytes = (size_t)n;
        } else if (IR_OPTION("ir-eval-steps")) {
            if (!ir_plugin_u64(value, UINT64_C(10000000), &n))
                goto invalid;
            options.eval.steps = n;
        } else if (IR_OPTION("ir-start")) {
            if (!ir_plugin_u64(value, UINT32_MAX, &n))
                goto invalid;
            g_ir_start_pc = n;
            g_ir_has_start = true;
        } else if (IR_OPTION("ir-probe")) {
            if (!ir_plugin_u64(value, UINT32_MAX, &n))
                goto invalid;
            g_ir_probe_pc = n;
            g_ir_has_probe = true;
        } else if (IR_OPTION("ir-trace-capacity")) {
            if (!ir_plugin_u64(value, 512U * 1024U, &n) || n < 2)
                goto invalid;
            g_trace_capacity = (uint32_t)n;
        } else if (IR_OPTION("ir-report")) {
            if (g_phase1.enabled || !*value)
                goto invalid;
            path = value;
        } else
            goto invalid;
#undef IR_OPTION
        continue;
    invalid:
        fprintf(stderr, "[IR] invalid option: %s\n", arg);
        return false;
    }
    if ((options.replay.x86.tls32_ram || options.replay.observed_munmap ||
         options.replay.observed_mprotect || options.replay.observed_files) &&
        !options.replay.x86.flat32_ram) {
        fprintf(stderr, "[IR] TLS/observed mapping syscalls require ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.observed_proc_exe &&
        (!options.replay.observed_files || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] proc-exe requires ir-observed-files=on and ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.observed_proc_exe_boundary &&
        (!g_phase1.enabled || !options.replay.observed_files || !options.replay.x86.flat32_ram ||
         options.replay.observed_proc_exe)) {
        fprintf(stderr, "[IR] proc-exe boundary requires Phase 1, flat memory and observed files\n");
        return false;
    }
    if (options.replay.observed_memfd_boundary &&
        (!g_phase1.enabled || !options.replay.observed_files || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] memfd boundary requires Phase 1, flat memory and observed files\n");
        return false;
    }
    if ((options.replay.observed_set_thread_area || options.replay.observed_mov_gs) &&
        (!g_phase1.enabled || !options.replay.x86.tls32_ram)) {
        fprintf(stderr, "[IR] observed TLS operations require Phase 1 and ir-tls32=on\n");
        return false;
    }
    if (options.replay.observed_set_tid_address && (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] set_tid_address requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.observed_sigprocmask && (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] rt_sigprocmask requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.observed_sigaction && (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] rt_sigaction requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.observed_stdio && (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] observed stdio requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if ((options.replay.x86.movq_xmm_memory || options.replay.x86.sse2_dwords) &&
        (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] SSE2 replay requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if (options.replay.x86.lock_or32 && (!g_phase1.enabled || !options.replay.x86.flat32_ram)) {
        fprintf(stderr, "[IR] LOCK OR requires Phase 1 and ir-flat-memory=on\n");
        return false;
    }
    if (!ir_runtime_init(&g_ir_runtime, &options))
        return false;
    if (g_ir_enabled) {
        g_ir_report = fopen(path, g_phase1.enabled ? "wx" : "w");
        if (!g_ir_report) {
            fprintf(stderr, "[IR] cannot open report: %s\n", strerror(errno));
            return false;
        }
    }
    return true;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static size_t page_size = 4096;

//OEP scoring
#define W_DSE 0.70
#define W_UNMAP 0.20
#define W_PROL 0.10
#define W_ACTIVE (W_DSE + W_UNMAP + W_PROL)
//tolerance
#define SCORE_EPS 1e-9

//p_filesz fallback
#define MAX_INITIAL_TAINT_BYTES (256ULL * 1024ULL * 1024ULL)
#define MAX_PENDING_IOV 1024U
#define GUEST_MAP_ANONYMOUS 0x20U
#define GUEST_MAP_FIXED 0x10U
#define GUEST_MAP_PRIVATE 0x02U
#define MAX_AUXV_ARGC (1U << 20)

typedef enum {
    ARCH_X86_32,
    ARCH_ARM,
    ARCH_MIPS,
    ARCH_UNKNOWN
} arch_t;

enum { WX_EXECUTED = 1, WX_STORED };

typedef struct {
    int prot;
    bool prot_from_initial_load;
    bool written;
    bool exec_after_write;
    bool dyn_exec;
    uint64_t write_count;
    uint64_t last_write;
    uint8_t *wbitmap;
    uint8_t *wx_access; /* Per-byte execution and deferred STOREs in a private RWX page. */
    bool track_wx_access;
    uint8_t *inherited_writes; /* guest STORE bits present at child creation */
    uint32_t gen_written;
    bool exec_seen;
    bool candidate_seen;
    uint64_t candidate_epoch;
    uint64_t candidate_seq;
    uint32_t candidate_generation;
    /* Conservative last contiguous guest-store interval. Any unknown writer,
     * disjoint interval, mapping replacement or intervening kernel copy-in
     * loses older producer evidence instead of inventing a relation. */
    bool producer_valid;
    uint64_t producer_candidate_id, producer_begin, producer_end;
    uint64_t producer_write_pc, producer_write_seq;
    uint32_t producer_write_generation, producer_vcpu;
    uint64_t mapping_epoch, guest_store_generation, producer_writer_mapping_epoch;
    bool private_anonymous_mmap;
    uint64_t fixed_rw_length; /* Exact mmap length on its first page only. */
    uint64_t mapping_owner, mapping_begin, mapping_end, protection_epoch;
    uint64_t protection_seq;
    /* Kind zero is deliberately anonymous/initial for zero-initialized pages.
     * File identity is observational metadata, not an assertion that a mapping
     * is immutable or that its current COW bytes still equal the file. */
    unsigned backing_kind;
    bool backing_shared;
    uint64_t backing_offset, descriptor_epoch, backing_content_epoch;
} page_t;

typedef struct {
    uint64_t start, length, mapping_epoch, access_pc, access_address, access_seq;
} ZeroMapping;

typedef struct {
    char *path;
    GString *regions, *gaps;
    ZeroMapping zero;
    uint64_t base, bytes, seq, epoch, pc;
    uint32_t code_generation;
    bool base_set, committed;
    const char *status, *layout;
} ProgramCapture;

static void page_destroy(void *pointer) {
    page_t *page = pointer;
    if (!page) return;
    if (page->wbitmap) {
        tf_retire_wipe(page->wbitmap, page_size / 8U);
        g_explicitly_wiped_bytes += page_size / 8U;
        ++g_released_bitmaps;
        g_free(page->wbitmap);
    }
    g_free(page->inherited_writes);
    g_free(page->wx_access);
    tf_retire_wipe(page, sizeof(*page));
    g_explicitly_wiped_bytes += sizeof(*page);
    ++g_released_pages;
    g_free(page);
}

//multiple OEP vatiants
typedef struct {
    uint64_t addr;
    uint64_t jump_site;
    uint32_t generation;
    uint64_t icount;
    DseVerifyResult dse;
    bool target_tainted;
    bool has_prologue;
    bool jump_from_unmapped;
    uint64_t observed_seq, candidate_id, epoch;
    uint32_t code_generation;
    bool stale;
    bool superseded;
    uint64_t parent_candidate_id, superseded_by_candidate_id;
    uint64_t source_write_pc, source_write_seq, transfer_seq;
    uint32_t source_write_generation, vcpu;
    uint64_t mapping_epoch, guest_store_generation, parent_mapping_epoch;
    uint64_t source_writer_mapping_epoch;
    unsigned backing_kind;
    bool backing_shared;
    uint64_t backing_offset, descriptor_epoch, backing_content_epoch;
    uint64_t written_begin, written_end;
    uint32_t entry_size;
    uint64_t code_page;
    uint8_t *code_page_bytes;
    uint64_t call_continuation, caller_mapping_epoch, return_trace_seq;
    uint64_t same_page_successor_id;
    uint64_t helper_call_seq, helper_return_pc, helper_stack_slot, helper_return_seq;
    uint64_t helper_repeat_returns, helper_reentry_of;
    ProgramCapture capture;
} oep_cand_t;

static oep_cand_t *g_selected_candidate;
static uint64_t g_candidate_count, g_next_candidate_id;
/* Only one unchanged helper invocation is in flight in the one-vCPU profile. */
static oep_cand_t *g_repeat_candidate, *g_repeat_origin;
static void stage_publish_repeat(void);
/* Mapping lifetimes and STORE ordinals are separate from code generations. */
static uint64_t g_stage_syscall_ordinal, g_stage_guest_store_ordinal;
static uint64_t g_payload_mapping_floor;
static bool g_stage_mapping_identity;
static bool g_stage_file_mapping_profile;
static uint64_t g_stage_self_fd_epoch[64];
/* Local memfd identities are never recycled with numeric descriptors. They
 * describe this observation only; replay separately proves their contents. */
static bool g_stage_mutable_file_profile;
static bool g_stage_shared_file_profile;
static bool g_stage_tail_file_profile;
static unsigned g_stage_memfd_file[64], g_stage_next_memfd_file = 1;
static uint64_t g_stage_memfd_fd_epoch[64], g_stage_memfd_cursor[64];
/* Per-file shadow pages contain only guest-STORE ownership, never observed
 * file values. Coordinates are file offsets. Syscall copy-ins erase ownership
 * instead of being promoted to a guest STORE. */
enum {
    STAGE_MEMFD_MAX_BYTES = 2 * 1024 * 1024,
    STAGE_MEMFD_MAX_PAGES = STAGE_MEMFD_MAX_BYTES / TF_ELF_I386_PAGE_SIZE
};
typedef struct {
    bool valid, tail_dirty;
    uint64_t size, content_epoch;
    page_t *store_pages[STAGE_MEMFD_MAX_PAGES];
} StageMemfd;
static StageMemfd g_stage_memfd_files[32];
static DseMemfdBoundary g_memfd_boundary;
static const uint8_t zero_memfd_page[DSE_MEMFD_BOUNDARY_PAGE_BYTES];
static struct {
    bool active, supported;
    int64_t number;
    uint64_t args[3], ordinal;
} g_stage_pending_mutable;
static struct { bool active, supported; } g_stage_pending_msync;
/* Execution-phase ownership is intentionally narrow: one observed candidate's
 * cached entry page, unchanged writer/transfer instruction bytes, one vCPU.
 * It is evidence about this run, never a semantic unpacker classification. */
static __thread oep_cand_t *g_active_candidate;
static __thread uint64_t prev_jump_owner_id;
static __thread struct {
    uint64_t candidate_id, unmapped_page, target;
    bool jmp_eax;
} g_cleanup_transfer;

typedef struct {
    uint64_t pc;
    InsnDescId insn_desc_id;
    MetaId meta_id;
    uint32_t code_generation;
    uint64_t bytes_hash;
    const InsnMeta *meta;
    uint8_t instr_bytes[MAX_INSN_BYTES];
    uint8_t size;
} InsnExecCtx;

//got table reconstruct helper
typedef struct {
    uint64_t got_slot;
    uint64_t resolved_addr;
    const char *module;
    uint64_t lib_base;
} resolved_import_t;

static GHashTable *pages = NULL;
static ProvRegistry *g_prov_registry = NULL;
static ProvFdTable *g_prov_fd_table = NULL;
static ShadowMemory *g_shadow = NULL;
static bool oep_found = false;
static uint64_t oep_addr = 0;
static csh cs_handle;
static TraceBuffer *g_trace = NULL;
static uint64_t g_code_history_start = 1;
static DseAuxRing *g_aux = NULL;
static BranchEventBuffer *g_branch_events = NULL;
static DcfgGraph *g_dcfg = NULL;
static uint64_t g_analysis_scope_id = UINT64_C(1);
static uint64_t g_next_resource_object_id = UINT64_C(1);
static char *g_main_image_path = NULL;
static ProvResourceId g_main_image_resource_id = PROV_RESOURCE_ID_INVALID;
static uint64_t g_main_image_object_id = 0;
static __thread InsnAux *g_cur_aux = NULL;
static GPtrArray *g_insn_exec_contexts = NULL;
static GMutex g_insn_exec_contexts_lock;
static bool g_insn_exec_contexts_lock_initialized = false;
static bool g_taint_seen = false;
static struct qemu_plugin_register *g_reg_handle[REG_COUNT];
static bool g_reg_handle_valid[REG_COUNT];
static struct qemu_plugin_register *g_eflags_handle = NULL;
static bool g_eflags_handle_valid;
static struct qemu_plugin_register *g_es_state_handle;
static struct qemu_plugin_register *g_brk_state_handle;
static struct qemu_plugin_register *g_sigmask_handle;
static struct qemu_plugin_register *g_sigaction_handle;
static struct qemu_plugin_register *g_tls_gdt_handle;
static bool g_es_state_handle_valid;
static struct qemu_plugin_register *g_tls_handle[DSE_TLS_SEGMENTS][2];
static struct qemu_plugin_register *g_xmm_handle[IR_X86_XMM_COUNT];
static bool g_regs_ready = false;
static const char *g_reg_name_i386[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
static bool g_reg_read_error_reported[REG_COUNT];

static bool insn_exec_contexts_init(void) {
    if (g_insn_exec_contexts_lock_initialized) {
        return g_insn_exec_contexts != NULL;
    }
    g_mutex_init(&g_insn_exec_contexts_lock);
    g_insn_exec_contexts_lock_initialized = true;
    g_insn_exec_contexts = g_ptr_array_new_with_free_func(g_free);
    return g_insn_exec_contexts != NULL;
}

static void insn_exec_contexts_destroy(void) {
    if (!g_insn_exec_contexts_lock_initialized)
        return;
    g_mutex_lock(&g_insn_exec_contexts_lock);
    GPtrArray *contexts = g_insn_exec_contexts;
    g_insn_exec_contexts = NULL;
    g_mutex_unlock(&g_insn_exec_contexts_lock);
    if (contexts)
        g_ptr_array_unref(contexts);
    g_mutex_clear(&g_insn_exec_contexts_lock);
    g_insn_exec_contexts_lock_initialized = false;
}

static InsnExecCtx *insn_exec_context_create(uint64_t pc, const uint8_t *bytes, size_t size,
                                             const InsnMeta *meta, InsnDescId insn_desc_id,
                                             uint32_t code_generation, uint64_t bytes_hash) {
    InsnExecCtx *ctx = g_new0(InsnExecCtx, 1);
    ctx->pc = pc;
    ctx->meta = meta;
    ctx->insn_desc_id = insn_desc_id;
    ctx->meta_id = meta ? meta->meta_id : META_ID_INVALID;
    ctx->code_generation = code_generation;
    ctx->bytes_hash = bytes_hash;
    if (meta) {
        ctx->size = meta->size;
        memcpy(ctx->instr_bytes, meta->instr_bytes, meta->size);
    } else if (bytes && size != 0) {
        size_t copy_size = size < MAX_INSN_BYTES ? size : MAX_INSN_BYTES;
        ctx->size = (uint8_t)copy_size;
        memcpy(ctx->instr_bytes, bytes, copy_size);
    }
    if (!g_insn_exec_contexts_lock_initialized) {
        g_free(ctx);
        return NULL;
    }
    g_mutex_lock(&g_insn_exec_contexts_lock);
    if (!g_insn_exec_contexts) {
        g_mutex_unlock(&g_insn_exec_contexts_lock);
        g_free(ctx);
        return NULL;
    }
    g_ptr_array_add(g_insn_exec_contexts, ctx);
    g_mutex_unlock(&g_insn_exec_contexts_lock);
    return ctx;
}

static bool capture_sparse_auxiliary(void);

static void runtime_scale_snapshot(const char *stage, uint64_t instructions) {
    if (!g_dta_shadow_stats)
        return;
    ShadowStats shadow = {0};
    ProvRegistryStats provenance = {0};
    DcfgStats graph = {0};
    (void)shadow_get_stats(g_shadow, &shadow);
    prov_registry_get_stats(g_prov_registry, &provenance);
    dcfg_graph_get_stats(g_dcfg, &graph);
    unsigned contexts = 0;
    if (g_insn_exec_contexts_lock_initialized) {
        g_mutex_lock(&g_insn_exec_contexts_lock);
        contexts = g_insn_exec_contexts ? g_insn_exec_contexts->len : 0;
        g_mutex_unlock(&g_insn_exec_contexts_lock);
    }
    fprintf(stderr, "[TF-SCALE] {\"stage\":\"%s\",\"instructions\":%" PRIu64
            ",\"shadow_pages\":%zu,\"shadow_page_bytes\":%zu,\"shadow_knowledge_valid\":%s"
            ",\"provenance_roots\":%u,\"provenance_root_sets\":%u,\"provenance_labels\":%u"
            ",\"provenance_truncations\":%" PRIu64 ",\"dcfg_nodes\":%u,\"dcfg_edges\":%u"
            ",\"branch_occurrences\":%" PRIu64 ",\"instruction_contexts\":%u"
            ",\"context_payload_bytes\":%zu,\"instruction_descriptors\":%" PRIu64
            ",\"trace_ring_records\":%u,\"trace_archive_records\":%" PRIu64
            ",\"candidate_count\":%" PRIu64,
            stage, instructions, shadow.page_count, shadow.page_bytes,
            shadow.knowledge_valid ? "true" : "false", provenance.root_count,
            provenance.root_set_count, provenance.label_count, provenance.root_set_truncations,
            graph.node_count, graph.edge_count, graph.branch_occurrence_count, contexts,
            (size_t)contexts * sizeof(InsnExecCtx), trace_insn_desc_count(g_trace),
            g_trace ? g_trace->counter : 0, trace_occurrence_archive_count(g_trace), g_candidate_count);
    fprintf(stderr,
            ",\"provenance_root_cap\":%u,\"provenance_union_fastpath\":%s"
            ",\"provenance_union_requests\":%" PRIu64 ",\"provenance_union_cache_hits\":%" PRIu64
            ",\"provenance_union_cache_entries\":%" PRIu64 ",\"provenance_union_cache_capacity\":%" PRIu64
            ",\"provenance_union_temp_allocations\":%" PRIu64 ",\"provenance_union_merge_iterations\":%" PRIu64
            ",\"provenance_union_retained_prefix_hits\":%" PRIu64
            ",\"provenance_registry_digest\":\"%016" PRIx64 "\""
            ",\"provenance_resource_records_bytes\":%" PRIu64 ",\"provenance_root_records_bytes\":%" PRIu64
            ",\"provenance_root_set_records_bytes\":%" PRIu64 ",\"provenance_label_records_bytes\":%" PRIu64
            ",\"provenance_index_bytes\":%" PRIu64 ",\"provenance_union_cache_bytes\":%" PRIu64
            ",\"provenance_root_set_payload_bytes\":%" PRIu64 ",\"provenance_resource_name_bytes\":%" PRIu64
            ",\"provenance_union_scratch_bytes\":%" PRIu64 ",\"provenance_union_operand_bytes\":%" PRIu64
            ",\"provenance_registry_accounted_bytes\":%" PRIu64
            ",\"capture_fastpath\":%s,\"capture_sparse_auxiliary\":%s}\n",
            provenance.max_roots_per_set, provenance.union_fastpath_enabled ? "true" : "false",
            provenance.root_set_union_requests, provenance.root_set_union_cache_hits,
            provenance.union_cache_entries, provenance.union_cache_capacity,
            provenance.union_temp_allocations, provenance.union_merge_iterations,
            provenance.union_retained_prefix_hits,
            provenance.registry_semantic_digest,
            provenance.resource_records_bytes, provenance.root_records_bytes,
            provenance.root_set_records_bytes, provenance.label_records_bytes,
            provenance.index_bytes, provenance.union_cache_bytes, provenance.root_set_payload_bytes,
            provenance.resource_name_bytes, provenance.union_scratch_bytes, provenance.union_operand_bytes,
            provenance.registry_accounted_bytes,
            TF_CAPTURE_FASTPATH ? "true" : "false",
            capture_sparse_auxiliary() ? "true" : "false");
    fflush(stderr);
}

//auxv read for threshold and determine precise page size
#ifndef AT_NULL
#define AT_NULL 0   //vector end
#define AT_PHDR 3   //phdr
#define AT_PHENT 4  //size of phdr
#define AT_PHNUM 5  //number of phdr
#define AT_PAGESZ 6 //page size
#define AT_BASE 7   // base of ld
#define AT_ENTRY 9  //entry point addr
#endif
//boundaries for main code
static uint64_t g_main_lo = 0;
static uint64_t g_main_hi = 0;
static TfElfImage g_initial_i386_image;
static bool g_main_known = false;
static bool g_initial_taint_seeded = false;
//ld base
static uint64_t g_ld_base = 0;
//AT_ENTRY in packed file typically points to packer's stub
static uint64_t g_stub_entry = 0;
static bool g_auxv_done = false;
static bool g_initial_sp_valid = false;
static uint64_t g_initial_sp = 0;
//TODO stub for multiarch
static const DseArch *g_plugin_arch = &dse_arch_x86;
//additional OEP checks
static uint64_t g_icount = 0;
static uint32_t g_unpack_gen = 0;
static uint64_t g_last_cand_icount = 0;
static uint32_t g_layer = 0;
static bool g_layer_dirty = false;
static bool g_layer_has_cand = false;
static GList *oep_cands = NULL;
static GHashTable *unmapped_pages = NULL; //for munmaped pages

/* Pending transfer to the next observed instruction. */
static __thread uint64_t prev_jump_site = 0;
static __thread uint64_t prev_jump_seq_id = 0;
static __thread int prev_target_reg = REG_INVALID;
static __thread uint64_t prev_mem_taddr = 0;
static __thread bool prev_jump_pending = false;
static __thread uint64_t prev_mem_target_value = 0;
static __thread bool prev_mem_target_valid = false;
static __thread bool prev_target_tainted = false;
static __thread bool prev_jump_direct = false;
static __thread const InsnExecCtx *prev_call_or_jcc;

typedef struct {
    uint64_t pc;
    bool active;
    const InsnMeta *meta;
    RegShadow pre_regs;
    bool pre_esp_valid;
    uint32_t pre_esp;
    bool last_read_valid;
    uint32_t last_read_size;
    ProvLabelId last_read_labels[MAX_REG_BYTES];
    bool flags_pending;
    bool flags_applied;
} dta_mem_transfer_t;

typedef struct {
    bool active;
    DcfgEdgeKind kind;
    DcfgNodeKey source;
    uint64_t instruction_pc;
    uint64_t trace_seq_id;

    bool expected_target_valid;
    uint64_t expected_target;
    ProvLabelId target_label;
} dcfg_pending_transfer_t;

typedef struct {
    GByteArray *register_scratch, *flags_scratch;
    DtaVcpuState dta;
    dta_mem_transfer_t mem_transfer;
    uint64_t current_ip;
    InsnAux *current_aux;
    uint64_t current_aux_seq_id;
    uint64_t syscall_seq_id;
    uint32_t brk_entry_words[4];
    bool brk_entry_valid;
    uint64_t ir_start_seq;

    dcfg_pending_transfer_t dcfg_pending_transfer;
    bool dcfg_block_active;
    DcfgNodeKey dcfg_block_key;
    bool dcfg_last_insn_valid;
    uint64_t dcfg_last_insn_pc;
    uint8_t dcfg_last_insn_size;
} PluginVcpuState;

static void ir_plugin_check_impl(PluginVcpuState *state, unsigned int vcpu, uint64_t trigger_seq,
                                 IrRuntimeKind kind, uint64_t address, int reg) {
    if (!g_ir_enabled)
        return;
    IrRuntimeRequest request = {.kind = kind,
                                .trigger_seq = trigger_seq,
                                .first_seq = state->ir_start_seq,
                                .require_first_seq = g_ir_has_start,
                                .vcpu_index = vcpu,
                                .candidate_address = address,
                                .target_gpr = reg,
                                .flag_observations_trusted = g_x86_flags_verified,
                                .collector_serialized =
                                    __atomic_load_n(&g_ir_vcpus, __ATOMIC_ACQUIRE) == 1};
    IrRuntimeReport report;
    if (!ir_runtime_check_sources(&g_ir_runtime, g_trace, g_aux, g_prov_registry, &request,
                                  &report))
        return;
    if (!ir_runtime_report_json(g_ir_report, &report) || fflush(g_ir_report)) {
        fprintf(stderr, "[IR] report write failed; diagnostics disabled\n");
        g_ir_enabled = false;
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "ir_report_write_failed", NULL);
    }
    fprintf(stderr,
            "[IR-CHECK] %s seq=%" PRIu64 " %s lifted=%u/%u stop=%" PRIu64
            " issues=%x/%x time_us=%" PRIu64 "\n",
            kind == IR_RUNTIME_CANDIDATE ? "candidate" : "probe", trigger_seq,
            ir_runtime_status_name(report.status), report.build.lifted_steps, report.selected_steps,
            report.build.stopped_seq, report.issues, report.build.issues, report.total_us);
}

static void ir_plugin_check(PluginVcpuState *state, unsigned int vcpu, uint64_t trigger_seq,
                            IrRuntimeKind kind, uint64_t address, int reg) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_IR);
    ir_plugin_check_impl(state, vcpu, trigger_seq, kind, address, reg);
}

static uint32_t next_code_generation(void) {
    uint32_t observed = __atomic_load_n(&g_unpack_gen, __ATOMIC_RELAXED);
    while (observed != UINT32_MAX) {
        uint32_t desired = observed + 1U;
        if (__atomic_compare_exchange_n(&g_unpack_gen, &observed, desired, false, __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED)) {
            return desired;
        }
    }
    return UINT32_MAX;
}

static GPtrArray *g_vcpu_states = NULL;
static GMutex g_vcpu_states_lock;
static bool g_vcpu_states_lock_initialized = false;
static __thread unsigned int g_tls_vcpu_index = G_MAXUINT;
static __thread PluginVcpuState *g_tls_vcpu_state = NULL;

static void register_scratch_destroy(GByteArray *buffer) {
    if (!buffer) return;
    tf_retire_wipe(buffer->data, buffer->len);
    g_explicitly_wiped_bytes += buffer->len;
    ++g_released_register_buffers;
    g_byte_array_free(buffer, TRUE);
}

static void plugin_vcpu_state_destroy(void *pointer) {
    PluginVcpuState *state = pointer;
    if (!state) return;
    register_scratch_destroy(state->register_scratch);
    register_scratch_destroy(state->flags_scratch);
    tf_retire_wipe(state, sizeof(*state));
    g_explicitly_wiped_bytes += sizeof(*state);
    g_free(state);
}

static bool plugin_vcpu_states_init(void) {
    if (g_vcpu_states_lock_initialized) {
        return g_vcpu_states != NULL;
    }
    g_mutex_init(&g_vcpu_states_lock);
    g_vcpu_states_lock_initialized = true;
    g_vcpu_states = g_ptr_array_new_with_free_func(plugin_vcpu_state_destroy);
    if (!g_vcpu_states) {
        g_mutex_clear(&g_vcpu_states_lock);
        g_vcpu_states_lock_initialized = false;
        return false;
    }
    return true;
}

static PluginVcpuState *plugin_vcpu_state_get(unsigned int vcpu_index) {
    if (g_tls_vcpu_state && g_tls_vcpu_index == vcpu_index) {
        return g_tls_vcpu_state;
    }
    if (!g_vcpu_states_lock_initialized || !g_vcpu_states || !g_prov_registry ||
        vcpu_index == G_MAXUINT) {
        return NULL;
    }
    g_mutex_lock(&g_vcpu_states_lock);
    if (vcpu_index >= g_vcpu_states->len) {
        g_ptr_array_set_size(g_vcpu_states, vcpu_index + 1U);
    }
    PluginVcpuState *state = g_ptr_array_index(g_vcpu_states, vcpu_index);
    if (!state) {
        state = g_try_new0(PluginVcpuState, 1);
        if (!state || !dta_vcpu_state_init(&state->dta, vcpu_index, g_prov_registry)) {
            g_free(state);
            g_mutex_unlock(&g_vcpu_states_lock);
            return NULL;
        }
        g_ptr_array_index(g_vcpu_states, vcpu_index) = state;
    }
    g_mutex_unlock(&g_vcpu_states_lock);
    g_tls_vcpu_index = vcpu_index;
    g_tls_vcpu_state = state;
    return state;
}

static void plugin_vcpu_states_destroy(void) {
    if (!g_vcpu_states_lock_initialized) {
        return;
    }
    g_mutex_lock(&g_vcpu_states_lock);
    GPtrArray *states = g_vcpu_states;
    g_vcpu_states = NULL;
    g_mutex_unlock(&g_vcpu_states_lock);
    if (states)
        g_ptr_array_unref(states);
    g_mutex_clear(&g_vcpu_states_lock);
    g_vcpu_states_lock_initialized = false;
    g_tls_vcpu_index = G_MAXUINT;
    g_tls_vcpu_state = NULL;
}

static void provenance_runtime_destroy(void) {
    plugin_vcpu_states_destroy();
    if (g_prov_fd_table) {
        prov_fd_table_destroy(g_prov_fd_table);
        g_prov_fd_table = NULL;
    }
    if (g_shadow) {
        shadow_destroy(g_shadow);
        g_shadow = NULL;
    }
    if (g_prov_registry) {
        prov_registry_destroy(g_prov_registry);
        g_prov_registry = NULL;
    }
    g_main_image_resource_id = PROV_RESOURCE_ID_INVALID;
    g_main_image_object_id = 0;
}

static bool provenance_runtime_init(uint8_t guest_bits) {
    if (g_prov_registry || g_prov_fd_table || g_shadow) {
        return false;
    }
    g_prov_registry = prov_registry_create(NULL);
    if (!g_prov_registry)
        return false;
    g_shadow = shadow_create_with_registry(guest_bits, g_prov_registry);
    if (!g_shadow) {
        prov_registry_destroy(g_prov_registry);
        g_prov_registry = NULL;
        return false;
    }
    shadow_set_stats_enabled(g_shadow, g_dta_shadow_stats);
    if (!shadow_set_cmlb_enabled(g_shadow, g_dta_cmlb_enabled))
        fprintf(stderr, "[DTA] CMLB allocation failed; using ordinary shadow lookups\n");
    g_prov_fd_table = prov_fd_table_create(g_prov_registry);
    if (!g_prov_fd_table) {
        shadow_destroy(g_shadow);
        g_shadow = NULL;
        prov_registry_destroy(g_prov_registry);
        g_prov_registry = NULL;
        return false;
    }
    if (!plugin_vcpu_states_init()) {
        prov_fd_table_destroy(g_prov_fd_table);
        g_prov_fd_table = NULL;
        shadow_destroy(g_shadow);
        g_shadow = NULL;
        prov_registry_destroy(g_prov_registry);
        g_prov_registry = NULL;
        return false;
    }
    return true;
}

/* The opt-in provider uses only QEMU's identified main image path. Never open
 * a path supplied by the guest and never interpret its fd as a host fd.
 * Fingerprints catch replaced/modified files. Immutability between observations
 * remains an explicit environment contract, not a race-free kernel snapshot. */
static struct {
    bool attempted, valid;
    struct stat identity;
    uint8_t *bytes;
    uint32_t size;
    uint64_t open_seq, open_boundary, descriptor_epoch;
    uint32_t fd;
} g_proc_executable;

static bool proc_executable_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
        a->st_mode==b->st_mode && a->st_mtim.tv_sec==b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec==b->st_mtim.tv_nsec && a->st_ctim.tv_sec==b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static void proc_executable_reset(void) {
    g_free(g_proc_executable.bytes);
    memset(&g_proc_executable,0,sizeof(g_proc_executable));
}
static void proc_executable_init(void) {
    bool boundary = g_ir_runtime.options.replay.observed_proc_exe_boundary;
    if (g_proc_executable.attempted ||
        (!g_ir_runtime.options.replay.observed_proc_exe && !boundary) || !g_main_image_path) return;
    g_proc_executable.attempted=true;
    if (strlen(g_main_image_path)>=DSE_SYSCALL_PATH_BYTES) return;
    FILE *f=fopen(g_main_image_path,"rb");
    if (!f) return;
    struct stat before,after;
    bool ok=fstat(fileno(f),&before)==0 && S_ISREG(before.st_mode) && before.st_size>=0;
    if (ok)
        ok = boundary ? (uint64_t)before.st_size >= DSE_PROC_EXE_PAGE_BYTES :
                        (uint64_t)before.st_size <= DSE_EXECUTABLE_SNAPSHOT_BYTES;
    size_t size=ok?(boundary?DSE_PROC_EXE_PAGE_BYTES:(size_t)before.st_size):0;
    uint8_t *bytes=ok?g_try_malloc(size?size:1):NULL;
    ok=ok && bytes && fread(bytes,1,size,f)==size && (boundary || fgetc(f)==EOF) && !ferror(f) &&
        fstat(fileno(f),&after)==0 && proc_executable_same(&before,&after);
    if (fclose(f)) ok=false;
    if (!ok) {g_free(bytes);return;}
    g_proc_executable.bytes=bytes;g_proc_executable.size=(uint32_t)size;
    g_proc_executable.identity=before;g_proc_executable.valid=true;
}
static bool proc_executable_current(void) {
    struct stat current;
    return g_proc_executable.valid && g_main_image_path &&
        stat(g_main_image_path,&current)==0 && proc_executable_same(&g_proc_executable.identity,&current);
}

static bool main_image_path_init(void) {
    if (g_main_image_path) {
        return true;
    }
    const char *reported_path = qemu_plugin_path_to_binary();
    if (!reported_path || reported_path[0] == '\0') {
        if (reported_path) {
            g_free((gpointer)reported_path);
        }
        return false;
    }
    char *canonical_path = g_canonicalize_filename(reported_path, NULL);
    g_free((gpointer)reported_path);
    if (!canonical_path || canonical_path[0] == '\0') {
        g_free(canonical_path);
        return false;
    }
    g_main_image_path = canonical_path;
    proc_executable_init();
    return true;
}

static bool main_image_resource_init(void) {
    if (g_main_image_resource_id != PROV_RESOURCE_ID_INVALID) {
        return true;
    }
    if (!g_prov_registry || !g_main_image_path || g_main_image_path[0] == '\0') {
        return false;
    }
    if (g_main_image_object_id == 0) {
        if (g_next_resource_object_id == 0) {
            fprintf(stderr, "[PROV] resource object-id space exhausted\n");
            return false;
        }
        g_main_image_object_id = g_next_resource_object_id++;
    }
    ProvResourceKey key = {.kind = PROV_RESOURCE_FILE,
                           .scope_id = g_analysis_scope_id,
                           .object_id = g_main_image_object_id,
                           .semantic_version = 0};
    g_main_image_resource_id = prov_resource_intern(g_prov_registry, &key, g_main_image_path,
                                                    PROV_RESOURCE_ROLE_MAIN_IMAGE);
    if (g_main_image_resource_id == PROV_RESOURCE_ID_INVALID) {
        return false;
    }
    fprintf(stderr, "[PROV] main image resource=%u path=%s\n", g_main_image_resource_id,
            g_main_image_path);
    return true;
}

typedef struct {
    bool active;
    int64_t syscall_num;
    uint64_t requested_addr;
    uint64_t size;
    int prot;
    uint32_t flags;
    int32_t fd;
    uint64_t offset;
    uint64_t syscall_ordinal;
    uint64_t stage_owner;
    uint64_t trace_seq;
} pending_mmap_t;

static __thread pending_mmap_t g_pending_mmap;

typedef struct {
    uint64_t base;
    uint64_t size;
} pending_iov_t;

typedef struct {
    bool active;
    int64_t syscall_num;
    int32_t fd;
    bool taint_source;
    uint32_t iov_count;
    uint64_t requested_size;
    pending_iov_t iov[MAX_PENDING_IOV];
    bool source_identity_valid;
    ProvResourceId resource_id;
    uint64_t source_offset;
    bool advances_ofd;
} pending_input_t;

static __thread pending_input_t g_pending_input;

//read <=8 raw bytes from guest memory
static bool guest_read_bytes(uint64_t gaddr, uint8_t *out, uint32_t n) {
    GByteArray *b = g_byte_array_new();
    bool ok = qemu_plugin_read_memory_vaddr(gaddr, b, n) && b->len >= n;
    if (ok)
        memcpy(out, b->data, n);
    g_byte_array_free(b, TRUE);
    return ok;
}

//read uint of sz bytes, saves the active endianness.
static bool guest_read_uint(uint64_t gaddr, uint32_t sz, uint64_t *out) {
    uint8_t raw[8];
    if (sz > 8 || !guest_read_bytes(gaddr, raw, sz))
        return false;
    uint64_t v = 0;
    if (g_plugin_arch && g_plugin_arch->big_endian)
        for (uint32_t i = 0; i < sz; i++)
            v = (v << 8) | raw[i];
    else
        for (uint32_t i = 0; i < sz; i++)
            v |= (uint64_t)raw[i] << (8 * i);
    *out = v;
    return true;
}

//32 -> 4, 64 -> 8
static uint32_t guest_ptr_bytes(void) {
    uint32_t w;
    if (g_plugin_arch) {
        w = g_plugin_arch->natural_width;
    } else {
        w = 32;
    }
    return (w >= 64) ? 8 : 4;
}

static bool read_socketcall_args(uint64_t block_addr, uint32_t out[6]) {
    if (!guest_read_bytes(block_addr, (uint8_t *)out, 24))
        return false;
    return true;
}

gint compare_keys(gconstpointer a, gconstpointer b) {
    uint64_t addr_a = (uint64_t)(uintptr_t)a;
    uint64_t addr_b = (uint64_t)(uintptr_t)b;
    if (addr_a < addr_b)
        return -1;
    if (addr_a > addr_b)
        return 1;
    return 0;
}

static arch_t current_arch = ARCH_UNKNOWN;
static bool is_i386 = false;

typedef struct {
    char *path;
    bool write;
    bool taint_source;
    ProvResourceId resource_id;
    uint64_t resource_object_id;
} file_dep_t;

typedef struct {
    char *path;
    uint64_t base;
    uint64_t size;
    uint64_t end;
} lib_mapping_t;

typedef struct {
    int fd;
    char op[16];
    int domain;
    int type;
    char ip[INET6_ADDRSTRLEN];
    uint16_t port;
    char *payload_hex;
} net_dep_t;

static void net_dep_destroy(void *pointer) {
    net_dep_t *item = pointer;
    if (!item) return;
    g_free(item->payload_hex);
    g_free(item);
}

static GList *file_deps = NULL;
static GList *net_deps = NULL;
static GList *lib_deps = NULL;
static GHashTable *g_sockets = NULL;
static GHashTable *file_fd = NULL;
//fd
static __thread char *pending_open_path = NULL;
static __thread bool pending_open_is_lib = false;
static __thread bool pending_open_write = false;
static __thread uint32_t pending_open_flags = 0;

typedef enum {
    PENDING_FD_NONE = 0,
    PENDING_FD_DUP,
    PENDING_FD_CLOSE,
    PENDING_FD_LSEEK,
    PENDING_FD_LLSEEK
} pending_fd_kind_t;

typedef struct {
    bool active;
    int64_t syscall_num;
    pending_fd_kind_t kind;
    int32_t fd;
    uint64_t result_address;
} pending_fd_operation_t;

static __thread pending_fd_operation_t g_pending_fd;
static GList *resolved_imports = NULL;
static GHashTable *resolved_imports_by_slot = NULL; //got slot thing

//all sorts of taint like from file, network, etc.
static bool fd_is_taint_source(int32_t fd) {
    if (fd < 0)
        return false;
    if (g_sockets && g_hash_table_contains(g_sockets, GINT_TO_POINTER(fd))) {
        return true;
    }

    if (file_fd) {
        file_dep_t *file = g_hash_table_lookup(file_fd, GINT_TO_POINTER(fd));
        if (file) {
            return file->taint_source;
        }
    }
    return true;
}

static bool shadow_fill_incomplete(uint64_t address, uint64_t size, uint64_t reasons);

static ProvLabelId dta_incomplete_unknown_label(uint64_t reasons);

static bool dse_read_reg(int rid, uint64_t *out);

static bool dse_resolve_mem_target(uint64_t vaddr, const InsnMeta *meta, uint64_t *out_addr,
                                   uint64_t *out_val);

static const char *branch_outcome_name(BranchOutcome outcome) {
    switch (outcome) {
    case BRANCH_OUTCOME_TAKEN:
        return "taken";
    case BRANCH_OUTCOME_NOT_TAKEN:
        return "not-taken";
    case BRANCH_OUTCOME_UNKNOWN:
    default:
        return "unknown";
    }
}

static bool guest_pc_equal(uint64_t left, uint64_t right) {
    if (is_i386) {
        return (uint32_t)left == (uint32_t)right;
    }
    return left == right;
}

static void log_branch_root_set(uint64_t event_id, const char *channel, ProvRootSetId set_id) {
    if (!tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_ROOTS))
        return;
    ProvRootSetView set;
    if (!prov_root_set_get(g_prov_registry, set_id, &set)) {
        return;
    }
    for (uint32_t index = 0; index < set.count; index++) {
        ProvRootKey root;
        if (!prov_root_get(g_prov_registry, set.roots[index], &root)) {
            continue;
        }
        if (root.kind == PROV_ROOT_RESOURCE_BYTE) {
            ProvResourceView resource;
            const char *name = "<unknown>";
            if (root.source_id <= UINT32_MAX &&
                prov_resource_get(g_prov_registry, (ProvResourceId)root.source_id, &resource) &&
                resource.display_name) {
                name = resource.display_name;
            }
            fprintf(stderr,
                    "[BRANCH-ROOT] event=%" PRIu64 " channel=%s root=%u"
                    " resource=%" PRIu64 " path=%s offset=%" PRIu64 "\n",
                    event_id, channel, set.roots[index], root.source_id, name, root.offset);
        } else {
            fprintf(stderr,
                    "[BRANCH-ROOT] event=%" PRIu64 " channel=%s root=%u"
                    " kind=%u source=%" PRIu64 " discriminator=%u"
                    " offset=%" PRIu64 " instance=%" PRIu64 "\n",
                    event_id, channel, set.roots[index], (unsigned)root.kind, root.source_id,
                    root.discriminator, root.offset, root.semantic_instance);
        }
    }
}

static void log_dcfg_target_root_set(DcfgEdgeId edge_id, uint64_t sequence_id, const char *channel,
                                     ProvRootSetId set_id) {
    if (!tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_ROOTS))
        return;
    if (!g_prov_registry || !channel) {
        return;
    }
    ProvRootSetView set;
    if (!prov_root_set_get(g_prov_registry, set_id, &set)) {
        return;
    }
    for (uint32_t index = 0; index < set.count; index++) {
        ProvRootKey root;
        if (!prov_root_get(g_prov_registry, set.roots[index], &root)) {
            continue;
        }
        if (root.kind == PROV_ROOT_RESOURCE_BYTE) {
            ProvResourceView resource;
            const char *name = "<unknown>";
            if (root.source_id <= UINT32_MAX &&
                prov_resource_get(g_prov_registry, (ProvResourceId)root.source_id, &resource) &&
                resource.display_name) {
                name = resource.display_name;
            }
            fprintf(stderr,
                    "[DCFG-TARGET-ROOT] edge=%u"
                    " seq=%" PRIu64 " channel=%s root=%u"
                    " resource=%" PRIu64 " path=%s offset=%" PRIu64 "\n",
                    edge_id, sequence_id, channel, set.roots[index], root.source_id, name,
                    root.offset);
        } else {
            fprintf(stderr,
                    "[DCFG-TARGET-ROOT] edge=%u"
                    " seq=%" PRIu64 " channel=%s root=%u"
                    " kind=%u source=%" PRIu64 " discriminator=%u"
                    " offset=%" PRIu64 " instance=%" PRIu64 "\n",
                    edge_id, sequence_id, channel, set.roots[index], (unsigned)root.kind,
                    root.source_id, root.discriminator, root.offset, root.semantic_instance);
        }
    }
}

static uint32_t dcfg_code_generation_for_pc(uint64_t pc) {
    if (!pages || page_size == 0 || (page_size & (page_size - 1U)) != 0) {
        return 0;
    }
    uint64_t page_address = pc & ~((uint64_t)page_size - 1U);
    page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)page_address);
    return page ? page->gen_written : 0;
}

static DcfgNodeKey dcfg_node_key_for_pc(uint64_t pc) {
    DcfgNodeKey key = {.start_pc = is_i386 ? (uint64_t)(uint32_t)pc : pc,
                       .code_generation = dcfg_code_generation_for_pc(pc),
                       .bytes_hash = 0};
    return key;
}

static TraceArchKind trace_current_arch_kind(void) {
    switch (current_arch) {
    case ARCH_X86_32:
        return TRACE_ARCH_X86;
    case ARCH_ARM:
        return TRACE_ARCH_ARM;
    case ARCH_MIPS:
        return TRACE_ARCH_MIPS;
    case ARCH_UNKNOWN:
    default:
        return TRACE_ARCH_UNKNOWN;
    }
}

static void dcfg_set_current_block(PluginVcpuState *vcpu_state, DcfgNodeKey key) {
    if (!vcpu_state)
        return;
    vcpu_state->dcfg_block_active = true;
    vcpu_state->dcfg_block_key = key;
}

static void dcfg_track_instruction(PluginVcpuState *vcpu_state, uint64_t pc, uint8_t size) {
    if (!vcpu_state)
        return;
    bool contiguous = false;
    if (vcpu_state->dcfg_last_insn_valid) {
        uint64_t expected = vcpu_state->dcfg_last_insn_pc + vcpu_state->dcfg_last_insn_size;
        if (is_i386)
            expected = (uint32_t)expected;
        contiguous = guest_pc_equal(pc, expected);
    }
    if (!vcpu_state->dcfg_block_active || !contiguous) {
        dcfg_set_current_block(vcpu_state, dcfg_node_key_for_pc(pc));
    }
    vcpu_state->dcfg_last_insn_valid = true;
    vcpu_state->dcfg_last_insn_pc = is_i386 ? (uint64_t)(uint32_t)pc : pc;
    vcpu_state->dcfg_last_insn_size = size;
}

static DcfgEdgeKind dcfg_jcc_kind(BranchOutcome outcome) {
    switch (outcome) {
    case BRANCH_OUTCOME_TAKEN:
        return DCFG_EDGE_JCC_TAKEN;
    case BRANCH_OUTCOME_NOT_TAKEN:
        return DCFG_EDGE_JCC_FALLTHROUGH;
    case BRANCH_OUTCOME_UNKNOWN:
    default:
        return DCFG_EDGE_JCC_UNKNOWN;
    }
}

static DcfgEdgeKind dcfg_control_transfer_kind(const InsnMeta *meta) {
    if (!meta || meta->is_conditional_branch) {
        return DCFG_EDGE_INVALID;
    }
    switch (meta->insn_id) {
    case X86_INS_JMP:
        return meta->is_indirect_branch ? DCFG_EDGE_INDIRECT_JMP : DCFG_EDGE_DIRECT_JMP;
    case X86_INS_CALL:
        return DCFG_EDGE_CALL;
    case X86_INS_RET:
        return DCFG_EDGE_RET;
    default:
        return DCFG_EDGE_INVALID;
    }
}

static void log_dcfg_transfer(const dcfg_pending_transfer_t *pending, DcfgEdgeId edge_id) {
    if (!tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS))
        return;
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_EVENT_LOG);
    if (!pending || !g_dcfg || edge_id == DCFG_EDGE_ID_INVALID) {
        return;
    }
    DcfgEdgeView edge;
    DcfgNodeView source;
    DcfgNodeView target;
    if (!dcfg_edge_get(g_dcfg, edge_id, &edge) ||
        !dcfg_node_get(g_dcfg, edge.source_node, &source) ||
        !dcfg_node_get(g_dcfg, edge.target_node, &target)) {
        return;
    }
    ProvLabelView target_label;
    bool target_label_valid =
        g_prov_registry && prov_label_get(g_prov_registry, pending->target_label, &target_label);
    uint8_t complete_mask = target_label_valid ? target_label.complete_mask : 0;
    uint64_t incomplete_reasons =
        target_label_valid ? target_label.incomplete_reasons : PROV_INCOMPLETE_UNKNOWN;
    fprintf(stderr,
            "[DCFG-XFER] edge=%u"
            " src-node=%u dst-node=%u"
            " src=0x%" PRIx64 " dst=0x%" PRIx64 " pc=0x%" PRIx64 " src-gen=%u dst-gen=%u"
            " kind=%s count=%" PRIu64 " seq=%" PRIu64 " expected-valid=%u"
            " expected=0x%" PRIx64 " target-label=%u"
            " target-summary=%u"
            " complete=0x%02x"
            " reasons=0x%" PRIx64 "\n",
            edge.edge_id, edge.source_node, edge.target_node, source.key.start_pc,
            target.key.start_pc, pending->instruction_pc, source.key.code_generation,
            target.key.code_generation, dcfg_edge_kind_name(edge.kind), edge.occurrence_count,
            pending->trace_seq_id, pending->expected_target_valid ? 1U : 0U,
            pending->expected_target, pending->target_label, edge.target_summary, complete_mask,
            incomplete_reasons);
    if (target_label_valid) {
        log_dcfg_target_root_set(edge_id, pending->trace_seq_id, "data", target_label.data_roots);
        log_dcfg_target_root_set(edge_id, pending->trace_seq_id, "address",
                                 target_label.address_roots);
    }
}

static void finalize_pending_transfer(PluginVcpuState *vcpu_state, uint64_t observed_next_pc) {
    if (!vcpu_state || !vcpu_state->dcfg_pending_transfer.active) {
        return;
    }
    dcfg_pending_transfer_t pending = vcpu_state->dcfg_pending_transfer;
    memset(&vcpu_state->dcfg_pending_transfer, 0, sizeof(vcpu_state->dcfg_pending_transfer));
    DcfgNodeKey target_key = dcfg_node_key_for_pc(observed_next_pc);
    dcfg_set_current_block(vcpu_state, target_key);
    if (pending.expected_target_valid &&
        !guest_pc_equal(pending.expected_target, observed_next_pc)) {
        fprintf(stderr,
                "[DCFG] transfer target mismatch"
                " pc=0x%" PRIx64 " expected=0x%" PRIx64 " observed=0x%" PRIx64 "\n",
                pending.instruction_pc, pending.expected_target, observed_next_pc);
    }

    if (!g_dcfg) {
        if (g_trace) {
            (void)trace_record_control_transfer(g_trace, pending.trace_seq_id, DCFG_EDGE_ID_INVALID,
                                                pending.target_label);
        }
        return;
    }
    DcfgBranchObservation observation = {.source = pending.source,
                                         .target = target_key,
                                         .kind = pending.kind,
                                         .branch_seq_id = pending.trace_seq_id,
                                         .vcpu_index = vcpu_state->dta.vcpu_index,
                                         .condition_label = PROV_LABEL_CLEAN,
                                         .target_label = pending.target_label};
    DcfgEdgeId edge_id = DCFG_EDGE_ID_INVALID;

    if (!dcfg_record_branch(g_dcfg, &observation, &edge_id)) {
        if (g_trace) {
            (void)trace_record_control_transfer(g_trace, pending.trace_seq_id, DCFG_EDGE_ID_INVALID,
                                                pending.target_label);
        }
        fprintf(stderr,
                "[DCFG] failed to record transfer"
                " pc=0x%" PRIx64 " next=0x%" PRIx64 " seq=%" PRIu64 "\n",
                pending.instruction_pc, observed_next_pc, pending.trace_seq_id);
        return;
    }
    if (g_trace && !trace_record_control_transfer(g_trace, pending.trace_seq_id, edge_id,
                                                  pending.target_label)) {
        fprintf(stderr,
                "[TRACE] failed to attach control transfer"
                " seq=%" PRIu64 " edge=%u\n",
                pending.trace_seq_id, edge_id);
    }
    log_dcfg_transfer(&pending, edge_id);
}

static ProvLabelId dcfg_join_target_labels(const ProvLabelId *labels, uint32_t count,
                                           uint64_t failure_reason) {
    if (!g_prov_registry || (count != 0 && !labels)) {
        return PROV_LABEL_ID_INVALID;
    }
    ProvLabelId joined = prov_label_join_many(g_prov_registry, labels, count);
    if (joined != PROV_LABEL_ID_INVALID) {
        return joined;
    }
    return dta_incomplete_unknown_label(failure_reason);
}

static ProvLabelId dcfg_register_target_label(const dta_mem_transfer_t *transfer,
                                              const InsnMeta *meta) {
    if (!transfer || !meta || !reg_slice_is_valid(meta->branch_target_slice)) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_IMPLICIT_OPERAND);
    }
    ProvLabelId labels[MAX_REG_BYTES];
    if (!reg_slice_load_labels(&transfer->pre_regs, meta->branch_target_slice, labels)) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_IMPLICIT_OPERAND);
    }
    return dcfg_join_target_labels(labels, meta->branch_target_slice.width,
                                   PROV_INCOMPLETE_IMPLICIT_OPERAND);
}

static ProvLabelId dcfg_memory_target_label(uint64_t instruction_pc,
                                            const dta_mem_transfer_t *transfer,
                                            const InsnMeta *meta, bool *out_expected_target_valid,
                                            uint64_t *out_expected_target) {
    if (out_expected_target_valid) {
        *out_expected_target_valid = false;
    }
    if (out_expected_target) {
        *out_expected_target = 0;
    }
    if (!g_shadow || !transfer || !meta) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
    }

    uint64_t target_address = 0;
    uint64_t target_value = 0;
    if (!dse_resolve_mem_target(instruction_pc, meta, &target_address, &target_value)) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
    }
    if (is_i386) {
        target_value = (uint32_t)target_value;
    }
    if (out_expected_target_valid) {
        *out_expected_target_valid = true;
    }
    if (out_expected_target) {
        *out_expected_target = target_value;
    }
    uint32_t width = guest_ptr_bytes();
    if (width == 0 || width > MAX_REG_BYTES) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
    }

    ProvLabelId raw_labels[MAX_REG_BYTES];
    ProvLabelId effective_labels[MAX_REG_BYTES];
    if (!shadow_load_labels(g_shadow, target_address, raw_labels, width) ||
        !dta_effective_mem_read_labels(&transfer->pre_regs, meta, raw_labels, (uint8_t)width,
                                       effective_labels)) {
        return dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
    }

    return dcfg_join_target_labels(effective_labels, width, PROV_INCOMPLETE_UNRESOLVED_MEMORY);
}

static void begin_pending_transfer(PluginVcpuState *vcpu_state, const InsnMeta *meta,
                                   uint64_t trace_seq_id) {
    if (!vcpu_state || !meta || trace_seq_id == 0) {
        return;
    }
    DcfgEdgeKind kind = dcfg_control_transfer_kind(meta);
    if (kind == DCFG_EDGE_INVALID)
        return;
    dcfg_pending_transfer_t pending;
    memset(&pending, 0, sizeof(pending));
    pending.active = true;
    pending.kind = kind;
    pending.source =
        vcpu_state->dcfg_block_active ? vcpu_state->dcfg_block_key : dcfg_node_key_for_pc(meta->pc);
    pending.instruction_pc = is_i386 ? (uint64_t)(uint32_t)meta->pc : meta->pc;
    pending.trace_seq_id = trace_seq_id;
    pending.target_label = PROV_LABEL_CLEAN;

    if (meta->direct_target_valid) {
        pending.expected_target_valid = true;
        pending.expected_target =
            is_i386 ? (uint64_t)(uint32_t)meta->direct_target : meta->direct_target;
    } else if (meta->is_indirect_branch && meta->branch_target_reg >= 0 &&
               meta->branch_target_reg < REG_COUNT) {
        pending.target_label = dcfg_register_target_label(&vcpu_state->mem_transfer, meta);
        uint64_t concrete_target = 0;
        if (dse_read_reg(meta->branch_target_reg, &concrete_target)) {
            uint32_t shift = (uint32_t)meta->branch_target_slice.byte_offset * 8U;
            uint32_t bits = (uint32_t)meta->branch_target_slice.width * 8U;
            concrete_target >>= shift;
            if (bits < 64U) {
                concrete_target &= (UINT64_C(1) << bits) - UINT64_C(1);
            }
            pending.expected_target_valid = true;
            pending.expected_target =
                is_i386 ? (uint64_t)(uint32_t)concrete_target : concrete_target;
        }
    } else if (meta->is_indirect_branch) {
        pending.target_label =
            dcfg_memory_target_label(pending.instruction_pc, &vcpu_state->mem_transfer, meta,
                                     &pending.expected_target_valid, &pending.expected_target);
    }
    if (!g_prov_registry || !prov_label_is_valid(g_prov_registry, pending.target_label)) {
        pending.target_label = dta_incomplete_unknown_label(PROV_INCOMPLETE_UNKNOWN);
    }
    if (pending.target_label == PROV_LABEL_ID_INVALID) {
        return;
    }
    vcpu_state->dcfg_pending_transfer = pending;
}

static void log_dcfg_branch(const BranchEvent *event) {
    if (!event || !g_dcfg || event->dcfg_edge_id == DCFG_EDGE_ID_INVALID) {
        return;
    }
    DcfgEdgeView edge;
    DcfgNodeView source;
    DcfgNodeView target;
    if (!dcfg_edge_get(g_dcfg, event->dcfg_edge_id, &edge) ||
        !dcfg_node_get(g_dcfg, edge.source_node, &source) ||
        !dcfg_node_get(g_dcfg, edge.target_node, &target)) {
        return;
    }
    fprintf(stderr,
            "[DCFG-JCC] event=%" PRIu64 " edge=%u"
            " src-node=%u"
            " dst-node=%u"
            " src=0x%" PRIx64 " dst=0x%" PRIx64 " pc=0x%" PRIx64 " src-gen=%u"
            " dst-gen=%u"
            " kind=%s"
            " count=%" PRIu64 " seq=%" PRIu64 " label=%u\n",
            event->event_id, edge.edge_id, edge.source_node, edge.target_node, source.key.start_pc,
            target.key.start_pc, event->pc, source.key.code_generation, target.key.code_generation,
            dcfg_edge_kind_name(edge.kind), edge.occurrence_count, event->branch_seq_id,
            event->condition_label);
}

static void log_branch_event(const BranchEvent *event) {
    if (!tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS))
        return;
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_EVENT_LOG);
    if (!event || !g_prov_registry) {
        return;
    }
    ProvLabelView label;
    if (!prov_label_get(g_prov_registry, event->condition_label, &label)) {
        fprintf(stderr, "[BRANCH-PROV] event=%" PRIu64 " invalid-label=%u\n", event->event_id,
                event->condition_label);
        return;
    }
    fprintf(stderr,
            "[BRANCH-PROV] event=%" PRIu64 " edge=%u"
            " seq=%" PRIu64 " vcpu=%u pc=0x%" PRIx64 " next=0x%" PRIx64 " outcome=%s cc=%u label=%u"
            " complete=0x%02x reasons=0x%" PRIx64 "\n",
            event->event_id, event->dcfg_edge_id, event->branch_seq_id, event->vcpu_index,
            event->pc, event->observed_next_pc, branch_outcome_name(event->outcome),
            (unsigned)event->condition_code, event->condition_label, label.complete_mask,
            label.incomplete_reasons);

    log_branch_root_set(event->event_id, "data", label.data_roots);
    log_branch_root_set(event->event_id, "address", label.address_roots);
    log_dcfg_branch(event);
}

static void finalize_pending_branch(PluginVcpuState *vcpu_state, uint64_t observed_next_pc) {
    if (!vcpu_state || !vcpu_state->dta.pending_branch.active) {
        return;
    }
    DtaPendingBranch pending = vcpu_state->dta.pending_branch;
    dta_pending_branch_clear(&vcpu_state->dta);
    DcfgNodeKey source_key = vcpu_state->dcfg_block_active ? vcpu_state->dcfg_block_key
                                                           : dcfg_node_key_for_pc(pending.pc);
    DcfgNodeKey target_key = dcfg_node_key_for_pc(observed_next_pc);
    dcfg_set_current_block(vcpu_state, target_key);
    if (!g_branch_events) {
        if (g_trace) {
            (void)trace_record_control_transfer(g_trace, pending.seq_id, DCFG_EDGE_ID_INVALID,
                                                PROV_LABEL_CLEAN);
        }
        return;
    }
    BranchEvent event;
    memset(&event, 0, sizeof(event));
    event.branch_seq_id = pending.seq_id;
    event.vcpu_index = vcpu_state->dta.vcpu_index;
    event.meta_id = pending.meta_id;
    event.pc = pending.pc;
    event.fallthrough = pending.fallthrough;
    event.direct_target_valid = pending.direct_target_valid;
    event.direct_target = pending.direct_target;
    event.observed_next_pc = observed_next_pc;
    event.condition_code = pending.condition_code;
    event.condition_label = pending.condition_label;
    event.dcfg_edge_id = DCFG_EDGE_ID_INVALID;
    event.outcome = BRANCH_OUTCOME_UNKNOWN;
    bool is_fallthrough = guest_pc_equal(observed_next_pc, pending.fallthrough);
    bool is_target =
        pending.direct_target_valid && guest_pc_equal(observed_next_pc, pending.direct_target);
    if (is_fallthrough && !is_target) {
        event.outcome = BRANCH_OUTCOME_NOT_TAKEN;
    } else if (is_target && !is_fallthrough) {
        event.outcome = BRANCH_OUTCOME_TAKEN;
    }
    if (g_dcfg) {
        DcfgBranchObservation observation = {.source = source_key,
                                             .target = target_key,
                                             .kind = dcfg_jcc_kind(event.outcome),
                                             .branch_seq_id = event.branch_seq_id,
                                             .vcpu_index = event.vcpu_index,
                                             .condition_label = event.condition_label,
                                             .target_label = PROV_LABEL_CLEAN};
        if (!dcfg_record_branch(g_dcfg, &observation, &event.dcfg_edge_id)) {
            fprintf(stderr,
                    "[DCFG] failed to record Jcc"
                    " pc=0x%" PRIx64 " next=0x%" PRIx64 " seq=%" PRIu64 "\n",
                    event.pc, event.observed_next_pc, event.branch_seq_id);
        }
    }
    if (g_trace && !trace_record_control_transfer(g_trace, event.branch_seq_id, event.dcfg_edge_id,
                                                  PROV_LABEL_CLEAN)) {
        fprintf(stderr,
                "[TRACE] failed to attach conditional transfer"
                " seq=%" PRIu64 " edge=%u\n",
                event.branch_seq_id, event.dcfg_edge_id);
    }
    const BranchEvent *stored = branch_event_append(g_branch_events, &event);
    if (stored)
        log_branch_event(stored);
}

static void begin_pending_branch(PluginVcpuState *vcpu_state, const InsnMeta *meta,
                                 uint64_t trace_seq_id) {
    if (!vcpu_state || !meta || !meta->is_conditional_branch || trace_seq_id == 0) {
        return;
    }
    ProvLabelId condition_label = dta_flag_join_mask(&vcpu_state->dta, meta->flags_read_mask);
    if (condition_label == PROV_LABEL_ID_INVALID) {
        condition_label = dta_incomplete_unknown_label(PROV_INCOMPLETE_UNDEFINED_FLAG);
    }
    if (condition_label == PROV_LABEL_ID_INVALID) {
        return;
    }
    uint64_t fallthrough = meta->pc + meta->size;
    uint64_t direct_target = meta->direct_target;
    if (is_i386) {
        fallthrough = (uint32_t)fallthrough;
        direct_target = (uint32_t)direct_target;
    }
    (void)dta_pending_branch_begin(&vcpu_state->dta, trace_seq_id, meta->meta_id, meta->pc,
                                   fallthrough, meta->direct_target_valid, direct_target,
                                   meta->condition_code, condition_label);
}

static void finalize_missing_memory_flag_transfer(PluginVcpuState *vcpu_state) {
    if (!vcpu_state)
        return;
    dta_mem_transfer_t *transfer = &vcpu_state->mem_transfer;
    if (!transfer->active || !transfer->flags_pending || transfer->flags_applied ||
        !transfer->meta) {
        return;
    }
    (void)dta_apply_flag_transfer(&vcpu_state->dta, &transfer->pre_regs, transfer->meta, NULL, 0);
    transfer->flags_applied = true;
    g_taint_seen = true;
}

static void pending_input_attach_ofd(bool explicit_offset_valid, uint64_t explicit_offset) {
    if (!g_pending_input.active || !g_prov_fd_table) {
        return;
    }
    ProvOpenFileDescriptionView ofd;
    if (!prov_fd_table_lookup(g_prov_fd_table, g_pending_input.fd, &ofd)) {
        return;
    }
    if (ofd.resource_id == PROV_RESOURCE_ID_INVALID) {
        return;
    }
    g_pending_input.source_identity_valid = true;
    g_pending_input.resource_id = ofd.resource_id;
    g_pending_input.source_offset = explicit_offset_valid ? explicit_offset : ofd.current_offset;
    g_pending_input.advances_ofd = !explicit_offset_valid;
}

static void pending_input_reset(void) {
    memset(&g_pending_input, 0, sizeof(g_pending_input));
}

static void pending_input_capture_linear(int64_t syscall_num, int32_t fd, uint64_t buffer,
                                         uint64_t size, bool force_taint,
                                         bool explicit_offset_valid, uint64_t explicit_offset) {
    if (size == 0)
        return;
    g_pending_input.active = true;
    g_pending_input.syscall_num = syscall_num;
    g_pending_input.fd = fd;
    g_pending_input.taint_source = force_taint || fd_is_taint_source(fd);
    g_pending_input.iov_count = 1;
    g_pending_input.requested_size = size;
    g_pending_input.iov[0].base = buffer;
    g_pending_input.iov[0].size = size;
    pending_input_attach_ofd(explicit_offset_valid, explicit_offset);
}

static bool pending_input_capture_iov(int64_t syscall_num, int32_t fd, uint64_t iov_addr,
                                      int64_t iov_count, bool force_taint) {
    if (iov_count <= 0) {
        return iov_count == 0;
    }

    if ((uint64_t)iov_count > MAX_PENDING_IOV) {
        fprintf(stderr, "[DTA] readv iov_count=%ld exceeds limit %u\n", (long)iov_count,
                MAX_PENDING_IOV);
        return false;
    }

    uint32_t word_size = guest_ptr_bytes();
    uint64_t entry_size = (uint64_t)word_size * 2U;
    uint64_t requested_size = 0;
    for (uint32_t i = 0; i < (uint32_t)iov_count; i++) {
        if ((uint64_t)i > (UINT64_MAX - iov_addr) / entry_size) {
            fprintf(stderr, "[DTA] readv iovec address overflow\n");
            return false;
        }

        uint64_t entry = iov_addr + (uint64_t)i * entry_size;
        uint64_t base = 0;
        uint64_t size = 0;
        if (!guest_read_uint(entry, word_size, &base) ||
            !guest_read_uint(entry + word_size, word_size, &size)) {
            fprintf(stderr, "[DTA] failed to read iovec[%u] at 0x%lx\n", i, (unsigned long)entry);
            return false;
        }

        g_pending_input.iov[i].base = base;
        g_pending_input.iov[i].size = size;

        if (size > UINT64_MAX - requested_size) {
            fprintf(stderr, "[DTA] readv requested size overflow\n");
            return false;
        }
        requested_size += size;
    }
    if (requested_size == 0) {
        return true;
    }
    g_pending_input.active = true;
    g_pending_input.syscall_num = syscall_num;
    g_pending_input.fd = fd;
    g_pending_input.taint_source = force_taint || fd_is_taint_source(fd);
    g_pending_input.iov_count = (uint32_t)iov_count;
    g_pending_input.requested_size = requested_size;
    pending_input_attach_ofd(false, 0);
    return true;
}

static bool seed_resource_byte_labels(uint64_t guest_address, uint64_t size,
                                      ProvResourceId resource_id, uint64_t resource_offset) {
    if (!g_shadow || !g_prov_registry || resource_id == PROV_RESOURCE_ID_INVALID) {
        return false;
    }
    if (size == 0)
        return true;
    if (size - 1U > UINT64_MAX - guest_address || size - 1U > UINT64_MAX - resource_offset) {
        (void)shadow_fill_incomplete(guest_address, size, PROV_INCOMPLETE_SOURCE_IDENTITY);
        return false;
    }

    for (uint64_t byte = 0; byte < size; byte++) {
        ProvRootKey root_key = {.kind = PROV_ROOT_RESOURCE_BYTE,
                                .source_id = resource_id,
                                .discriminator = 0,
                                .offset = resource_offset + byte,
                                .semantic_instance = 0};
        ProvRootId root_id = prov_root_intern(g_prov_registry, &root_key);
        ProvLabelId label_id =
            root_id == PROV_ROOT_ID_INVALID
                ? PROV_LABEL_ID_INVALID
                : prov_label_from_root(g_prov_registry, root_id, PROV_CHANNEL_DATA);
        if (label_id == PROV_LABEL_ID_INVALID ||
            !shadow_store_label(g_shadow, guest_address + byte, label_id)) {
            uint64_t remaining = size - byte;
            (void)shadow_fill_incomplete(guest_address + byte, remaining,
                                         PROV_INCOMPLETE_SOURCE_IDENTITY);
            return false;
        }
    }
    return true;
}

static void clear_store_bits(uint8_t *bitmap, unsigned first, unsigned count) {
    if (bitmap)
        for (unsigned bit = first; bit < first + count; ++bit)
            bitmap[bit >> 3] &= (uint8_t)~(1U << (bit & 7U));
}

/* A guest read/clone-TID copy can replace bytes without an instruction
 * STORE callback. Forget only bytes actually covered in this process. */
static void fork_forget_kernel_store(uint64_t address, uint64_t count) {
    while (count) {
        unsigned first = address & (page_size - 1U);
        unsigned chunk = MIN(count, page_size - first);
        page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)(address - first));
        if (page) {
            clear_store_bits(page->wbitmap, first, chunk);
            clear_store_bits(page->inherited_writes, first, chunk);
        }
        address += chunk;
        count -= chunk;
    }
}

static void apply_pending_input(int64_t syscall_num, int64_t syscall_ret) {
    if (!g_pending_input.active)
        return;
    if (g_pending_input.syscall_num != syscall_num) {
        fprintf(stderr, "[DTA] pending input mismatch: expected=%ld actual=%ld\n",
                (long)g_pending_input.syscall_num, (long)syscall_num);
        pending_input_reset();
        return;
    }
    if (syscall_ret <= 0) {
        pending_input_reset();
        return;
    }
    uint64_t completed = (uint64_t)syscall_ret;
    if (completed > g_pending_input.requested_size) {
        completed = g_pending_input.requested_size;
    }
    uint64_t remaining = completed;
    uint64_t source_displacement = 0;
    bool produced_taint = false;
    for (uint32_t index = 0; index < g_pending_input.iov_count && remaining != 0; index++) {
        uint64_t chunk = g_pending_input.iov[index].size;
        if (chunk > remaining) {
            chunk = remaining;
        }
        if (chunk == 0)
            continue;
        uint64_t destination = g_pending_input.iov[index].base;
        if (g_phase1.follow_fork)
            fork_forget_kernel_store(destination, chunk);
        if (!g_pending_input.taint_source) {
            shadow_untaint_range(g_shadow, destination, chunk);
        } else if (g_pending_input.source_identity_valid &&
                   source_displacement <= (UINT64_MAX - g_pending_input.source_offset)) {
            uint64_t offset = g_pending_input.source_offset + source_displacement;
            if (!seed_resource_byte_labels(destination, chunk, g_pending_input.resource_id,
                                           offset)) {
                fprintf(stderr,
                        "[PROV] partial file-byte "
                        "seeding: fd=%d "
                        "addr=0x%" PRIx64 " size=0x%" PRIx64 "\n",
                        g_pending_input.fd, destination, chunk);
            }
            produced_taint = true;
        } else {
            if (!shadow_fill_incomplete(destination, chunk, PROV_INCOMPLETE_SOURCE_IDENTITY)) {
                fprintf(stderr,
                        "[PROV] failed to store "
                        "incomplete source label: "
                        "addr=0x%" PRIx64 " size=0x%" PRIx64 "\n",
                        destination, chunk);
            }
            produced_taint = true;
        }
        source_displacement += chunk;
        remaining -= chunk;
    }

    if (g_pending_input.source_identity_valid && g_pending_input.advances_ofd && completed != 0 &&
        !prov_fd_table_advance(g_prov_fd_table, g_pending_input.fd, completed)) {
        fprintf(stderr,
                "[PROV] failed to advance OFD: "
                "fd=%d bytes=%" PRIu64 "\n",
                g_pending_input.fd, completed);
    }
    if (produced_taint) {
        g_taint_seen = true;
    }
    pending_input_reset();
}

//stub for dynamic reconstruction
static const char *addr_lib_path(uint64_t addr) {
    if (addr == 0)
        return NULL;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        if (!lm->base)
            continue;
        uint64_t end = (lm->end > lm->base) ? lm->end : (lm->base + lm->size);
        if (end <= lm->base)
            continue;
        if (addr >= lm->base && addr < end)
            return lm->path;
    }
    return NULL;
}

static uint64_t addr_lib_base(uint64_t addr) {
    if (addr == 0)
        return 0;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        if (!lm->base)
            continue;
        uint64_t end = (lm->end > lm->base) ? lm->end : (lm->base + lm->size);
        if (end <= lm->base)
            continue;
        if (addr >= lm->base && addr < end)
            return lm->base;
    }
    return 0;
}

static bool syscall_ret_is_error(int64_t ret) {
    if (is_i386) {
        const uint32_t raw_ret = (uint32_t)ret;
        return raw_ret >= UINT32_MAX - 4094U;
    }
    return ret < 0;
}

static void record_resolved_import(uint64_t got_slot, uint64_t resolved_addr) {
    if (!resolved_addr)
        return;
    uint64_t lib_base = addr_lib_base(resolved_addr);
    if (!lib_base)
        return;
    if (addr_lib_base(got_slot))
        return;
    if (g_main_known && (got_slot < g_main_lo || got_slot >= g_main_hi))
        return;
    if (resolved_imports_by_slot &&
        g_hash_table_contains(resolved_imports_by_slot, (gpointer)(uintptr_t)got_slot))
        return;
    resolved_import_t *ri = g_new0(resolved_import_t, 1);
    ri->got_slot = got_slot;
    ri->resolved_addr = resolved_addr;
    ri->module = addr_lib_path(resolved_addr);
    ri->lib_base = lib_base;
    resolved_imports = g_list_append(resolved_imports, ri);
    if (resolved_imports_by_slot)
        g_hash_table_add(resolved_imports_by_slot, (gpointer)(uintptr_t)got_slot);
}

static bool parse_guest_sockaddr(uint64_t gaddr, int addrlen, char *ip_out, size_t ip_size,
                                 uint16_t *port_out) {
    if (addrlen <= 0 || gaddr == 0 || !ip_out || !port_out)
        return false;
    memset(ip_out, 0, ip_size);
    *port_out = 0;

    GByteArray *arr = g_byte_array_new();
    if (!qemu_plugin_read_memory_vaddr(gaddr, arr, addrlen)) {
        g_byte_array_free(arr, TRUE);
        return false;
    }

    bool parsed = false;
    if (arr->len >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in *sin = (struct sockaddr_in *)arr->data;
        if (sin->sin_family == AF_INET) {
            inet_ntop(AF_INET, &sin->sin_addr, ip_out, ip_size);
            *port_out = ntohs(sin->sin_port);
            parsed = true;
        } else if (sin->sin_family == AF_INET6 && arr->len >= sizeof(struct sockaddr_in6)) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)arr->data;
            inet_ntop(AF_INET6, &sin6->sin6_addr, ip_out, ip_size);
            *port_out = ntohs(sin6->sin6_port);
            parsed = true;
        }
    }
    g_byte_array_free(arr, TRUE);
    return parsed;
}

static char *read_guest_string(uint64_t gaddr) {
    if (gaddr == 0)
        return NULL;

    GString *s = g_string_new(NULL);
    uint8_t chunk[64];
    for (size_t off = 0; off < 4096; off += sizeof chunk) {
        if (!guest_read_bytes(gaddr + off, chunk, sizeof chunk))
            break;
        size_t i = 0;
        for (; i < sizeof chunk; i++) {
            if (chunk[i] == '\0')
                break;
            g_string_append_c(s, chunk[i]);
        }
        if (i < sizeof chunk)
            break;
    }

    if (s->len == 0) {
        g_string_free(s, TRUE);
        return NULL;
    }
    return g_string_free(s, FALSE);
}

//dse helpers
static void dse_init_reg_handles(void) {
    g_regs_ready = false;
    memset(g_reg_handle_valid, 0, sizeof(g_reg_handle_valid));
    g_eflags_handle_valid = false;
    g_es_state_handle = NULL;
    g_brk_state_handle = NULL;
    g_sigmask_handle = NULL;
    g_sigaction_handle = NULL;
    g_tls_gdt_handle = NULL;
    g_es_state_handle_valid = false;
    memset(g_tls_handle, 0, sizeof(g_tls_handle));
    memset(g_xmm_handle, 0, sizeof(g_xmm_handle));
    GArray *regs = qemu_plugin_get_registers();
    if (!regs) {
        fprintf(stderr, "[REG] failed to enumerate QEMU registers\n");
        return;
    }
    memset(g_reg_handle, 0, sizeof(g_reg_handle));
    g_eflags_handle = NULL;
    int found = 0;
    for (guint i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor *descriptor =
            &g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (descriptor->name && (g_ascii_strcasecmp(descriptor->name, "eflags") == 0 ||
                                 g_ascii_strcasecmp(descriptor->name, "rflags") == 0)) {
            g_eflags_handle = descriptor->handle;
            g_eflags_handle_valid = true;
            fprintf(stderr, "[REG] QEMU reg: %s\n", descriptor->name);
        }
        static const char *tls_names[DSE_TLS_SEGMENTS][2] = {{"fs_base", "fs"}, {"gs_base", "gs"}};
        if (descriptor->name && !strcmp(descriptor->name, "tf_brk_state_v1"))
            g_brk_state_handle = descriptor->handle;
        if (descriptor->name && !strcmp(descriptor->name, "tf_i386_sigmask_v1"))
            g_sigmask_handle = descriptor->handle;
        if (descriptor->name && !strcmp(descriptor->name, "tf_i386_sigint_action_v1"))
            g_sigaction_handle = descriptor->handle;
        if (descriptor->name && !strcmp(descriptor->name, "tf_i386_tls_gdt_v1"))
            g_tls_gdt_handle = descriptor->handle;
        const char *name = descriptor->name;
        if (name && g_str_has_prefix(name, "xmm") && name[3] >= '0' && name[3] <= '7' && !name[4])
            g_xmm_handle[name[3] - '0'] = descriptor->handle;
        if (descriptor->name && !strcmp(descriptor->name, "tf_es_state_v1")) {
            g_es_state_handle = descriptor->handle;
            g_es_state_handle_valid = true;
        }
        for (unsigned segment = 0; segment < DSE_TLS_SEGMENTS; ++segment)
            for (unsigned part = 0; part < 2; ++part)
                if (descriptor->name &&
                    !g_ascii_strcasecmp(descriptor->name, tls_names[segment][part]))
                    g_tls_handle[segment][part] = descriptor->handle;
        for (int reg = 0; reg < 8; reg++) {
            if (!descriptor->name ||
                g_ascii_strcasecmp(descriptor->name, g_reg_name_i386[reg]) != 0) {
                continue;
            }
            if (!g_reg_handle_valid[reg])
                found++;
            g_reg_handle[reg] = descriptor->handle;
            g_reg_handle_valid[reg] = true;
            fprintf(stderr, "[REG] QEMU reg: %s\n", descriptor->name);
        }
    }
    g_array_free(regs, TRUE);
    g_regs_ready = found == 8;
    if (!g_regs_ready) {
        fprintf(stderr, "[REG] incomplete i386 register set: found %d/8\n", found);
    }
    if (!g_eflags_handle_valid) {
        fprintf(
            stderr,
            "[REG] eflags/rflags register is unavailable; path-sensitive DSE will remain incomplete\n");
    }
}

static void dse_vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index) {
    (void)id;
    if (tf_scalar_enabled) tf_scalar_vcpu(vcpu_index);
    unsigned previous_vcpus = __atomic_fetch_add(&g_ir_vcpus, 1U, __ATOMIC_RELEASE);
    tf_concolic_vcpu(g_concolic, vcpu_index, previous_vcpus);
    if (g_phase1.enabled && (previous_vcpus != 0 || vcpu_index != 0)) {
        if (g_retire.state != TF_RETIRE_OFF) tf_retire_abort(91, "multiple_guest_threads");
        tf_phase1_profile_lost(&g_phase1, "multiple_guest_threads");
        return;
    }
    if (!plugin_vcpu_state_get(vcpu_index)) {
        fprintf(stderr, "[DTA] failed to initialize vCPU state: vcpu=%u\n", vcpu_index);
        return;
    }
    if (!g_regs_ready) {
        dse_init_reg_handles();
    }
    tf_phase1_event(&g_phase1, "runtime_observation", g_regs_ready ? "observed" : "partial",
                    g_regs_ready ? NULL : "register_set_unavailable",
                    "{\"kind\":\"vcpu_initialized\"}");
}

static bool dse_read_reg(int rid, uint64_t *out) {
    if (!out || rid < 0 || rid >= REG_COUNT || !g_regs_ready || !g_reg_handle_valid[rid])
        return false;
    PluginVcpuState *state = g_tls_vcpu_state;
    if (!state) return false;
    if (!state->register_scratch) state->register_scratch = g_byte_array_new();
    GByteArray *buf = state->register_scratch;
    /* read_register resets len first; erase the previous observation even if
     * the next read fails and leaves an empty buffer. */
    tf_retire_wipe(buf->data, buf->len);
    if (!tf_qemu_read_register_exact(g_reg_handle[rid], buf, 4)) {
        if (!g_reg_read_error_reported[rid]) {
            fprintf(stderr, "[REG] incomplete or failed read for %s: len=%u\n",
                    g_reg_name_i386[rid], buf->len);
            g_reg_read_error_reported[rid] = true;
        }
        return false;
    }

    size_t n = buf->len < 4 ? buf->len : 4;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v |= (uint64_t)buf->data[i] << (8 * i);
    *out = v & 0xFFFFFFFFULL;
    return true;
}

static bool dse_read_tls(unsigned segment, uint32_t *base, uint32_t *selector) {
    *base = *selector = 0;
    if (segment >= DSE_TLS_SEGMENTS || !g_tls_handle[segment][0] || !g_tls_handle[segment][1])
        return false;
    static __thread GByteArray *buf;
    if (!buf)
        buf = g_byte_array_new();
    uint32_t values[2] = {0};
    for (unsigned part = 0; part < 2; ++part) {
        if (!tf_qemu_read_register_exact(g_tls_handle[segment][part], buf, 4))
            return false;
        for (unsigned byte = 0; byte < 4; ++byte)
            values[part] |= (uint32_t)buf->data[byte] << (8 * byte);
    }
    *base = values[0];
    *selector = values[1];
    return true;
}

static void dse_read_tls_snapshot(InsnAux *aux) {
    for (unsigned segment = 0; segment < DSE_TLS_SEGMENTS; ++segment) {
        uint32_t base, selector;
        bool ok = dse_read_tls(segment, &base, &selector);
        dse_aux_set_tls(aux, segment, base, selector, ok);
    }
}

static bool dse_read_eflags(uint32_t *out) {
    if (!out || !g_eflags_handle_valid || !g_x86_flags_verified)
        return false;
    PluginVcpuState *state = g_tls_vcpu_state;
    if (!state) return false;
    static bool error_reported = false;
    if (!state->flags_scratch) state->flags_scratch = g_byte_array_new();
    GByteArray *buf = state->flags_scratch;
    tf_retire_wipe(buf->data, buf->len);
    if (!tf_qemu_read_register_exact(g_eflags_handle, buf, 4)) {
        if (!error_reported) {
            fprintf(stderr, "[REG] incomplete or failed read for eflags: len=%u\n", buf->len);
            error_reported = true;
        }
        return false;
    }
    uint32_t value = 0;
    size_t count = buf->len < 4 ? buf->len : 4;
    for (size_t i = 0; i < count; i++) {
        value |= (uint32_t)buf->data[i] << (8U * i);
    }
    *out = value;
    return true;
}

static void dse_read_es_snapshot(InsnAux *aux) {
    uint32_t words[8] = {0};
    bool ok = false;
    if (g_x86_es_verified && g_es_state_handle_valid) {
        static __thread GByteArray *buf;
        if (!buf)
            buf = g_byte_array_new();
        ok = tf_qemu_read_register_exact(g_es_state_handle, buf, sizeof(words));
        if (ok)
            for (unsigned word = 0; word < 8; ++word)
                for (unsigned byte = 0; byte < 4; ++byte)
                    words[word] |= (uint32_t)buf->data[word * 4 + byte] << (byte * 8);
    }
    dse_aux_set_es(aux, words, ok, g_x86_es_verified);
}

static bool dse_read_brk_words(uint32_t words[4]) {
    memset(words, 0, 4 * sizeof(*words));
    GByteArray *bytes = g_byte_array_new();
    bool ok = is_i386 && g_brk_state_handle &&
              tf_qemu_read_register_exact(g_brk_state_handle, bytes, 4 * sizeof(*words));
    if (ok)
        for (unsigned i = 0; i < 4; ++i)
            words[i] = (uint32_t)bytes->data[i*4] | (uint32_t)bytes->data[i*4+1] << 8 |
                       (uint32_t)bytes->data[i*4+2] << 16 | (uint32_t)bytes->data[i*4+3] << 24;
    g_byte_array_free(bytes, TRUE);
    return ok;
}
static void dse_read_brk_state(InsnAux *aux, bool post) {
    if (!aux || !aux->syscall || aux->syscall->number != 45)
        return;
    uint32_t words[4];
    bool ok = dse_read_brk_words(words);
    dse_aux_syscall_brk_state(aux, words, ok, post);
}

static bool dse_read_register_words(struct qemu_plugin_register *handle,
                                    uint32_t *words, unsigned count) {
    if (!handle)
        return false;
    size_t size = count * sizeof(*words);
    GByteArray *bytes = g_byte_array_sized_new(size);
    bool valid = tf_qemu_read_register_exact(handle, bytes, size);
    if (valid) {
        memcpy(words, bytes->data, size);
        for (unsigned i = 0; i < count; ++i)
            words[i] = GUINT32_FROM_LE(words[i]);
    }
    g_byte_array_free(bytes, TRUE);
    return valid;
}

static DseSigmaskSnapshot dse_read_sigmask(void) {
    DseSigmaskSnapshot snapshot = {0};
    uint32_t words[4];
    if (dse_read_register_words(g_sigmask_handle, words, G_N_ELEMENTS(words)) &&
        words[0] == DSE_SIGMASK_STATE_MAGIC && words[1] <= 1) {
        snapshot.observed = true;
        snapshot.no_pending = words[1] != 0;
        snapshot.mask = (uint64_t)words[2] | (uint64_t)words[3] << 32;
    }
    return snapshot;
}

static void dse_read_sigprocmask(InsnAux *aux, bool post) {
    DseSyscallObservation *s = aux ? aux->syscall : NULL;
    if (!s || s->number != 175 || !g_ir_runtime.options.replay.observed_sigprocmask ||
        s->args[0] != DSE_I386_SIG_UNBLOCK || !s->args[1] || s->args[2] ||
        s->args[3] != sizeof(s->sigmask_set))
        return;
    if (post) {
        if (s->returned && s->sigmask_before.observed)
            s->sigmask_after = dse_read_sigmask();
    } else {
        uint64_t raw;
        uint32_t address = s->args[1];
        s->sigmask_before = dse_read_sigmask();
        if ((uint64_t)address + sizeof(raw) <= (UINT64_C(1) << 32) &&
            guest_read_bytes(address, (uint8_t *)&raw, sizeof(raw))) {
            s->sigmask_set = GUINT64_FROM_LE(raw);
            s->sigmask_set_valid = true;
        }
    }
}

static bool dse_read_guest_words(uint32_t address, uint32_t *words, unsigned count) {
    uint8_t raw[DSE_TLS_SLOTS * 8U];
    unsigned size = count * sizeof(*words);
    if (size > sizeof(raw) || (uint64_t)address + size > (UINT64_C(1) << 32) ||
        !guest_read_bytes(address, raw, size))
        return false;
    for (unsigned i = 0; i < count; ++i) {
        uint32_t word;
        memcpy(&word, raw + i * sizeof(word), sizeof(word));
        words[i] = GUINT32_FROM_LE(word);
    }
    return true;
}

static DseSigactionSnapshot dse_read_sigint_action(void) {
    DseSigactionSnapshot snapshot = {0};
    uint32_t words[8];
    if (dse_read_register_words(g_sigaction_handle, words, G_N_ELEMENTS(words)) &&
        words[0] == DSE_SIGACTION_STATE_MAGIC && words[1] == DSE_I386_SIGINT && words[7] == 0) {
        memcpy(snapshot.words, &words[2], sizeof(snapshot.words));
        snapshot.observed = true;
    }
    return snapshot;
}

static void dse_read_sigaction(InsnAux *aux, bool post) {
    DseSyscallObservation *s = aux ? aux->syscall : NULL;
    if (!s || s->number != 174 || !g_ir_runtime.options.replay.observed_sigaction ||
        s->args[0] != DSE_I386_SIGINT || !s->args[1] || s->args[2] ||
        s->args[3] != sizeof(s->sigmask_before.mask))
        return;
    if (post) {
        if (s->returned && s->sigaction_before.observed) {
            s->sigaction_after = dse_read_sigint_action();
            s->sigmask_after = dse_read_sigmask();
        }
    } else {
        s->sigaction_before = dse_read_sigint_action();
        s->sigmask_before = dse_read_sigmask();
        s->sigaction_input.observed = dse_read_guest_words(s->args[1], s->sigaction_input.words,
                                                          DSE_SIGACTION_WORDS);
    }
}

static uint32_t dse_read_tls_gdt_base(void) {
    if (!g_tls_gdt_handle)
        return 0;
    uint32_t base = 0;
    GByteArray *bytes = g_byte_array_new();
    if (tf_qemu_read_register_exact(g_tls_gdt_handle, bytes, sizeof(base)))
        memcpy(&base, bytes->data, sizeof(base));
    g_byte_array_free(bytes, TRUE);
    base = GUINT32_FROM_LE(base);
    return (base & 4095U) ? 0 : base;
}

static void dse_read_tls_install(InsnAux *aux, bool post) {
    DseSyscallObservation *s = aux ? aux->syscall : NULL;
    if (!s || s->number != 243 || !g_ir_runtime.options.replay.observed_set_thread_area)
        return;
    DseTlsSnapshot *snapshot = post ? &s->tls_after : &s->tls_before;
    uint32_t gdt = dse_read_tls_gdt_base();
    snapshot->gdt_base = gdt;
    if (!gdt || !dse_read_guest_words(s->args[0], snapshot->user_desc, 4))
        return;
    for (unsigned i = 0; i < DSE_TLS_SLOTS; ++i)
        if (!dse_read_guest_words(gdt + (DSE_TLS_FIRST_SLOT + i) * 8U, snapshot->slot[i], 2))
            return;
    for (unsigned i = 0; i < DSE_TLS_SEGMENTS; ++i)
        if (!dse_read_tls(i, &snapshot->base[i], &snapshot->selector[i]) ||
            snapshot->selector[i] > UINT16_MAX)
            return;
    snapshot->valid = true;
}

static void dse_read_gs_load(InsnAux *aux, const TraceEntry *entry, bool post) {
    if (!g_ir_enabled || !is_i386 || !g_ir_runtime.options.replay.observed_mov_gs || !entry)
        return;
    RegId source = dse_x86_mov_gs_source(entry);
    if (source == REG_INVALID || !(aux->reg_value_valid_mask & (1U << source)))
        return;
    uint32_t offset = dse_x86_tls_gdt_offset((uint16_t)aux->reg_vals[source]);
    if (!offset || (post && !aux->gs_load.before_valid))
        return;
    uint32_t gdt = dse_read_tls_gdt_base();
    if (!gdt)
        return;
    if (post) {
        aux->gs_load.after_valid = gdt == aux->gs_load.gdt_base &&
            dse_read_guest_words(gdt + offset, aux->gs_load.after, 2);
    } else {
        aux->gs_load.gdt_base = gdt;
        aux->gs_load.before_valid = dse_read_guest_words(gdt + offset, aux->gs_load.before, 2);
    }
}

static void dse_read_xmm_after(InsnAux *aux) {
    DseXmmObservation *observation = &aux->xmm_after;
    unsigned xmm = observation->slot - 1U;
    if (!aux->execution_complete || xmm >= IR_X86_XMM_COUNT || !g_xmm_handle[xmm])
        return;
    uint64_t words[2];
    GByteArray *bytes = g_byte_array_sized_new(sizeof(words));
    if (tf_qemu_read_register_exact(g_xmm_handle[xmm], bytes, sizeof(words))) {
        memcpy(words, bytes->data, sizeof(words));
        observation->low = GUINT64_FROM_LE(words[0]);
        observation->high = GUINT64_FROM_LE(words[1]);
        observation->valid = true;
    }
    g_byte_array_free(bytes, TRUE);
}

static uint32_t dse_read_register_snapshot(uint64_t values[REG_COUNT]) {
    if (!values)
        return 0;
    memset(values, 0, sizeof(uint64_t) * REG_COUNT);
    if (!g_regs_ready)
        dse_init_reg_handles();
    uint32_t valid_mask = 0;
    for (int rid = 0; rid < REG_COUNT; rid++) {
        uint64_t value = 0;
        if (dse_read_reg(rid, &value)) {
            values[rid] = value;
            valid_mask |= UINT32_C(1) << rid;
        }
    }
    return valid_mask;
}

static bool dse_resolve_mem_target(uint64_t vaddr, const InsnMeta *meta, uint64_t *out_addr,
                                   uint64_t *out_val) {
    if (!g_regs_ready)
        dse_init_reg_handles();
    uint64_t taddr = 0;
    if (meta->insn_id == X86_INS_RET) {
        if (!dse_read_reg(DTA_REG_RSP, &taddr))
            return false;
        taddr &= 0xFFFFFFFFULL;
    } else {
        uint8_t code[16];
        if (!meta->size || meta->size > sizeof(code))
            return false;
        GByteArray *ib = g_byte_array_new();
        bool okr = qemu_plugin_read_memory_vaddr(vaddr, ib, meta->size) && ib->len == meta->size;
        if (okr)
            memcpy(code, ib->data, meta->size);
        g_byte_array_free(ib, TRUE);
        if (!okr)
            return false;

        cs_insn *insn = NULL;
        size_t n = cs_disasm(cs_handle, code, meta->size, vaddr, 1, &insn);
        if (n == 0)
            return false;
        bool ok = false;
        cs_x86 *x86 = &insn->detail->x86;
        if (x86->op_count >= 1 && x86->operands[0].type == X86_OP_MEM) {
            x86_op_mem *m = &x86->operands[0].mem;
            uint64_t ea = 0;
            if (m->base != X86_REG_INVALID) {
                uint64_t base = 0;
                int rid = x86_reg_to_rid(m->base);
                if (rid < 0 || !dse_read_reg(rid, &base)) {
                    cs_free(insn, n);
                    return false;
                }
                ea += base;
            }
            if (m->index != X86_REG_INVALID) {
                uint64_t index = 0;
                int rid = x86_reg_to_rid(m->index);
                if (rid < 0 || !dse_read_reg(rid, &index)) {
                    cs_free(insn, n);
                    return false;
                }
                ea += index * (uint64_t)m->scale;
            }
            ea += (uint64_t)(int64_t)m->disp;
            ea &= x86->addr_size == 2 ? UINT16_MAX : UINT32_MAX;
            if (m->segment == X86_REG_FS || m->segment == X86_REG_GS) {
                uint32_t base, selector;
                if (!dse_read_tls(m->segment == X86_REG_GS, &base, &selector) ||
                    (selector & 3U) != 3U || (selector & ~3U) == 0) {
                    cs_free(insn, n);
                    return false;
                }
                ea += base;
            }
            taddr = ea & UINT32_MAX;
            ok = true;
        }
        cs_free(insn, n);
        if (!ok)
            return false;
    }
    GByteArray *arr = g_byte_array_new();
    bool read_ok = qemu_plugin_read_memory_vaddr(taddr, arr, 4);
    if (!read_ok || arr->len < 4) {
        g_byte_array_free(arr, TRUE);
        return false;
    }

    uint64_t value = 0;
    for (uint32_t i = 0; i < 4; i++) {
        value |= (uint64_t)arr->data[i] << (8 * i);
    }
    g_byte_array_free(arr, TRUE);
    *out_addr = taddr;
    *out_val = value;
    return true;
}

static uint8_t shadow_load_taint_mask(uint64_t vaddr, uint32_t size) {
    uint8_t result = 0;
    uint32_t width = size < MAX_REG_BYTES ? size : MAX_REG_BYTES;
    for (uint32_t byte = 0; byte < width; byte++) {
        if (shadow_is_tainted(g_shadow, vaddr + byte)) {
            result |= (uint8_t)(1U << byte);
        }
    }
    return result;
}

static bool plugin_label_may_be_tainted(ProvLabelId label) {
#if TF_PROV_FASTPATH
    return prov_label_may_be_tainted_conservative(g_prov_registry, label);
#else
    if (!g_prov_registry) {
        return true;
    }
    if (!prov_label_is_valid(g_prov_registry, label)) {
        return true;
    }
    return prov_label_may_be_tainted(g_prov_registry, label);
#endif
}

static uint8_t label_array_taint_mask(const ProvLabelId *labels, uint32_t count) {
    if (count > MAX_REG_BYTES) {
        count = MAX_REG_BYTES;
    }
    if (!labels) {
        if (count >= MAX_REG_BYTES) {
            return UINT8_MAX;
        }
        return (uint8_t)((UINT32_C(1) << count) - 1U);
    }
    uint8_t result = 0;
    for (uint32_t byte = 0; byte < count; byte++) {
        if (plugin_label_may_be_tainted(labels[byte])) {
            result |= (uint8_t)(UINT32_C(1) << byte);
        }
    }
    return result;
}

static bool label_array_has_taint(const ProvLabelId *labels, uint32_t count) {
    if (count > MAX_REG_BYTES) {
        count = MAX_REG_BYTES;
    }
    if (!labels) {
        return count != 0;
    }
    for (uint32_t byte = 0; byte < count; byte++) {
        if (plugin_label_may_be_tainted(labels[byte])) {
            return true;
        }
    }
    return false;
}

static ProvLabelId dta_incomplete_unknown_label(uint64_t reasons) {
    if (!g_prov_registry) {
        return PROV_LABEL_ID_INVALID;
    }
    ProvLabelId unknown = prov_label_unknown(g_prov_registry);
    if (unknown == PROV_LABEL_ID_INVALID) {
        return PROV_LABEL_ID_INVALID;
    }
    return prov_label_mark_incomplete(g_prov_registry, unknown, PROV_COMPLETE_ALL, reasons);
}

static ProvLabelId plugin_label_mark_incomplete(ProvLabelId label, uint64_t reasons) {
    ProvLabelId result = PROV_LABEL_ID_INVALID;
    if (g_prov_registry && prov_label_is_valid(g_prov_registry, label)) {
        result = prov_label_mark_incomplete(g_prov_registry, label, PROV_COMPLETE_ALL, reasons);
    }
    if (result == PROV_LABEL_ID_INVALID) {
        result = dta_incomplete_unknown_label(reasons);
    }
    return result;
}

static bool mark_popal_destinations_incomplete(RegShadow *regs, uint64_t ip, uint64_t reasons) {
    static const unsigned destinations[] = {X86_REG_EDI, X86_REG_ESI, X86_REG_EBP, X86_REG_EBX,
                                            X86_REG_EDX, X86_REG_ECX, X86_REG_EAX};
    if (!regs)
        return false;
    bool success = true;
    for (size_t index = 0; index < (sizeof(destinations) / sizeof(destinations[0])); index++) {
        RegSlice destination = reg_slice_from_x86(destinations[index], 4);
        if (!reg_slice_is_valid(destination)) {
            success = false;
            continue;
        }
        ProvLabelId labels[4];
        if (reg_slice_load_labels(regs, destination, labels)) {
            for (uint8_t byte = 0; byte < 4; byte++) {
                labels[byte] = plugin_label_mark_incomplete(labels[byte], reasons);
            }
        } else {
            ProvLabelId fallback = dta_incomplete_unknown_label(reasons);
            for (uint8_t byte = 0; byte < 4; byte++) {
                labels[byte] = fallback;
            }
        }
        bool labels_valid = true;
        for (uint8_t byte = 0; byte < 4; byte++) {
            if (labels[byte] == PROV_LABEL_ID_INVALID) {
                labels_valid = false;
                break;
            }
        }
        if (!labels_valid || !reg_slice_store_labels(regs, destination, labels, 4, ip)) {
            success = false;
        }
    }
    return success;
}

static bool shadow_fill_incomplete(uint64_t address, uint64_t size, uint64_t reasons) {
    ProvLabelId label = dta_incomplete_unknown_label(reasons);
    if (label == PROV_LABEL_ID_INVALID || !shadow_fill_label(g_shadow, address, size, label)) {
        shadow_mark_incomplete(g_shadow);
        g_taint_seen = true;
        return false;
    }
    return true;
}

static void apply_memory_store_labels(PluginVcpuState *vcpu_state, uint64_t vaddr, uint32_t size,
                                      const InsnMeta *meta) {
    if (!g_shadow || !g_prov_registry || size == 0) {
        return;
    }
    dta_mem_transfer_t *transfer = vcpu_state ? &vcpu_state->mem_transfer : NULL;
    bool context_valid = vcpu_state && transfer->active && transfer->pc == vcpu_state->current_ip;
    if (!vcpu_state || !meta || !context_valid || size > MAX_REG_BYTES) {
        if (!shadow_fill_incomplete(vaddr, size, PROV_INCOMPLETE_UNSUPPORTED_INSTRUCTION)) {
            fprintf(stderr, "[DTA] failed to store incomplete label addr=0x%lx size=%u\n",
                    (unsigned long)vaddr, size);
        } else {
            g_taint_seen = true;
        }
        if (transfer) {
            transfer->last_read_valid = false;
        }
        return;
    }
    ProvLabelId old_memory[MAX_REG_BYTES];
    ProvLabelId effective_old_memory[MAX_REG_BYTES];
    ProvLabelId result_labels[MAX_REG_BYTES];
    if (!shadow_load_labels(g_shadow, vaddr, old_memory, size)) {
        (void)shadow_fill_incomplete(vaddr, size, PROV_INCOMPLETE_UNRESOLVED_MEMORY);
        transfer->last_read_valid = false;
        g_taint_seen = true;
        return;
    }
    memcpy(effective_old_memory, old_memory, size * sizeof(*old_memory));
    if (meta->has_mem_read && !dta_effective_mem_read_labels(&transfer->pre_regs, meta, old_memory,
                                                             (uint8_t)size, effective_old_memory)) {
        (void)shadow_fill_incomplete(vaddr, size, PROV_INCOMPLETE_UNRESOLVED_MEMORY);
        transfer->last_read_valid = false;
        g_taint_seen = true;
        return;
    }
    bool source_memory_valid = transfer->last_read_valid && transfer->last_read_size == size;
    const ProvLabelId *source_memory = source_memory_valid ? transfer->last_read_labels : NULL;
    DtaTransferResult result = dta_compute_mem_write_labels(
        &transfer->pre_regs, meta, effective_old_memory, source_memory_valid, source_memory,
        (uint8_t)size, result_labels);
    if (result == DTA_TRANSFER_NOT_APPLICABLE) {
        ProvLabelId fallback =
            dta_incomplete_unknown_label(PROV_INCOMPLETE_UNSUPPORTED_INSTRUCTION);
        for (uint32_t byte = 0; byte < size; byte++) {
            result_labels[byte] = fallback;
        }
    }

    if (meta->insn_id == X86_INS_XCHG) {
        (void)dta_apply_mem_read_labels(&vcpu_state->dta.regs, &transfer->pre_regs, meta,
                                        old_memory, (uint8_t)size);
    }
    if (!shadow_store_labels(g_shadow, vaddr, result_labels, size)) {
        shadow_mark_incomplete(g_shadow);
        g_taint_seen = true;
        fprintf(stderr, "[DTA] failed to store memory labels addr=0x%lx size=%u\n",
                (unsigned long)vaddr, size);
    } else if (label_array_has_taint(result_labels, size)) {
        g_taint_seen = true;
    }
    transfer->last_read_valid = false;
}

static void dse_aux_note_mem_access(uint32_t *total, bool *range_valid, bool *range_unknown,
                                    uint64_t *range_min, uint64_t *range_max, uint64_t address,
                                    uint32_t size) {
    if (!total || !range_valid || !range_unknown || !range_min || !range_max) {
        return;
    }
    if (*total != UINT32_MAX) {
        (*total)++;
    }
    if (size == 0 || address > UINT64_MAX - ((uint64_t)size - 1U)) {
        *range_unknown = true;
        return;
    }
    uint64_t end = address + (uint64_t)size - 1U;
    if (!*range_valid) {
        *range_valid = true;
        *range_min = address;
        *range_max = end;
        return;
    }
    if (address < *range_min)
        *range_min = address;
    if (end > *range_max)
        *range_max = end;
}

static bool dse_mem_access_value_u64(qemu_plugin_meminfo_t info, uint32_t size,
                                     uint64_t *out_value) {
    if (!out_value || size == 0 || size > sizeof(*out_value)) {
        return false;
    }
    qemu_plugin_mem_value observed = qemu_plugin_mem_get_value(info);
    switch (observed.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8:
        if (size != 1U)
            return false;
        *out_value = observed.data.u8;
        return true;
    case QEMU_PLUGIN_MEM_VALUE_U16:
        if (size != 2U)
            return false;
        *out_value = observed.data.u16;
        return true;
    case QEMU_PLUGIN_MEM_VALUE_U32:
        if (size != 4U)
            return false;
        *out_value = observed.data.u32;
        return true;
    case QEMU_PLUGIN_MEM_VALUE_U64:
        if (size != 8U)
            return false;
        *out_value = observed.data.u64;
        return true;
    case QEMU_PLUGIN_MEM_VALUE_U128:
    default:
        return false;
    }
}

static page_t *stage_page_for_pc(uint64_t pc);

#include "i386_base64_dta.h"

static void note_zero_mapping_access(const InsnExecCtx *insn, uint32_t vcpu,
                                     uint64_t address, uint32_t size) {
    oep_cand_t *candidate = g_active_candidate;
    ZeroMapping *zero = &candidate->capture.zero;
    if (zero->access_seq || candidate->stale || candidate->superseded || vcpu != candidate->vcpu ||
        address < zero->start || address >= zero->start + zero->length ||
        size > zero->start + zero->length - address ||
        size > page_size - (address & (page_size - 1)))
        return;
    const page_t *code = stage_page_for_pc(insn->pc), *data = stage_page_for_pc(address);
    if (code && code->mapping_epoch == candidate->mapping_epoch && (code->prot & 4) &&
        data && data->mapping_epoch == zero->mapping_epoch && data->prot == 3) {
        zero->access_pc = insn->pc;
        zero->access_address = address;
        zero->access_seq = g_phase1.trace_seq;
    }
}

static void dse_on_mem_impl(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr,
                            void *ud) {
    if (!phase1_admit())
        return;
    PluginVcpuState *vcpu_state = plugin_vcpu_state_get(vcpu);
    if (!vcpu_state)
        return;
    RegShadow *regs = &vcpu_state->dta.regs;
    dta_mem_transfer_t *transfer = &vcpu_state->mem_transfer;
    const InsnExecCtx *exec_ctx = (const InsnExecCtx *)ud;
    const InsnMeta *meta = exec_ctx ? exec_ctx->meta : NULL;
    if (exec_ctx && exec_ctx->pc != vcpu_state->current_ip) {
        meta = NULL;
    }
    uint32_t size = 1U << qemu_plugin_mem_size_shift(info);
    bool context_valid = transfer->active && transfer->pc == vcpu_state->current_ip;
    if (context_valid && exec_ctx && exec_ctx->pc == vcpu_state->current_ip &&
        g_active_candidate && g_active_candidate->capture.zero.length)
        note_zero_mapping_access(exec_ctx, vcpu, vaddr, size);
    if (qemu_plugin_mem_is_store(info)) {
        uint64_t stored_value = 0;
        bool stored_value_valid = dse_mem_access_value_u64(info, size, &stored_value);
        bool address_tainted =
            meta && context_valid &&
            dta_address_mask_is_tainted(&transfer->pre_regs, meta->mem_write_addr_reg_mask);
        if (g_cur_aux) {
            if (g_ir_enabled)
                dse_aux_capture_string_write_value(g_aux, g_cur_aux, vaddr, size,
                                                   stored_value, stored_value_valid);
            else
                dse_aux_capture_string_write(g_cur_aux, vaddr, size);
            dse_aux_note_mem_access(&g_cur_aux->mem_write_total, &g_cur_aux->mem_write_range_valid,
                                    &g_cur_aux->mem_write_range_unknown,
                                    &g_cur_aux->mem_write_min_addr, &g_cur_aux->mem_write_max_addr,
                                    vaddr, size);
            if (!g_cur_aux->has_mem_write) {
                g_cur_aux->mem_write_addr = vaddr;
                g_cur_aux->mem_write_size = size <= MAX_REG_BYTES ? (uint8_t)size : 0;
            }
            g_cur_aux->has_mem_write = true;
            if (size == 0 || size > MAX_REG_BYTES ||
                g_cur_aux->mem_write_count >= DSE_MAX_MEM_ACCESSES) {
                g_cur_aux->mem_write_overflow = true;
            } else {
                DseMemWrite *write = &g_cur_aux->mem_writes[g_cur_aux->mem_write_count++];
                write->addr = vaddr;
                write->value = stored_value;
                write->size = (uint8_t)size;
                write->value_valid = stored_value_valid;
                write->address_tainted = address_tainted;
            }
        }
        apply_memory_store_labels(vcpu_state, vaddr, size, meta);
        if (i386_base64.report && meta &&
            (exec_ctx->pc == BASE64_HIGH_STORE_PC || exec_ctx->pc == BASE64_PAIR_STORE_PC))
            i386_base64_store(vcpu, exec_ctx, vaddr, size);
        return;
    }

    if (i386_base64.report && meta && exec_ctx->pc == BASE64_LOAD_PC)
        i386_base64_load(vcpu, exec_ctx, vaddr, size);
    uint8_t memory_width = (uint8_t)(size < MAX_REG_BYTES ? size : MAX_REG_BYTES);
    ProvLabelId raw_labels[MAX_REG_BYTES];
    ProvLabelId effective_labels[MAX_REG_BYTES];
    bool raw_labels_valid =
        size <= MAX_REG_BYTES && shadow_load_labels(g_shadow, vaddr, raw_labels, size);
    bool effective_labels_valid = raw_labels_valid;

    if (raw_labels_valid) {
        memcpy(effective_labels, raw_labels, size * sizeof(*raw_labels));
        if (meta && context_valid &&
            !dta_effective_mem_read_labels(&transfer->pre_regs, meta, raw_labels, memory_width,
                                           effective_labels)) {
            effective_labels_valid = false;
        }
    }
    if (meta && context_valid && transfer->flags_pending && !transfer->flags_applied) {
        const ProvLabelId *flag_memory_labels = effective_labels_valid ? effective_labels : NULL;
        uint8_t flag_memory_width = effective_labels_valid ? memory_width : 0;
        (void)dta_apply_flag_transfer(&vcpu_state->dta, &transfer->pre_regs, meta,
                                      flag_memory_labels, flag_memory_width);
        transfer->flags_applied = true;
        if (dta_flag_mask_is_tainted(&vcpu_state->dta, meta->flags_write_mask)) {
            g_taint_seen = true;
        }
    }

    uint8_t raw_taint = raw_labels_valid ? label_array_taint_mask(raw_labels, memory_width)
                                         : shadow_load_taint_mask(vaddr, size);
    uint8_t effective_taint =
        effective_labels_valid ? label_array_taint_mask(effective_labels, memory_width) : raw_taint;
    bool address_tainted =
        meta && context_valid &&
        dta_address_mask_is_tainted(&transfer->pre_regs, meta->mem_read_addr_reg_mask);
    if (context_valid) {
        transfer->last_read_valid = effective_labels_valid;
        transfer->last_read_size = size;
        if (effective_labels_valid) {
            memcpy(transfer->last_read_labels, effective_labels, size * sizeof(*effective_labels));
        }
    }

    if (meta && meta->insn_id == X86_INS_POPAL) {
        bool handled = false;
        uint64_t failure_reason = PROV_INCOMPLETE_NONE;
        if (!context_valid) {
            failure_reason = PROV_INCOMPLETE_UNKNOWN;
        } else if (!transfer->pre_esp_valid) {
            failure_reason = PROV_INCOMPLETE_IMPLICIT_OPERAND;
        } else if (size != 4 || !effective_labels_valid) {
            failure_reason = PROV_INCOMPLETE_UNRESOLVED_MEMORY;
        } else {
            uint32_t offset = (uint32_t)vaddr - transfer->pre_esp;
            unsigned destination_reg = X86_REG_INVALID;
            switch (offset) {
            case 0:
                destination_reg = X86_REG_EDI;
                break;
            case 4:
                destination_reg = X86_REG_ESI;
                break;
            case 8:
                destination_reg = X86_REG_EBP;
                break;
            case 12:
                handled = true;
                break;
            case 16:
                destination_reg = X86_REG_EBX;
                break;
            case 20:
                destination_reg = X86_REG_EDX;
                break;
            case 24:
                destination_reg = X86_REG_ECX;
                break;
            case 28:
                destination_reg = X86_REG_EAX;
                break;
            default:
                failure_reason = PROV_INCOMPLETE_UNKNOWN;
                break;
            }
            if (destination_reg != X86_REG_INVALID) {
                RegSlice destination = reg_slice_from_x86(destination_reg, 4);
                if (reg_slice_is_valid(destination) &&
                    reg_slice_store_labels(regs, destination, effective_labels, 4,
                                           vcpu_state->current_ip)) {
                    handled = true;
                } else {
                    failure_reason = PROV_INCOMPLETE_UNKNOWN;
                }
            }
        }
        if (!handled) {
            if (failure_reason == PROV_INCOMPLETE_NONE) {
                failure_reason = PROV_INCOMPLETE_UNKNOWN;
            }
            bool fallback_stored =
                mark_popal_destinations_incomplete(regs, vcpu_state->current_ip, failure_reason);
            g_taint_seen = true;
            if (!fallback_stored) {
                fprintf(stderr,
                        "[DTA] failed to mark POPAL destinations incomplete pc=0x%lx addr=0x%lx\n",
                        (unsigned long)vcpu_state->current_ip, (unsigned long)vaddr);
            }
        }
    } else if (meta && meta->insn_id == X86_INS_LEAVE) {
        bool leave_valid = size == 4 && context_valid && effective_labels_valid &&
                           dta_apply_leave32_labels(regs, &transfer->pre_regs, effective_labels,
                                                      vcpu_state->current_ip);
        if (!leave_valid) {
            RegSlice ebp_slice = reg_slice_from_x86(X86_REG_EBP, 4);
            RegSlice esp_slice = reg_slice_from_x86(X86_REG_ESP, 4);
            ProvLabelId incomplete =
                dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
            if (reg_slice_is_valid(esp_slice)) {
                (void)reg_slice_set_label(regs, esp_slice, incomplete, vcpu_state->current_ip);
            }
            if (reg_slice_is_valid(ebp_slice)) {
                (void)reg_slice_set_label(regs, ebp_slice, incomplete, vcpu_state->current_ip);
            }
        }
    } else if (meta && context_valid && raw_labels_valid) {
        DtaTransferResult result =
            dta_apply_mem_read_labels(regs, &transfer->pre_regs, meta, raw_labels, memory_width);
        if (result == DTA_TRANSFER_NOT_APPLICABLE) {
            RegSlice destination = meta_first_reg_write(meta);
            if (reg_slice_is_valid(destination) && meta->family != DTA_FAMILY_COMPARE) {
                ProvLabelId incomplete =
                    dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
                (void)reg_slice_set_label(regs, destination, incomplete, vcpu_state->current_ip);
            }
        }
    } else if (meta) {
        RegSlice destination = meta_first_reg_write(meta);
        if (reg_slice_is_valid(destination)) {
            ProvLabelId incomplete =
                dta_incomplete_unknown_label(PROV_INCOMPLETE_UNRESOLVED_MEMORY);
            (void)reg_slice_set_label(regs, destination, incomplete, vcpu_state->current_ip);
        }
    }

    if (g_cur_aux) {
        dse_aux_note_mem_access(&g_cur_aux->mem_read_total, &g_cur_aux->mem_read_range_valid,
                                &g_cur_aux->mem_read_range_unknown, &g_cur_aux->mem_read_min_addr,
                                &g_cur_aux->mem_read_max_addr, vaddr, size);
        uint64_t value = 0;
        bool value_valid = dse_mem_access_value_u64(info, size, &value);
        if (!g_cur_aux->has_mem_read) {
            g_cur_aux->mem_read_addr = vaddr;
            g_cur_aux->mem_read_val = value;
            g_cur_aux->mem_read_value_valid = value_valid;
            g_cur_aux->mem_read_taint = raw_taint;
            g_cur_aux->mem_read_effective_taint = effective_taint;
            g_cur_aux->mem_read_address_tainted = address_tainted;
        }
        (void)dse_aux_capture_string_read(g_aux, g_cur_aux, vaddr, value, value_valid, raw_taint,
                                          size);
        g_cur_aux->has_mem_read = true;
        if (size == 0 || size > MAX_REG_BYTES ||
            g_cur_aux->mem_read_count >= DSE_MAX_MEM_ACCESSES) {
            g_cur_aux->mem_read_overflow = true;
        } else {
            DseMemRead *read = &g_cur_aux->mem_reads[g_cur_aux->mem_read_count++];
            read->addr = vaddr;
            read->value = value;
            read->taint = raw_taint;
            read->effective_taint = effective_taint;
            read->value_valid = value_valid;
            read->address_tainted = address_tainted;
            read->size = (uint8_t)size;
            DseSourceObservation *sources = dse_aux_sources_mut(g_cur_aux);
            if (g_ir_enabled && raw_labels_valid && sources) {
                unsigned index = g_cur_aux->mem_read_count - 1U;
                memcpy(sources->read_labels[index], raw_labels, size * sizeof(*raw_labels));
                sources->read_valid[index] = (uint8_t)((1U << size) - 1U);
            }
        }
    }
}

static void dse_on_mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *ud) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_MEMORY);
    dse_on_mem_impl(vcpu, info, vaddr, ud);
}

static bool is_valid_path(const char *s) {
    if (!s || !*s)
        return false;
    if (*s != '/')
        return false;

    size_t len = strlen(s);
    if (len < 2 || len > 256)
        return false;

    char c = s[1];
    if (!(isalpha((unsigned char)c) || c == '_' || c == '.'))
        return false;

    for (const char *p = s + 2; *p; p++) {
        unsigned char c = *p;
        if (c < 32 || c > 126)
            return false;
        if (c == '<' || c == '>' || c == '|' || c == '*' || c == '?' || c == '"' || c == '\\' ||
            c == ',' || c == ';' || c == '$')
            return false;
    }
    return true;
}

//for exact lib dump
static void lib_update_mapping(uint32_t fd, uint64_t addr, uint64_t size) {
    if ((int)fd <= 0 || size == 0)
        return;
    gpointer val = g_hash_table_lookup(file_fd, (gpointer)(uintptr_t)fd);
    if (!val)
        return;
    file_dep_t *f = (file_dep_t *)val;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        if (f->path && lm->path && strcmp(lm->path, f->path) == 0) {
            uint64_t end = addr + size;
            if (lm->base == 0 || addr < lm->base)
                lm->base = addr;
            if (end > lm->end)
                lm->end = end;
            return;
        }
    }
}

static bool stage_readonly_self_path(const char *path, uint32_t flags) {
    return path && flags == 0 && !strcmp(path, "/proc/self/exe");
}

static bool stage_self_fd(int32_t fd) {
    return fd >= 3 && fd < 64 && g_stage_self_fd_epoch[fd] != 0;
}

/* Only operations that preserve this descriptor lifetime are admitted.
 * Anything else revokes the certificate until another verified self-open. */
static void proc_executable_syscall(int64_t number, uint32_t first) {
    if (!g_proc_executable.open_seq) return;
    switch (number) {
    case 4: case 6: case 19: case 93:
        if (first == g_proc_executable.fd) g_proc_executable.open_seq = 0;
        break;
    case 45: case 85: case 90: case 91: case 125: case 144: case 192: case 356:
        break;
    default:
        g_proc_executable.open_seq = 0;
        break;
    }
}

static void proc_executable_track_open(const TraceEntry *entry, const InsnAux *aux) {
    const DseSyscallObservation *s = aux->syscall;
    if (dse_aux_open_executable_issue(entry, aux) || !stage_self_fd((int32_t)s->result) ||
        g_stage_self_fd_epoch[s->result] != g_stage_syscall_ordinal ||
        !proc_executable_current()) return;
    g_proc_executable.fd = s->result;
    g_proc_executable.open_seq = s->seq_id;
    g_proc_executable.open_boundary = s->boundary_id;
    g_proc_executable.descriptor_epoch = g_stage_syscall_ordinal;
}

static void proc_executable_capture_mmap(InsnAux *aux) {
    const DseSyscallObservation *s = aux->syscall;
    if (!g_proc_executable.open_seq || !dse_aux_executable_mmap_shape(s) ||
        s->args[4] != g_proc_executable.fd || !stage_self_fd((int32_t)s->args[4]) ||
        g_stage_self_fd_epoch[s->args[4]] != g_proc_executable.descriptor_epoch ||
        g_proc_executable.size < DSE_PROC_EXE_PAGE_BYTES || !proc_executable_current()) return;
    uint8_t page[DSE_PROC_EXE_PAGE_BYTES];
    if (guest_read_bytes(s->result, page, sizeof(page)) &&
        !memcmp(page, g_proc_executable.bytes, sizeof(page)))
        (void)dse_aux_syscall_executable_mmap(g_aux, aux, g_main_image_object_id,
            g_proc_executable.open_seq, g_proc_executable.open_boundary, page);
}

static void stage_bind_open_descriptor(int32_t fd, const char *path, uint32_t flags,
                                       uint64_t ordinal) {
    if (fd < 0 || fd >= 64)
        return;
    g_stage_memfd_file[fd] = 0;
    g_stage_memfd_fd_epoch[fd] = g_stage_memfd_cursor[fd] = 0;
    g_stage_self_fd_epoch[fd] = fd >= 3 && ordinal && stage_readonly_self_path(path, flags)
                                  ? ordinal : 0;
}

static void stage_forget_descriptor(int32_t fd) {
    if (fd >= 0 && fd < 64) {
        g_stage_self_fd_epoch[fd] = 0;
        g_stage_memfd_file[fd] = 0;
        g_stage_memfd_fd_epoch[fd] = g_stage_memfd_cursor[fd] = 0;
    }
}

static unsigned stage_memfd_file(int32_t fd) {
    if (fd < 3 || fd >= 64 || !g_stage_memfd_fd_epoch[fd])
        return 0;
    unsigned file = g_stage_memfd_file[fd];
    return file && file < 32 && g_stage_memfd_files[file].valid ? file : 0;
}

/* The certificate is deliberately limited to a fresh file and the first
 * three syscall boundaries: create, resize and the single shared view. */
static void memfd_boundary_prepare(const TraceEntry *entry, const InsnAux *aux) {
    const DseSyscallObservation *s = aux->syscall;
    if (!s || !s->boundary_ordered || s->boundary_id != g_stage_syscall_ordinal) return;
    if (s->boundary_id == 1 && s->number == 356 &&
        (s->args[1] == 16 || s->args[1] == 17) && !dse_aux_memfd_issue(entry, aux) &&
        stage_memfd_file((int32_t)s->result) && g_stage_memfd_fd_epoch[s->result] == 1) {
        g_memfd_boundary = (DseMemfdBoundary){
            .create_seq = s->seq_id, .fd = s->result, .flags = s->args[1]};
    } else if (g_memfd_boundary.create_seq && s->boundary_id == 2 && s->number == 93 &&
               s->args[0] == g_memfd_boundary.fd && !s->result &&
               s->args[1] && s->args[1] <= DSE_MEMFD_BOUNDARY_PAGE_BYTES &&
               !dse_aux_ftruncate_issue(entry, aux)) {
        g_memfd_boundary.resize_seq = s->seq_id;
        g_memfd_boundary.size = s->args[1];
    } else if (g_memfd_boundary.resize_seq && s->boundary_id == 3 &&
               (s->number == 90 || s->number == 192)) {
        uint32_t map[6];
        if (dse_aux_ir_mmap_issue(entry, aux, map) || map[0] || map[1] != g_memfd_boundary.size ||
            map[2] != 3 || map[3] != 1 || map[4] != g_memfd_boundary.fd || map[5] || !s->result) return;
        g_memfd_boundary.mmap_seq = s->seq_id;
        g_memfd_boundary.address = s->result;
    }
}

static void memfd_boundary_before_write(InsnAux *aux) {
    DseSyscallObservation *s = aux->syscall;
    const DseMemfdBoundary *seed = &g_memfd_boundary;
    if (!seed->mmap_seq || s->boundary_id != DSE_MEMFD_BOUNDARY_WRITE_ORDINAL ||
        g_stage_syscall_ordinal != s->boundary_id || !s->write_valid ||
        s->args[0] != seed->fd || s->args[2] != seed->size ||
        page_size != DSE_MEMFD_BOUNDARY_PAGE_BYTES) return;
    uint64_t end = (uint64_t)seed->address + DSE_MEMFD_BOUNDARY_PAGE_BYTES;
    uint64_t source_end = (uint64_t)s->args[1] + seed->size;
    if (source_end > (UINT64_C(1) << 32) || (s->args[1] < end && seed->address < source_end)) return;
    unsigned file = stage_memfd_file((int32_t)seed->fd);
    const page_t *page = pages ? g_hash_table_lookup(pages, (gpointer)(uintptr_t)seed->address) : NULL;
    if (!file || !page || page->mapping_epoch != 3 || page->descriptor_epoch != 1 ||
        page->backing_kind != file + 2 || !page->backing_shared || page->backing_offset ||
        page->prot != 3 || page->write_count || g_stage_memfd_files[file].tail_dirty ||
        g_stage_memfd_files[file].size != seed->size || g_stage_memfd_cursor[seed->fd]) return;
    uint8_t observed[DSE_MEMFD_BOUNDARY_PAGE_BYTES];
    if (!guest_read_bytes(seed->address, observed, sizeof(observed)) ||
        memcmp(observed, zero_memfd_page, sizeof(observed))) return;
    s->memfd_boundary = *seed;
    s->memfd_boundary.write_seq = s->seq_id;
}

static void memfd_boundary_after_write(DseSyscallObservation *s) {
    DseMemfdBoundary *seed = &s->memfd_boundary;
    if (!seed->write_seq || s->invalid || !s->returned || s->result != seed->size ||
        !s->write_values || s->write_size != seed->size) return;
    uint8_t observed[DSE_MEMFD_BOUNDARY_PAGE_BYTES];
    seed->verified = guest_read_bytes(seed->address, observed, sizeof(observed)) &&
        !memcmp(observed, s->write_values, seed->size) &&
        !memcmp(observed + seed->size, zero_memfd_page, sizeof(observed) - seed->size);
}

static bool stage_memfd_live_mapping(unsigned file) {
    if (!file || !pages)
        return false;
    GHashTableIter iterator;
    gpointer value;
    g_hash_table_iter_init(&iterator, pages);
    while (g_hash_table_iter_next(&iterator, NULL, &value)) {
        const page_t *page = value;
        if (page->backing_kind == file + 2)
            return true;
    }
    return false;
}

static bool stage_memfd_private_mapping(unsigned file) {
    if (!file || !pages)
        return false;
    GHashTableIter iterator;
    gpointer value;
    g_hash_table_iter_init(&iterator, pages);
    while (g_hash_table_iter_next(&iterator, NULL, &value)) {
        const page_t *page = value;
        if (page->backing_kind == file + 2 && !page->backing_shared)
            return true;
    }
    return false;
}

static void stage_clear_page_store(page_t *page) {
    if (!page)
        return;
    g_clear_pointer(&page->wbitmap, g_free);
    g_clear_pointer(&page->inherited_writes, g_free);
    page->written = page->exec_after_write = false;
    page->producer_valid = false;
    page->guest_store_generation = 0;
}

/* A copied kernel interval may cover an old guest-written entry. Retain no
 * older interval from an overlapping file page, even if some bytes survived. */
static void stage_forget_file_store(unsigned file, uint64_t begin, uint64_t end,
                                    uint64_t content_epoch) {
    if (!file || file >= 32 || begin >= end)
        return;
    StageMemfd *state = &g_stage_memfd_files[file];
    for (unsigned i = 0; i < STAGE_MEMFD_MAX_PAGES; ++i)
        if ((uint64_t)i * 4096 < end && begin < (uint64_t)(i + 1) * 4096)
            stage_clear_page_store(state->store_pages[i]);
    if (!pages)
        return;
    GHashTableIter iterator;
    gpointer key, value;
    g_hash_table_iter_init(&iterator, pages);
    while (g_hash_table_iter_next(&iterator, &key, &value)) {
        page_t *page = value;
        if (page->backing_kind != file + 2 || !page->backing_shared)
            continue;
        page->backing_content_epoch = content_epoch;
        if (page->backing_offset >= end || begin >= page->backing_offset + page_size)
            continue;
        if (page->exec_seen || page->exec_after_write)
            phase1_invalidate((uint64_t)(uintptr_t)key, next_code_generation(),
                              "shared_file_kernel_write_to_code");
        stage_clear_page_store(page);
        page->gen_written = next_code_generation();
        page->exec_seen = false;
    }
}

/* Project file-coordinate provenance into an alias, preserving its independent
 * address, protection, mapping lifetime, descriptor lifetime and backing. */
static void stage_project_file_store(page_t *page, uint64_t address) {
    unsigned file = page->backing_kind >= 3 && page->backing_kind <= 33
                        ? page->backing_kind - 2 : 0;
    if (!file || page->backing_offset % TF_ELF_I386_PAGE_SIZE ||
        page->backing_offset >= STAGE_MEMFD_MAX_BYTES)
        return;
    const page_t *stored = g_stage_memfd_files[file].store_pages[page->backing_offset / TF_ELF_I386_PAGE_SIZE];
    if (!stored || !stored->written)
        return;
    page->written = true;
    page->write_count = stored->write_count;
    page->last_write = stored->last_write;
    page->gen_written = stored->gen_written;
    page->guest_store_generation = stored->guest_store_generation;
    page->wbitmap = stored->wbitmap ? g_memdup2(stored->wbitmap, page_size / 8U) : NULL;
    page->producer_valid = stored->producer_valid;
    page->producer_candidate_id = stored->producer_candidate_id;
    page->producer_begin = address + stored->producer_begin - page->backing_offset;
    page->producer_end = address + stored->producer_end - page->backing_offset;
    page->producer_write_pc = stored->producer_write_pc;
    page->producer_write_seq = stored->producer_write_seq;
    page->producer_write_generation = stored->producer_write_generation;
    page->producer_vcpu = stored->producer_vcpu;
    page->producer_writer_mapping_epoch = stored->producer_writer_mapping_epoch;
    page->exec_after_write = (page->prot & 4) != 0;
}

static bool stage_memfd_name(uint64_t address) {
    for (unsigned i = 0; i < 64; ++i) {
        uint8_t value;
        if (address > UINT32_MAX - i || !guest_read_bytes(address + i, &value, 1))
            return false;
        if (!value)
            return true;
    }
    return false;
}

static bool stage_preserve_mutable_owner(int64_t number, uint64_t first,
                                         uint64_t second, uint64_t third) {
    if (!is_i386)
        return false;
    uint32_t fd = (uint32_t)first;
    if (number == 356)
        return ((uint32_t)second <= 1 || (uint32_t)second == 16 || (uint32_t)second == 17) &&
               stage_memfd_name((uint32_t)first);
    unsigned file = stage_memfd_file((int32_t)fd);
    if (!file)
        return false;
    if (number == 6)
        return true;
    if (number == 19)
        return (uint32_t)third == 0 && (uint32_t)second <= STAGE_MEMFD_MAX_BYTES;
    if (number != 4 && number != 93)
        return false;
    bool live = stage_memfd_live_mapping(file);
    if (live && (number == 93 || !g_stage_shared_file_profile || stage_memfd_private_mapping(file)))
        return false;
    if (number == 93)
        return !g_stage_memfd_files[file].tail_dirty && (uint32_t)second <= STAGE_MEMFD_MAX_BYTES;
    if ((live || g_stage_memfd_files[file].tail_dirty) &&
        ((uint32_t)third > g_stage_memfd_files[file].size ||
                 g_stage_memfd_cursor[fd] > g_stage_memfd_files[file].size - (uint32_t)third))
        return false;
    return (uint32_t)third <= STAGE_MEMFD_MAX_BYTES && g_stage_memfd_cursor[fd] <= STAGE_MEMFD_MAX_BYTES &&
           (uint64_t)(uint32_t)second + (uint32_t)third <= (UINT64_C(1) << 32);
}

/* A bounded local shmem MS_SYNC has no byte or mapping effect. Only the
 * observed successful return authorizes retaining earlier STORE ancestry. */
static bool stage_preserve_msync_owner(int64_t number, uint64_t address,
                                        uint64_t size, uint64_t flags) {
    if (!is_i386 || !g_stage_shared_file_profile || number != 144 || !pages ||
        page_size != 4096 || address < 0x10000 || address > UINT32_MAX ||
        !size || size > STAGE_MEMFD_MAX_BYTES || flags != 4 || (address & 4095) ||
        address + size > (UINT64_C(1) << 32))
        return false;
    uint64_t end = (address + size + 4095) & ~UINT64_C(4095);
    for (uint64_t current = address; current < end; current += 4096) {
        const page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)current);
        unsigned file = page && page->backing_kind >= 3 && page->backing_kind <= 33
                            ? page->backing_kind - 2 : 0;
        if (!file || !page->backing_shared || !g_stage_memfd_files[file].valid ||
            !g_stage_memfd_files[file].size || (page->backing_offset & 4095) ||
            page->backing_offset + 4096 >
                ((g_stage_memfd_files[file].size + 4095) & ~UINT64_C(4095)))
            return false;
    }
    return true;
}

static void stage_pending_msync_return(int64_t number, int64_t returned) {
    if (!g_stage_pending_msync.active)
        return;
    bool supported = g_stage_pending_msync.supported;
    memset(&g_stage_pending_msync, 0, sizeof g_stage_pending_msync);
    if (number != 144 || !supported || (uint32_t)returned) {
        stage_clear_producers();
        tf_phase1_profile_lost(&g_phase1, "shared_file_msync_unsupported");
        return;
    }
    g_stage_tail_file_profile = true;
}

static void stage_pending_mutable_begin(int64_t number, uint64_t first,
                                        uint64_t second, uint64_t third) {
    memset(&g_stage_pending_mutable, 0, sizeof(g_stage_pending_mutable));
    if (!is_i386 || (number != 356 && number != 4 && number != 93 && number != 19))
        return;
    /* Ordinary stdout writes remain outside this bounded file profile. */
    if (number != 356 && !g_stage_memfd_file[(uint32_t)first < 64 ? (uint32_t)first : 0])
        return;
    g_stage_pending_mutable.active = true;
    g_stage_pending_mutable.supported = stage_preserve_mutable_owner(number, first, second, third);
    g_stage_pending_mutable.number = number;
    g_stage_pending_mutable.args[0] = (uint32_t)first;
    g_stage_pending_mutable.args[1] = (uint32_t)second;
    g_stage_pending_mutable.args[2] = (uint32_t)third;
    g_stage_pending_mutable.ordinal = g_stage_syscall_ordinal;
}

static void stage_poison_memfd(unsigned file) {
    if (!file || file >= 32)
        return;
    g_stage_memfd_files[file].valid = false;
    if (pages) {
        GHashTableIter iterator;
        gpointer value;
        g_hash_table_iter_init(&iterator, pages);
        while (g_hash_table_iter_next(&iterator, NULL, &value)) {
            page_t *page = value;
            if (page->backing_kind == file + 2) {
                page->backing_kind = 2;
                page->descriptor_epoch = page->backing_content_epoch = 0;
            }
        }
    }
    for (GList *item = oep_cands; item; item = item->next) {
        oep_cand_t *candidate = item->data;
        if (candidate->backing_kind == file + 2)
            candidate->stale = true;
    }
    stage_clear_producers();
}

static void stage_pending_mutable_return(int64_t number, int64_t returned) {
    if (!g_stage_pending_mutable.active)
        return;
    bool supported = g_stage_pending_mutable.supported;
    uint32_t first = (uint32_t)g_stage_pending_mutable.args[0];
    uint32_t second = (uint32_t)g_stage_pending_mutable.args[1];
    uint32_t third = (uint32_t)g_stage_pending_mutable.args[2];
    uint64_t ordinal = g_stage_pending_mutable.ordinal;
    bool matches = number == g_stage_pending_mutable.number;
    g_stage_pending_mutable.active = false;
    uint32_t result = (uint32_t)returned;
    unsigned file = first < 64 ? g_stage_memfd_file[first] : 0;
    if (matches && file && result < UINT32_C(0xfffff001) &&
        ((number == 93 && second > STAGE_MEMFD_MAX_BYTES) ||
         (number == 19 && third == 0 && result > STAGE_MEMFD_MAX_BYTES) ||
         (number == 4 && (third > STAGE_MEMFD_MAX_BYTES ||
                          g_stage_memfd_cursor[first] + result > STAGE_MEMFD_MAX_BYTES)))) {
        stage_poison_memfd(file);
        tf_phase1_profile_lost(&g_phase1, "memfd_byte_budget_exceeded");
        return;
    }
    if (!matches || !supported || result >= UINT32_C(0xfffff001)) {
        stage_poison_memfd(file);
        stage_clear_producers();
        tf_phase1_profile_lost(&g_phase1, "mutable_file_effect_unsupported");
        return;
    }
    if (number == 356) {
        if (result < 3 || result >= 64 || g_stage_self_fd_epoch[result] ||
            g_stage_memfd_file[result] || g_stage_next_memfd_file >= 32 || !ordinal) {
            stage_clear_producers();
            tf_phase1_profile_lost(&g_phase1, "mutable_file_descriptor_identity");
            return;
        }
        file = g_stage_next_memfd_file++;
        g_stage_memfd_file[result] = file;
        g_stage_memfd_fd_epoch[result] = ordinal;
        g_stage_memfd_cursor[result] = 0;
        g_stage_memfd_files[file] = (StageMemfd){.valid=true, .size=0, .content_epoch=ordinal};
        g_stage_mutable_file_profile = g_stage_file_mapping_profile = true;
        if (second == 16 || second == 17)
            g_stage_shared_file_profile = true;
        g_stage_mapping_identity = true;
        return;
    }
    if (!file || file >= 32 || !g_stage_memfd_files[file].valid) {
        stage_clear_producers();
        tf_phase1_profile_lost(&g_phase1, "mutable_file_lifetime_lost");
        return;
    }
    StageMemfd *state = &g_stage_memfd_files[file];
    if (number == 19 && third == 0 && result == second) {
        g_stage_memfd_cursor[first] = result;
        return;
    }
    if (number == 93 && !result) {
        if (state->size != second) {
            stage_forget_file_store(file, MIN(state->size, second), STAGE_MEMFD_MAX_BYTES, ordinal);
            state->size = second;
            state->content_epoch = ordinal;
        }
        return;
    }
    if (number == 4 && result <= third) {
        if (result) {
            stage_forget_file_store(file, g_stage_memfd_cursor[first],
                                    g_stage_memfd_cursor[first] + result, ordinal);
            g_stage_memfd_cursor[first] += result;
            if (state->size < g_stage_memfd_cursor[first])
                state->size = g_stage_memfd_cursor[first];
            state->content_epoch = ordinal;
        }
        return;
    }
    stage_poison_memfd(file);
    tf_phase1_profile_lost(&g_phase1, "mutable_file_return_contract");
}

static bool stage_preserve_file_owner(int64_t number, uint64_t first, uint64_t second) {
    if (!is_i386)
        return false;
    if (number == 6)
        return stage_self_fd((int32_t)(uint32_t)first);
    if (number == 5 && (uint32_t)second == 0) {
        static const char self[] = "/proc/self/exe";
        uint8_t path[sizeof self];
        return (uint32_t)first <= UINT32_MAX - sizeof self &&
               guest_read_bytes((uint32_t)first, path, sizeof path) &&
               !memcmp(path, self, sizeof self);
    }
    return false;
}

static int stage_backing_file_id(unsigned kind) {
    return kind == 1 ? 0 : kind == 2 ? -2 :
           kind >= 3 && kind <= 33 ? (int)kind - 2 : -1;
}

static void stage_mapping_backing(page_t *page, const pending_mmap_t *pending,
                                  uint64_t page_delta) {
    page->backing_kind = 0;
    page->backing_shared = false;
    page->backing_offset = page->descriptor_epoch = page->backing_content_epoch = 0;
    if ((pending->syscall_num != 90 && pending->syscall_num != 192) ||
        (pending->flags & GUEST_MAP_ANONYMOUS))
        return;
    g_stage_file_mapping_profile = true;
    page->backing_kind = stage_self_fd(pending->fd) ? 1 : 2;
    if (pending->fd >= 3 && pending->fd < 64) {
        unsigned file = g_stage_memfd_file[pending->fd];
        if (file && file < 32 && g_stage_memfd_files[file].valid &&
            g_stage_memfd_fd_epoch[pending->fd]) {
            page->backing_kind = file + 2;
            page->backing_shared = (pending->flags & 3U) == 1U;
            if (page->backing_shared)
                g_stage_shared_file_profile = true;
            page->descriptor_epoch = g_stage_memfd_fd_epoch[pending->fd];
            page->backing_content_epoch = g_stage_memfd_files[file].content_epoch;
        }
    }
    if (pending->offset > UINT64_MAX - page_delta) {
        page->backing_kind = 2;
        page->descriptor_epoch = page->backing_content_epoch = 0;
        tf_phase1_profile_lost(&g_phase1, "file_mapping_offset_overflow");
        return;
    }
    page->backing_offset = pending->offset + page_delta;
    if (page->backing_kind == 1)
        page->descriptor_epoch = g_stage_self_fd_epoch[pending->fd];
}

static void stage_reset_mapping_page(page_t *page, int prot, uint64_t mapping_epoch) {
    g_free(page->wbitmap);
    g_free(page->inherited_writes);
    g_free(page->wx_access);
    memset(page, 0, sizeof(*page));
    page->prot = prot;
    page->mapping_epoch = mapping_epoch;
}

static void apply_pending_mmap(const pending_mmap_t *pending, uint64_t mapped_addr) {
    if (!pending || !pending->active || pending->size == 0) {
        return;
    }
    if (page_size == 0 || (page_size & (page_size - 1U)) != 0) {
        fprintf(stderr, "[MMAP] invalid page size: 0x%lx\n", (unsigned long)page_size);
        return;
    }
    if ((pending->size - 1U) > UINT64_MAX - mapped_addr) {
        fprintf(stderr,
                "[MMAP] range overflow:"
                " addr=0x%lx size=0x%lx\n",
                (unsigned long)mapped_addr, (unsigned long)pending->size);
        return;
    }
    const char *name = pending->syscall_num == 45 ? "brk-grow" :
                       pending->syscall_num == 192 ? "mmap2" : "mmap";
    fprintf(stderr,
            "[SYSCALL] %s"
            " requested=0x%lx"
            " mapped=0x%lx"
            " size=0x%lx"
            " prot=0x%x"
            " flags=0x%x"
            " fd=%d"
            " offset=0x%lx\n",
            name, (unsigned long)pending->requested_addr, (unsigned long)mapped_addr,
            (unsigned long)pending->size, pending->prot, pending->flags, pending->fd,
            (unsigned long)pending->offset);
    if ((pending->flags & 3U) == 1U) {
        unsigned file = stage_memfd_file(pending->fd);
        uint64_t rounded = (pending->size + 4095U) & ~UINT64_C(4095);
        bool supported = is_i386 && page_size == 4096 && file &&
            pending->size <= STAGE_MEMFD_MAX_BYTES && pending->prot <= 7 && (pending->prot & 1) &&
            (pending->flags == 1 || pending->flags == 0x11) && !(pending->offset & 4095) &&
            pending->offset < g_stage_memfd_files[file].size &&
            pending->offset + rounded <= ((g_stage_memfd_files[file].size + 4095) & ~UINT64_C(4095));
        if (!supported) {
            stage_clear_producers();
            tf_phase1_profile_lost(&g_phase1, g_phase1.follow_fork ?
                                  "unsupported_fork_memory_mapping" : "shared_file_mapping_unsupported");
            return;
        }
        g_stage_shared_file_profile = true;
    }
    lib_update_mapping((uint32_t)pending->fd, mapped_addr, pending->size);
    uint64_t page_mask = (uint64_t)page_size - 1U;
    uint64_t last_addr = mapped_addr + pending->size - 1U;
    uint64_t page_start = mapped_addr & ~page_mask;
    uint64_t page_last = last_addr & ~page_mask;
    uint64_t mapped_size = (page_last - page_start) + (uint64_t)page_size;
    shadow_untaint_range(g_shadow, page_start, mapped_size);
    bool anonymous_mapping = (pending->flags & GUEST_MAP_ANONYMOUS) != 0 || pending->fd < 0;

    if (!anonymous_mapping && fd_is_taint_source(pending->fd)) {
        if (!shadow_taint_range(g_shadow, mapped_addr, pending->size, 0)) {
            fprintf(stderr,
                    "[DTA] failed to taint"
                    " file-backed mmap"
                    " addr=0x%lx"
                    " size=0x%lx"
                    " fd=%d\n",
                    (unsigned long)mapped_addr, (unsigned long)pending->size, pending->fd);
        } else {
            g_taint_seen = true;
        }
    }
    bool fixed = (pending->flags & GUEST_MAP_FIXED) != 0;
    bool private_anonymous = false;
    if (pending->syscall_num == 90 || pending->syscall_num == 192) {
        if (!pending->syscall_ordinal) {
            tf_phase1_profile_lost(&g_phase1, "mapping_syscall_identity_missing");
            return;
        }
        g_stage_mapping_identity = true;
        private_anonymous = (pending->flags & (GUEST_MAP_ANONYMOUS | 3U)) ==
                            (GUEST_MAP_ANONYMOUS | GUEST_MAP_PRIVATE);
    }
    stage_invalidate_mapping_range(page_start, mapped_size);
    uint32_t remap_generation = 0;
    for (uint64_t addr = page_start;; addr += page_size) {
        gpointer key = (gpointer)(uintptr_t)addr;
        page_t *page = g_hash_table_lookup(pages, key);
        uint32_t previous_generation = page ? page->gen_written : 0;
        if (page) {
            if (page->exec_seen || page->exec_after_write)
                phase1_invalidate(addr, next_code_generation(), "executed_mapping_replaced");
            /* Replacement destroys old entry coverage and producer cells. */
            stage_reset_mapping_page(page, pending->prot, pending->syscall_ordinal);
        } else {
            page = g_new0(page_t, 1);
            page->prot = pending->prot;
            g_hash_table_insert(pages, key, page);
        }
        page->mapping_epoch = pending->syscall_ordinal;
        page->private_anonymous_mmap = private_anonymous;
        if (addr == mapped_addr && pending->requested_addr == mapped_addr && private_anonymous &&
            pending->flags == (GUEST_MAP_FIXED | GUEST_MAP_PRIVATE | GUEST_MAP_ANONYMOUS) &&
            pending->prot == 3 && pending->fd == -1 && !pending->offset)
            page->fixed_rw_length = pending->size;
        page->track_wx_access = g_phase1.capture_at_entry && is_i386 && page_size == TF_ELF_I386_PAGE_SIZE &&
                                private_anonymous && fixed && pending->prot == 7;
        if (private_anonymous && pending->prot == 3 && pending->stage_owner) {
            page->mapping_owner = pending->stage_owner;
            page->mapping_begin = page_start;
            page->mapping_end = page_last + page_size;
        }
        stage_mapping_backing(page, pending, addr - page_start);
        if (fixed || ((pending->prot & 0x4) && g_hash_table_contains(unmapped_pages, key))) {
            if (pending->prot & 0x4)
                page->dyn_exec = true;
            if (remap_generation == 0) {
                remap_generation = next_code_generation();
            }
            page->gen_written = remap_generation;
            if (fixed) {
                page->exec_after_write = false;
                fprintf(stderr, "[DSE-MMAP-GENERATION] base=0x%" PRIx64
                        " previous=%u current=%u prot=%u\n",
                        addr, previous_generation, remap_generation, pending->prot);
            }
            if (g_layer_has_cand) {
                g_layer_dirty = true;
            }
        }
        if (g_stage_shared_file_profile)
            stage_project_file_store(page, addr);
        if (addr == page_last) {
            break;
        }
    }
}

static void apply_pending_mprotect(const pending_mmap_t *pending) {
    if (!pending || !pending->active || pending->size == 0) {
        return;
    }
    if (page_size == 0 || (page_size & (page_size - 1U)) != 0) {
        fprintf(stderr, "[MPROTECT] invalid page size: 0x%lx\n", (unsigned long)page_size);
        return;
    }

    uint64_t addr = pending->requested_addr;
    uint64_t size = pending->size;
    int prot = pending->prot;
    if (size > UINT64_MAX - addr || addr + size > UINT64_MAX - (page_size - 1U)) {
        fprintf(stderr,
                "[MPROTECT] range overflow:"
                " addr=0x%lx size=0x%lx\n",
                (unsigned long)addr, (unsigned long)size);
        return;
    }
    uint64_t page_mask = (uint64_t)page_size - 1U;
    uint64_t page_start = addr & ~page_mask;
    uint64_t page_end = (addr + size + page_size - 1U) & ~page_mask;
    fprintf(stderr, "[SYSCALL] mprotect(0x%lx, 0x%lx, prot=0x%x)\n", (unsigned long)addr,
            (unsigned long)size, prot);

    uint32_t remap_generation = 0;
    for (uint64_t page_addr = page_start; page_addr < page_end; page_addr += page_size) {
        gpointer key = (gpointer)(uintptr_t)page_addr;
        page_t *page = g_hash_table_lookup(pages, key);
        if (page) {
            page->prot = prot;
            page->prot_from_initial_load = false;
            page->protection_epoch = pending->stage_owner &&
                pending->stage_owner == page->mapping_owner &&
                page->mapping_begin == page_start && page->mapping_end == page_end
                ? pending->syscall_ordinal : 0;
            page->protection_seq = page->protection_epoch ? pending->trace_seq : 0;
        } else {
            page = g_new0(page_t, 1);
            page->prot = prot;
            g_hash_table_insert(pages, key, page);
        }
        if (page->written && (prot & 0x4)) {
            page->exec_after_write = true;
        }
        if ((prot & 0x4) && g_hash_table_contains(unmapped_pages, key)) {
            page->dyn_exec = true;
            if (remap_generation == 0) {
                remap_generation = next_code_generation();
            }
            page->gen_written = remap_generation;
            if (g_layer_has_cand) {
                g_layer_dirty = true;
            }
        }
    }
}

static void stage_note_cleanup_unmap(const TraceEntry *syscall, uint64_t first,
                                     uint64_t last) {
    const oep_cand_t *tail = g_active_candidate;
    if (!syscall || !is_i386 || !g_phase1.enabled || !g_main_known || page_size != 4096 ||
        !tail || !tail->code_page_bytes || tail->stale || tail->superseded ||
        tail->epoch != g_phase1.epoch || tail->epoch == UINT64_MAX ||
        tail->observed_seq > UINT64_MAX - 4 || syscall->seq_id != tail->observed_seq ||
        syscall->seq_id != g_phase1.trace_seq || syscall->vcpu_index != tail->vcpu ||
        syscall->pc != tail->addr || syscall->size != 2 ||
        syscall->instr_bytes[0] != 0xcd || syscall->instr_bytes[1] != 0x80 ||
        tail->addr < g_main_lo || tail->addr >= g_main_hi ||
        tail->addr - tail->code_page > page_size - syscall->size ||
        (first < g_main_hi && last + page_size > g_main_lo))
        return;

    uint64_t source_page = tail->jump_site & ~((uint64_t)page_size - 1U);
    if (!tail->jump_site || source_page < first || source_page > last)
        return;
    const page_t *source = g_hash_table_lookup(pages, (gpointer)(uintptr_t)source_page);
    if (!source || !source->exec_seen || !(source->prot & 0x4))
        return;
    g_cleanup_transfer.candidate_id = tail->candidate_id;
    g_cleanup_transfer.unmapped_page = source_page;
    g_cleanup_transfer.jmp_eax = false;
    g_cleanup_transfer.target = 0;
}

static void apply_pending_munmap(const pending_mmap_t *pending, const TraceEntry *syscall) {
    if (!pending || !pending->active || pending->size == 0) {
        return;
    }
    if (page_size == 0 || (page_size & (page_size - 1)) != 0) {
        fprintf(stderr, "[MUNMAP] invalid page size: 0x%lx\n", (unsigned long)page_size);
        return;
    }

    uint64_t addr = pending->requested_addr;
    uint64_t size = pending->size;
    if ((size - 1) > UINT64_MAX - addr) {
        fprintf(stderr, "[MUNMAP] range overflow: addr=0x%lx size=0x%lx\n", (unsigned long)addr,
                (unsigned long)size);
        return;
    }
    uint64_t page_mask = (uint64_t)page_size - 1;
    uint64_t last_addr = addr + size - 1;
    uint64_t page_start = addr & ~page_mask;
    uint64_t page_last = last_addr & ~page_mask;
    uint64_t unmapped_size = (page_last - page_start) + (uint64_t)page_size;

    stage_note_cleanup_unmap(syscall, page_start, page_last);
    stage_invalidate_mapping_range(page_start, unmapped_size);
    shadow_untaint_range(g_shadow, page_start, unmapped_size);

    for (uint64_t page_addr = page_start;; page_addr += page_size) {
        gpointer key = (gpointer)(uintptr_t)page_addr;
        g_hash_table_add(unmapped_pages, key);

        page_t *p = g_hash_table_lookup(pages, key);
        if (p) {
            if (p->exec_seen || p->exec_after_write)
                phase1_invalidate(page_addr, next_code_generation(), "executed_mapping_unmapped");
            /* The table owns both page and bitmap. Never unmap guest RAM. */
            g_hash_table_remove(pages, key);
        }
        if (page_addr == page_last) {
            break;
        }
    }

    fprintf(stderr, "[SYSCALL] %s(0x%lx, 0x%lx)\n",
            pending->syscall_num == 45 ? "brk-shrink" : "munmap", (unsigned long)addr, (unsigned long)size);
}

static ProvResourceId ensure_file_resource(file_dep_t *file, uint32_t roles) {
    if (!file || !file->path || !g_prov_registry) {
        return PROV_RESOURCE_ID_INVALID;
    }
    bool is_main_image = g_main_image_path && g_main_image_object_id != 0 &&
                         strcmp(file->path, g_main_image_path) == 0;
    if (is_main_image) {
        file->resource_object_id = g_main_image_object_id;
        roles |= PROV_RESOURCE_ROLE_MAIN_IMAGE;
    }
    if (file->resource_object_id == 0) {
        if (g_next_resource_object_id == 0) {
            fprintf(stderr, "[PROV] file object-id space exhausted\n");
            return PROV_RESOURCE_ID_INVALID;
        }
        file->resource_object_id = g_next_resource_object_id++;
    }
    ProvResourceKey key = {.kind = PROV_RESOURCE_FILE,
                           .scope_id = g_analysis_scope_id,
                           .object_id = file->resource_object_id,
                           .semantic_version = 0};
    ProvResourceId resource_id = prov_resource_intern(g_prov_registry, &key, file->path, roles);
    if (resource_id != PROV_RESOURCE_ID_INVALID) {
        file->resource_id = resource_id;
    }
    return resource_id;
}

static file_dep_t *add_file_dep(const char *path, bool is_lib) {
    if (!path || !*path) {
        return NULL;
    }
    uint32_t roles = is_lib ? PROV_RESOURCE_ROLE_LIBRARY_IMAGE : PROV_RESOURCE_ROLE_FUZZ_INPUT;
    for (GList *node = file_deps; node; node = node->next) {
        file_dep_t *file = node->data;
        if (!file->path || strcmp(file->path, path) != 0) {
            continue;
        }
        if (is_lib)
            file->taint_source = false;
        (void)ensure_file_resource(file, roles);
        return file;
    }
    file_dep_t *file = g_try_new0(file_dep_t, 1);
    if (!file)
        return NULL;
    file->path = g_strdup(path);
    if (!file->path) {
        g_free(file);
        return NULL;
    }
    file->write = false;
    file->taint_source = !is_lib;
    file->resource_id = PROV_RESOURCE_ID_INVALID;
    (void)ensure_file_resource(file, roles);

    file_deps = g_list_append(file_deps, file);
    if (is_lib && !strstr(path, ".cache")) {
        for (GList *node = lib_deps; node; node = node->next) {
            lib_mapping_t *mapping = node->data;
            if (mapping->path && strcmp(mapping->path, path) == 0) {
                return file;
            }
        }
        lib_mapping_t *mapping = g_try_new0(lib_mapping_t, 1);
        if (mapping) {
            mapping->path = g_strdup(path);
            if (mapping->path) {
                lib_deps = g_list_append(lib_deps, mapping);
            } else {
                g_free(mapping);
            }
        }
    }
    return file;
}

static oep_cand_t *stage_candidate_by_id(uint64_t id) {
    if (!id)
        return NULL;
    for (GList *l = oep_cands; l; l = l->next) {
        oep_cand_t *candidate = l->data;
        if (candidate->candidate_id == id)
            return candidate;
    }
    return NULL;
}

static bool stage_entry_covered(const page_t *page, uint64_t pc, uint32_t size) {
    return page && page->producer_valid && size && size <= MAX_INSN_BYTES &&
           pc <= UINT64_MAX - size && pc >= page->producer_begin &&
           pc + size <= page->producer_end;
}

static bool stage_is_new_entry(const page_t *page, uint64_t pc, uint32_t size,
                                 uint64_t seq, bool unpacked, bool adjacent_transfer) {
    if (!page || !unpacked || !adjacent_transfer || !seq)
        return false;
    if (!page->candidate_seen)
        return !page->exec_seen;
    /* A page already represented by a candidate needs a later code-writing
     * occurrence covering this whole entry instruction. Clearing exec_seen
     * after an unrelated write elsewhere on the page must not reuse old entry
     * bitmap bits or identify an earlier same-PC generation as a new stage. */
    return page->gen_written > page->candidate_generation &&
           page->gen_written != UINT32_MAX &&
           stage_entry_covered(page, pc, size) &&
           page->producer_write_seq > page->candidate_seq &&
           page->producer_write_seq < seq;
}

static oep_cand_t *stage_owner_for_instruction(const InsnExecCtx *instruction,
                                               uint64_t seq, uint32_t vcpu) {
    oep_cand_t *owner = g_active_candidate;
    if (!owner || !owner->code_page_bytes || owner->vcpu != vcpu || !instruction ||
        !instruction->size || instruction->size > MAX_INSN_BYTES ||
        instruction->pc < owner->code_page ||
        instruction->pc - owner->code_page > page_size - instruction->size ||
        !seq || seq < owner->observed_seq)
        return NULL;
    if (g_stage_mapping_identity) {
        const page_t *mapped = pages ? g_hash_table_lookup(pages,
            (gpointer)(uintptr_t)owner->code_page) : NULL;
        if (!mapped || mapped->mapping_epoch != owner->mapping_epoch)
            return NULL;
    }
    const TraceEntry *entry = trace_find_seq(g_trace, seq, NULL);
    if (!entry || entry->vcpu_index != vcpu || entry->pc != instruction->pc ||
        entry->size != instruction->size ||
        entry->code_generation != instruction->code_generation ||
        memcmp(entry->instr_bytes, instruction->instr_bytes, instruction->size) ||
        memcmp(owner->code_page_bytes + (instruction->pc - owner->code_page),
               instruction->instr_bytes, instruction->size))
        return NULL;
    uint8_t current[MAX_INSN_BYTES];
    if (!guest_read_bytes(instruction->pc, current, instruction->size) ||
        memcmp(current, instruction->instr_bytes, instruction->size))
        return NULL;
    return owner;
}

static uint64_t stage_mapping_syscall_owner(unsigned int vcpu) {
    if (!g_phase1.capture_at_entry || !is_i386 || !g_trace || !g_active_candidate ||
        g_active_candidate->stale || g_active_candidate->epoch != g_phase1.epoch)
        return 0;
    const TraceEntry *entry = trace_find_seq(g_trace, g_phase1.trace_seq, NULL);
    if (!entry || entry->pc != g_phase1.pc || entry->size != 2 ||
        entry->instr_bytes[0] != 0xcd || entry->instr_bytes[1] != 0x80)
        return 0;
    InsnExecCtx ctx = {.pc = entry->pc, .size = entry->size,
                      .code_generation = entry->code_generation};
    memcpy(ctx.instr_bytes, entry->instr_bytes, entry->size);
    const oep_cand_t *owner = stage_owner_for_instruction(&ctx, g_phase1.trace_seq, vcpu);
    return owner ? owner->candidate_id : 0;
}

/* A tail may unmap the executable page that entered it, restore registers
 * and return into older written bytes on its own page. This observation
 * admits a fresh candidate after normal invalidation, without a STORE edge. */
static bool stage_cleanup_entry(const InsnExecCtx *instruction, const page_t *page,
                                uint64_t seq, uint32_t vcpu, bool adjacent_transfer) {
    if (!g_cleanup_transfer.candidate_id)
        return false;
    const oep_cand_t *tail = g_active_candidate;
    /* The old verdict is stale, but its page snapshot can still match live code. */
    if (!tail || tail->candidate_id != g_cleanup_transfer.candidate_id ||
        !tail->stale || g_phase1.epoch != tail->epoch + 1 ||
        stage_owner_for_instruction(instruction, seq, vcpu) != tail) {
        g_cleanup_transfer.candidate_id = 0;
        return false;
    }

    uint64_t offset = seq - tail->observed_seq;
    const uint8_t *bytes = instruction->instr_bytes;
    if (offset == 1 && instruction->pc == tail->addr + 2 &&
        instruction->size == 1 && bytes[0] == 0x61)
        return false; /* POPAL */
    if (offset == 2 && instruction->pc == tail->addr + 3 &&
        instruction->size == 1 && (bytes[0] == 0xc3 || bytes[0] == 0x58)) {
        g_cleanup_transfer.jmp_eax = bytes[0] == 0x58; /* RET or POP EAX */
        return false;
    }
    bool jmp_eax = g_cleanup_transfer.jmp_eax;
    if (offset == 3 && jmp_eax && instruction->pc == tail->addr + 4 &&
        instruction->size == 3 && bytes[0] == 0x3e && bytes[1] == 0xff && bytes[2] == 0xe0 &&
        dse_read_reg(DTA_REG_RAX, &g_cleanup_transfer.target))
        return false; /* JMP DS:EAX */

    g_cleanup_transfer.candidate_id = 0;
    uint64_t transfer_pc = tail->addr + (jmp_eax ? 4 : 3);
    uint64_t target_end = instruction->pc + instruction->size;
    if (offset != (jmp_eax ? 4U : 3U) || !page || !page->wbitmap ||
        page->mapping_epoch != tail->mapping_epoch ||
        page->gen_written != tail->code_generation || !adjacent_transfer ||
        prev_jump_owner_id != tail->candidate_id || prev_jump_site != transfer_pc ||
        (jmp_eax ? (prev_target_reg != DTA_REG_RAX ||
                    instruction->pc != (uint32_t)g_cleanup_transfer.target) : !prev_mem_target_valid) ||
        instruction->pc < g_main_lo || target_end > g_main_hi ||
        (instruction->pc < transfer_pc + (jmp_eax ? 3 : 1) && target_end > tail->addr))
        return false;

    /* A dynamic-exec flag or a single written byte is insufficient here. */
    size_t first = instruction->pc - tail->code_page;
    for (size_t byte = first; byte < first + instruction->size; ++byte)
        if (!(page->wbitmap[byte >> 3] & (1U << (byte & 7U))))
            return false;
    char *payload = g_strdup_printf("{\"source_candidate_id\":%" PRIu64
        ",\"unmap_seq\":%" PRIu64 ",\"unmapped_page\":%" PRIu64
        ",\"transfer_seq\":%" PRIu64 ",\"address\":%" PRIu64 ",\"transfer\":\"%s\"}",
        tail->candidate_id, tail->observed_seq, g_cleanup_transfer.unmapped_page,
        prev_jump_seq_id, instruction->pc, jmp_eax ? "jmp_eax" : "ret");
    tf_phase1_event(&g_phase1, "oep_cleanup_transfer_observed", "observed", NULL, payload);
    g_free(payload);
    return true;
}

static void stage_record_write(page_t *page, uint64_t address, uint32_t size,
                                const oep_cand_t *owner, const InsnExecCtx *writer,
                                uint64_t seq, uint32_t generation, uint32_t vcpu) {
    if (!page || !size || address > UINT64_MAX - size || !seq || !generation ||
        generation == UINT32_MAX || !writer) {
        if (page)
            page->producer_valid = false;
        return;
    }
    if (owner && owner == g_repeat_candidate)
        stage_publish_repeat(); /* A producer ID may escape into another page. */
    uint64_t id = owner ? owner->candidate_id : 0;
    uint64_t end = address + size;
    if (page->producer_valid && page->producer_candidate_id == id &&
        page->producer_vcpu == vcpu && address <= page->producer_end &&
        end >= page->producer_begin) {
        if (address < page->producer_begin)
            page->producer_begin = address;
        if (end > page->producer_end)
            page->producer_end = end;
    } else {
        page->producer_begin = address;
        page->producer_end = end;
    }
    page->producer_valid = true;
    page->producer_candidate_id = id;
    page->producer_write_pc = writer->pc;
    page->producer_write_seq = seq;
    page->producer_write_generation = generation;
    page->producer_vcpu = vcpu;
    const page_t *writer_page = pages ? g_hash_table_lookup(pages,
        (gpointer)(uintptr_t)(writer->pc & ~((uint64_t)page_size - 1U))) : NULL;
    page->producer_writer_mapping_epoch = writer_page ? writer_page->mapping_epoch : 0;
}

static oep_cand_t *stage_candidate_parent(const page_t *page, uint64_t pc,
                                          uint32_t size, uint64_t seq, uint32_t vcpu) {
    if (!stage_entry_covered(page, pc, size) || !page->producer_candidate_id ||
        !prev_jump_pending || !prev_jump_owner_id ||
        prev_jump_owner_id != page->producer_candidate_id ||
        page->producer_vcpu != vcpu || !prev_jump_seq_id ||
        prev_jump_seq_id == UINT64_MAX || prev_jump_seq_id + 1 != seq ||
        page->producer_write_seq >= prev_jump_seq_id ||
        !page->producer_write_generation || page->producer_write_generation == UINT32_MAX ||
        page->producer_write_generation != page->gen_written ||
        (prev_mem_target_valid && (uint32_t)pc != (uint32_t)prev_mem_target_value))
        return NULL;
    oep_cand_t *parent = stage_candidate_by_id(page->producer_candidate_id);
    return parent && (!g_stage_tail_file_profile || parent->guest_store_generation) &&
           parent->vcpu == vcpu && parent->observed_seq <= page->producer_write_seq &&
           (!g_stage_mapping_identity ||
            page->producer_writer_mapping_epoch == parent->mapping_epoch) &&
           (parent->addr != pc || page->gen_written > parent->code_generation)
               ? parent : NULL;
}

static void stage_clear_producers(void) {
    if (pages) {
        GHashTableIter iter;
        gpointer value;
        g_hash_table_iter_init(&iter, pages);
        while (g_hash_table_iter_next(&iter, NULL, &value))
            ((page_t *)value)->producer_valid = false;
    }
    for (unsigned file = 1; file < 32; ++file)
        for (unsigned i = 0; i < STAGE_MEMFD_MAX_PAGES; ++i)
            if (g_stage_memfd_files[file].store_pages[i])
                g_stage_memfd_files[file].store_pages[i]->producer_valid = false;
    g_active_candidate = NULL;
    prev_jump_owner_id = 0;
    g_cleanup_transfer.candidate_id = 0;
}

/* Destroyed target or writer lifetimes cannot lend ownership to new bytes. */
static void stage_invalidate_mapping_range(uint64_t address, uint64_t size) {
    if (!size || address > UINT64_MAX - size) {
        stage_clear_producers();
        return;
    }
    uint64_t end = address + size;
    if (pages) {
        GHashTableIter iter; gpointer key, value;
        g_hash_table_iter_init(&iter, pages);
        while (g_hash_table_iter_next(&iter, &key, &value)) {
            uint64_t base = (uint64_t)(uintptr_t)key;
            page_t *page = value;
            if ((base < end && address < base + page_size) ||
                (page->producer_write_pc >= address && page->producer_write_pc < end))
                page->producer_valid = false;
        }
    }
    for (unsigned file = 1; file < 32; ++file)
        for (unsigned i = 0; i < STAGE_MEMFD_MAX_PAGES; ++i) {
            page_t *stored = g_stage_memfd_files[file].store_pages[i];
            if (stored && stored->producer_write_pc >= address && stored->producer_write_pc < end)
                stored->producer_valid = false;
        }
    if (g_active_candidate && g_active_candidate->code_page < end &&
        address < g_active_candidate->code_page + page_size) {
        g_active_candidate = NULL;
        prev_jump_owner_id = 0;
    }
}

/* Shared STORE callbacks describe one actual guest STORE, regardless of the
 * number of virtual aliases. Use the same ordinal and code generation for all
 * aliases; never manufacture additional STORE occurrences while mirroring. */
static void stage_record_shared_store(page_t *source, uint64_t source_address, uint32_t size,
                                       const oep_cand_t *owner, const InsnExecCtx *writer,
                                       uint64_t seq, uint32_t generation, uint32_t vcpu) {
    unsigned file = source->backing_kind >= 3 && source->backing_kind <= 33
                        ? source->backing_kind - 2 : 0;
    uint64_t offset = source->backing_offset + (source_address & 4095U);
    uint64_t logical = file ? g_stage_memfd_files[file].size : 0;
    uint64_t cache_end = (logical + 4095) & ~UINT64_C(4095);
    if (!file || !g_stage_memfd_files[file].valid || stage_memfd_private_mapping(file) ||
        !logical || offset > cache_end || size > cache_end - offset ||
        page_size != 4096 || (source->backing_offset & 4095) ||
        (offset & 4095) + size > 4096 || offset >= STAGE_MEMFD_MAX_BYTES) {
        stage_poison_memfd(file);
        tf_phase1_profile_lost(&g_phase1, "shared_file_store_unsupported");
        return;
    }
    /* Bytes in the final partial page belong to the shmem page cache, not
     * the logical file. Do not grow the file or create a kernel source leaf. */
    if (offset + size > logical) {
        g_stage_memfd_files[file].tail_dirty = true;
        g_stage_tail_file_profile = true;
    }
    page_t **slot = &g_stage_memfd_files[file].store_pages[offset / TF_ELF_I386_PAGE_SIZE];
    if (!*slot)
        *slot = g_new0(page_t, 1);
    page_t *stored = *slot;
    if (!stored->wbitmap)
        stored->wbitmap = g_malloc0(page_size / 8U);
    for (uint32_t i = 0; i < size; ++i) {
        unsigned bit = (unsigned)(offset & 4095U) + i;
        stored->wbitmap[bit >> 3] |= (uint8_t)(1U << (bit & 7U));
    }
    stored->written = true;
    stored->write_count++;
    stored->last_write = g_icount;
    stored->gen_written = generation;
    stored->guest_store_generation = g_stage_guest_store_ordinal;
    stage_record_write(stored, offset, size, owner, writer, seq, generation, vcpu);
    GHashTableIter iterator;
    gpointer key, value;
    g_hash_table_iter_init(&iterator, pages);
    while (g_hash_table_iter_next(&iterator, &key, &value)) {
        page_t *alias = value;
        if (alias == source || !alias->backing_shared || alias->backing_kind != file + 2 ||
            alias->backing_offset != source->backing_offset)
            continue;
        uint64_t base = (uint64_t)(uintptr_t)key;
        if (alias->exec_seen || alias->exec_after_write)
            phase1_invalidate(base, generation, "shared_alias_write_to_executed_code");
        g_clear_pointer(&alias->wbitmap, g_free);
        g_clear_pointer(&alias->inherited_writes, g_free);
        stage_project_file_store(alias, base);
        alias->exec_seen = false;
    }
}

static int elf_load_prot(const TfElfLoad *load) {
    return ((load->flags & PF_R) ? 1 : 0) | ((load->flags & PF_W) ? 2 : 0) |
           ((load->flags & PF_X) ? 4 : 0);
}

/* A PT_LOAD can start or end in the middle of a page. Verified LOADs
 * do not share pages. A later unmap must never revive startup permissions. */
static const TfElfLoad *initial_load_for_page(uint64_t address) {
    const TfElfImage *image = &g_initial_i386_image;
    const uint64_t mask = ~((uint64_t)page_size - 1);
    if (!image->load_count || address < (image->lo & mask) || address >= image->hi ||
        g_hash_table_contains(unmapped_pages, (gpointer)(uintptr_t)address))
        return NULL;
    for (size_t i = 0; i < image->load_count; ++i) {
        const TfElfLoad *load = &image->loads[i];
        if (address >= (load->address & mask) && address < load->address + load->memory_size)
            return load;
    }
    return NULL;
}

static void forget_initial_loads(void) {
    if (!g_initial_i386_image.load_count)
        return;
    g_initial_i386_image.load_count = 0;
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, pages);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        page_t *page = value;
        if (page->prot_from_initial_load) {
            page->prot_from_initial_load = false;
            page->prot = 0x3; /* Same fallback as an unclassified guest write. */
        }
    }
}

//mark write
static void mark_written(uint64_t vaddr, uint32_t size, const InsnExecCtx *writer,
                           uint64_t seq, uint32_t vcpu) {
    if (size == 0)
        return;
    if (g_stage_guest_store_ordinal == UINT64_MAX) {
        tf_phase1_profile_lost(&g_phase1, "guest_store_ordinal_exhausted");
        return;
    }
    ++g_stage_guest_store_ordinal;
    uint32_t write_generation = next_code_generation();
    if (write_generation == UINT32_MAX)
        tf_phase1_profile_lost(&g_phase1, "code_generation_exhausted");
    oep_cand_t *owner = stage_owner_for_instruction(writer, seq, vcpu);
    while (size > 0) {
        uint64_t page_addr = vaddr & ~((uint64_t)page_size - 1U);
        uint32_t offset = (uint32_t)(vaddr & ((uint64_t)page_size - 1U));
        uint32_t chunk = MIN(size, (uint32_t)page_size - offset);
        page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)page_addr);
        if (!page) {
            const TfElfLoad *load = initial_load_for_page(page_addr);
            page = g_new0(page_t, 1);
            page->prot = load ? elf_load_prot(load) : 0x3;
            page->prot_from_initial_load = load != NULL;
            g_hash_table_insert(pages, (gpointer)(uintptr_t)page_addr, page);
        }
        if (!page->wbitmap) {
            page->wbitmap = g_malloc0(page_size / 8U);
        }
        for (uint32_t i = 0; i < chunk; i++) {
            uint32_t bit = offset + i;
            page->wbitmap[bit >> 3] |= (uint8_t)(1U << (bit & 7U));
        }
        clear_store_bits(page->inherited_writes, offset, chunk);
        /* A STORE to data in the same RWX page as the entry is not a code
         * rewrite. If those bytes subsequently execute, invalidate at that
         * instruction before evaluating its transfer. */
        bool defer = page->wx_access && page->prot == 7 &&
                     !memchr(page->wx_access + offset, WX_EXECUTED, chunk);
        if (defer)
            memset(page->wx_access + offset, WX_STORED, chunk);
        else if (page->exec_seen || page->exec_after_write || page->wx_access)
            phase1_invalidate(page_addr, write_generation, "write_to_executed_code");
        page->written = true;
        page->write_count++;
        page->last_write = g_icount;
        page->gen_written = write_generation;
        page->guest_store_generation = g_stage_guest_store_ordinal;
        stage_record_write(page, vaddr, chunk, owner, writer, seq, write_generation, vcpu);
        if (page->backing_shared)
            stage_record_shared_store(page, vaddr, chunk, owner, writer, seq, write_generation, vcpu);
        if (!defer)
            page->exec_seen = false;
        if (g_layer_has_cand) {
            g_layer_dirty = true;
        }
        vaddr += chunk;
        size -= chunk;
    }
}

static void on_mem_write_impl(unsigned int vcpu_idx, qemu_plugin_meminfo_t info, uint64_t vaddr,
                              void *userdata) {
    if (!phase1_admit())
        return;
    uint32_t size = 1u << qemu_plugin_mem_size_shift(info);
    mark_written(vaddr, size, userdata, g_phase1.trace_seq, vcpu_idx);
}

static void on_mem_write(unsigned int vcpu_idx, qemu_plugin_meminfo_t info, uint64_t vaddr,
                         void *userdata) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_CODE_WRITE);
    on_mem_write_impl(vcpu_idx, info, vaddr, userdata);
}

static GString *saved_reg = NULL;
static uint64_t saved_base = 0;
static bool saved_base_set = false;
static uint64_t saved_oep = 0;
static double g_oep_confidence = 0.0;
static GString *g_oep_scoring = NULL;
static bool image_captured = false;
static const char *g_capture_status = "not_attempted";
static const char *g_capture_layout = "tracked_program_pages";
static GString *g_capture_gaps;
static uint64_t g_capture_bytes, g_capture_seq, g_capture_epoch, g_capture_pc;
static uint32_t g_capture_generation;
static bool g_report_written;
static bool g_static_binary = false;
static uint64_t g_candidate_capture_bytes;

//enhanced logic of choosing oep
static bool addr_in_lib(uint64_t addr) {
    if (addr == 0)
        return false;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        if (!lm->base)
            continue;
        uint64_t end;
        if (lm->end > lm->base) {
            end = lm->end;
        } else {
            end = (lm->base + lm->size);
        }
        if (end <= lm->base)
            continue;
        if (addr >= lm->base && addr < end)
            return true;
    }
    return false;
}

static bool cand_in_main_image(const oep_cand_t *c) {
    if (!c)
        return false;
    if (addr_in_lib(c->addr))
        return false; // target in libc/ld
    return true;
}

/* Rank semantic evidence, not the amount of work needed to obtain it.
 * Removing proven-irrelevant instructions must not weaken a candidate.
 * UNIQUE_ON_SLICE is still a scoped result; this score is not a probability. */
static double cand_dse_strength(const oep_cand_t *c) {
    if (!c || c->dse.verdict != DSE_VERDICT_CONFIRMED ||
        c->dse.evidence != DSE_EVIDENCE_UNIQUE_ON_SLICE || !c->dse.replay_valid ||
        !c->dse.proof_eligible) {
        return 0.0;
    }
    return 1.0;
}

//comparison of measurements
static bool cand_stronger(const oep_cand_t *a, const oep_cand_t *b) {
    double strength_a = cand_dse_strength(a);
    double strength_b = cand_dse_strength(b);
    if (strength_a != strength_b) {
        return strength_a > strength_b;
    }
    if (a->jump_from_unmapped != b->jump_from_unmapped) {
        return a->jump_from_unmapped;
    }
    if (a->has_prologue != b->has_prologue) {
        return a->has_prologue;
    }
    if (a->icount != b->icount) {
        return a->icount < b->icount;
    }
    return a->addr < b->addr;
}

//read first bytes at candidate addr and checks prologue: push ebp; mov ebp,esp or endbr32
static bool cand_has_prologue(uint64_t addr) {
    uint8_t p[4];
    if (!guest_read_bytes(addr, p, 4))
        return false;
    if (p[0] == 0x55 && p[1] == 0x89 && p[2] == 0xe5)
        return true; //push ebp;mov ebp,esp
    if (p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e && p[3] == 0xfb)
        return true; //endbr32
    return false;
}

//trying to determine jump from basic code or stub
static bool jump_site_is_unpacker(uint64_t jump_site) {
    if (jump_site == 0)
        return false; //don't know source
    uint64_t pg = jump_site & ~(page_size - 1);
    page_t *jp = g_hash_table_lookup(pages, (gpointer)(uintptr_t)pg);
    if (!jp)
        return true; //stub munmapped, high chanse of attempt to hide stub
    if (jp->dyn_exec && !addr_in_lib(jump_site))
        return true; //alloc on address of previously used page
    if (jp->written && jp->exec_after_write)
        return true; //write then execute
    return false;    //ordinary page
}

//OEP scroing counting
static double cand_score(const oep_cand_t *c) {
    if (!c)
        return 0.0;
    double s_dse = cand_dse_strength(c);
    double s_prologue = c->has_prologue ? 1.0 : 0.0;
    double s_unmap = c->jump_from_unmapped ? 1.0 : 0.0;
    return W_DSE * s_dse + W_UNMAP * s_unmap + W_PROL * s_prologue;
}

//tiebreak, SCORE_EPS difference
static bool cand_score_better(const oep_cand_t *a, const oep_cand_t *b) {
    double score_a = cand_score(a);
    double score_b = cand_score(b);
    if (score_a - score_b > SCORE_EPS)
        return true;
    if (score_b - score_a > SCORE_EPS)
        return false;
    return cand_stronger(a, b);
}

//confidence in [0,1]
static double cand_confidence(const oep_cand_t *c) {
    if (W_ACTIVE <= 0.0)
        return 0.0;

    return cand_score(c) / W_ACTIVE;
}

/* V7 retains kernel-constructed/unknown candidates as observations, but
 * they cannot be selected or used as guest-STORE stage proof endpoints. */
static bool cand_selection_eligible(const oep_cand_t *candidate) {
    return candidate && !candidate->stale && !candidate->superseded &&
           !candidate->helper_return_seq && (!g_stage_tail_file_profile || candidate->guest_store_generation);
}

static const char *cand_write_origin(const oep_cand_t *candidate) {
    return candidate && candidate->guest_store_generation
               ? "observed_guest_store_page" : "kernel_or_unknown_page";
}

static bool cand_rank_better(const oep_cand_t *a, const oep_cand_t *b) {
    if (!a)
        return false;
    if (!b)
        return true;
    bool a_eligible = cand_selection_eligible(a);
    bool b_eligible = cand_selection_eligible(b);
    if (a_eligible != b_eligible)
        return a_eligible;
    bool a_in_main = cand_in_main_image(a);
    bool b_in_main = cand_in_main_image(b);
    if (a_in_main != b_in_main) {
        return a_in_main;
    }
    bool a_returned_helper = a->same_page_successor_id != 0;
    bool b_returned_helper = b->same_page_successor_id != 0;
    if (a_returned_helper != b_returned_helper)
        return !a_returned_helper;

    return cand_score_better(a, b);
}

//union of oep choosing
static oep_cand_t *choose_oep_cand(void) {
    oep_cand_t *best = NULL;
    for (GList *l = oep_cands; l; l = l->next) {
        oep_cand_t *c = (oep_cand_t *)l->data;
        if (!cand_selection_eligible(c))
            continue;
        if (!best || cand_rank_better(c, best)) {
            best = c;
        }
    }
    return best;
}

static bool elf_file_read(void *context, uint64_t offset, uint8_t *bytes, size_t size) {
    FILE *file = context;
    if (offset > INT64_MAX || fseeko(file, (off_t)offset, SEEK_SET) != 0)
        return false;
    return fread(bytes, 1, size, file) == size;
}

static bool elf_guest_read(void *context, uint64_t address, uint8_t *bytes, size_t size) {
    (void)context;
    return size <= UINT32_MAX && guest_read_bytes(address, bytes, (uint32_t)size);
}

static bool resolve_main_image(const TfElfAux *aux, TfElfImage *image) {
    FILE *file = fopen(g_main_image_path, "rb");
    if (!file) {
        fprintf(stderr, "[ELF-IMAGE] UNKNOWN: cannot open main executable: %s\n", strerror(errno));
        return false;
    }
    TfElfStatus status = TF_ELF_READ_FAILED;
    if (fseeko(file, 0, SEEK_END) == 0) {
        off_t size = ftello(file);
        if (size >= 0)
            status = tf_elf_image_resolve(elf_file_read, file, (uint64_t)size, elf_guest_read, NULL,
                                          aux, MAX_INITIAL_TAINT_BYTES, image);
    }
    fclose(file);
    if (status != TF_ELF_OK) {
        fprintf(stderr, "[ELF-IMAGE] UNKNOWN: %s\n", tf_elf_status_name(status));
        return false;
    }
    return true;
}

static bool seed_main_file_taint(const TfElfImage *image) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_SEED);
    if (g_initial_taint_seeded)
        return true;
    if (!g_shadow || !g_prov_registry || !main_image_resource_init())
        return false;
    for (size_t i = 0; i < image->load_count; i++) {
        const TfElfLoad *load = &image->loads[i];
        if (!seed_resource_byte_labels(load->address, load->file_size, g_main_image_resource_id,
                                       load->file_offset)) {
            fprintf(stderr,
                    "[PROV] failed to seed main PT_LOAD addr=0x%" PRIx64 " size=0x%" PRIx64
                    " file_offset=0x%" PRIx64 "\n",
                    load->address, load->file_size, load->file_offset);
            return false;
        }
        fprintf(stderr,
                "[ELF-LOAD] addr=0x%" PRIx64 " memsz=0x%" PRIx64 " filesz=0x%" PRIx64
                " offset=0x%" PRIx64 "\n",
                load->address, load->memory_size, load->file_size, load->file_offset);
    }
    g_initial_taint_seeded = true;
    g_taint_seen = image->file_bytes != 0 || g_taint_seen;
    fprintf(stderr,
            "[PROV] seeded %" PRIu64 " source-aware bytes from main ELF resource=%u path=%s\n",
            image->file_bytes, g_main_image_resource_id, g_main_image_path);
    return true;
}

/* Read the startup vector at the supplied guest SP. A packer may replace
 * both the stack and its auxv before handing control to the program. */
static const char *read_stack_auxv(uint64_t sp, uint32_t pb, TfElfAux *aux, uint64_t *at_base) {
    uint64_t argc, word;
    uint64_t limit = pb == 4 ? UINT32_MAX : UINT64_MAX;
    if (sp > limit - pb || !guest_read_uint(sp, pb, &argc) || argc > MAX_AUXV_ARGC ||
        argc >= (limit - sp) / pb)
        return "invalid argc";
    uint64_t p = sp + (argc + 1) * pb;
    if (p > limit - pb || !guest_read_uint(p, pb, &word) || word)
        return "missing argv terminator";
    p += pb;
    for (unsigned i = 0; ; i++) {
        if (i == 8192 || p > limit - pb || !guest_read_uint(p, pb, &word))
            return "envp terminator not found";
        p += pb;
        if (!word)
            break;
    }

    *aux = (TfElfAux){.pointer_bytes = pb, .big_endian = g_plugin_arch->big_endian,
                      .page_size = page_size};
    unsigned seen = 0;
    for (unsigned i = 0; i < 128; i++) {
        uint64_t tag, value;
        if (p > limit - 2 * pb || !guest_read_uint(p, pb, &tag) ||
            !guest_read_uint(p + pb, pb, &value))
            return "cannot read auxv entry";
        p += 2 * pb;
        if (tag == AT_NULL)
            return (seen & 15U) == 15U ? NULL : "missing auxv addressing keys";
        unsigned bit;
        switch (tag) {
        case AT_PHDR:
            aux->phdr = value;
            bit = 1U;
            break;
        case AT_PHENT:
            aux->phent = value;
            bit = 2U;
            break;
        case AT_PHNUM:
            aux->phnum = value;
            bit = 4U;
            break;
        case AT_ENTRY:
            aux->entry = value;
            bit = 8U;
            break;
        case AT_PAGESZ:
            aux->page_size = value ? value : page_size;
            bit = 16U;
            break;
        case AT_BASE:
            if (at_base)
                *at_base = value;
            bit = 32U;
            break;
        default:
            continue;
        }
        if (seen & bit)
            return "duplicate auxv addressing key";
        seen |= bit;
    }
    return "missing AT_NULL";
}

static void capture_entry_auxv(GString *fields, uint64_t entry) {
    uint64_t sp;
    TfElfAux aux;
    if (!is_i386 || !dse_read_reg(DTA_REG_RSP, &sp) ||
        read_stack_auxv((uint32_t)sp, 4, &aux, NULL) ||
        aux.entry != entry || !aux.phdr || aux.phent != 32 || !aux.phnum || aux.phnum > 4096)
        return;
    size_t size = aux.phent * aux.phnum;
    if (aux.phdr + size > (UINT64_C(1) << 32))
        return;
    GByteArray *table = g_byte_array_sized_new(size);
    if (qemu_plugin_read_memory_vaddr(aux.phdr, table, size) && table->len == size) {
        gchar *encoded = g_base64_encode(table->data, size);
        g_string_append_printf(fields,
                               "  \"entry_auxv\":{\"phdr\":%" PRIu64 ",\"phent\":%" PRIu64
                               ",\"phnum\":%" PRIu64 ",\"entry\":%" PRIu64 ",\"table_b64\":\"%s\"},\n",
                               aux.phdr, aux.phent, aux.phnum, aux.entry, encoded);
        g_free(encoded);
    }
    g_byte_array_free(table, TRUE);
}

static bool read_auxv_from_stack(void) {
    if (!main_image_path_init()) {
        fprintf(stderr, "[AUXV] fail: cannot resolve main executable path\n");
        return false;
    }
    if (!main_image_resource_init()) {
        fprintf(stderr, "[AUXV] fail: cannot initialize main image resource\n");
        return false;
    }
    uint32_t pb = guest_ptr_bytes();
    uint64_t sp = 0;
    if (g_initial_sp_valid) {
        sp = g_initial_sp;
    } else {
        if (!dse_read_reg(DTA_REG_RSP, &sp)) {
            fprintf(stderr, "[AUXV] fail: cannot read initial DTA_REG_RSP\n");
            return false;
        }
        if (pb == 4) {
            sp &= 0xFFFFFFFFULL;
        }
        if (sp == 0) {
            fprintf(stderr, "[AUXV] fail: initial DTA_REG_RSP is zero\n");
            return false;
        }
        g_initial_sp = sp;
        g_initial_sp_valid = true;
    }
    uint64_t at_base = 0;
    TfElfAux aux;
    const char *error = read_stack_auxv(sp, pb, &aux, &at_base);
    if (error) {
        fprintf(stderr, "[AUXV] fail: %s\n", error);
        return false;
    }
    TfElfImage image;
    if (!resolve_main_image(&aux, &image))
        return false;
    /* Publish validated addresses independently of label allocation. A failed
     * seed invalidates shadow knowledge in the caller, but cannot shift the dump. */
    g_main_lo = image.lo;
    g_main_hi = image.hi;
    g_main_known = true;
    if (!seed_main_file_taint(&image))
        return false;
    uint64_t bias = image.bias;
    fprintf(stderr,
            "[ELF-IMAGE] verified entry=0x%" PRIx64 " phdr=0x%" PRIx64 " bias=0x%" PRIx64
            " loads=%zu\n",
            image.entry, aux.phdr, bias, image.load_count);
    if (aux.page_size != page_size) {
        fprintf(stderr, "[AUXV] AT_PAGESZ=0x%lx differs from default page_size=0x%lx\n",
                (unsigned long)aux.page_size, (unsigned long)page_size);
    }
    page_size = (size_t)aux.page_size;
    if (is_i386 && page_size == TF_ELF_I386_PAGE_SIZE)
        g_initial_i386_image = image;
    g_ld_base = at_base;
    g_stub_entry = aux.entry;
    fprintf(stderr, "[WINDOW] auxv: main [0x%lx,0x%lx) ld_base=0x%lx entry=0x%lx bias=0x%lx\n",
            (unsigned long)g_main_lo, (unsigned long)g_main_hi, (unsigned long)g_ld_base,
            (unsigned long)g_stub_entry, (unsigned long)bias);
    return true;
}

static bool page_overlaps_main(uint64_t addr) {
    return g_main_known && addr < g_main_hi &&
           (addr >= g_main_lo || g_main_lo - addr < page_size);
}

static bool page_is_program(uint64_t addr, const page_t *p) {
    if (addr_in_lib(addr))
        return false;
    if (!g_main_known)
        return true;
    if (page_overlaps_main(addr))
        return true;
    if (p && (p->exec_seen || p->exec_after_write || p->dyn_exec))
        return true;
    return false;
}

static bool page_is_payload_mapping(uint64_t addr, const page_t *page) {
    return page && page->private_anonymous_mmap && page->mapping_epoch > g_payload_mapping_floor &&
           !page_overlaps_main(addr) && !addr_in_lib(addr);
}

static bool page_store_coverage(const page_t *page, size_t begin, size_t end) {
    if (!page->wbitmap)
        return false;
    for (size_t byte = begin; byte < end; byte++) {
        if (!(page->wbitmap[byte >> 3] & (1u << (byte & 7))))
            return false;
    }
    return true;
}

static bool payload_loads_mapped(const TfElfImage *image) {
    const uint64_t mask = ~((uint64_t)page_size - 1);
    for (size_t i = 0; i < image->load_count; i++) {
        const TfElfLoad *load = &image->loads[i];
        const int prot = elf_load_prot(load);
        for (uint64_t addr = load->address & mask; addr < load->address + load->memory_size;
             addr += page_size) {
            const page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)addr);
            if (!page_is_payload_mapping(addr, page) || page->prot != prot)
                return false;
            /* File bytes were copied by the loader. The zero-fill tail only
             * needs a live mapping and is captured with its actual bytes. */
            uint64_t begin = MAX(addr, load->address);
            uint64_t end = MIN(addr + page_size, load->address + load->file_size);
            if (begin < end && !page_store_coverage(page, begin - addr, end - addr))
                return false;
        }
    }
    return true;
}

static bool find_payload_image(const GList *keys, uint64_t entry, TfElfImage *image,
                               bool *header_seen) {
    if (!entry || !is_i386 || page_size != TF_ELF_I386_PAGE_SIZE)
        return false;
    uint64_t entry_page = entry & ~((uint64_t)page_size - 1);
    if (!page_is_payload_mapping(entry_page, g_hash_table_lookup(pages, (gpointer)(uintptr_t)entry_page)))
        return false;

    bool found = false;
    for (const GList *key = keys; key; key = key->next) {
        uint64_t addr = (uint64_t)(uintptr_t)key->data;
        const page_t *page = g_hash_table_lookup(pages, key->data);
        if (addr > entry_page)
            break;
        if (!page_is_payload_mapping(addr, page) || !(page->prot & 1) ||
            !page_store_coverage(page, 0, 4))
            continue;
        uint8_t header[TF_ELF_I386_PAGE_SIZE];
        TfElfImage observed;
        if (!guest_read_bytes(addr, header, sizeof(header)) || memcmp(header, "\177ELF", 4))
            continue;
        *header_seen = true;
        if (!tf_elf_i386_payload(header, addr, entry, &observed) || !payload_loads_mapped(&observed))
            continue;
        if (found)
            return false; /* More than one matching live header. */
        *image = observed;
        found = true;
    }
    return found;
}

/* Require data provenance from the packed main ELF for each initialized
 * interval. Address taint and unknown labels cannot establish this origin. */
static bool payload_store_origin(uint64_t begin, uint64_t end) {
    for (uint64_t addr = begin; addr < end; ++addr) {
        ProvLabelView label;
        ProvRootSetView roots;
        if (!prov_label_get(g_prov_registry, shadow_load_label(g_shadow, addr), &label) ||
            !(label.complete_mask & PROV_COMPLETE_DATA) ||
            !prov_root_set_get(g_prov_registry, label.data_roots, &roots) || roots.count != 1)
            return false;
        ProvRootKey root;
        if (!prov_root_get(g_prov_registry, roots.roots[0], &root) ||
            root.kind != PROV_ROOT_RESOURCE_BYTE || root.source_id != g_main_image_resource_id)
            return false;
    }
    return true;
}

static bool headerless_mapping(uint64_t begin, int prot, const oep_cand_t *child,
                               uint64_t previous_protection, uint64_t limit,
                               const page_t **mapping) {
    const page_t *first = g_hash_table_lookup(pages, (gpointer)(uintptr_t)begin);
    if (!first || first->mapping_begin != begin || first->mapping_end <= begin ||
        first->mapping_end > limit || first->mapping_epoch <= previous_protection ||
        first->protection_epoch <= first->mapping_epoch ||
        !first->protection_seq || first->protection_seq >= child->transfer_seq)
        return false;

    bool initialized = false, zero_tail = false;
    for (uint64_t addr = begin; addr < first->mapping_end; addr += page_size) {
        const page_t *page = g_hash_table_lookup(pages, (gpointer)(uintptr_t)addr);
        if (!page_is_payload_mapping(addr, page) || page->prot != prot ||
            page->mapping_epoch != first->mapping_epoch || page->mapping_begin != begin ||
            page->mapping_end != first->mapping_end || page->mapping_owner != child->parent_candidate_id ||
            page->protection_epoch != first->protection_epoch || page->protection_seq != first->protection_seq)
            return false;

        if (!page->written && !page->wbitmap) {
            /* Only a zero-filled tail of the same writable mmap can supply BSS. */
            uint8_t bytes[TF_ELF_I386_PAGE_SIZE];
            static const uint8_t zeros[TF_ELF_I386_PAGE_SIZE];
            if (prot != 3 || !initialized || !guest_read_bytes(addr, bytes, sizeof(bytes)) ||
                memcmp(bytes, zeros, sizeof(bytes)))
                return false;
            zero_tail = true;
            continue;
        }
        if (zero_tail || !page->wbitmap || !page->producer_valid ||
            page->producer_candidate_id != child->parent_candidate_id ||
            page->producer_writer_mapping_epoch != child->parent_mapping_epoch ||
            page->producer_vcpu != child->vcpu || page->producer_write_seq >= page->protection_seq ||
            page->producer_begin < addr || page->producer_end > addr + page_size ||
            page->producer_begin >= page->producer_end)
            return false;
        size_t lo = page->producer_begin - addr, hi = page->producer_end - addr;
        for (size_t byte = 0; byte < page_size; ++byte) {
            bool written = page->wbitmap[byte >> 3] & (1u << (byte & 7));
            if (written != (lo <= byte && byte < hi))
                return false;
        }
        if (!payload_store_origin(page->producer_begin, page->producer_end))
            return false;
        initialized = true;
    }
    *mapping = first;
    return initialized;
}

/* Bounded layout observed for a separately loaded RX/R/RW static image.
 * Without PHDRs there is no generic way to identify all of its mappings. */
static bool find_headerless_payload(const oep_cand_t *child, uint64_t *start, uint64_t *end) {
    if (!child || !child->parent_candidate_id || !is_i386 ||
        page_size != TF_ELF_I386_PAGE_SIZE || !g_active_candidate ||
        g_active_candidate->candidate_id != child->parent_candidate_id ||
        g_active_candidate->stale || g_active_candidate->epoch != child->epoch ||
        !g_shadow || !g_prov_registry || g_main_image_resource_id == PROV_RESOURCE_ID_INVALID)
        return false;
    const page_t *entry = g_hash_table_lookup(pages, (gpointer)(uintptr_t)child->code_page);
    if (!entry || entry->mapping_epoch != child->mapping_epoch ||
        entry->mapping_begin > child->code_page)
        return false;
    uint64_t begin = entry->mapping_begin;
    uint64_t limit = MIN(begin + 1024 * 1024, UINT64_C(1) << 32);
    const page_t *rx, *r, *rw;
    if (!headerless_mapping(begin, 5, child, g_active_candidate->mapping_epoch, limit, &rx) ||
        !headerless_mapping(rx->mapping_end, 1, child, rx->protection_epoch, limit, &r) ||
        !headerless_mapping(r->mapping_end, 3, child, r->protection_epoch, limit, &rw))
        return false;
    *start = begin;
    *end = rw->mapping_end;
    return true;
}

static bool payload_contains_page(const TfElfImage *image, uint64_t addr) {
    if (addr < image->lo || addr >= image->hi)
        return false;
    for (size_t i = 0; i < image->load_count; i++) {
        const TfElfLoad *load = &image->loads[i];
        if (addr < load->address + load->memory_size && load->address < addr + page_size)
            return true;
    }
    return false;
}

/* In-place restoration may never touch the data, rodata, or BSS used after
 * the handoff. Include live startup LOAD pages in this snapshot only. */
static GList *include_initial_load_pages(GList *keys, uint64_t max_bytes) {
    const uint64_t mask = ~((uint64_t)page_size - 1);
    uint64_t remaining = max_bytes / page_size;
    for (size_t i = 0; i < g_initial_i386_image.load_count; ++i) {
        const TfElfLoad *load = &g_initial_i386_image.loads[i];
        for (uint64_t addr = load->address & mask; addr < load->address + load->memory_size;
             addr += page_size) {
            gpointer key = (gpointer)(uintptr_t)addr;
            if (g_hash_table_contains(pages, key) || g_hash_table_contains(unmapped_pages, key) ||
                addr_in_lib(addr))
                continue;
            keys = g_list_prepend(keys, key);
            /* Include one excess page so capture records a budget gap. */
            if (remaining == 0)
                return g_list_sort(keys, compare_keys);
            --remaining;
        }
    }
    return g_list_sort(keys, compare_keys);
}

/* A headerless loader can allocate BSS separately from executable pages.
 * Witness zeros at entry, then require a payload access in the same mapping
 * lifetime before publishing the segment. Ambiguous RW allocations abstain. */
static void capture_zero_mapping(ProgramCapture *capture, const GList *keys,
                                 const oep_cand_t *candidate, uint64_t remaining) {
    const page_t *entry = stage_page_for_pc(candidate->addr);
    if (!candidate->guest_store_generation || !page_is_payload_mapping(candidate->code_page, entry))
        return;
    const page_t *allocation = NULL;
    uint64_t start = 0;
    for (const GList *k = keys; k; k = k->next) {
        uint64_t addr = (uint64_t)(uintptr_t)k->data;
        const page_t *p = g_hash_table_lookup(pages, k->data);
        if (!p || !p->fixed_rw_length || p->prot != 3 || !page_is_payload_mapping(addr, p))
            continue;
        if (allocation)
            return;
        start = addr;
        allocation = p;
    }
    if (!allocation || start < 0x10000 || start >= (UINT64_C(1) << 32) ||
        allocation->fixed_rw_length > remaining / page_size * page_size ||
        allocation->fixed_rw_length > (UINT64_C(1) << 32) - start)
        return;
    static const uint8_t zeros[TF_ELF_I386_PAGE_SIZE];
    uint8_t bytes[sizeof(zeros)];
    for (uint64_t addr = start; addr < start + allocation->fixed_rw_length; addr += page_size) {
        const page_t *p = stage_page_for_pc(addr);
        if (!p || p->mapping_epoch != allocation->mapping_epoch || p->prot != 3 ||
            page_is_program(addr, p) || !guest_read_bytes(addr, bytes, sizeof(bytes)) ||
            memcmp(bytes, zeros, sizeof(bytes)))
            return;
    }
    capture->zero = (ZeroMapping){.start = start, .length = allocation->fixed_rw_length,
                                  .mapping_epoch = allocation->mapping_epoch};
}

static void capture_image(ProgramCapture *capture, uint64_t max_bytes, const oep_cand_t *candidate) {
    if (g_phase1.capture_at_entry && !g_main_known) {
        capture->status = "unsupported";
        tf_phase1_event(&g_phase1, "capture_unavailable", "unsupported", "main_image_unverified",
                        NULL);
        return;
    }
    if (capture->committed || g_phase1.profile_lost) {
        if (g_phase1.profile_lost)
            capture->status = "unsupported";
        return;
    }
    TfAtomicFile output;
    capture->status = "error";
    if (!tf_atomic_open(&output, capture->path)) {
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "dump_open_failed", NULL);
        return;
    }
    GList *keys = g_list_sort(g_hash_table_get_keys(pages), compare_keys);
    TfElfImage payload;
    bool header_seen = false;
    bool payload_found = find_payload_image(keys, candidate ? candidate->addr : 0, &payload, &header_seen);
    uint64_t inferred_start = 0, inferred_end = 0;
    const TfElfLoad *entry_load = candidate && !candidate->mapping_epoch &&
        candidate->guest_store_generation ? initial_load_for_page(candidate->code_page) : NULL;
    if (payload_found) {
        capture->layout = "mapped_elf_headers";
        fprintf(stderr, "[ELF-IMAGE] capture static payload base=0x%" PRIx64
                " entry=0x%" PRIx64 " loads=%zu\n", payload.lo, candidate->addr, payload.load_count);
    } else if (!header_seen && find_headerless_payload(candidate, &inferred_start, &inferred_end)) {
        capture->layout = "observed_stage_rx_r_rw";
    } else if (entry_load && (entry_load->flags & (PF_W | PF_X)) == (PF_W | PF_X)) {
        capture->layout = "initial_elf_and_tracked_pages";
        keys = include_initial_load_pages(keys, max_bytes);
    } else {
        capture->layout = "tracked_program_pages";
    }
    if (!g_main_known)
        fprintf(stderr, "[WINDOW] UNKNOWN: dump retains observed non-library pages\n");
    g_static_binary = (lib_deps == NULL);
    if (capture->regions)
        g_string_free(capture->regions, TRUE);
    if (capture->gaps)
        g_string_free(capture->gaps, TRUE);
    capture->regions = g_string_new("  \"regions\": [");
    capture->gaps = g_string_new("[");
    capture->bytes = 0;
    capture->base_set = false;
    bool first = true, first_gap = true, ok = true, partial = false;
    capture->seq = g_phase1.trace_seq;
    capture->epoch = g_phase1.epoch;
    capture->pc = g_phase1.pc;
    capture->code_generation = g_phase1.generation;
    for (GList *k = keys; k; k = k->next) {
        uint64_t address = (uint64_t)(uintptr_t)k->data;
        const page_t *page = g_hash_table_lookup(pages, k->data);
        page_t initial = {0};
        if (!page) {
            /* Only include_initial_load_pages adds keys without page state. */
            const TfElfLoad *load = initial_load_for_page(address);
            if (!load)
                continue;
            initial.prot = elf_load_prot(load);
            page = &initial;
        }
        bool included = payload_found ? payload_contains_page(&payload, address) :
                        inferred_end ? inferred_start <= address && address < inferred_end :
                        page_is_program(address, page);
        if (!included)
            continue;
        GByteArray *data = g_byte_array_new();
        const char *gap = NULL;
        if (page_size > max_bytes - capture->bytes) {
            gap = "capture_budget_exhausted";
        } else if (!qemu_plugin_read_memory_vaddr(address, data, page_size) || data->len == 0 ||
                   data->len > page_size) {
            gap = "memory_unavailable";
        } else {
            if (!tf_write_all(output.stream, data->data, data->len)) {
                ok = false;
                g_byte_array_free(data, TRUE);
                break;
            }
            gchar *digest = g_compute_checksum_for_data(G_CHECKSUM_SHA256, data->data, data->len);
            g_string_append_printf(capture->regions,
                                   "%s{\"addr\":\"0x%" PRIx64 "\",\"size\":%u,\"prot\":%d,"
                                   "\"offset\":%" PRIu64
                                   ",\"sha256\":\"%s\",\"code_generation\":%u,"
                                   "\"lib\":false,\"module\":\"tracked_program\"}",
                                   first ? "" : ",", address, data->len, page->prot,
                                   capture->bytes, digest, page->gen_written);
            g_free(digest);
            first = false;
            if (!capture->base_set) {
                capture->base = address;
                capture->base_set = true;
            }
            capture->bytes += data->len;
            if (data->len < page_size) {
                address += data->len;
                gap = "short_memory_read";
            }
        }
        if (gap) {
            partial = true;
            g_string_append_printf(
                capture->gaps, "%s{\"addr\":\"0x%" PRIx64 "\",\"size\":%zu,\"reason\":\"%s\"}",
                first_gap ? "" : ",", address,
                !strcmp(gap, "short_memory_read") ? page_size - data->len : page_size, gap);
            first_gap = false;
        }
        g_byte_array_free(data, TRUE);
    }
    if (candidate && candidate->mapping_epoch && ok && !partial && !header_seen &&
        !inferred_end && is_i386 && page_size == TF_ELF_I386_PAGE_SIZE)
        capture_zero_mapping(capture, keys, candidate, max_bytes - capture->bytes);
    g_list_free(keys);
    g_string_append(capture->regions, "],\n");
    if (candidate && ok && !partial && capture->pc == candidate->addr)
        capture_entry_auxv(capture->regions, candidate->addr);
    g_string_append(capture->gaps, "]");
    if (!ok || !capture->bytes) {
        tf_atomic_abort(&output);
        if (!ok)
            g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", ok ? "empty_capture" : "dump_write_failed",
                        NULL);
        return;
    }
    if (!tf_atomic_commit(&output)) {
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "dump_commit_failed", NULL);
        return;
    }
    capture->committed = true;
    capture->status = partial ? "partial" : "success";
}

static void capture_clear(ProgramCapture *capture) {
    g_free(capture->path);
    if (capture->regions)
        g_string_free(capture->regions, TRUE);
    if (capture->gaps)
        g_string_free(capture->gaps, TRUE);
    memset(capture, 0, sizeof(*capture));
}

static void candidate_capture_event(const oep_cand_t *candidate) {
    const ProgramCapture *capture = &candidate->capture;
    char *payload = g_strdup_printf("{\"candidate_id\":%" PRIu64
                                    ",\"capture_trace_seq\":%" PRIu64
                                    ",\"bytes\":%" PRIu64 "}",
                                    candidate->candidate_id, capture->seq, capture->bytes);
    tf_phase1_event(&g_phase1, "candidate_image_captured",
                    capture->status ? capture->status : "error", "before_candidate_instruction",
                    payload);
    g_free(payload);
}

static void capture_candidate(oep_cand_t *candidate) {
    if (!g_phase1.capture_at_entry)
        return;
    runtime_scale_snapshot("candidate_entry", g_icount);
    ProgramCapture *capture = &candidate->capture;
    if (g_phase1.storage_failed) {
        capture->status = "error";
        return;
    }
    uint64_t remaining = g_phase1.max_capture_bytes - g_candidate_capture_bytes;
    if (remaining < page_size) {
        capture->status = "budget_exhausted";
        tf_phase1_event(&g_phase1, "capture_unavailable", "partial", "capture_budget_exhausted",
                        NULL);
        return;
    }
    capture->path = g_strdup_printf("%s.candidate-%" PRIu64, g_phase1.dump_path,
                                    candidate->candidate_id);
    capture_image(capture, MIN(remaining, g_phase1.max_dump_bytes), candidate);
    if (capture->committed)
        g_candidate_capture_bytes += capture->bytes;
    if (candidate != g_repeat_candidate)
        candidate_capture_event(candidate);
}

static void adopt_capture(ProgramCapture *capture) {
    g_capture_status = capture->status ? capture->status : "not_attempted";
    if (!capture->committed)
        return;
    image_captured = true;
    saved_reg = capture->regions;
    g_capture_gaps = capture->gaps;
    capture->regions = capture->gaps = NULL;
    saved_base = capture->base;
    saved_base_set = capture->base_set;
    g_capture_bytes = capture->bytes;
    g_capture_seq = capture->seq;
    g_capture_epoch = capture->epoch;
    g_capture_pc = capture->pc;
    g_capture_generation = capture->code_generation;
    g_capture_layout = capture->layout;
}

static void do_dump_impl(uint64_t oep) {
    (void)oep;
    if (image_captured)
        return;
    if (g_phase1.storage_failed) {
        g_capture_status = "error";
        return;
    }
    if (g_phase1.profile_lost) {
        g_capture_status = "unsupported";
        return;
    }
    if (!g_phase1.capture_at_entry) {
        ProgramCapture capture = {.path = g_strdup(g_phase1.dump_path)};
        capture_image(&capture, g_phase1.max_dump_bytes, NULL);
        adopt_capture(&capture);
        capture_clear(&capture);
        return;
    }
    oep_cand_t *chosen = g_selected_candidate;
    if (!cand_selection_eligible(chosen)) {
        g_capture_status = chosen ? "stale" : "not_available";
        return;
    }
    ProgramCapture *capture = &chosen->capture;
    if (!capture->committed) {
        g_capture_status = capture->status ? capture->status : "not_available";
        return;
    }
    if (link(capture->path, g_phase1.dump_path) != 0) {
        g_capture_status = "error";
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "candidate_publish_failed", NULL);
        return;
    }
    adopt_capture(capture);
}

static void do_dump(uint64_t oep) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_DUMP);
    do_dump_impl(oep);
}

static void write_report(void) {
    /* Host-only serialization. Guest capture is an explicit earlier step. */
    TfAtomicFile output;
    if (!tf_atomic_open(&output, g_phase1.report_path)) {
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "report_open_failed", NULL);
        return;
    }
    FILE *f_json = output.stream;

    fprintf(f_json,
            "{\n  \"schema_version\":1,\n  \"byte_order\":\"little\",\n"
            "  \"string_policy\":\"utf8_or_null_with_bytes_base64\",\n"
            "  \"capture_status\":\"%s\",\n"
            "  \"capture_scope\":\"tracked_program_pages\",\n"
            "  \"checkpoint_id\":null,\n  \"process_snapshot\":false,\n"
            "  \"capture_consistency\":\"best_effort_no_backend_safepoint\",\n"
            "  \"capture_trace_seq\":%" PRIu64 ",\n  \"capture_pc\":%" PRIu64 ",\n"
            "  \"capture_epoch\":%" PRIu64 ",\n  \"capture_generation\":%u,\n"
            "  \"capture_gaps\":%s,\n",
            g_capture_status, g_capture_seq, g_capture_pc, g_capture_epoch, g_capture_generation,
            g_capture_gaps ? g_capture_gaps->str : "[]");
    fprintf(f_json,
            "  \"capture_method\":\"%s\",\n"
            "  \"capture_layout\":\"%s\",\n"
            "  \"capture_candidate_id\":%" PRIu64 ",\n"
            "  \"candidate_capture_bytes\":%" PRIu64 ",\n"
            "  \"dse_check_enabled\":%s,\n"
            "  \"trace_archive_enabled\":%s,\n"
            "  \"main_image_verified\":%s,\n"
            "  \"trace_capacity\":%u,\n",
            g_phase1.capture_at_entry ? "candidate_entry_before_instruction" : "finalization",
            g_capture_layout,
            g_phase1.capture_at_entry && g_selected_candidate
                ? g_selected_candidate->candidate_id : UINT64_C(0),
            g_candidate_capture_bytes, g_dse_check_enabled ? "true" : "false",
            trace_archive_enabled() ? "true" : "false", g_main_known ? "true" : "false",
            g_trace_capacity);
    if (g_selected_candidate && image_captured && g_capture_seq == g_selected_candidate->capture.seq &&
        g_selected_candidate->capture.zero.access_seq) {
        const ZeroMapping *zero = &g_selected_candidate->capture.zero;
        fprintf(f_json, "  \"observed_zero_fill\":{\"address\":%" PRIu64 ",\"length\":%" PRIu64
                ",\"mapping_epoch\":%" PRIu64 ",\"access_pc\":%" PRIu64 ",\"access_address\":%" PRIu64
                ",\"access_seq\":%" PRIu64 "},\n", zero->start, zero->length, zero->mapping_epoch,
                zero->access_pc, zero->access_address, zero->access_seq);
    }
    fprintf(f_json, "  \"concrete_auxiliary_policy\":\"%s\",\n",
            capture_sparse_auxiliary() ? "syscall_boundaries" : "every_instruction");
    if (g_phase1.enabled)
        fprintf(f_json,
                "  \"session_id\":\"%s\",\n  \"attempt_id\":\"%s\",\n"
                "  \"analysis_instance_id\":\"%s\",\n"
                "  \"capture_id\":\"%s:capture-1\",\n",
                g_phase1.session, g_phase1.attempt, g_phase1.instance, g_phase1.instance);
    if (tf_resources_enabled()) {
        fputs("  \"resource_inventory\":", f_json);
        tf_resources_json(f_json, true);
        fputs(",\n", f_json);
    }
    fprintf(f_json, "  \"oep\": \"0x%lx\",\n", saved_oep);
    fprintf(f_json, "  \"arch\": \"x86\",\n");
    fprintf(f_json, "  \"oep_confidence\": %.4f,\n", g_oep_confidence);
    fprintf(f_json, "  \"oep_scoring_policy\": \"semantic_evidence_v1\",\n"
                    "  \"oep_confidence_kind\": \"heuristic_not_probability\",\n");
    fprintf(f_json, "  \"oep_selection_policy\":\"observed_write_transfer_leaf_semantic_evidence_v2\",\n"
                    "  \"selection_scope\":\"observed_stage_leaf_candidate\",\n"
                    "  \"oep_proven\":false,\n"
                    "  \"historical_originality_proven\":false,\n"
                    "  \"complete_stage_chain\":false,\n");
    fprintf(f_json, "  \"dse_control_pruning\": %s,\n",
            g_dse_control_pruning_enabled ? "true" : "false");
    if (g_oep_scoring)
        fprintf(f_json, "%s", g_oep_scoring->str);
    fprintf(f_json, "  \"base\": \"0x%lx\",\n", saved_base);
    fprintf(f_json, "%s", image_captured && saved_reg ? saved_reg->str : "  \"regions\": [],\n");

    // files
    fprintf(f_json, "  \"file_dependencies\": [");
    bool first = true;
    for (GList *l = file_deps; l; l = l->next) {
        file_dep_t *f = (file_dep_t *)l->data;
        if (!f->path)
            continue;
        if (!first)
            fprintf(f_json, ",\n");
        char *path_field = tf_json_bytes_field("path", f->path);
        fprintf(f_json, "    {%s, \"write\": %s}", path_field, f->write ? "true" : "false");
        g_free(path_field);
        first = false;
    }
    fprintf(f_json, "],\n");

    // libraries
    fprintf(f_json, "  \"library_dependencies\": [");
    first = true;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        if (!lm->path || !*lm->path || *lm->path != '/' || !is_valid_path(lm->path))
            continue;
        uint64_t span;
        if (lm->end > lm->base) {
            span = (lm->end - lm->base);
        } else {
            span = lm->size;
        }
        if (!first)
            fprintf(f_json, ", ");
        char *path_field = tf_json_bytes_field("path", lm->path);
        fprintf(f_json, "{%s, \"base\": \"0x%lx\", \"size\": %lu}", path_field, lm->base, span);
        g_free(path_field);
        first = false;
    }
    fprintf(f_json, "],\n");

    //got reconstruct
    fprintf(f_json, "  \"resolved_imports\": [");
    first = true;
    for (GList *l = resolved_imports; l; l = l->next) {
        resolved_import_t *ri = (resolved_import_t *)l->data;
        if (!ri || !ri->module)
            continue;
        if (g_main_known && (ri->got_slot < g_main_lo || ri->got_slot >= g_main_hi))
            continue;
        if (!first)
            fprintf(f_json, ", ");
        char *module_field = tf_json_bytes_field("module", ri->module);
        fprintf(f_json,
                "{\"got_slot\":\"0x%lx\",\"resolved_addr\":\"0x%lx\",%s,\"offset\":\"0x%lx\"}",
                (unsigned long)ri->got_slot, (unsigned long)ri->resolved_addr, module_field,
                (unsigned long)(ri->resolved_addr - ri->lib_base));
        g_free(module_field);
        first = false;
    }
    fprintf(f_json, "],\n");

    // network
    fprintf(f_json, "  \"network_dependencies\": [\n");
    bool net_first = true;
    for (GList *l = net_deps; l; l = l->next) {
        net_dep_t *n = (net_dep_t *)l->data;
        if (!n)
            continue;
        if (!net_first)
            fprintf(f_json, ",\n");
        net_first = false;
        const char *type_str = (n->type == SOCK_STREAM)  ? "tcp"
                               : (n->type == SOCK_DGRAM) ? "udp"
                               : (n->type == SOCK_RAW)   ? "raw"
                                                         : "unknown";
        const char *domain_str = (n->domain == AF_INET)    ? "AF_INET"
                                 : (n->domain == AF_INET6) ? "AF_INET6"
                                                           : "unknown";
        if (strcmp(n->op, "socket") == 0) {
            fprintf(f_json, "    {\"op\":\"socket\",\"fd\":%d,\"domain\":\"%s\",\"type\":\"%s\"}",
                    n->fd, domain_str, type_str);
        } else if (strcmp(n->op, "bind") == 0 || strcmp(n->op, "connect") == 0) {
            fprintf(f_json,
                    "    {\"op\":\"%s\",\"fd\":%d,\"ip\":\"%s\",\"port\":%d,\"type\":\"%s\"}",
                    n->op, n->fd, n->ip, n->port, type_str);
        } else if (strcmp(n->op, "accept") == 0 && n->ip[0]) {
            fprintf(f_json, "    {\"op\":\"accept\",\"fd\":%d,\"peer_ip\":\"%s\",\"peer_port\":%d}",
                    n->fd, n->ip, n->port);
        } else {
            fprintf(f_json, "    {\"op\":\"%s\",\"fd\":%d}", n->op, n->fd);
        }
    }
    fprintf(f_json, "\n  ]\n}\n");

    g_report_written = tf_atomic_commit(&output);
    if (!g_report_written) {
        g_phase1.storage_failed = true;
        tf_phase1_event(&g_phase1, "error", "error", "report_commit_failed", NULL);
    }
}

/* Preserve every bounded observed candidate and causal edge without expanding
 * all DSE diagnostics 10000 times. The shared 2 MiB serialized budget stays
 * below the capture consumer's 4 MiB report limit. Exceeding it invalidates
 * the capture profile and explicitly withholds the incomplete history. */
static void append_stage_history(GString *output, const oep_cand_t *chosen) {
    const size_t budget = 2U * 1024U * 1024U;
    GString *nodes = g_string_new("[");
    GString *edges = g_string_new("[");
    bool first_node = true, first_edge = true, limited = false;
    if (g_stage_mapping_identity)
        g_string_append(output, "  \"observed_stage_mapping_identity_version\":1,\n");
    if (g_stage_file_mapping_profile)
        g_string_append_printf(output, "  \"file_mapping_profile_version\":%u,\n",
                               g_stage_tail_file_profile ? 7 : g_stage_shared_file_profile ? 6 : g_stage_mutable_file_profile ? 5 : 4);
    for (GList *l = oep_cands; l; l = l->next) {
        const oep_cand_t *c = l->data;
        g_string_append_printf(nodes,
            "%s{\"candidate_id\":%" PRIu64 ",\"address\":%" PRIu64
            ",\"entry_seq\":%" PRIu64 ",\"code_generation\":%u,\"epoch\":%" PRIu64
            ",\"vcpu\":%u,\"parent_candidate_id\":%" PRIu64
            ",\"superseded\":%s,\"superseded_by_candidate_id\":%" PRIu64
            ",\"stale\":%s,\"selected\":%s,\"selection_eligible\":%s"
            ",\"source_write_pc\":%" PRIu64 ",\"source_write_seq\":%" PRIu64
            ",\"source_write_generation\":%u,\"transfer_seq\":%" PRIu64
            ",\"transfer_pc\":%" PRIu64 ",\"written_begin\":%" PRIu64
            ",\"written_end\":%" PRIu64 ",\"entry_size\":%u",
            first_node ? "" : ",", c->candidate_id, c->addr, c->observed_seq,
            c->code_generation, c->epoch, c->vcpu, c->parent_candidate_id,
            c->superseded ? "true" : "false", c->superseded_by_candidate_id,
            c->stale ? "true" : "false", c == chosen ? "true" : "false",
            cand_selection_eligible(c) ? "true" : "false", c->source_write_pc,
            c->source_write_seq, c->source_write_generation, c->transfer_seq, c->jump_site,
            c->written_begin, c->written_end, c->entry_size);
        if (c->helper_return_seq)
            g_string_append_printf(nodes, ",\"helper_call_seq\":%" PRIu64
                ",\"helper_return_pc\":%" PRIu64 ",\"helper_return_seq\":%" PRIu64,
                c->helper_call_seq, c->helper_return_pc, c->helper_return_seq);
        if (c->helper_reentry_of)
            g_string_append_printf(nodes, ",\"helper_reentry_of\":%" PRIu64, c->helper_reentry_of);
        if (c->helper_repeat_returns)
            g_string_append_printf(nodes, ",\"helper_repeat_returns\":%" PRIu64, c->helper_repeat_returns);
        if (g_stage_mapping_identity)
            g_string_append_printf(nodes,
                ",\"mapping_epoch\":%" PRIu64 ",\"guest_store_generation\":%" PRIu64
                ",\"parent_mapping_epoch\":%" PRIu64 ",\"source_writer_mapping_epoch\":%" PRIu64,
                c->mapping_epoch, c->guest_store_generation, c->parent_mapping_epoch,
                c->source_writer_mapping_epoch);
        if (g_stage_file_mapping_profile)
            g_string_append_printf(nodes,
                ",\"file_mapping_profile_version\":%u,\"backing_file_id\":%d"
                ",\"backing_offset\":%" PRIu64 ",\"descriptor_epoch\":%" PRIu64,
                g_stage_tail_file_profile ? 7 : g_stage_shared_file_profile ? 6 : g_stage_mutable_file_profile ? 5 : 4,
                stage_backing_file_id(c->backing_kind), c->backing_offset, c->descriptor_epoch);
        if (g_stage_mutable_file_profile)
            g_string_append_printf(nodes, ",\"backing_content_epoch\":%" PRIu64,
                                   c->backing_content_epoch);
        if (g_stage_shared_file_profile)
            g_string_append_printf(nodes, ",\"backing_shared\":%s", c->backing_shared ? "true" : "false");
        if (g_stage_tail_file_profile)
            g_string_append_printf(nodes, ",\"write_origin\":\"%s\"", cand_write_origin(c));
        g_string_append_c(nodes, '}');
        first_node = false;
        if (c->parent_candidate_id) {
            g_string_append_printf(edges,
                "%s{\"parent_candidate_id\":%" PRIu64 ",\"child_candidate_id\":%" PRIu64
                ",\"writer_pc\":%" PRIu64 ",\"write_seq\":%" PRIu64
                ",\"write_generation\":%u,\"transfer_seq\":%" PRIu64
                ",\"transfer_pc\":%" PRIu64 ",\"entry_seq\":%" PRIu64
                ",\"target_code_generation\":%u,\"vcpu\":%u"
                ",\"written_begin\":%" PRIu64 ",\"written_end\":%" PRIu64
                ",\"relation\":\"observed_contiguous_write_then_adjacent_transfer\"",
                first_edge ? "" : ",", c->parent_candidate_id, c->candidate_id,
                c->source_write_pc, c->source_write_seq, c->source_write_generation,
                c->transfer_seq, c->jump_site, c->observed_seq, c->code_generation, c->vcpu,
                c->written_begin, c->written_end);
            if (g_stage_mapping_identity)
                g_string_append_printf(edges,
                    ",\"target_mapping_epoch\":%" PRIu64 ",\"parent_mapping_epoch\":%" PRIu64
                    ",\"writer_mapping_epoch\":%" PRIu64 ",\"guest_store_generation\":%" PRIu64,
                    c->mapping_epoch, c->parent_mapping_epoch, c->source_writer_mapping_epoch,
                    c->guest_store_generation);
            g_string_append_c(edges, '}');
            first_edge = false;
        }
        if (nodes->len + edges->len > budget) {
            limited = true;
            tf_phase1_profile_lost(&g_phase1, "stage_history_budget_exhausted");
            break;
        }
    }
    g_string_append_printf(output, "  \"observed_stage_history_status\":\"%s\",\n",
        limited ? "resource_limit" : g_phase1.profile_lost ? "incomplete" : "complete");
    if (limited) {
        g_string_append(output, "  \"observed_stage_candidates\":[],\n"
                                "  \"observed_stage_edges\":[],\n");
    } else {
        g_string_append_c(nodes, ']');
        g_string_append_c(edges, ']');
        g_string_append_printf(output, "  \"observed_stage_candidates\":%s,\n"
                                       "  \"observed_stage_edges\":%s,\n", nodes->str, edges->str);
    }
    g_string_free(nodes, TRUE);
    g_string_free(edges, TRUE);
}

//collect top-3 detailed candidates, with eligible leaves ranked first
static void build_oep_scoring(oep_cand_t *chosen) {
    g_oep_confidence = chosen ? cand_confidence(chosen) : 0.0;
    guint count = g_list_length(oep_cands);
    oep_cand_t **candidates = g_new0(oep_cand_t *, count ? count : 1);
    guint actual_count = 0;

    for (GList *l = oep_cands; l; l = l->next) {
        candidates[actual_count++] = (oep_cand_t *)l->data;
    }
    guint top_count = actual_count < 3 ? actual_count : 3;
    for (guint i = 0; i < top_count; i++) {
        guint best_index = i;
        for (guint j = i + 1; j < actual_count; j++) {
            if (cand_rank_better(candidates[j], candidates[best_index])) {
                best_index = j;
            }
        }
        oep_cand_t *temporary = candidates[i];
        candidates[i] = candidates[best_index];
        candidates[best_index] = temporary;
    }

    if (g_oep_scoring) {
        g_string_free(g_oep_scoring, TRUE);
    }
    g_oep_scoring = g_string_new(NULL);
    g_string_append(g_oep_scoring, "  \"oep_candidates\": [\n");

    for (guint i = 0; i < top_count; i++) {
        oep_cand_t *candidate = candidates[i];
        g_string_append_printf(
            g_oep_scoring,
            "    {\"addr\": \"0x%lx\", "
            "\"score\": %.4f, \"confidence\": %.4f, "
            "\"dse_verdict\": \"%s\", "
            "\"dse_evidence\": \"%s\", "
            "\"dse_reason\": \"%s\", "
            "\"candidate_query\": \"%s\", "
            "\"alternative_query\": \"%s\", "
            "\"target_symbolic\": %s, "
            "\"target_tainted\": %s, "
            "\"slice_complete\": %s, "
            "\"slice_len\": %u, \"concretized\": %u, "
            "\"total\": %u, \"aux_miss\": %u, "
            "\"unsupported\": %u, \"meta_missing\": %u, "
            "\"address_constraints\": %u, "
            "\"address_failures\": %u, "
            "\"relevance_applied\": %s, "
            "\"relevance_complete\": %s, "
            "\"relevance_considered\": %u, "
            "\"relevance_relevant\": %u, "
            "\"relevance_unknown\": %u, "
            "\"relevance_irrelevant\": %u, "
            "\"relevance_iterations\": %u, "
            "\"generation\": %u, \"replay_checks\": %u, \"replay_failures\": %u, "
            "\"replay_missing_bindings\": %u, \"first_replay_mismatch\": ",
            (unsigned long)candidate->addr, cand_score(candidate), cand_confidence(candidate),
            dse_verdict_name(candidate->dse.verdict), dse_evidence_name(candidate->dse.evidence),
            dse_verify_reason_name(candidate->dse.reason),
            dse_solver_status_name(candidate->dse.candidate_query),
            dse_solver_status_name(candidate->dse.alternative_query),
            candidate->dse.target_symbolic ? "true" : "false",
            candidate->target_tainted ? "true" : "false",
            candidate->dse.slice_complete ? "true" : "false", candidate->dse.slice_len,
            candidate->dse.concretized, candidate->dse.lifted_total, candidate->dse.aux_miss,
            candidate->dse.unsupported, candidate->dse.meta_missing,
            candidate->dse.address_constraints, candidate->dse.address_failures,
            candidate->dse.relevance_applied ? "true" : "false",
            candidate->dse.relevance_complete ? "true" : "false",
            candidate->dse.relevance_events_considered, candidate->dse.relevance_events_relevant,
            candidate->dse.relevance_events_unknown, candidate->dse.relevance_events_irrelevant,
            candidate->dse.relevance_iterations, candidate->generation,
            candidate->dse.replay_checks, candidate->dse.replay_failures,
            candidate->dse.replay_missing_bindings);
        dse_replay_diagnostic_append_json(g_oep_scoring, &candidate->dse.first_replay_mismatch);
        g_string_append(g_oep_scoring, ",\"relevance_scope\":\"data_labels_only\",\"control\":");
        dse_control_append_json(g_oep_scoring, &candidate->dse.control);
        g_string_append(g_oep_scoring, ",\"syscalls\":");
        dse_syscall_append_json(g_oep_scoring, &candidate->dse.syscalls);
        g_string_append_printf(
            g_oep_scoring,
            ",\"jump_site\":\"0x%lx\",\"replay_valid\":%s,\"proof_eligible\":%s,"
            "\"path_model_complete\":%s,\"path_constraints\":%u,"
            "\"path_constraints_expected\":%u,\"path_failures\":%u,"
            "\"expr_nodes_created\":%u,\"z3_cache_nodes\":%u,\"resource_limit_hit\":%s",
            (unsigned long)candidate->jump_site, candidate->dse.replay_valid ? "true" : "false",
            candidate->dse.proof_eligible ? "true" : "false",
            candidate->dse.path_model_complete ? "true" : "false", candidate->dse.path_constraints,
            candidate->dse.path_constraints_expected, candidate->dse.path_failures,
            candidate->dse.expr_nodes_created, candidate->dse.z3_cache_nodes,
            candidate->dse.resource_limit_hit ? "true" : "false");
        g_string_append_printf(
            g_oep_scoring,
            ",\"candidate_id\":%" PRIu64 ",\"observed_trace_seq\":%" PRIu64 ","
            "\"code_generation\":%u,\"analysis_epoch\":%" PRIu64 ","
            "\"stale\":%s,\"selected\":%s,\"superseded\":%s,"
            "\"parent_candidate_id\":%" PRIu64 ",\"superseded_by_candidate_id\":%" PRIu64,
            candidate->candidate_id, candidate->observed_seq, candidate->code_generation,
            candidate->epoch, candidate->stale ? "true" : "false",
            candidate == chosen ? "true" : "false", candidate->superseded ? "true" : "false",
            candidate->parent_candidate_id, candidate->superseded_by_candidate_id);
        if (g_stage_mapping_identity)
            g_string_append_printf(g_oep_scoring,
                ",\"mapping_epoch\":%" PRIu64 ",\"guest_store_generation\":%" PRIu64,
                candidate->mapping_epoch, candidate->guest_store_generation);
        if (g_stage_file_mapping_profile)
            g_string_append_printf(g_oep_scoring,
                ",\"file_mapping_profile_version\":%u,\"backing_file_id\":%d"
                ",\"backing_offset\":%" PRIu64 ",\"descriptor_epoch\":%" PRIu64,
                g_stage_tail_file_profile ? 7 : g_stage_shared_file_profile ? 6 : g_stage_mutable_file_profile ? 5 : 4,
                stage_backing_file_id(candidate->backing_kind), candidate->backing_offset,
                candidate->descriptor_epoch);
        if (g_stage_mutable_file_profile)
            g_string_append_printf(g_oep_scoring, ",\"backing_content_epoch\":%" PRIu64,
                                   candidate->backing_content_epoch);
        if (g_stage_shared_file_profile)
            g_string_append_printf(g_oep_scoring, ",\"backing_shared\":%s", candidate->backing_shared ? "true" : "false");
        if (g_stage_tail_file_profile)
            g_string_append_printf(g_oep_scoring, ",\"write_origin\":\"%s\"", cand_write_origin(candidate));
        g_string_append_printf(g_oep_scoring, "}%s\n", i + 1 < top_count ? "," : "");
    }

    g_string_append(g_oep_scoring, "  ],\n");
    append_stage_history(g_oep_scoring, chosen);
    g_free(candidates);
}

static void phase1_candidate_event(const char *event, oep_cand_t *candidate, bool retrospective) {
    char *payload = g_strdup_printf(
        "{\"candidate_id\":%" PRIu64 ",\"address\":%" PRIu64 ","
        "\"observed_trace_seq\":%" PRIu64 ",\"observed_icount\":%" PRIu64 ","
        "\"observed_code_generation\":%u,\"observed_epoch\":%" PRIu64 ","
        "\"decision_trace_seq\":%" PRIu64 ",\"retrospective\":%s,"
        "\"parent_candidate_id\":%" PRIu64 ",\"superseded\":%s,"
        "\"superseded_by_candidate_id\":%" PRIu64 ","
        "\"checkpoint_id\":null,\"confidence\":%.6f,\"confidence_kind\":\"heuristic\","
        "\"dse_verdict\":\"%s\",\"dse_reason\":\"%s\",\"oep_proven\":false}",
        candidate->candidate_id, candidate->addr, candidate->observed_seq, candidate->icount,
        candidate->code_generation, candidate->epoch, g_phase1.trace_seq,
        retrospective ? "true" : "false", candidate->parent_candidate_id,
        candidate->superseded ? "true" : "false", candidate->superseded_by_candidate_id,
        cand_confidence(candidate),
        dse_verdict_name(candidate->dse.verdict), dse_verify_reason_name(candidate->dse.reason));
    tf_phase1_event(&g_phase1, event, candidate->stale ? "stale" : "candidate",
                    candidate->dse.verdict == DSE_VERDICT_UNKNOWN ? "dse_incomplete" : NULL,
                    payload);
    g_free(payload);
}

/* A repeated CALL gets a fresh entry image. Delay publication while it only
 * executes local arithmetic. A guest store, syscall, new stage, invalidation
 * or end of capture makes the occurrence independently relevant. */
static void stage_publish_repeat(void) {
    oep_cand_t *candidate = g_repeat_candidate;
    if (!candidate)
        return;
    g_repeat_candidate = g_repeat_origin = NULL;
    oep_cands = g_list_append(oep_cands, candidate);
    ++g_candidate_count;
    phase1_candidate_event("oep_candidate_observed", candidate, true);
    if (g_phase1.capture_at_entry)
        candidate_capture_event(candidate);
    phase1_candidate_event("oep_candidate_evaluated", candidate, true);
}

static void stage_retract_selection(const char *reason) {
    if (g_selected_candidate) {
        phase1_candidate_event("oep_candidate_selection_retracted", g_selected_candidate, true);
        tf_phase1_event(&g_phase1, "oep_selection_retracted", "candidate", reason, NULL);
    }
    g_selected_candidate = NULL;
    oep_found = false;
    oep_addr = 0;
}

static void stage_link_candidate(oep_cand_t *child, oep_cand_t *parent, const page_t *page) {
    if (!child || !parent || !page || child == parent ||
        !child->candidate_id || !parent->candidate_id ||
        (g_stage_tail_file_profile && (!child->guest_store_generation || !parent->guest_store_generation)))
        return;
    child->parent_candidate_id = parent->candidate_id;
    child->parent_mapping_epoch = parent->mapping_epoch;
    child->source_writer_mapping_epoch = page->producer_writer_mapping_epoch;
    child->source_write_pc = page->producer_write_pc;
    child->source_write_seq = page->producer_write_seq;
    child->source_write_generation = page->producer_write_generation;
    child->written_begin = page->producer_begin;
    child->written_end = page->producer_end;
    parent->superseded = true;
    parent->superseded_by_candidate_id = child->candidate_id;
    phase1_candidate_event("oep_candidate_superseded", parent, true);
    if (g_selected_candidate == parent)
        stage_retract_selection("observed_causal_descendant_entry");
}

static void phase1_invalidate(uint64_t address, uint32_t generation, const char *reason) {
    stage_publish_repeat();
    bool changed = false;
    for (GList *entry = oep_cands; entry; entry = entry->next) {
        oep_cand_t *candidate = entry->data;
        /* A write to already executed code starts a new analysis epoch. Old
         * candidates stay in evidence but cannot be selected as current. */
        if (!candidate->stale) {
            candidate->stale = true;
            changed = true;
            phase1_candidate_event("oep_candidate_invalidated", candidate, false);
        }
    }
    if (!changed)
        return;
    ++g_phase1.epoch;
    stage_retract_selection(reason);
    char *payload =
        g_strdup_printf("{\"address\":%" PRIu64 ",\"new_generation\":%u}", address, generation);
    tf_phase1_event(&g_phase1, "code_generation_changed", "observed", reason, payload);
    g_free(payload);
}

static void phase1_publish_manifest(void) {
    if (!g_phase1.enabled)
        return;
    if (image_captured && g_report_written && !g_phase1.storage_failed)
        tf_phase1_event(&g_phase1, "export_ready", g_capture_status, "not_a_process_checkpoint",
                        "{\"scope\":\"tracked_program_pages\",\"checkpoint_id\":null}");
    tf_phase1_finish(&g_phase1, g_capture_status);
    if (g_phase1.storage_failed || !g_report_written)
        return;
    TfAtomicFile manifest;
    if (!tf_atomic_open(&manifest, g_phase1.manifest_path)) {
        g_phase1.storage_failed = true;
        return;
    }
    FILE *f = manifest.stream;
    fprintf(f,
            "{\"schema_version\":1,\"session_id\":\"%s\",\"attempt_id\":\"%s\","
            "\"analysis_instance_id\":\"%s\",\"capture_id\":\"%s:capture-1\","
            "\"checkpoint_id\":null,\"capture_status\":\"%s\",\"storage_status\":\"ok\","
            "\"analysis_status\":\"%s\",\"event_count\":%" PRIu64 ","
            "\"control_channel_protection\":\"unverified\",\"artifacts\":{",
            g_phase1.session, g_phase1.attempt, g_phase1.instance, g_phase1.instance,
            g_capture_status,
            g_phase1.profile_lost                                     ? "unsupported"
            : g_phase1.dropped_events || g_phase1.analysis_incomplete ? "partial"
                                                                      : "observed",
            g_phase1.event_seq);
    const char *names[] = {"dump", "report", "events", "ir"};
    const char *paths[] = {image_captured ? g_phase1.dump_path : NULL, g_phase1.report_path,
                           g_phase1.events_path, g_phase1.ir_path};
    bool ok = true;
    for (unsigned i = 0; i < 4; ++i) {
        fprintf(f, "%s\"%s\":", i ? "," : "", names[i]);
        if (!paths[i] || (i == 3 && access(paths[i], F_OK))) {
            fputs("null", f);
            continue;
        }
        char digest[65];
        uint64_t size;
        if (!tf_file_digest(paths[i], digest, &size)) {
            ok = false;
            break;
        }
        char *path = tf_json_string(paths[i]);
        fprintf(f, "{\"path\":%s,\"size\":%" PRIu64 ",\"sha256\":\"%s\"}", path, size, digest);
        g_free(path);
    }
    fputs("}}\n", f);
    if (ok)
        ok = tf_atomic_commit(&manifest);
    else
        tf_atomic_abort(&manifest);
    if (!ok)
        g_phase1.storage_failed = true;
}

static void archive_pending_trace_occurrences_impl(void) {
    if (!g_trace || !g_aux || !g_vcpu_states_lock_initialized || !g_vcpu_states) {
        g_cur_aux = NULL;
        return;
    }
    g_mutex_lock(&g_vcpu_states_lock);
    for (guint index = 0; index < g_vcpu_states->len; index++) {
        PluginVcpuState *state = g_ptr_array_index(g_vcpu_states, index);
        if (!state || state->current_aux_seq_id == 0) {
            continue;
        }
        if (trace_archive_enabled())
            (void)dse_aux_archive_occurrence(g_aux, g_trace, g_branch_events,
                                             state->current_aux_seq_id);
        state->current_aux = NULL;
        state->current_aux_seq_id = 0;
    }
    g_mutex_unlock(&g_vcpu_states_lock);
    g_cur_aux = NULL;
}

static void archive_pending_trace_occurrences(void) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_ARCHIVE);
    archive_pending_trace_occurrences_impl();
}

static void phase1_export(bool select_at_exit) {
    if (g_exported) return;
    g_exported = true;
    TfRuntimeScope shutdown_scope = tf_runtime_scope_begin(&g_runtime_diag, TF_PHASE_SHUTDOWN);
    archive_pending_trace_occurrences();
    if (!tf_concolic_finish(g_concolic))
        g_phase1.storage_failed = true;
    runtime_scale_snapshot("final", g_icount);
    dta_shadow_report(g_shadow);
    if (g_ir_report) {
        if (!ir_runtime_summary_json(g_ir_report, &g_ir_runtime))
            g_phase1.storage_failed = true;
        if (fflush(g_ir_report) || fsync(fileno(g_ir_report)))
            g_phase1.storage_failed = true;
        if (fclose(g_ir_report))
            g_phase1.storage_failed = true;
        g_ir_report = NULL;
    }
    if (g_trace) {
        fprintf(stderr,
                "[TRACE-ARCHIVE] occurrences=%" PRIu64 " bytes=%" PRIu64 " incomplete=%" PRIu64
                " dropped=%" PRIu64 " complete=%s\n",
                trace_occurrence_archive_count(g_trace), trace_occurrence_archive_bytes(g_trace),
                trace_occurrence_archive_incomplete(g_trace),
                trace_occurrence_archive_dropped(g_trace),
                trace_archive_enabled() && trace_occurrence_archive_is_complete(g_trace)
                    ? "yes" : "no");
    }
    if (g_phase1.enabled) {
        ShadowStats shadow_stats = {0};
        bool shadow_known =
            shadow_get_stats(g_shadow, &shadow_stats) && shadow_stats.knowledge_valid;
        uint64_t dropped = g_trace ? trace_occurrence_archive_dropped(g_trace) : 0;
        uint64_t incomplete = g_trace ? trace_occurrence_archive_incomplete(g_trace) : 0;
        if (dropped || incomplete || !shadow_known || !g_x86_flags_verified)
            g_phase1.analysis_incomplete = true;
        char *summary = g_strdup_printf(
            "{\"trace_dropped\":%" PRIu64 ",\"trace_incomplete\":%" PRIu64 ","
            "\"shadow_knowledge_valid\":%s,\"flags_verified\":%s,"
            "\"ir_matches\":%u,\"ir_mismatches\":%u,\"ir_unknown\":%u,"
            "\"ir_errors\":%u,\"ir_skipped_budget\":%" PRIu64 "}",
            dropped, incomplete, shadow_known ? "true" : "false",
            g_x86_flags_verified ? "true" : "false", g_ir_runtime.matches, g_ir_runtime.mismatches,
            g_ir_runtime.unknown, g_ir_runtime.errors, g_ir_runtime.skipped_budget);
        tf_phase1_event(&g_phase1, "analysis_summary",
                        g_phase1.analysis_incomplete ? "partial" : "observed",
                        g_phase1.analysis_incomplete ? "analysis_incomplete" : NULL, summary);
        g_free(summary);
    }
    //oep choose
    stage_publish_repeat();
    oep_cand_t *chosen = NULL;
    if (oep_found)
        chosen = g_selected_candidate;
    /* Normal exit may revise a provisional leaf. Retirement exports the
     * candidate already bound to its verdict and continuation. */
    if (select_at_exit && !g_phase1.profile_lost && oep_cands) {
        chosen = choose_oep_cand();
        if (chosen) {
            if (g_selected_candidate && g_selected_candidate != chosen)
                stage_retract_selection("final_observed_leaf_selection_changed");
            oep_addr = chosen->addr;
            oep_found = true;
            if (g_selected_candidate != chosen) {
                g_selected_candidate = chosen;
                phase1_candidate_event("oep_candidate_selected", chosen, true);
            }
        } else if (g_selected_candidate && !cand_selection_eligible(g_selected_candidate)) {
            stage_retract_selection("candidate_without_eligible_store_origin");
        }
    } else if (g_phase1.profile_lost) {
        stage_retract_selection("capture_profile_incomplete");
        chosen = NULL;
    }
    if (oep_cands) {
        build_oep_scoring(chosen);
    }

    //write json-report
    saved_oep = oep_addr;
    if (!image_captured)
        do_dump(saved_oep);
    write_report();
    phase1_publish_manifest();
    tf_runtime_scope_end(&shutdown_scope);
    if (g_runtime_diag.options.profile) {
        fputs("[RUNTIME-PROFILE] ", stderr);
        if (!tf_runtime_profile_snapshot_json(stderr, &g_runtime_diag, "exit", g_icount))
            fprintf(stderr, "[RUNTIME] profile write failed\n");
    }
}

/* No QEMU calls, guest reads, socket waits, export or work scheduling here.
 * Legal only before callback registration, after QEMU's removal completion,
 * or in QEMU's normal atexit callback. Safe after partial init and twice. */
static void phase1_release_owned(void) {
    if (g_released) return;
    g_released = true;
    dse_lift_attach(NULL, NULL, NULL);
    tf_concolic_destroy(g_concolic);
    g_concolic = NULL;
    g_cur_aux = NULL;
    g_selected_candidate = NULL;
    g_list_free_full(resolved_imports, g_free);
    resolved_imports = NULL;
    g_clear_pointer(&resolved_imports_by_slot, g_hash_table_destroy);
    if (g_ir_report) { fclose(g_ir_report); g_ir_report = NULL; }
    //memory free
    for (GList *l = file_deps; l; l = l->next) {
        file_dep_t *f = (file_dep_t *)l->data;
        g_free(f->path);
        g_free(f);
    }
    g_list_free(file_deps);
    file_deps = NULL;
    for (GList *l = lib_deps; l; l = l->next) {
        lib_mapping_t *lm = (lib_mapping_t *)l->data;
        g_free(lm->path);
        g_free(lm);
    }
    g_list_free(lib_deps);
    lib_deps = NULL;
    g_list_free_full(net_deps, net_dep_destroy);
    net_deps = NULL;
    g_clear_pointer(&file_fd, g_hash_table_destroy);

    if (unmapped_pages) {
        g_hash_table_destroy(unmapped_pages);
        unmapped_pages = NULL;
    }

    g_clear_pointer(&g_sockets, g_hash_table_destroy);
    g_clear_pointer(&pages, g_hash_table_destroy);
    for (unsigned file = 0; file < 32; ++file)
        for (unsigned i = 0; i < STAGE_MEMFD_MAX_PAGES; ++i)
            g_clear_pointer(&g_stage_memfd_files[file].store_pages[i], page_destroy);
    memset(g_stage_memfd_files, 0, sizeof(g_stage_memfd_files));
    g_memfd_boundary = (DseMemfdBoundary){0};

    //fd
    g_clear_pointer(&pending_open_path, g_free);

    //capstone handle
    if (cs_handle) cs_close(&cs_handle);
    cs_handle = 0;
    insn_exec_contexts_destroy();
    meta_free();

    //tracer
    if (g_dcfg) {
        dcfg_graph_destroy(g_dcfg);
        g_dcfg = NULL;
    }
    if (g_branch_events) {
        branch_event_buffer_destroy(g_branch_events);
        g_branch_events = NULL;
    }
    dse_aux_destroy(g_aux);
    g_aux = NULL;
    trace_buffer_destroy(g_trace);
    g_trace = NULL;

    //oeps
    if (saved_reg) {
        g_string_free(saved_reg, TRUE);
        saved_reg = NULL;
    }
    for (GList *l = oep_cands; l; l = l->next) {
        oep_cand_t *candidate = l->data;
        if (candidate->capture.committed)
            unlink(candidate->capture.path);
        capture_clear(&candidate->capture);
        g_free(candidate->code_page_bytes);
    }
    g_list_free_full(oep_cands, g_free);
    oep_cands = NULL;
    g_active_candidate = NULL;
    prev_jump_owner_id = 0;
    g_cleanup_transfer.candidate_id = 0;
    provenance_runtime_destroy();
    proc_executable_reset();
    g_clear_pointer(&g_main_image_path, g_free);
    if (g_oep_scoring) {
        g_string_free(g_oep_scoring, TRUE);
        g_oep_scoring = NULL;
    }
    if (g_capture_gaps) {
        g_string_free(g_capture_gaps, TRUE);
        g_capture_gaps = NULL;
    }
    tf_phase1_destroy(&g_phase1);
    memset(g_reg_handle, 0, sizeof(g_reg_handle));
    memset(g_reg_handle_valid, 0, sizeof(g_reg_handle_valid));
    g_eflags_handle = NULL;
    g_eflags_handle_valid = g_regs_ready = false;
}

static unsigned phase1_owner_roots_remaining(void) {
    unsigned remaining = !!pages + !!file_deps + !!lib_deps + !!net_deps + !!file_fd + !!g_sockets +
        !!pending_open_path + !!cs_handle + !!g_insn_exec_contexts + !!g_dcfg +
        !!g_branch_events + !!g_aux + !!g_trace + !!saved_reg + !!oep_cands +
        !!resolved_imports + !!resolved_imports_by_slot + !!g_vcpu_states +
        !!g_prov_fd_table + !!g_shadow + !!g_prov_registry + !!g_main_image_path +
        !!g_oep_scoring + !!g_capture_gaps + !!g_ir_report + !!g_concolic + !!g_phase1.events +
        !!g_phase1.session + !!unmapped_pages + !!g_active_candidate;
    for (unsigned file = 0; file < 32; ++file)
        for (unsigned i = 0; i < STAGE_MEMFD_MAX_PAGES; ++i)
            remaining += !!g_stage_memfd_files[file].store_pages[i];
    return remaining;
}

static void phase1_removed(qemu_plugin_id_t id) {
    if (id != g_plugin_id) tf_retire_abort(88, "plugin_identity");
    tf_retire_removed(&g_retire);
    phase1_release_owned();
    tf_retire_released(&g_retire, g_released_pages, g_released_bitmaps,
                      g_released_register_buffers, g_explicitly_wiped_bytes,
                      phase1_owner_roots_remaining());
    /* QEMU closes the module after this callback returns. */
}

static bool phase1_retire_at_boundary(uint64_t pc) {
    if (g_retire.state != TF_RETIRE_ACTIVE) return false;
    if (g_retire.on_verdict ? !tf_retire_due(&g_retire) : pc != g_retire.boundary) return false;
    if (!oep_found || !cand_selection_eligible(g_selected_candidate) ||
        g_selected_candidate->candidate_id != g_retire.candidate || !g_retire.candidate ||
        g_retire.epoch != g_phase1.epoch)
        tf_retire_abort(89, "no_current_oep_verdict");
    if (__atomic_load_n(&g_ir_vcpus, __ATOMIC_ACQUIRE) != 1 || g_phase1.profile_lost)
        tf_retire_abort(91, "unsupported_process_or_thread_profile");
    tf_retire_bind_continuation(&g_retire, &g_phase1, pc);
    __atomic_store_n(&g_phase1.quiesced, true, __ATOMIC_RELEASE);
    g_retire.state = TF_RETIRE_PREPARING;
    g_phase1.pc = pc;
    phase1_export(false);
    if (!image_captured || strcmp(g_capture_status, "success"))
        tf_retire_abort(90, "capture_incomplete");
    tf_retire_permit(&g_retire, &g_phase1);
#if QEMU_PLUGIN_VERSION == 6
    qemu_plugin_uninstall(g_plugin_id, phase1_removed);
#else
    tf_retire_abort(91, "unsupported_plugin_api");
#endif
    return true;
}

static void plugin_exit(qemu_plugin_id_t id, void *udata) {
    (void)id; (void)udata;
    if (g_released || (g_phase1.enabled && getpid() != g_phase1.owner)) return;
    if (g_phase1.follow_fork && g_fork_seq && !g_fork_done)
        tf_phase1_profile_lost(&g_phase1, "fork_return_missing");
    /* Reaching process exit without the requested retirement is not success. */
    if (g_retire.state != TF_RETIRE_OFF) tf_retire_abort(89, "retirement_boundary_not_reached");
    i386_base64_finish();
    phase1_export(true);
    phase1_release_owned();
}

static page_t *stage_page_for_pc(uint64_t pc) {
    uint64_t address = pc & ~((uint64_t)page_size - 1U);
    return g_hash_table_lookup(pages, (gpointer)(uintptr_t)address);
}

static void note_wx_execution(page_t *page, uint64_t pc, unsigned size) {
    if (!page || !page->track_wx_access)
        return;
    if (!page->wx_access) {
        page->wx_access = g_try_malloc0(page_size);
        if (!page->wx_access) {
            page->track_wx_access = false;
            return;
        }
    }
    unsigned offset = pc & (page_size - 1);
    if (memchr(page->wx_access + offset, WX_STORED, size))
        phase1_invalidate(pc - offset, page->gen_written, "write_to_executed_code");
    memset(page->wx_access + offset, WX_EXECUTED, size);
}

static uint64_t stage_mapping_epoch_for_pc(uint64_t pc) {
    const page_t *page = stage_page_for_pc(pc);
    return page ? page->mapping_epoch : 0;
}

/* Count observed guest stores per byte in the candidate instruction. Kernel
 * copy-ins are outside this metric. Individual children never merge bitmaps. */
static void fork_entry_stores(const oep_cand_t *candidate) {
    unsigned inherited = 0, local = 0;
    for (unsigned i = 0; i < candidate->entry_size; ++i) {
        uint64_t address = candidate->addr + i;
        const page_t *page = stage_page_for_pc(address);
        unsigned bit = address & (page_size - 1U);
        uint8_t mask = (uint8_t)(1U << (bit & 7U));
        if (page && page->wbitmap && (page->wbitmap[bit >> 3] & mask)) {
            if (page->inherited_writes && (page->inherited_writes[bit >> 3] & mask))
                ++inherited;
            else
                ++local;
        }
    }
    char *data = g_strdup_printf("{\"candidate_id\":%" PRIu64 ",\"address\":%" PRIu64
        ",\"entry_bytes\":%u,\"prefork_guest_store_bytes\":%u,\"child_guest_store_bytes\":%u}",
        candidate->candidate_id, candidate->addr, (unsigned)candidate->entry_size, inherited, local);
    tf_phase1_event(&g_phase1, "fork_entry_stores", "observed", NULL, data);
    g_free(data);
}

static bool insn_is_unpacked(uint64_t vaddr, size_t size, bool require_write) {
    for (size_t i = 0; i < size; i++) {
        uint64_t addr = vaddr + i;
        const page_t *page = stage_page_for_pc(addr);

        if (!page || !(page->prot & 0x4))
            continue;

        if (page->dyn_exec && !require_write)
            return true;

        if (page->wbitmap) {
            unsigned offset = addr & (page_size - 1);
            if (page->wbitmap[offset >> 3] & (1u << (offset & 7)))
                return true;
        }
    }
    return false;
}

static const TraceEntry *stage_fallthrough_source(const page_t *page, uint64_t pc,
                                                  uint32_t size, uint64_t seq, uint32_t vcpu) {
    if (!is_i386 || !page || page->exec_seen || page->candidate_seen || seq < 2 ||
        !stage_entry_covered(page, pc, size) || page->producer_write_seq >= seq ||
        page->producer_write_generation != page->gen_written)
        return NULL;
    const TraceEntry *prior = trace_find_seq(g_trace, seq - 1, NULL);
    if (!prior || prior->vcpu_index != vcpu || !prior->size ||
        !guest_pc_equal(prior->pc + prior->size, pc))
        return NULL;
    const InsnDesc *desc = trace_insn_desc_get(g_trace, prior->insn_desc_id);
    const InsnMeta *meta = meta_lookup_id(prior->meta_id);
    if (!desc || desc->effects.branch_kind != TRACE_BRANCH_NONE || !meta ||
        (meta->family == DTA_FAMILY_UNSUPPORTED && meta->insn_id != X86_INS_NOP) ||
        insn_is_unpacked(prior->pc, prior->size, true))
        return NULL;
    return prior;
}

/* Only untouched, file-backed instruction bytes in the verified main image
 * can establish an ordinary caller. Unknown or replaced pages give no evidence. */
static bool stage_original_caller_bytes(uint64_t pc, uint32_t size) {
    const uint64_t mask = ~((uint64_t)page_size - 1);
    if (!size || size > MAX_INSN_BYTES || pc > UINT32_MAX - size ||
        (pc & mask) != ((pc + size - 1) & mask))
        return false;
    gpointer key = (gpointer)(uintptr_t)(pc & mask);
    const page_t *page = g_hash_table_lookup(pages, key);
    if (page && (page->mapping_epoch || page->guest_store_generation || page->dyn_exec))
        return false;
    const TfElfLoad *load = initial_load_for_page(pc & mask);
    return load && (load->flags & PF_X) && pc >= load->address &&
           pc + size <= load->address + load->file_size;
}

/* Bind one observed CALL, optionally through a single tail-JMP thunk, to
 * the concrete return address already on this invocation's i386 stack. */
static bool stage_bind_helper_call(oep_cand_t *candidate, uint64_t transfer_seq) {
    const TraceEntry *call = trace_find_seq(g_trace, transfer_seq, NULL);
    if (!call || call->vcpu_index != candidate->vcpu ||
        !stage_original_caller_bytes(call->pc, call->size))
        return false;
    const InsnMeta *meta = meta_lookup_id(call->meta_id);
    if (meta && meta->insn_id == X86_INS_JMP && transfer_seq > 1) {
        call = trace_find_seq(g_trace, transfer_seq - 1, NULL);
        if (!call || call->vcpu_index != candidate->vcpu ||
            !stage_original_caller_bytes(call->pc, call->size))
            return false;
        meta = meta_lookup_id(call->meta_id);
    }
    if (!meta || meta->insn_id != X86_INS_CALL)
        return false;
    uint64_t continuation = call->pc + call->size, stack, value;
    if (!stage_original_caller_bytes(continuation, 1) ||
        !dse_read_reg(DTA_REG_RSP, &stack) ||
        !guest_read_uint((uint32_t)stack, 4, &value) || value != continuation)
        return false;
    candidate->helper_call_seq = call->seq_id;
    candidate->helper_return_pc = continuation;
    candidate->helper_stack_slot = (uint32_t)stack;
    candidate->helper_return_seq = 0;
    return true;
}

static void stage_note_helper_return(const InsnExecCtx *continuation, uint64_t seq, uint32_t vcpu) {
    oep_cand_t *candidate = g_active_candidate;
    if (!candidate || !candidate->helper_call_seq || candidate->helper_return_seq ||
        candidate->vcpu != vcpu || candidate->epoch != g_phase1.epoch ||
        !cand_selection_eligible(candidate) || prev_jump_owner_id != candidate->candidate_id ||
        !prev_mem_target_valid || prev_mem_taddr != candidate->helper_stack_slot ||
        continuation->pc != candidate->helper_return_pc ||
        !stage_original_caller_bytes(continuation->pc, continuation->size))
        return;
    const TraceEntry *prior = trace_find_seq(g_trace, prev_jump_seq_id, NULL);
    const InsnDesc *desc = prior ? trace_insn_desc_get(g_trace, prior->insn_desc_id) : NULL;
    if (!desc || desc->effects.branch_kind != TRACE_BRANCH_RETURN)
        return;
    if (candidate == g_repeat_candidate) {
        /* No publication or ownership escaped. The preserved first observation
         * represents this return too, without exhausting snapshot/event limits. */
        if (candidate->capture.committed) {
            if (unlink(candidate->capture.path) != 0) {
                g_phase1.storage_failed = true;
                stage_publish_repeat();
                return;
            }
            g_candidate_capture_bytes -= candidate->capture.bytes;
        }
        capture_clear(&candidate->capture);
        g_free(candidate->code_page_bytes);
        g_free(candidate);
        g_active_candidate = g_repeat_origin;
        ++g_repeat_origin->helper_repeat_returns;
        page_t *page = stage_page_for_pc(g_repeat_origin->addr);
        if (page)
            page->candidate_seq = g_repeat_origin->observed_seq;
        g_repeat_candidate = g_repeat_origin = NULL;
        return;
    }
    candidate->helper_return_seq = seq;
    if (g_selected_candidate == candidate)
        stage_retract_selection("anonymous_helper_returned_to_original_caller");
}

static void stage_note_call_return(uint64_t pc, uint64_t seq, uint32_t vcpu) {
    oep_cand_t *candidate = g_active_candidate;
    if (!candidate || !candidate->call_continuation || candidate->return_trace_seq ||
        candidate->vcpu != vcpu || candidate->epoch != g_phase1.epoch ||
        !cand_selection_eligible(candidate) || prev_jump_owner_id != candidate->candidate_id ||
        !prev_mem_target_valid || !guest_pc_equal(pc, candidate->call_continuation))
        return;
    const TraceEntry *prior = trace_find_seq(g_trace, prev_jump_seq_id, NULL);
    const InsnDesc *desc = prior ? trace_insn_desc_get(g_trace, prior->insn_desc_id) : NULL;
    if (desc && desc->effects.branch_kind == TRACE_BRANCH_RETURN &&
        stage_mapping_epoch_for_pc(pc) == candidate->caller_mapping_epoch)
        candidate->return_trace_seq = seq;
}

/* A returned helper and a later direct jump from its caller page provide two
 * observed entries into one mapping generation. */
static oep_cand_t *stage_same_page_helper(const page_t *page, uint64_t pc,
                                         uint32_t size, uint32_t vcpu) {
    oep_cand_t *helper = g_active_candidate;
    uint64_t page_mask = ~((uint64_t)page_size - 1U);
    if (!is_i386 || !page || !helper || !helper->return_trace_seq ||
        helper->return_trace_seq > prev_jump_seq_id || helper->vcpu != vcpu ||
        helper->epoch != g_phase1.epoch || helper->stale || helper->superseded ||
        (!helper->helper_return_seq && !cand_selection_eligible(helper)) ||
        helper->code_page != (pc & page_mask) || page->candidate_seq != helper->observed_seq ||
        page->mapping_epoch != helper->mapping_epoch || page->gen_written != helper->code_generation ||
        !stage_entry_covered(page, pc, size) || page->producer_write_seq >= helper->observed_seq ||
        page->producer_write_generation != page->gen_written ||
        (pc < helper->addr + helper->entry_size && helper->addr < pc + size) ||
        (prev_jump_site & page_mask) != (helper->jump_site & page_mask) ||
        stage_mapping_epoch_for_pc(prev_jump_site) != helper->caller_mapping_epoch)
        return NULL;
    const TraceEntry *prior = trace_find_seq(g_trace, prev_jump_seq_id, NULL);
    if (!prior || prior->vcpu_index != vcpu || prior->pc != prev_jump_site ||
        insn_is_unpacked(prior->pc, prior->size, true))
        return NULL;
    return helper;
}

static bool capture_sparse_auxiliary(void) {
#if TF_CAPTURE_FASTPATH
    /* DTA, instruction/branch history and candidate capture still observe
     * every instruction. Only concrete replay auxiliaries are sparse in this
     * bounded entry-capture mode, which does not run DSE/IR or archive replay. */
    return is_i386 && g_phase1.enabled && g_phase1.capture_at_entry &&
           !g_dse_check_enabled && !g_ir_enabled && !g_concolic &&
           !trace_archive_enabled();
#else
    return false;
#endif
}

static bool capture_auxiliary_required(const InsnMeta *meta) {
    if (!capture_sparse_auxiliary() || !meta)
        return true;
    /* Preserve full entry/post register and flag observations for syscall
     * mapping/FD contracts. Unknown decode also keeps the ordinary path. */
    return meta->insn_id == X86_INS_INT || meta->insn_id == X86_INS_SYSENTER ||
           meta->insn_id == X86_INS_SYSCALL;
}

static void vcpu_insn_exec_impl(unsigned int cpu_index, void *udata) {
    if (!phase1_admit())
        return;
    const InsnExecCtx *exec_ctx = (const InsnExecCtx *)udata;
    if (!exec_ctx)
        return;
    PluginVcpuState *vcpu_state = plugin_vcpu_state_get(cpu_index);
    if (!vcpu_state) {
        fprintf(stderr, "[DTA] missing vCPU state: vcpu=%u\n", cpu_index);
        return;
    }
    RegShadow *regs = &vcpu_state->dta.regs;
    dta_mem_transfer_t *transfer = &vcpu_state->mem_transfer;
    uint64_t vaddr = exec_ctx->pc;
    if (tf_scalar_enabled) tf_scalar_step(cpu_index, vaddr);
    const InsnMeta *meta = exec_ctx->meta;
    {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_CONTROL_FLOW);
        finalize_missing_memory_flag_transfer(vcpu_state);
        finalize_pending_branch(vcpu_state, vaddr);
        finalize_pending_transfer(vcpu_state, vaddr);
    }
    uint64_t current_reg_vals[REG_COUNT] = {0};
    uint32_t current_reg_value_valid_mask = 0;
    uint32_t current_eflags = 0;
    bool current_eflags_valid = false;
    InsnAux *previous_aux = vcpu_state->current_aux;
    uint64_t previous_aux_seq_id = vcpu_state->current_aux_seq_id;
    bool need_current_aux = capture_auxiliary_required(meta);
    bool need_dse_snapshot = previous_aux != NULL ||
                             (need_current_aux && g_trace != NULL && g_aux != NULL);
    if (need_dse_snapshot) {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_REG_SNAPSHOT);
        current_reg_value_valid_mask = dse_read_register_snapshot(current_reg_vals);
        if (dse_read_eflags(&current_eflags)) {
            current_eflags_valid = true;
        }
    }
    if (i386_base64.report)
        i386_base64_instruction(cpu_index, exec_ctx, regs, current_reg_vals, current_reg_value_valid_mask);
    if (previous_aux && previous_aux_seq_id != 0 && previous_aux->valid &&
        previous_aux->seq_id == previous_aux_seq_id) {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_ARCHIVE);
        dse_aux_finalize(previous_aux, vaddr, current_reg_vals, current_reg_value_valid_mask);
        dse_aux_syscall_post_flags(previous_aux, current_eflags,
                                   current_eflags_valid && g_x86_flags_verified);
        dse_read_brk_state(previous_aux, true);
        dse_read_tls_install(previous_aux, true);
        dse_read_sigprocmask(previous_aux, true);
        dse_read_sigaction(previous_aux, true);
        if (previous_aux->gs_load.before_valid)
            dse_read_gs_load(previous_aux, trace_find_seq(g_trace, previous_aux_seq_id, NULL), true);
        if (previous_aux->xmm_after.slot)
            dse_read_xmm_after(previous_aux);
        dse_aux_syscall_seal_order(g_aux, previous_aux);
        if (g_ir_runtime.options.replay.observed_memfd_boundary && g_stage_syscall_ordinal <= 3 &&
            previous_aux->syscall)
            memfd_boundary_prepare(trace_find_seq(g_trace, previous_aux_seq_id, NULL), previous_aux);
        if (g_ir_runtime.options.replay.observed_proc_exe_boundary && previous_aux->syscall &&
            previous_aux->syscall->number == 5)
            proc_executable_track_open(trace_find_seq(g_trace, previous_aux_seq_id, NULL), previous_aux);
        if (previous_aux->syscall && previous_aux->syscall->number == 45 &&
            !dse_aux_brk_issue(trace_find_seq(g_trace, previous_aux_seq_id, NULL), previous_aux)) {
            const DseSyscallObservation *brk = previous_aux->syscall;
            uint64_t before = ((uint64_t)brk->brk_before + 4095U) & ~UINT64_C(4095);
            uint64_t after = ((uint64_t)brk->brk_after + 4095U) & ~UINT64_C(4095);
            pending_mmap_t change = {.active = true, .syscall_num = 45, .prot = 3,
                .flags = GUEST_MAP_ANONYMOUS, .fd = -1};
            if (after > before) {
                change.requested_addr = before; change.size = after - before;
                apply_pending_mmap(&change, before);
            } else if (after < before) {
                change.requested_addr = after; change.size = before - after;
                apply_pending_munmap(&change, NULL);
            }
        }
        if (previous_aux->syscall && previous_aux->syscall->number == 6 &&
            tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS)) {
            const TraceEntry *previous = trace_find_seq(g_trace, previous_aux_seq_id, NULL);
            const DseSyscallObservation *s = previous_aux->syscall;
            const char *issue = dse_aux_close_issue(previous, previous_aux);
            fprintf(stderr, "[DSE-CLOSE-OBSERVED] seq=%" PRIu64 " pc=0x%" PRIx64
                    " fd=%u result=0x%x contract=%s\n",
                    previous_aux_seq_id, previous_aux->pc, s->args[0], s->result,
                    issue ? issue : "verified");
        }
        if (previous_aux->syscall && previous_aux->syscall->number == 4 &&
            tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS)) {
            const TraceEntry *previous = trace_find_seq(g_trace, previous_aux_seq_id, NULL);
            const DseSyscallObservation *s = previous_aux->syscall;
            const char *issue = dse_aux_write_issue(previous, previous_aux);
            fprintf(stderr, "[DSE-WRITE-OBSERVED] seq=%" PRIu64 " pc=0x%" PRIx64
                    " fd=%u buffer=0x%x count=%u captured=%u result=0x%x contract=%s\n",
                    previous_aux_seq_id, previous_aux->pc, s->args[0], s->args[1], s->args[2],
                    s->write_size, s->result, issue ? issue : "verified");
        }
        if (previous_aux->syscall && previous_aux->syscall->number == 90 &&
            tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS)) {
            const TraceEntry *previous = trace_find_seq(g_trace, previous_aux_seq_id, NULL);
            const DseSyscallObservation *s = previous_aux->syscall;
            const char *issue = dse_aux_old_mmap_issue(previous, previous_aux);
            fprintf(stderr, "[DSE-MMAP-OBSERVED] seq=%" PRIu64 " pc=0x%" PRIx64
                    " args=0x%x addr=0x%x length=%u prot=%u flags=0x%x fd=%u offset=%u"
                    " result=0x%x contract=%s\n", previous_aux_seq_id, previous_aux->pc,
                    s->args[0], s->mmap_args[0], s->mmap_args[1], s->mmap_args[2],
                    s->mmap_args[3], s->mmap_args[4], s->mmap_args[5], s->result,
                    issue ? issue : "verified");
        }
        if (previous_aux->syscall && previous_aux->syscall->number == 356 &&
            tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS)) {
            const TraceEntry *previous = trace_find_seq(g_trace, previous_aux_seq_id, NULL);
            const DseSyscallObservation *s = previous_aux->syscall;
            const char *issue = dse_aux_memfd_issue(previous, previous_aux);
            fprintf(stderr, "[DSE-MEMFD-OBSERVED] seq=%" PRIu64 " pc=0x%" PRIx64
                    " boundary=%" PRIu64 " flags=0x%x name_size=%u result=0x%x contract=%s\n",
                    previous_aux_seq_id, previous_aux->pc, s->boundary_id, s->args[1],
                    s->name_size, s->result, issue ? issue : "verified");
        }
        if (previous_aux->syscall && previous_aux->syscall->number == 93 &&
            tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS)) {
            const TraceEntry *previous = trace_find_seq(g_trace, previous_aux_seq_id, NULL);
            const char *issue = dse_aux_ftruncate_issue(previous, previous_aux);
            fprintf(stderr, "[DSE-SYSCALL-OBSERVED] seq=%" PRIu64 " pc=0x%" PRIx64
                    " number=93 fd=%u length=%u result=0x%x return_contract=%s\n",
                    previous_aux_seq_id, previous_aux->pc, previous_aux->syscall->args[0],
                    previous_aux->syscall->args[1], previous_aux->syscall->result,
                    issue ? issue : "verified");
        }
        if (trace_archive_enabled())
            (void)dse_aux_archive_occurrence(g_aux, g_trace, g_branch_events, previous_aux_seq_id);
    } else if (trace_archive_enabled() && (previous_aux || previous_aux_seq_id != 0)) {
        trace_occurrence_archive_note_loss(g_trace);
    }
    vcpu_state->current_aux = NULL;
    vcpu_state->current_aux_seq_id = 0;
    g_cur_aux = NULL;
    /* Finalize the previous instruction, but do not append a not-yet-executed
     * continuation instruction to the archive being exported. */
    if (phase1_retire_at_boundary(vaddr)) return;
    {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_CONTROL_FLOW);
        dcfg_track_instruction(vcpu_state, vaddr, exec_ctx->size);
    }
    vcpu_state->current_ip = vaddr;
    transfer->active = true;
    transfer->pc = vaddr;
    transfer->pre_regs = *regs;
    transfer->pre_esp_valid = false;
    transfer->pre_esp = 0;
    transfer->meta = meta;
    transfer->flags_pending = meta && meta->flags_write_mask != 0 && meta->has_mem_read;
    transfer->flags_applied = false;
    if (meta && meta->insn_id == X86_INS_POPAL) {
        uint32_t rsp_bit = UINT32_C(1) << DTA_REG_RSP;
        if (current_reg_value_valid_mask & rsp_bit) {
            transfer->pre_esp = (uint32_t)current_reg_vals[DTA_REG_RSP];
            transfer->pre_esp_valid = true;
        } else {
            uint64_t pre_esp = 0;
            if (dse_read_reg(DTA_REG_RSP, &pre_esp)) {
                transfer->pre_esp = (uint32_t)pre_esp;
                transfer->pre_esp_valid = true;
            }
        }
    }
    transfer->last_read_valid = false;
    transfer->last_read_size = 0;
    for (uint8_t byte = 0; byte < MAX_REG_BYTES; byte++) {
        transfer->last_read_labels[byte] = PROV_LABEL_CLEAN;
    }
    g_icount++;
    if (g_dta_shadow_stats && (g_icount == 1 || g_icount % UINT64_C(100000) == 0))
        runtime_scale_snapshot("periodic", g_icount);
    if (tf_runtime_profile_due(&g_runtime_diag, g_icount)) {
        fputs("[RUNTIME-PROFILE] ", stderr);
        if (!tf_runtime_profile_snapshot_json(stderr, &g_runtime_diag, "periodic", g_icount))
            fprintf(stderr, "[RUNTIME] profile write failed\n");
        fflush(stderr);
    }
    if (tf_runtime_progress_due(&g_runtime_diag, g_icount)) {
        uint64_t now = (uint64_t)g_get_monotonic_time();
        fprintf(stderr,
                "[RUNTIME-PROGRESS] instructions=%" PRIu64 " pc=0x%" PRIx64 " wall_us=%" PRIu64
                " archive_records=%" PRIu64 " archive_bytes=%" PRIu64 "\n",
                g_icount, vaddr, now >= g_runtime_diag.start_us ? now - g_runtime_diag.start_us : 0,
                trace_occurrence_archive_count(g_trace), trace_occurrence_archive_bytes(g_trace));
    }
    if (!g_auxv_done) {
        if (!g_regs_ready)
            dse_init_reg_handles();
        g_auxv_done = true;
        if (!read_auxv_from_stack()) {
            /* Retrying after guest execution could seed overwritten bytes as
             * original file data. Keep this run incomplete instead. */
            shadow_mark_incomplete(g_shadow);
            fprintf(stderr, "[PROV] initial main-image seed UNKNOWN; no late reseeding\n");
        }
        if (i386_base64.report)
            i386_base64_bind_stdin(cpu_index);
    }
    vcpu_state->brk_entry_valid = false;
    if (is_i386 && exec_ctx->size == 2 && exec_ctx->instr_bytes[0] == 0xcd &&
        exec_ctx->instr_bytes[1] == 0x80 && (current_reg_value_valid_mask & 1U) &&
        current_reg_vals[DTA_REG_RAX] == 45)
        vcpu_state->brk_entry_valid = dse_read_brk_words(vcpu_state->brk_entry_words);
    uint64_t current_trace_seq_id = 0;
    if (g_trace) {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_TRACE_CAPTURE);
        TraceEntry entry = {0};
        entry.vcpu_index = cpu_index;
        entry.pc = vaddr;
        entry.insn_desc_id = exec_ctx->insn_desc_id;
        entry.meta_id = exec_ctx->meta_id;
        entry.code_generation = exec_ctx->code_generation;
        entry.code_page_generation = dcfg_code_generation_for_pc(vaddr);
        entry.code_page_size = page_size <= UINT32_MAX ? (uint32_t)page_size : 0;
        entry.code_history_start = g_code_history_start;
        entry.bytes_hash = exec_ctx->bytes_hash;
        entry.size = exec_ctx->size;
        memcpy(entry.instr_bytes, exec_ctx->instr_bytes, exec_ctx->size);
        const TraceEntry *stored_entry = trace_append(g_trace, &entry);
        if (stored_entry) {
            current_trace_seq_id = stored_entry->seq_id;
        }
        if (stored_entry && g_aux && need_current_aux) {
            InsnAux aux;
            DseSourceObservation source_snapshot;
            memset(&aux, 0, sizeof(aux));
            memcpy(aux.reg_vals, current_reg_vals, sizeof(aux.reg_vals));
            aux.reg_value_valid_mask = current_reg_value_valid_mask;
            if (g_ir_enabled) {
                dse_aux_capture_sources(&source_snapshot, &vcpu_state->dta, is_i386 ? 4 : 8);
                aux.sources = &source_snapshot;
            }
            dse_aux_set_eflags(&aux, current_eflags, current_eflags_valid, g_x86_flags_verified);
            if (is_i386) {
                {
                    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_ES_SNAPSHOT);
                    dse_read_es_snapshot(&aux);
                }
                dse_aux_carry_x86_es(&aux, stored_entry, g_trace,
                    previous_aux && previous_aux->seq_id == previous_aux_seq_id ? previous_aux : NULL);
                if (g_x86_es_verified && stored_entry->seq_id == 1)
                    fprintf(stderr, "[DSE-ES-ENTRY] valid=%u preserved=%u mode=0x%x selector=0x%x base=0x%x limit=0x%x access=0x%x\n",
                            aux.es_before.valid, aux.es_before.entry_preserved, aux.es_before.mode,
                            aux.es_before.selector, aux.es_before.base, aux.es_before.limit, aux.es_before.access);
                if (g_x86_es_verified && previous_aux && previous_aux->seq_id == previous_aux_seq_id &&
                    previous_aux->es_before.entry_preserved && !aux.es_before.entry_preserved)
                    fprintf(stderr, "[DSE-ES-PREFIX-STOP] seq=%" PRIu64 " pc=0x%" PRIx64
                            " prior_seq=%" PRIu64 " prior_pc=0x%" PRIx64 " prior_meta=%" PRIu64 " syscall=%u\n",
                            stored_entry->seq_id, stored_entry->pc, previous_aux->seq_id,
                            previous_aux->pc, previous_aux->meta_id,
                            previous_aux->syscall ? previous_aux->syscall->number : UINT32_MAX);
            }
            if (is_i386 && previous_aux && previous_aux->seq_id == previous_aux_seq_id)
                dse_aux_carry_x86_df(&aux, stored_entry, g_trace, previous_aux);
            if (g_ir_enabled && is_i386 && g_ir_runtime.options.replay.x86.tls32_ram)
                dse_read_tls_snapshot(&aux);
            else if (is_i386 && tf_concolic_needs_gs(g_concolic, stored_entry)) {
                uint32_t base, selector;
                bool ok = dse_read_tls(DSE_TLS_GS, &base, &selector);
                dse_aux_set_tls(&aux, DSE_TLS_GS, base, selector, ok);
            }
            dse_read_gs_load(&aux, stored_entry, false);
            unsigned xmm;
            const IrX86Options *x86 = &g_ir_runtime.options.replay.x86;
            if (g_ir_enabled && is_i386 &&
                ((x86->movq_xmm_memory &&
                  ir_x86_movq_memory(stored_entry->instr_bytes, stored_entry->size, &xmm) == IR_X86_MOVQ_LOAD) ||
                 (x86->sse2_dwords &&
                  ir_x86_sse2_dword_form(stored_entry->instr_bytes, stored_entry->size, &xmm) != IR_X86_SSE2_DWORD_NONE)))
                aux.xmm_after.slot = (uint8_t)(xmm + 1U);
            {
                TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_AUX_RECORD);
                for (int reg = 0; reg < REG_COUNT; reg++) {
                    uint8_t taint_mask = 0;
                    for (uint8_t byte = 0; byte < 4; byte++) {
                        if (plugin_label_may_be_tainted(regs->bytes[reg][byte])) {
                            taint_mask |= (uint8_t)(UINT32_C(1) << byte);
                        }
                    }
                    aux.reg_taint[reg] = taint_mask;
                }
                g_cur_aux = dse_aux_record(g_aux, g_trace, stored_entry, &aux);
                if (g_cur_aux)
                    dse_aux_prepare_string(g_cur_aux, meta);
            }
            vcpu_state->current_aux = g_cur_aux;
            vcpu_state->current_aux_seq_id = g_cur_aux ? g_cur_aux->seq_id : 0;
        } else {
            if (stored_entry && g_aux && !need_current_aux &&
                !dse_aux_discard(g_aux, g_trace, stored_entry))
                tf_phase1_profile_lost(&g_phase1, "auxiliary_slot_discard_failed");
            g_cur_aux = NULL;
            vcpu_state->current_aux = NULL;
            vcpu_state->current_aux_seq_id = 0;
        }
    }
    if (g_concolic)
        tf_concolic_instruction(g_concolic, g_trace, g_aux, g_dcfg, current_trace_seq_id,
                                 g_x86_flags_verified);
    g_phase1.trace_seq = current_trace_seq_id;
    g_phase1.pc = vaddr;
    g_phase1.generation = dcfg_code_generation_for_pc(vaddr);
    g_phase1.vcpu = cpu_index;
    if (g_icount == 1 || g_child_observation_pending) {
        g_child_observation_pending = false;
        tf_phase1_event(&g_phase1, "runtime_observation", "observed", NULL,
                        "{\"kind\":\"instruction_callback\",\"instruction_phase\":\"before\"}");
    }
    if (g_ir_enabled) {
        if (g_ir_has_start && vaddr == g_ir_start_pc)
            vcpu_state->ir_start_seq = current_trace_seq_id;
        if (g_ir_has_probe && vaddr == g_ir_probe_pc)
            ir_plugin_check(vcpu_state, cpu_index, current_trace_seq_id, IR_RUNTIME_PROBE, 0, -1);
    }
    bool now_unpacked = meta && insn_is_unpacked(vaddr, meta->size, false);
    page_t *cur_pg = now_unpacked ? stage_page_for_pc(vaddr) : NULL;
    if (g_phase1.capture_at_entry && g_stage_mapping_identity && is_i386 &&
        page_size == TF_ELF_I386_PAGE_SIZE) {
        unsigned first = MIN(exec_ctx->size, page_size - (vaddr & (page_size - 1)));
        /* A fresh fixed executable mapping is dyn_exec, even before a STORE.
         * An instruction with no decoded metadata still occupies code bytes. */
        note_wx_execution(meta ? cur_pg : stage_page_for_pc(vaddr), vaddr, first);
        if (first < exec_ctx->size)
            note_wx_execution(stage_page_for_pc(vaddr + first), vaddr + first, exec_ctx->size - first);
    }
    if (!meta) {
        g_cleanup_transfer.candidate_id = 0;
        prev_jump_pending = false;
        prev_jump_site = 0;
        prev_jump_seq_id = 0;
        prev_target_reg = REG_INVALID;
        prev_mem_taddr = 0;
        prev_mem_target_value = 0;
        prev_mem_target_valid = false;
        prev_target_tainted = false;
        prev_jump_direct = false;
        prev_call_or_jcc = NULL;
        prev_jump_owner_id = 0;
        return;
    }
    bool prev_jump_matches = prev_jump_pending && prev_jump_seq_id &&
                             prev_jump_seq_id != UINT64_MAX &&
                             prev_jump_seq_id + 1 == current_trace_seq_id;
    if (prev_jump_matches && prev_mem_target_valid) {
        prev_jump_matches = ((uint32_t)vaddr == (uint32_t)prev_mem_target_value);
    }
    if (prev_jump_matches) {
        stage_note_call_return(vaddr, current_trace_seq_id, cpu_index);
        stage_note_helper_return(exec_ctx, current_trace_seq_id, cpu_index);
    }

    bool cleanup_entry = stage_cleanup_entry(exec_ctx, cur_pg, current_trace_seq_id,
                                              cpu_index, prev_jump_matches);
    bool new_layer = cleanup_entry || stage_is_new_entry(cur_pg, vaddr, meta->size,
                                        current_trace_seq_id, now_unpacked,
                                        prev_jump_matches);
    /* A later handoff can reuse the exact bytes of a returned function.
     * Deduplicate repeat calls, but give a new handoff its own entry snapshot. */
    oep_cand_t *helper = g_active_candidate, *repeat_origin = NULL;
    if (!new_layer && prev_jump_matches && cur_pg && helper && helper->helper_return_seq &&
        !helper->stale && !helper->superseded && helper->vcpu == cpu_index &&
        helper->epoch == g_phase1.epoch && helper->addr == vaddr &&
        helper->mapping_epoch == cur_pg->mapping_epoch &&
        helper->code_generation == cur_pg->gen_written &&
        (prev_jump_site & ~((uint64_t)page_size - 1)) != helper->code_page) {
        new_layer = true;
        repeat_origin = helper;
    }
    /* A CALL/Jcc entry must overlap a guest write in the current mapping. */
    if (new_layer && prev_call_or_jcc && !insn_is_unpacked(vaddr, meta->size, true))
        new_layer = false;
    oep_cand_t *parent = NULL;
    if (new_layer && !cleanup_entry) {
        if (prev_call_or_jcc) {
            /* Resolve ownership only for an admitted entry. Instruction contexts
             * are retained until the plugin releases its callbacks. */
            oep_cand_t *owner = stage_owner_for_instruction(prev_call_or_jcc, prev_jump_seq_id,
                                                            cpu_index);
            prev_jump_owner_id = owner ? owner->candidate_id : 0;
        }
        parent = stage_candidate_parent(cur_pg, vaddr, meta->size, current_trace_seq_id, cpu_index);
        /* A transfer within written code needs a producer edge to identify a
         * new unpacking stage. This excludes calls within a restored image. */
        if (prev_call_or_jcc && !parent &&
            insn_is_unpacked(prev_call_or_jcc->pc, prev_call_or_jcc->size, true))
            new_layer = false;
    }
    const TraceEntry *fallthrough = NULL;
    oep_cand_t *returned_helper = NULL;
    if (!new_layer && cur_pg) {
        if (!prev_jump_matches)
            fallthrough = stage_fallthrough_source(cur_pg, vaddr, meta->size,
                                                   current_trace_seq_id, cpu_index);
        else if (prev_jump_direct && !prev_call_or_jcc)
            returned_helper = stage_same_page_helper(cur_pg, vaddr, meta->size, cpu_index);
        new_layer = fallthrough || returned_helper;
    }
    if (new_layer && g_fork_done && !insn_is_unpacked(vaddr, meta->size, true))
        new_layer = false;
    if (cur_pg)
        cur_pg->exec_seen = true;

    if (new_layer)
        stage_publish_repeat();
    if (new_layer && (g_candidate_count >= g_phase1.max_candidates || g_next_candidate_id == UINT64_MAX)) {
        tf_phase1_profile_lost(&g_phase1, "candidate_budget_exhausted");
        return;
    }
    if (new_layer) {
        oep_cand_t *candidate = g_new0(oep_cand_t, 1);
        candidate->addr = vaddr;
        candidate->has_prologue = cand_has_prologue(vaddr);
        if (prev_jump_matches) {
            candidate->jump_site = prev_jump_site;
        } else {
            candidate->jump_site = 0;
        }
        candidate->jump_from_unmapped = jump_site_is_unpacker(candidate->jump_site);
        if (g_layer_dirty) {
            g_layer++;
            g_layer_dirty = false;
            g_layer_has_cand = false;
        }
        candidate->generation = g_layer;
        candidate->icount = g_icount;
        candidate->candidate_id = ++g_next_candidate_id;
        candidate->observed_seq = current_trace_seq_id;
        candidate->code_generation = cur_pg->gen_written;
        candidate->mapping_epoch = cur_pg->mapping_epoch;
        candidate->guest_store_generation = cur_pg->guest_store_generation;
        candidate->backing_kind = cur_pg->backing_kind;
        candidate->backing_shared = cur_pg->backing_shared;
        candidate->backing_offset = cur_pg->backing_offset;
        candidate->descriptor_epoch = cur_pg->descriptor_epoch;
        candidate->backing_content_epoch = cur_pg->backing_content_epoch;
        candidate->epoch = g_phase1.epoch;
        candidate->vcpu = cpu_index;
        candidate->entry_size = meta->size;
        candidate->transfer_seq = prev_jump_matches ? prev_jump_seq_id : 0;
        candidate->code_page = vaddr & ~((uint64_t)page_size - 1U);
        if (repeat_origin)
            candidate->helper_reentry_of = repeat_origin->candidate_id;
        if (prev_call_or_jcc && prev_jump_matches && prev_call_or_jcc->meta->insn_id == X86_INS_CALL &&
            !insn_is_unpacked(prev_call_or_jcc->pc, prev_call_or_jcc->size, true)) {
            candidate->call_continuation = (uint32_t)(prev_call_or_jcc->pc + prev_call_or_jcc->size);
            candidate->caller_mapping_epoch = stage_mapping_epoch_for_pc(candidate->jump_site);
        }
        /* The bounded causal policy supports ordinary 4 KiB i386 pages. A
         * missing snapshot leaves producer ownership unknown; it never turns
         * a later observation into a semantic proof. */
        if (page_size == 4096) {
            candidate->code_page_bytes = g_try_malloc(page_size);
            if (candidate->code_page_bytes &&
                !guest_read_bytes(candidate->code_page, candidate->code_page_bytes, page_size))
                g_clear_pointer(&candidate->code_page_bytes, g_free);
        }
        cur_pg->candidate_seen = true;
        cur_pg->candidate_epoch = g_phase1.epoch;
        cur_pg->candidate_seq = current_trace_seq_id;
        cur_pg->candidate_generation = cur_pg->gen_written;
        if (parent)
            stage_link_candidate(candidate, parent, cur_pg);
        else if (g_phase1.enabled && is_i386 && candidate->transfer_seq && cur_pg->private_anonymous_mmap &&
                 cur_pg->guest_store_generation && !page_overlaps_main(candidate->code_page))
            stage_bind_helper_call(candidate, candidate->transfer_seq);
        if (repeat_origin && candidate->helper_call_seq && !g_fork_child && !g_dse_check_enabled &&
            !g_ir_enabled && g_retire.state == TF_RETIRE_OFF) {
            g_repeat_origin = repeat_origin;
            g_repeat_candidate = candidate;
        }
        candidate->target_tainted = prev_target_tainted;
        ir_plugin_check(vcpu_state, cpu_index, prev_jump_seq_id, IR_RUNTIME_CANDIDATE, vaddr,
                        prev_target_reg);
        candidate->dse.verdict = DSE_VERDICT_UNKNOWN;
        candidate->dse.evidence = DSE_EVIDENCE_NONE;
        candidate->dse.reason = DSE_REASON_TARGET_UNAVAILABLE;
        candidate->dse.candidate_query = DSE_SOLVER_NOT_RUN;
        candidate->dse.alternative_query = DSE_SOLVER_NOT_RUN;

        if (candidate != g_repeat_candidate)
            phase1_candidate_event("oep_candidate_observed", candidate, false);
        if (g_fork_child)
            fork_entry_stores(candidate);
        capture_candidate(candidate);
        if (fallthrough) {
            char *payload = g_strdup_printf("{\"candidate_id\":%" PRIu64
                ",\"source_pc\":%" PRIu64 ",\"source_trace_seq\":%" PRIu64
                ",\"write_trace_seq\":%" PRIu64 ",\"address\":%" PRIu64 "}",
                candidate->candidate_id, fallthrough->pc, fallthrough->seq_id,
                cur_pg->producer_write_seq, vaddr);
            tf_phase1_event(&g_phase1, "oep_fallthrough_entry_observed", "observed", NULL, payload);
            g_free(payload);
        }
        if (returned_helper) {
            returned_helper->same_page_successor_id = candidate->candidate_id;
            char *payload = g_strdup_printf("{\"helper_candidate_id\":%" PRIu64
                ",\"candidate_id\":%" PRIu64 ",\"return_trace_seq\":%" PRIu64
                ",\"transfer_trace_seq\":%" PRIu64 ",\"address\":%" PRIu64 "}",
                returned_helper->candidate_id, candidate->candidate_id, returned_helper->return_trace_seq,
                prev_jump_seq_id, vaddr);
            tf_phase1_event(&g_phase1, "oep_same_page_reentry_observed", "observed", NULL, payload);
            g_free(payload);
            if (g_selected_candidate == returned_helper)
                stage_retract_selection("observed_same_page_entry_after_return");
        }
        if (!g_dse_check_enabled)
            candidate->dse.reason = DSE_REASON_DISABLED;
        if (candidate == g_repeat_candidate)
            goto candidate_tracked;
        if (g_dse_check_enabled && prev_jump_matches) {
            TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_DSE);
            DseRelevanceContext relevance_context = {
                .registry = g_prov_registry, .dcfg = g_dcfg, .branch_events = g_branch_events};
            if (prev_target_reg >= 0 && prev_target_reg < REG_COUNT) {
                candidate->dse = dse_verify_oep_candidate_with_relevance(
                    g_trace, g_aux, prev_jump_seq_id, prev_target_reg, vaddr, g_shadow, cs_handle,
                    &relevance_context);
            } else if (prev_mem_target_valid && !prev_jump_direct) {
                candidate->dse = dse_verify_oep_candidate_mem_with_relevance(
                    g_trace, g_aux, prev_jump_seq_id, prev_mem_taddr, vaddr, g_shadow, cs_handle,
                    &relevance_context);
            }
        }
        fprintf(stderr,
                "[OEP-CAND gen=%u] 0x%lx jmp@0x%lx "
                "target_taint=%s dse=%s evidence=%s reason=%s "
                "candidate=%s alternative=%s "
                "(slice %u; concretized %u/%u; aux_miss %u, "
                "unsup %u, meta_miss %u, addr_eq %u, addr_fail %u, "
                "roots reg=%u mem=%u addr=%u; "
                "relevance considered=%u relevant=%u unknown=%u skipped=%u "
                "iterations=%u applied=%s complete=%s)\n",
                candidate->generation, (unsigned long)candidate->addr,
                (unsigned long)candidate->jump_site, candidate->target_tainted ? "yes" : "no",
                dse_verdict_name(candidate->dse.verdict),
                dse_evidence_name(candidate->dse.evidence),
                dse_verify_reason_name(candidate->dse.reason),
                dse_solver_status_name(candidate->dse.candidate_query),
                dse_solver_status_name(candidate->dse.alternative_query), candidate->dse.slice_len,
                candidate->dse.concretized, candidate->dse.lifted_total, candidate->dse.aux_miss,
                candidate->dse.unsupported, candidate->dse.meta_missing,
                candidate->dse.address_constraints, candidate->dse.address_failures,
                candidate->dse.boundary_reg_bytes, candidate->dse.boundary_mem_bytes,
                candidate->dse.address_root_bytes, candidate->dse.relevance_events_considered,
                candidate->dse.relevance_events_relevant, candidate->dse.relevance_events_unknown,
                candidate->dse.relevance_events_irrelevant, candidate->dse.relevance_iterations,
                candidate->dse.relevance_applied ? "yes" : "no",
                candidate->dse.relevance_complete ? "yes" : "no");
        fprintf(stderr,
                "[DSE-MEM] expr_nodes=%u/%u "
                "z3_cache=%u/%u resource_limit=%s\n",
                candidate->dse.expr_nodes_created, DSE_MAX_EXPR_NODES,
                candidate->dse.z3_cache_nodes, DSE_MAX_Z3_CACHE_NODES,
                candidate->dse.resource_limit_hit ? "yes" : "no");
        if (candidate->dse.first_replay_mismatch.present) {
            GString *diagnostic = g_string_new(NULL);
            dse_replay_diagnostic_append_json(diagnostic, &candidate->dse.first_replay_mismatch);
            fprintf(stderr, "[DSE-FIRST-MISMATCH] candidate=0x%lx trigger_seq=%" PRIu64 " %s\n",
                    (unsigned long)candidate->addr, prev_jump_seq_id, diagnostic->str);
            g_string_free(diagnostic, TRUE);
        }
        phase1_candidate_event("oep_candidate_evaluated", candidate, false);
        oep_cands = g_list_append(oep_cands, candidate);
        ++g_candidate_count;
candidate_tracked:
        g_active_candidate = candidate;
        g_layer_has_cand = true;
        g_last_cand_icount = g_icount;
    }
    prev_jump_pending = false;
    prev_jump_site = 0;
    prev_jump_seq_id = 0;
    prev_target_reg = REG_INVALID;
    prev_mem_taddr = 0;
    prev_mem_target_value = 0;
    prev_mem_target_valid = false;
    prev_target_tainted = false;
    prev_jump_direct = false;
    prev_call_or_jcc = NULL;
    prev_jump_owner_id = 0;
    //if we are too long in unpacked code without proceeding further - we end the cycle
    if (now_unpacked && !oep_found && g_last_cand_icount &&
        (g_icount - g_last_cand_icount) > g_phase1.selection_delay) {
        oep_cand_t *chosen = choose_oep_cand();
        if (chosen) {
            oep_addr = chosen->addr;
            oep_found = true;
            fprintf(stderr, "[OEP-FINAL gen=%u] 0x%lx\n", chosen->generation,
                    (unsigned long)chosen->addr);
            g_selected_candidate = chosen;
            phase1_candidate_event("oep_candidate_selected", chosen, true);
            tf_retire_verdict(&g_retire, &g_phase1, chosen->candidate_id, chosen->addr);
            /* Entry mode publishes the image saved at the observed candidate.
             * The legacy finalization mode never rewinds guest execution. */
        }
    }
    {
        TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_REGISTER_DTA);
        /* Snapshot flags before the instruction writes its own. SETcc reads
         * its condition, and SBB r,r writes 0 or -1 from incoming CF only. */
        ProvLabelId flag_result = PROV_LABEL_ID_INVALID;
        if (meta->flags_read_mask && !meta->has_mem_read && !meta->has_mem_write &&
            !meta->reg_slice_detail_truncated && meta->reg_write_count == 1) {
            bool setcc = meta->condition_code != X86_CC_NONE && !meta->is_conditional_branch &&
                         !meta->flags_write_mask && !meta->reg_read_count && meta->reg_writes[0].width == 1;
            bool mask = meta->insn_id == X86_INS_SBB && !meta->has_imm_operand &&
                        meta->reg_read_count == 1 &&
                        reg_slice_equal(meta->reg_writes[0], meta->reg_reads[0]);
            if (setcc || mask)
                flag_result = dta_flag_join_mask(&vcpu_state->dta, meta->flags_read_mask);
        }
        if (meta->flags_write_mask != 0 && !meta->has_mem_read) {
            (void)dta_apply_flag_transfer(&vcpu_state->dta, &transfer->pre_regs, meta, NULL, 0);
            if (dta_flag_mask_is_tainted(&vcpu_state->dta, meta->flags_write_mask)) {
                g_taint_seen = true;
            }
        }
        if (flag_result == PROV_LABEL_ID_INVALID ||
            !reg_slice_set_label(regs, meta->reg_writes[0], flag_result, meta->pc))
            (void)dta_apply_reg_transfer(regs, meta);
    }
    bool track_indirect = meta->is_indirect_branch;
    if (track_indirect) { //indirect check
        bool target_resolved = false;
        bool target_tainted = false;
        bool mem_target_valid = false;
        uint64_t taddr = 0;
        uint64_t tval = 0;
        //jmp/call reg
        if (meta->branch_target_reg >= 0 && meta->branch_target_reg < REG_COUNT) {
            target_resolved = true;
            target_tainted = reg_is_tainted(regs, meta->branch_target_reg, 0x0F);
            //jmp/call [mem] or ret
        } else if (meta->branch_target_reg == REG_INVALID) {
            if (dse_resolve_mem_target(vaddr, meta, &taddr, &tval)) {
                target_resolved = true;
                mem_target_valid = true;
                //check target mem
                ProvLabelId raw_target_labels[4];
                ProvLabelId effective_target_labels[4];
                bool target_labels_valid =
                    shadow_load_labels(g_shadow, taddr, raw_target_labels, 4) &&
                    dta_effective_mem_read_labels(&transfer->pre_regs, meta, raw_target_labels, 4,
                                                  effective_target_labels);
                target_tainted =
                    !target_labels_valid || label_array_has_taint(effective_target_labels, 4);
            }
        }
        if (target_resolved) {
            /* Register and memory CALLs use the same stage admission and
             * return bookkeeping as direct CALLs. Keep indirect JMP/RET
             * on their existing transfer path. */
            if (is_i386 && meta->insn_id == X86_INS_CALL)
                prev_call_or_jcc = exec_ctx;
            oep_cand_t *owner = stage_owner_for_instruction(exec_ctx, current_trace_seq_id,
                                                             cpu_index);
            prev_jump_site = vaddr;
            prev_jump_seq_id = current_trace_seq_id;
            prev_jump_pending = true;
            prev_target_reg = meta->branch_target_reg;
            prev_target_tainted = target_tainted;
            prev_jump_owner_id = owner ? owner->candidate_id : 0;
            if (mem_target_valid) {
                prev_mem_taddr = taddr;
                prev_mem_target_value = (uint64_t)(uint32_t)tval;
                prev_mem_target_valid = true;
            } else {
                prev_mem_taddr = 0;
                prev_mem_target_value = 0;
                prev_mem_target_valid = false;
            }
        }
    } else if (meta->direct_target_valid) {
        bool direct_jmp = meta->insn_id == X86_INS_JMP;
        bool call_or_jcc = is_i386 && (meta->insn_id == X86_INS_CALL ||
            (meta->is_conditional_branch &&
             !guest_pc_equal(meta->direct_target, vaddr + meta->size)));
        if (direct_jmp || call_or_jcc) {
            prev_jump_site = vaddr;
            prev_jump_seq_id = current_trace_seq_id;
            prev_jump_pending = true;
            prev_mem_target_value = meta->direct_target;
            prev_mem_target_valid = true;
            prev_jump_direct = true;
            if (call_or_jcc) {
                prev_call_or_jcc = exec_ctx;
            } else {
                oep_cand_t *owner = stage_owner_for_instruction(exec_ctx, current_trace_seq_id,
                                                                cpu_index);
                prev_jump_owner_id = owner ? owner->candidate_id : 0;
            }
        }
    }
    //got
    if (meta->is_indirect_branch && meta->branch_target_reg == REG_INVALID &&
        meta->insn_id != X86_INS_RET && lib_deps) {
        uint64_t slot = 0, val = 0;
        if (dse_resolve_mem_target(vaddr, meta, &slot, &val))
            record_resolved_import(slot, val);
    }
    begin_pending_branch(vcpu_state, meta, current_trace_seq_id);
    begin_pending_transfer(vcpu_state, meta, current_trace_seq_id);
}

static void vcpu_insn_exec(unsigned int cpu_index, void *udata) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_INSTRUCTION);
    vcpu_insn_exec_impl(cpu_index, udata);
}

//for network
static int pending_socketcall_subcall = -1;
static int pending_socket_domain = -1;
static int pending_socket_type = -1;

static void pending_open_reset(void) {
    g_free(pending_open_path);
    pending_open_path = NULL;
    pending_open_is_lib = false;
    pending_open_write = false;
    pending_open_flags = 0;
}

static void pending_fd_reset(void) {
    memset(&g_pending_fd, 0, sizeof(g_pending_fd));
}

static void pending_fd_capture(int64_t syscall_num, pending_fd_kind_t kind, int32_t fd,
                               uint64_t result_address) {
    g_pending_fd.active = true;
    g_pending_fd.syscall_num = syscall_num;
    g_pending_fd.kind = kind;
    g_pending_fd.fd = fd;
    g_pending_fd.result_address = result_address;
}

static void apply_pending_fd_success(int64_t syscall_num, int64_t syscall_ret) {
    pending_fd_operation_t operation = g_pending_fd;
    pending_fd_reset();
    if (!operation.active)
        return;
    if (operation.syscall_num != syscall_num) {
        fprintf(stderr, "[PROV] pending fd mismatch: expected=%ld actual=%ld\n",
                (long)operation.syscall_num, (long)syscall_num);
        return;
    }

    switch (operation.kind) {
    case PENDING_FD_DUP: {
        int32_t new_fd = (int32_t)(uint32_t)syscall_ret;
        /* Duplication has no V4 open occurrence. Do not borrow a numeric
         * descriptor's previous open lifetime even when the path is shared. */
        stage_forget_descriptor(new_fd);
        file_dep_t *file =
            file_fd ? g_hash_table_lookup(file_fd, GINT_TO_POINTER(operation.fd)) : NULL;
        if (file) {
            g_hash_table_insert(file_fd, GINT_TO_POINTER(new_fd), file);
        }
        if (g_prov_fd_table && !prov_fd_table_dup(g_prov_fd_table, operation.fd, new_fd, NULL) &&
            file) {
            fprintf(stderr, "[PROV] failed to duplicate OFD: %d -> %d\n", operation.fd, new_fd);
        }
        break;
    }
    case PENDING_FD_CLOSE:
        stage_forget_descriptor(operation.fd);
        if (file_fd) {
            g_hash_table_remove(file_fd, GINT_TO_POINTER(operation.fd));
        }
        if (g_prov_fd_table) {
            (void)prov_fd_table_close(g_prov_fd_table, operation.fd);
        }
        break;
    case PENDING_FD_LSEEK: {
        uint64_t new_offset = is_i386 ? (uint64_t)(uint32_t)syscall_ret : (uint64_t)syscall_ret;
        if (g_prov_fd_table) {
            (void)prov_fd_table_set_offset(g_prov_fd_table, operation.fd, new_offset);
        }
        break;
    }
    case PENDING_FD_LLSEEK: {
        uint64_t new_offset = 0;
        if (!guest_read_uint(operation.result_address, 8, &new_offset)) {
            fprintf(stderr, "[PROV] failed to read _llseek result at 0x%" PRIx64 "\n",
                    operation.result_address);
            break;
        }
        if (g_prov_fd_table) {
            (void)prov_fd_table_set_offset(g_prov_fd_table, operation.fd, new_offset);
        }
        break;
    }
    case PENDING_FD_NONE:
    default:
        break;
    }
}

/* Linux-user forwards these descriptors to the host. Independently sample
 * the input bytes without moving the file offset. The return callback must
 * see the same file, the exact offset change and the same bytes in guest RAM. */
static void stdio_observe_entry(DseSyscallObservation *s) {
    bool reading = s->number == 3 && s->args[0] == STDIN_FILENO;
    bool closing = s->number == 6 && s->args[0] == STDOUT_FILENO;
    if (!reading && !closing)
        return;
    int saved_errno = errno;
    int fd = (int)s->args[0];
    struct stat st;
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0 && (flags & O_ACCMODE) == (reading ? O_RDONLY : O_WRONLY) &&
        fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0) {
        DseStdioObservation *io = &s->stdio;
        io->device = (uint64_t)st.st_dev;
        io->inode = (uint64_t)st.st_ino;
        io->file_size = (uint64_t)st.st_size;
        if (closing) {
            io->before_valid = true;
        } else {
            off_t offset = lseek(fd, 0, SEEK_CUR);
            uint32_t requested = s->args[2];
            if (offset >= 0 && offset <= st.st_size && requested && requested <= INT32_MAX &&
                s->args[1] && (uint64_t)s->args[1] + requested <= (UINT64_C(1) << 32)) {
                uint64_t remaining = (uint64_t)(st.st_size - offset);
                uint64_t length = remaining < requested ? remaining : requested;
                if (length <= sizeof(io->bytes) &&
                    (!length || pread(fd, io->bytes, length, offset) == (ssize_t)length)) {
                    io->length = (uint32_t)length;
                    io->offset = (uint64_t)offset;
                    io->before_valid = true;
                }
            }
        }
    }
    errno = saved_errno;
}

static void stdio_observe_return(DseSyscallObservation *s) {
    DseStdioObservation *io = &s->stdio;
    if (!io->before_valid || !s->returned || s->invalid)
        return;
    int saved_errno = errno;
    int fd = (int)s->args[0];
    if (s->number == 6) {
        io->after_valid = s->result == 0 && fcntl(fd, F_GETFD) == -1 && errno == EBADF;
    } else if (s->result == io->length) {
        struct stat st;
        uint8_t reply[DSE_STDIO_MAX_BYTES];
        off_t offset = lseek(fd, 0, SEEK_CUR);
        io->after_valid = offset >= 0 && (uint64_t)offset == io->offset + io->length &&
            fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            (uint64_t)st.st_dev == io->device && (uint64_t)st.st_ino == io->inode &&
            (uint64_t)st.st_size == io->file_size &&
            (!io->length || (guest_read_bytes(s->args[1], reply, io->length) &&
                             memcmp(io->bytes, reply, io->length) == 0));
    }
    errno = saved_errno;
}

static void vcpu_syscall_impl(qemu_plugin_id_t id, unsigned int vcpu_idx, int64_t num, uint64_t a1,
                              uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6,
                              uint64_t a7, uint64_t a8) {
    (void)id;
    (void)vcpu_idx;
    (void)a7;
    (void)a8;
    if (!phase1_admit())
        return;
    if (i386_base64.report)
        i386_base64_syscall_enter(vcpu_idx, num, a1, a2, a3);
    stage_publish_repeat();
    g_cleanup_transfer.candidate_id = 0;
    if (g_stage_syscall_ordinal == UINT64_MAX) {
        tf_phase1_profile_lost(&g_phase1, "mapping_syscall_ordinal_exhausted");
        return;
    }
    ++g_stage_syscall_ordinal;
    proc_executable_syscall(num, (uint32_t)a1);
    /* Read-only self-open and a tracked close do not modify guest code. A
     * narrow exact pathname check includes its NUL without over-reading. */
    bool safe_msync = stage_preserve_msync_owner(num, a1, a2, a3);
    bool safe_file_call = stage_preserve_file_owner(num, a1, a2) ||
                          stage_preserve_mutable_owner(num, a1, a2, a3) || safe_msync;
    memset(&g_stage_pending_msync, 0, sizeof g_stage_pending_msync);
    if (is_i386 && num == 144 && g_stage_shared_file_profile) {
        g_stage_pending_msync.active = true;
        g_stage_pending_msync.supported = safe_msync;
    }
    stage_pending_mutable_begin(num, a1, a2, a3);
    /* Mapping returns invalidate only the affected lifetimes. Other kernel
     * copy-ins may bypass guest STORE callbacks. */
    if (!is_i386 || (!safe_file_call && num != 125 && num != 90 && num != 192 && num != 91))
        stage_clear_producers();
    /* Kernel writes and mapping changes need not pass the instruction memory callback. */
    if (g_trace)
        g_code_history_start = g_trace->next_seq_id;
    if (g_concolic) {
        PluginVcpuState *state = plugin_vcpu_state_get(vcpu_idx);
        uint64_t args[6] = {a1, a2, a3, a4, a5, a6};
        char *path = num == 5     ? read_guest_string((uint32_t)a1)
                     : num == 295 ? read_guest_string((uint32_t)a2)
                                  : NULL;
        if (path) {
            uint64_t terminator_address = (uint64_t)(uint32_t)(num == 5 ? a1 : a2) + strlen(path);
            uint8_t terminator;
            if (strlen(path) > 1024 || terminator_address > UINT32_MAX ||
                !guest_read_bytes(terminator_address, &terminator, 1) || terminator) {
                g_free(path);
                path = NULL;
            }
        }
        tf_concolic_syscall_ex(g_concolic, g_trace, state ? state->current_aux_seq_id : 0, vcpu_idx,
                               num, args, path);
        g_free(path);
    }
    /* DSE also owns syscall boundaries when optional IR reporting is disabled. */
    if (g_trace && g_aux && is_i386) {
        PluginVcpuState *state = plugin_vcpu_state_get(vcpu_idx);
        const TraceEntry *entry =
            state ? trace_find_seq(g_trace, state->current_aux_seq_id, NULL) : NULL;
        if (capture_sparse_auxiliary() &&
            (!state || !entry || !state->current_aux || entry->vcpu_index != vcpu_idx)) {
            /* A syscall reached through an unrecognized instruction cannot
             * silently bypass entry/post mapping contracts in sparse mode. */
            tf_phase1_profile_lost(&g_phase1, "syscall_auxiliary_unavailable");
            return;
        }
        if (state && entry && entry->vcpu_index == vcpu_idx &&
            num >= 0 && (uint64_t)num <= UINT32_MAX) {
            InsnAux *aux = state->current_aux;
            uint32_t args[6] = {(uint32_t)a1, (uint32_t)a2, (uint32_t)a3,
                                (uint32_t)a4, (uint32_t)a5, (uint32_t)a6};
            if (state->syscall_seq_id) {
                const TraceEntry *old = trace_find_seq(g_trace, state->syscall_seq_id, NULL);
                InsnAux *previous = old ? (InsnAux *)dse_aux_for(g_aux, g_trace, old) : NULL;
                if (previous && previous->syscall)
                    previous->syscall->invalid = true;
                if (aux)
                    aux->syscall_metadata_lost = true;
                state->syscall_seq_id = 0;
            }
            if (dse_aux_syscall_enter(g_aux, aux, entry, (uint32_t)num, args)) {
                state->syscall_seq_id = entry->seq_id;
                if (num == 45)
                    dse_aux_syscall_brk_state(aux, state->brk_entry_words, state->brk_entry_valid, false);
                if (num == 243)
                    dse_read_tls_install(aux, false);
                if (num == 175)
                    dse_read_sigprocmask(aux, false);
                if (num == 174)
                    dse_read_sigaction(aux, false);
                if (g_ir_runtime.options.replay.observed_stdio)
                    stdio_observe_entry(aux->syscall);
                if (num == 4) {
                    uint32_t size = (uint32_t)a3;
                    uint8_t *bytes = size && size <= DSE_SYSCALL_WRITE_BYTES ? g_try_malloc(size) : NULL;
                    bool read = !size || (bytes &&
                        (uint64_t)(uint32_t)a2 + size <= (UINT64_C(1) << 32) &&
                        guest_read_bytes((uint32_t)a2, bytes, size));
                    (void)dse_aux_syscall_write(g_aux, aux, read ? bytes : NULL, size);
                    if (g_ir_runtime.options.replay.observed_memfd_boundary)
                        memfd_boundary_before_write(aux);
                    g_free(bytes);
                }
                if (num == 90) {
                    uint8_t bytes[24];
                    bool read = (uint64_t)(uint32_t)a1 + sizeof(bytes) <= (UINT64_C(1) << 32) &&
                                guest_read_bytes((uint32_t)a1, bytes, sizeof(bytes));
                    (void)dse_aux_syscall_mmap_args(aux, read ? bytes : NULL,
                                                   read ? sizeof(bytes) : 0);
                }
                bool full_executable = g_ir_runtime.options.replay.observed_proc_exe;
                if ((full_executable && (num == 5 || num == 85)) ||
                    (num == 5 && g_ir_runtime.options.replay.observed_proc_exe_boundary)) {
                    uint8_t path[DSE_SYSCALL_PATH_BYTES];size_t size=0;
                    for (size_t i=0;i<sizeof(path);++i) {
                        uint64_t address=(uint64_t)(uint32_t)a1+i;
                        if (address>UINT32_MAX || !guest_read_bytes(address,&path[i],1)) break;
                        if (!path[i]) {size=i+1;break;}
                    }
                    bool valid=dse_aux_syscall_path(g_aux,aux,path,size);
                    if (valid && size==sizeof("/proc/self/exe") &&
                        !memcmp(path,"/proc/self/exe",size) && proc_executable_current())
                        (void)dse_aux_syscall_executable(g_aux,aux,g_main_image_object_id,
                            (const uint8_t *)g_main_image_path,strlen(g_main_image_path),
                            num==5?g_proc_executable.bytes:NULL,num==5?g_proc_executable.size:0);
                }
                if (num == 356) {
                    uint8_t name[DSE_MEMFD_NAME_BYTES];
                    size_t size = 0;
                    /* Stop exactly at NUL: a valid short string need not have
                     * 250 readable bytes beyond it. Never read wrapped memory. */
                    for (size_t i = 0; i < sizeof(name); ++i) {
                        uint64_t address = (uint64_t)(uint32_t)a1 + i;
                        if (address > UINT32_MAX || !guest_read_bytes(address, &name[i], 1))
                            break;
                        if (!name[i]) {
                            size = i + 1;
                            break;
                        }
                    }
                    (void)dse_aux_syscall_name(aux, name, size);
                }
            }
        } else {
            /* Preserve a gap even when there is no record to attach it to. */
            (void)dse_aux_syscall_enter(g_aux, NULL, NULL, 0, NULL);
        }
    }
    if (g_phase1.enabled && is_i386 && process_transition_i386(num)) {
        /* The i386 libc fork form uses clone with an inherited stack and
         * optional child TID bookkeeping in the child's private memory. */
        bool private_fork = private_fork_i386(num, a1, a2);
        if (!g_phase1.follow_fork || !private_fork || g_fork_done || g_candidate_count) {
            const char *reason = !g_phase1.follow_fork || !private_fork ? "process_or_thread_transition_requested"
                               : g_fork_done ? "second_fork_requested" : "fork_after_candidate";
            tf_phase1_profile_lost(&g_phase1, reason);
            return;
        }
        g_fork_syscall = num;
        g_fork_flags = num == 120 ? (uint32_t)a1 : 0;
        g_fork_child_settid = (g_fork_flags & I386_CLONE_CHILD_SETTID) ? (uint32_t)a5 : 0;
        g_fork_seq = g_phase1.trace_seq;
        if (!g_fork_seq)
            tf_phase1_profile_lost(&g_phase1, "fork_instruction_not_observed");
    }
    if (g_phase1.follow_fork) {
        if (num == 1 || num == 252) {
            char *data = g_strdup_printf("{\"pid\":%ld,\"status\":%u}",
                                         (long)getpid(), (unsigned)a1 & 255U);
            tf_phase1_event(&g_phase1, "process_exit_requested", "observed", NULL, data);
            g_free(data);
        }
        /* Discard/inheritance advice, mremap and SHMAT can change a private
         * page independently of the copied bitmap. */
        g_unsupported_fork_mapping = num == 163 || num == 397 ||
            (num == 117 && (a1 & 0xffffU) == 21) ||
            (num == 219 && (a3 == 4 || a3 == 8 || a3 == 9 || a3 == 10 || a3 == 18 || a3 == 24));
        if (num == 57 || num == 66)
            tf_phase1_profile_lost(&g_phase1, "process_group_change_requested");
    }
    pending_input_reset();
    pending_open_reset();
    pending_fd_reset();
    //x86
    if (is_i386 && num == 3) { // read
        pending_input_capture_linear(num, (int32_t)(uint32_t)a1, (uint64_t)(uint32_t)a2,
                                     (uint64_t)(uint32_t)a3, false, false, 0);
    } else if (is_i386 && num == 180) { // pread64
        uint64_t explicit_offset = (uint64_t)(uint32_t)a4 | ((uint64_t)(uint32_t)a5 << 32);
        pending_input_capture_linear(num, (int32_t)(uint32_t)a1, (uint64_t)(uint32_t)a2,
                                     (uint64_t)(uint32_t)a3, false, true, explicit_offset);
    } else if (is_i386 && num == 145) { // readv
        (void)pending_input_capture_iov(num, (int32_t)(uint32_t)a1, (uint64_t)(uint32_t)a2,
                                        (int32_t)(uint32_t)a3, false);
    } else if (is_i386 && num == 5) { //open
        char *path = read_guest_string((uint32_t)a1);
        if (path && *path && is_valid_path(path)) {
            pending_open_path = path;
            pending_open_is_lib = (g_str_has_suffix(path, ".so") || strstr(path, ".so.")) &&
                                  !g_str_has_suffix(path, ".cache");
            pending_open_flags = (uint32_t)a2;
            pending_open_write = (pending_open_flags & 3U) != 0;
        } else {
            g_free(path);
        }
    } else if (is_i386 && num == 295) { // openat
        char *path = read_guest_string((uint32_t)a2);
        if (path && *path && is_valid_path(path)) {
            pending_open_path = path;
            pending_open_is_lib = (g_str_has_suffix(path, ".so") || strstr(path, ".so.")) &&
                                  !g_str_has_suffix(path, ".cache");
            pending_open_flags = (uint32_t)a3;
            pending_open_write = (pending_open_flags & 3U) != 0;
        } else {
            g_free(path);
        }
    } else if (num == 4 || num == 146 || num == 181) { // write, writev pwrite
        gpointer val = g_hash_table_lookup(file_fd, GINT_TO_POINTER((int)a1));
        if (val) {
            file_dep_t *f = (file_dep_t *)val;
            f->write = true;
        }
    } else if (is_i386 && num == 41) { // dup
        pending_fd_capture(num, PENDING_FD_DUP, (int32_t)(uint32_t)a1, 0);
    } else if (is_i386 && (num == 63 || num == 330)) { // dup2 &dup3
        pending_fd_capture(num, PENDING_FD_DUP, (int32_t)(uint32_t)a1, 0);
    } else if (is_i386 && num == 6) { // close
        pending_fd_capture(num, PENDING_FD_CLOSE, (int32_t)(uint32_t)a1, 0);
    } else if (is_i386 && num == 19) { // lseek
        pending_fd_capture(num, PENDING_FD_LSEEK, (int32_t)(uint32_t)a1, 0);
    } else if (is_i386 && num == 140) { // _llseek
        pending_fd_capture(num, PENDING_FD_LLSEEK, (int32_t)(uint32_t)a1, (uint64_t)(uint32_t)a4);
    } else if (num == 33) { // access
        char *path = read_guest_string(a1);
        if (path && *path && is_valid_path(path)) {
            add_file_dep(path, false);
        } else {
            g_free(path);
        }
    } else if (num == 307) { //faccessat
        char *path = read_guest_string(a2);
        if (path && *path && is_valid_path(path)) {
            add_file_dep(path, false);
        } else {
            g_free(path);
        }
    } else if (num == 102) { // socketcall
        int subcall = (int)a1;
        uint32_t args[6] = {0};
        if (!read_socketcall_args(a2, args)) {
            fprintf(stderr, "[NET] socketcall: failed to read args block\n");
            return;
        }
        switch (subcall) {
        case 1: { //socket
            pending_socketcall_subcall = 1;
            pending_socket_domain = (int)args[0];
            pending_socket_type = (int)args[1];
            fprintf(stderr, "[NET] socketcall socket(domain=%d, type=%d)\n", pending_socket_domain,
                    pending_socket_type);
            break;
        }
        case 2: { //bind
            int fd = (int)args[0];
            uint64_t addr_ptr = args[1];
            int addrlen = (int)args[2];
            char ip[INET6_ADDRSTRLEN] = {0};
            uint16_t port = 0;
            if (parse_guest_sockaddr(addr_ptr, addrlen, ip, sizeof(ip), &port)) {
                net_dep_t *n = g_hash_table_lookup(g_sockets, GINT_TO_POINTER(fd));
                if (!n) {
                    n = g_new0(net_dep_t, 1);
                    n->fd = fd;
                    g_hash_table_insert(g_sockets, GINT_TO_POINTER(fd), n);
                }
                g_strlcpy(n->op, "bind", sizeof(n->op));
                g_strlcpy(n->ip, ip, sizeof(n->ip));
                n->port = port;
                net_dep_t *event = g_new0(net_dep_t, 1);
                memcpy(event, n, sizeof(net_dep_t));
                event->payload_hex = NULL;
                net_deps = g_list_append(net_deps, event);
                fprintf(stderr, "[NET] bind fd=%d -> %s:%d\n", fd, ip, port);
            } else {
                fprintf(stderr, "[NET] bind fd=%d: malformed sockaddr\n", fd);
            }
            break;
        }
        case 3: { //connect
            int fd = (int)args[0];
            uint64_t addr_ptr = args[1];
            int addrlen = (int)args[2];
            char ip[INET6_ADDRSTRLEN] = {0};
            uint16_t port = 0;
            if (parse_guest_sockaddr(addr_ptr, addrlen, ip, sizeof(ip), &port)) {
                net_dep_t *n = g_hash_table_lookup(g_sockets, GINT_TO_POINTER(fd));
                if (!n) {
                    n = g_new0(net_dep_t, 1);
                    n->fd = fd;
                    n->domain = (pending_socket_domain != -1) ? pending_socket_domain : AF_UNSPEC;
                    n->type = (pending_socket_type != -1) ? pending_socket_type : SOCK_STREAM;
                    g_hash_table_insert(g_sockets, GINT_TO_POINTER(fd), n);
                }
                g_strlcpy(n->op, "connect", sizeof(n->op));
                g_strlcpy(n->ip, ip, sizeof(n->ip));
                n->port = port;
                net_dep_t *event = g_new0(net_dep_t, 1);
                memcpy(event, n, sizeof(net_dep_t));
                event->payload_hex = NULL;
                net_deps = g_list_append(net_deps, event);
                fprintf(stderr, "[NET] connect fd=%d -> %s:%d\n", fd, ip, port);
            } else {
                fprintf(stderr, "[NET] connect fd=%d: malformed sockaddr\n", fd);
            }
            break;
        }
        case 4: { //listen
            int fd = (int)args[0];
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "listen", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] listen fd=%d\n", fd);
            break;
        }
        case 5: { //accepnt
            int fd = (int)args[0];
            uint64_t addr_ptr = args[1];
            char ip[INET6_ADDRSTRLEN] = {0};
            uint16_t port = 0;
            if (addr_ptr) {
                GByteArray *tmp = g_byte_array_new();
                if (qemu_plugin_read_memory_vaddr(args[2], tmp, sizeof(uint32_t))) {
                    uint32_t guest_addrlen = *(uint32_t *)tmp->data;
                    parse_guest_sockaddr(addr_ptr, (int)guest_addrlen, ip, sizeof(ip), &port);
                }
                g_byte_array_free(tmp, TRUE);
            }

            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "accept", sizeof(event->op));
            g_strlcpy(event->ip, ip, sizeof(event->ip));
            event->port = port;
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] accept fd=%d peer=%s:%d\n", fd, ip[0] ? ip : "?", port);
            break;
        }
        case 9: { //send
            int fd = (int)args[0];
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "send", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] send fd=%d\n", fd);
            break;
        }
        case 10: { // recv
            int fd = (int)args[0];
            pending_input_capture_linear(num, fd, (uint64_t)args[1], (uint64_t)args[2], true, false,
                                         0);
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "recv", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] recv fd=%d\n", fd);
            break;
        }
        case 11: { //sendto
            int fd = (int)args[0];
            uint64_t addr_ptr = args[4];
            int addrlen = (int)args[5];
            char ip[INET6_ADDRSTRLEN] = {0};
            uint16_t port = 0;
            if (addr_ptr && parse_guest_sockaddr(addr_ptr, addrlen, ip, sizeof(ip), &port)) {
                net_dep_t *event = g_new0(net_dep_t, 1);
                event->fd = fd;
                g_strlcpy(event->op, "sendto", sizeof(event->op));
                g_strlcpy(event->ip, ip, sizeof(event->ip));
                event->port = port;
                net_deps = g_list_append(net_deps, event);
                fprintf(stderr, "[NET] sendto fd=%d -> %s:%d\n", fd, ip, port);
            } else {
                net_dep_t *event = g_new0(net_dep_t, 1);
                event->fd = fd;
                g_strlcpy(event->op, "send", sizeof(event->op));
                net_deps = g_list_append(net_deps, event);
                fprintf(stderr, "[NET] sendto fd=%d (no addr)\n", fd);
            }
            break;
        }
        case 12: { // recvfrom
            int fd = (int)args[0];
            pending_input_capture_linear(num, fd, (uint64_t)args[1], (uint64_t)args[2], true, false,
                                         0);
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "recv", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] recvfrom fd=%d\n", fd);
            break;
        }
        case 13: { //shutdown
            int fd = (int)args[0];
            int how = (int)args[1];
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = fd;
            g_strlcpy(event->op, "shutdown", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] shutdown fd=%d how=%d\n", fd, how);
            break;
        }

        default:
            fprintf(stderr, "[SYSCALL] unknown socketcall subcall=%d\n", subcall);
        }
    } else if ((is_i386 && num == 359) || (!is_i386 && num == 41)) { /* socket */
        pending_socket_domain = (int)a1;
        pending_socket_type = (int)a2;
        fprintf(stderr, "[NET] socket(domain=%ld, type=%ld)\n", a1, a2);
    } else if ((is_i386 && num == 361) || (!is_i386 && num == 49)) { /* bind */
        int fd = (int)a1;
        char ip[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;

        if (parse_guest_sockaddr(a2, (int)a3, ip, sizeof(ip), &port)) {
            net_dep_t *n = g_hash_table_lookup(g_sockets, GINT_TO_POINTER(fd));
            if (!n) {
                n = g_new0(net_dep_t, 1);
                n->fd = fd;
                g_hash_table_insert(g_sockets, GINT_TO_POINTER(fd), n);
            }
            g_strlcpy(n->op, "bind", sizeof(n->op));
            g_strlcpy(n->ip, ip, sizeof(n->ip));
            n->port = port;
            net_dep_t *event = g_new0(net_dep_t, 1);
            memcpy(event, n, sizeof(net_dep_t));
            event->payload_hex = NULL;
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] bind fd=%d -> %s:%d\n", fd, ip, port);
        } else {
            fprintf(stderr, "[NET] bind fd=%d: malformed sockaddr\n", fd);
        }
    } else if ((is_i386 && num == 362) || (!is_i386 && num == 42)) { /* connect */
        int fd = (int)a1;
        char ip[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;

        if (parse_guest_sockaddr(a2, (int)a3, ip, sizeof(ip), &port)) {
            net_dep_t *n = g_hash_table_lookup(g_sockets, GINT_TO_POINTER(fd));
            if (!n) {
                n = g_new0(net_dep_t, 1);
                n->fd = fd;
                n->domain = (pending_socket_domain != -1) ? pending_socket_domain : AF_UNSPEC;
                n->type = (pending_socket_type != -1) ? pending_socket_type : SOCK_STREAM;
                g_hash_table_insert(g_sockets, GINT_TO_POINTER(fd), n);
            }
            g_strlcpy(n->op, "connect", sizeof(n->op));
            g_strlcpy(n->ip, ip, sizeof(n->ip));
            n->port = port;
            net_dep_t *event = g_new0(net_dep_t, 1);
            memcpy(event, n, sizeof(net_dep_t));
            event->payload_hex = NULL;
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] connect fd=%d -> %s:%d\n", fd, ip, port);
        } else {
            fprintf(stderr, "[NET] connect fd=%d: malformed sockaddr\n", fd);
        }
    } else if ((is_i386 && num == 363) || (!is_i386 && num == 50)) { /* listen */
        net_dep_t *event = g_new0(net_dep_t, 1);
        event->fd = (int)a1;
        g_strlcpy(event->op, "listen", sizeof(event->op));
        net_deps = g_list_append(net_deps, event);
        fprintf(stderr, "[NET] listen fd=%d\n", (int)a1);
    } else if ((is_i386 && num == 364) || (!is_i386 && num == 43)) { /* accept */
        net_dep_t *event = g_new0(net_dep_t, 1);
        event->fd = (int)a1;
        g_strlcpy(event->op, "accept", sizeof(event->op));
        net_deps = g_list_append(net_deps, event);
        fprintf(stderr, "[NET] accept fd=%d\n", (int)a1);
    } else if (!is_i386 && num == 288) { // accept4
        net_dep_t *event = g_new0(net_dep_t, 1);
        event->fd = (int)a1;
        g_strlcpy(event->op, "accept4", sizeof(event->op));
        net_deps = g_list_append(net_deps, event);
        fprintf(stderr, "[NET] accept4 fd=%d flags=%ld\n", (int)a1, a3);
    } else if ((is_i386 && num == 369) || (!is_i386 && num == 44)) { // sendto
        char ip[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;
        if (a5 && parse_guest_sockaddr(a5, (int)a6, ip, sizeof(ip), &port)) {
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = (int)a1;
            g_strlcpy(event->op, "sendto", sizeof(event->op));
            g_strlcpy(event->ip, ip, sizeof(event->ip));
            event->port = port;
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] sendto fd=%d -> %s:%d\n", (int)a1, ip, port);
        } else {
            net_dep_t *event = g_new0(net_dep_t, 1);
            event->fd = (int)a1;
            g_strlcpy(event->op, "send", sizeof(event->op));
            net_deps = g_list_append(net_deps, event);
            fprintf(stderr, "[NET] sendto fd=%d (no addr)\n", (int)a1);
        }
    } else if ((is_i386 && num == 371) || (!is_i386 && num == 45)) { // recvfrom
        pending_input_capture_linear(num, (int32_t)(uint32_t)a1,
                                     is_i386 ? (uint64_t)(uint32_t)a2 : a2,
                                     is_i386 ? (uint64_t)(uint32_t)a3 : a3, true, false, 0);
        net_dep_t *event = g_new0(net_dep_t, 1);
        event->fd = (int)a1;
        g_strlcpy(event->op, "recv", sizeof(event->op));
        net_deps = g_list_append(net_deps, event);
        fprintf(stderr, "[NET] recvfrom fd=%d\n", (int)a1);
    } else if ((is_i386 && num == 373) || (!is_i386 && num == 48)) { // shutdown
        net_dep_t *event = g_new0(net_dep_t, 1);
        event->fd = (int)a1;
        g_strlcpy(event->op, "shutdown", sizeof(event->op));
        net_deps = g_list_append(net_deps, event);
        fprintf(stderr, "[NET] shutdown fd=%d how=%ld\n", (int)a1, a2);
    } else if (num == 192) { //mmap2
        memset(&g_pending_mmap, 0, sizeof(g_pending_mmap));

        g_pending_mmap.active = true;
        g_pending_mmap.syscall_num = num;
        g_pending_mmap.syscall_ordinal = g_stage_syscall_ordinal;
        g_pending_mmap.stage_owner = stage_mapping_syscall_owner(vcpu_idx);
        g_pending_mmap.requested_addr = (uint32_t)a1;
        g_pending_mmap.size = (uint32_t)a2;
        g_pending_mmap.prot = (int)a3;
        g_pending_mmap.flags = (uint32_t)a4;
        g_pending_mmap.fd = (int32_t)(uint32_t)a5;
        g_pending_mmap.offset = ((uint64_t)(uint32_t)a6) << 12;
    } else if (num == 90) { //mmap
        memset(&g_pending_mmap, 0, sizeof(g_pending_mmap));
        GByteArray *buf = g_byte_array_new();
        if (qemu_plugin_read_memory_vaddr(a1, buf, 24) && buf->len >= 24) {
            uint32_t args[6];
            memcpy(args, buf->data, sizeof(args));
            g_pending_mmap.active = true;
            g_pending_mmap.syscall_num = num;
            g_pending_mmap.syscall_ordinal = g_stage_syscall_ordinal;
            g_pending_mmap.stage_owner = stage_mapping_syscall_owner(vcpu_idx);
            g_pending_mmap.requested_addr = args[0];
            g_pending_mmap.size = args[1];
            g_pending_mmap.prot = (int)args[2];
            g_pending_mmap.flags = args[3];
            g_pending_mmap.fd = (int32_t)args[4];
            g_pending_mmap.offset = args[5];
        } else {
            fprintf(stderr, "[MMAP] failed to read old mmap arguments at 0x%lx\n",
                    (unsigned long)a1);
        }
        g_byte_array_free(buf, TRUE);
    } else if (num == 125 || num == 380 || num == 91) { //munmap & mprotect
        memset(&g_pending_mmap, 0, sizeof(g_pending_mmap));
        g_pending_mmap.active = true;
        g_pending_mmap.syscall_num = num;
        g_pending_mmap.syscall_ordinal = g_stage_syscall_ordinal;
        if (num == 125) {
            g_pending_mmap.stage_owner = stage_mapping_syscall_owner(vcpu_idx);
            g_pending_mmap.trace_seq = g_phase1.trace_seq;
        }
        g_pending_mmap.requested_addr = (uint32_t)a1;
        g_pending_mmap.size = (uint32_t)a2;
        g_pending_mmap.prot = (num == 91) ? 0 : (int)(uint32_t)a3;
    }
}

static void vcpu_syscall(qemu_plugin_id_t id, unsigned int vcpu_idx, int64_t num, uint64_t a1,
                         uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6,
                         uint64_t a7, uint64_t a8) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_SYSCALL);
    vcpu_syscall_impl(id, vcpu_idx, num, a1, a2, a3, a4, a5, a6, a7, a8);
}

static void vcpu_tb_trans_impl(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    if (!phase1_admit())
        return;
    (void)id;
    size_t n_insns = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n_insns; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t vaddr = qemu_plugin_insn_vaddr(insn);
        size_t size = qemu_plugin_insn_size(insn);
        uint8_t *bytes = g_malloc(size);
        size_t copied = qemu_plugin_insn_data(insn, (char *)bytes, size);
        InsnMeta *decoded = meta_decode(bytes, copied, vaddr, cs_handle);
        const InsnMeta *meta = decoded ? meta_store(vaddr, decoded) : NULL;
        const uint8_t *desc_bytes = meta ? meta->instr_bytes : bytes;
        size_t desc_size_raw = meta ? meta->size : copied;
        uint8_t desc_size = desc_size_raw <= MAX_INSN_BYTES ? (uint8_t)desc_size_raw : 0;
        uint32_t code_generation = dcfg_code_generation_for_pc(vaddr);
        InsnDescId desc_id =
            trace_insn_desc_intern(g_trace, trace_current_arch_kind(), TRACE_MODE_32, vaddr,
                                   code_generation, desc_bytes, desc_size, meta);
        uint64_t bytes_hash = trace_instruction_bytes_hash(desc_bytes, desc_size);
        InsnExecCtx *exec_ctx = insn_exec_context_create(vaddr, bytes, copied, meta, desc_id,
                                                         code_generation, bytes_hash);
        g_free(bytes);
        if (!exec_ctx) {
            fprintf(stderr, "[TRACE] failed to create instruction context at 0x%lx\n",
                    (unsigned long)vaddr);
            continue;
        }
        if (desc_id == INSN_DESC_ID_INVALID) {
            fprintf(stderr, "[TRACE] reversible descriptor unavailable at 0x%lx\n",
                    (unsigned long)vaddr);
        }

        qemu_plugin_register_vcpu_insn_exec_cb(insn, vcpu_insn_exec, QEMU_PLUGIN_CB_R_REGS,
                                               exec_ctx);
        qemu_plugin_register_vcpu_mem_cb(insn, on_mem_write, QEMU_PLUGIN_CB_NO_REGS,
                                         QEMU_PLUGIN_MEM_W, exec_ctx);
        qemu_plugin_register_vcpu_mem_cb(insn, dse_on_mem, QEMU_PLUGIN_CB_NO_REGS,
                                         QEMU_PLUGIN_MEM_RW, exec_ctx);
    }
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_TRANSLATION);
    vcpu_tb_trans_impl(id, tb);
}

static bool fork_has_shared_pages(void) {
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, pages);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        const page_t *page = value;
        if (page->backing_shared)
            return true;
    }
    return false;
}

/* In linux-user an ordinary guest fork returns through this callback in both
 * host processes. The copied collector and translation userdata stay valid. */
static void fork_return(unsigned vcpu, int64_t ret) {
    if (ret < 0) {
        g_fork_seq = 0;
        return;
    }
    pid_t parent = g_phase1.owner;
    pid_t child = ret ? (pid_t)ret : getpid();
    g_fork_done = true;
    if (g_fork_memory_unknown || fork_has_shared_pages()) {
        if (ret > 0)
            tf_phase1_profile_lost(&g_phase1, "unsupported_fork_memory_mapping");
        return;
    }
    if (ret == 0) {
        if (!tf_phase1_open_child(&g_phase1))
            return;
        g_fork_child = true;
        g_child_observation_pending = true;
        if (g_fork_child_settid) {
            /* The kernel may have overwritten up to four guest bytes before
             * the first child callback. Discard older STORE/taint evidence. */
            unsigned count = MIN(UINT64_C(4), (UINT64_C(1) << 32) - g_fork_child_settid);
            shadow_untaint_range(g_shadow, g_fork_child_settid, count);
            fork_forget_kernel_store(g_fork_child_settid, count);
        }
        GHashTableIter iter;
        gpointer value;
        g_hash_table_iter_init(&iter, pages);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            page_t *page = value;
            if (page->wbitmap)
                page->inherited_writes = g_memdup2(page->wbitmap, page_size / 8U);
        }
        tf_phase1_start(&g_phase1, "i386", false, QEMU_PLUGIN_VERSION, g_x86_flags_verified, false);
    }
    PluginVcpuState *state = plugin_vcpu_state_get(vcpu);
    if (state)
        reg_propagate_clear(&state->dta.regs, DTA_REG_RAX);
    char *data = g_strdup_printf("{\"parent_pid\":%ld,\"child_pid\":%ld,\"fork_trace_seq\":%" PRIu64
                                 ",\"syscall_nr\":%" PRId64 ",\"clone_flags\":%u}",
                                 (long)parent, (long)child, g_fork_seq, g_fork_syscall, g_fork_flags);
    tf_phase1_event(&g_phase1, ret ? "process_fork" : "process_fork_child", "observed", NULL, data);
    g_free(data);
}

static void vcpu_syscall_ret_impl(qemu_plugin_id_t id, unsigned int vcpu_idx, int64_t num,
                                  int64_t ret) {
    if (g_phase1.follow_fork && num == g_fork_syscall && g_fork_seq &&
        !g_fork_done && !g_phase1.profile_lost)
        fork_return(vcpu_idx, ret);
    if (!phase1_admit())
        return;
    (void)id;
    (void)vcpu_idx;
    const TraceEntry *cleanup_syscall = NULL;
    if (g_trace && g_aux && is_i386) {
        PluginVcpuState *state = plugin_vcpu_state_get(vcpu_idx);
        if (state &&
            (state->syscall_seq_id ||
             (state->current_aux && state->current_aux->seq_id == state->current_aux_seq_id &&
              state->current_aux->syscall))) {
            uint64_t seq =
                state->syscall_seq_id ? state->syscall_seq_id : state->current_aux_seq_id;
            const TraceEntry *entry = trace_find_seq(g_trace, seq, NULL);
            InsnAux *aux = entry ? (InsnAux *)dse_aux_for(g_aux, g_trace, entry) : NULL;
            if (num >= 0 && (uint64_t)num <= UINT32_MAX) {
                bool observed = dse_aux_syscall_return(aux, seq, vcpu_idx, (uint32_t)num,
                                                        (uint32_t)ret);
                if (observed && num == 91 && ret == 0 &&
                    aux->syscall->args[0] == g_pending_mmap.requested_addr &&
                    aux->syscall->args[1] == g_pending_mmap.size)
                    cleanup_syscall = entry;
            } else if (aux && aux->syscall) {
                aux->syscall->invalid = true;
            }
            if (aux && aux->syscall && g_ir_runtime.options.replay.observed_stdio)
                stdio_observe_return(aux->syscall);
            if (aux && num == 192 && g_ir_runtime.options.replay.observed_proc_exe_boundary)
                proc_executable_capture_mmap(aux);
            if (aux && aux->syscall && num == 4 && g_ir_runtime.options.replay.observed_memfd_boundary)
                memfd_boundary_after_write(aux->syscall);
            if (aux && aux->syscall && aux->syscall->file && (num==5 || num==85)) {
                if (!proc_executable_current()) aux->syscall->file->source_valid=false;
                if (num==85) {
                    uint8_t bytes[DSE_SYSCALL_PATH_BYTES];
                    uint32_t size=(uint32_t)ret;
                    bool valid=size<=sizeof(bytes) && size<=aux->syscall->args[2] &&
                        (uint64_t)aux->syscall->args[1]+size<=(UINT64_C(1)<<32) &&
                        (!size || guest_read_bytes(aux->syscall->args[1],bytes,size));
                    (void)dse_aux_syscall_readlink_reply(aux,valid?bytes:NULL,valid?size:0);
                }
            }
            state->syscall_seq_id = 0;
        }
    }
    if (g_concolic) {
        uint32_t address = 0, size = 0;
        uint8_t bytes[IR_CONCOLIC_MAX_READ];
        bool valid = tf_concolic_read_span(g_concolic, ret, &address, &size) &&
                     guest_read_bytes(address, bytes, size);
        tf_concolic_return_bytes(g_concolic, vcpu_idx, num, ret, valid ? bytes : NULL,
                                 valid ? size : 0);
        if (valid)
            tf_concolic_capture_ram(g_concolic, guest_read_bytes);
    }
    stage_pending_mutable_return(num, ret);
    stage_pending_msync_return(num, ret);
    const bool syscall_failed = syscall_ret_is_error(ret);
    if (g_phase1.follow_fork && !syscall_failed) {
        bool mmap_call = num == 90 || num == 192;
        unsigned map_type = g_pending_mmap.flags & 0x0fU;
        /* The ordinary unpacker can model a shared memfd in one process.
         * Reject its sharing only while two address spaces can coexist. */
        if (g_unsupported_fork_mapping ||
            (mmap_call && (!g_pending_mmap.active || (map_type != 1 && map_type != GUEST_MAP_PRIVATE))))
            g_fork_memory_unknown = true;
        if (g_fork_done && (g_fork_memory_unknown || (mmap_call && map_type != GUEST_MAP_PRIVATE))) {
            tf_phase1_profile_lost(&g_phase1, "unsupported_fork_memory_mapping");
            return;
        }
    }
    /* The page table does not model i386 mremap. Only fresh mmap lifetimes
     * can identify a separate payload after a successful remap. */
    if (!syscall_failed && is_i386 && num == 163) {
        g_payload_mapping_floor = g_stage_syscall_ordinal;
        forget_initial_loads();
    }
    if (syscall_failed) {
        if (is_i386 && num == 6 && g_pending_fd.active &&
            g_pending_fd.kind == PENDING_FD_CLOSE) {
            /* Failed close can leave descriptor state unspecified. Never
             * retain its old lifetime as a new file mapping's source. */
            stage_forget_descriptor(g_pending_fd.fd);
            stage_clear_producers();
        }
        pending_input_reset();
    } else {
        apply_pending_input(num, ret);
    }
    if (i386_base64.report)
        i386_base64_syscall_return(vcpu_idx, num, ret);
    if (g_pending_mmap.active) {
        pending_mmap_t pending = g_pending_mmap;
        memset(&g_pending_mmap, 0, sizeof(g_pending_mmap));
        if (pending.syscall_num != num) {
            fprintf(stderr,
                    "[SYSCALL] pending operation "
                    "mismatch: expected=%ld actual=%ld\n",
                    (long)pending.syscall_num, (long)num);
        } else if (syscall_failed) {
            /* Other errors can follow partial kernel modifications. */
            bool no_effect = is_i386 && page_size && (uint32_t)ret == UINT32_C(0xffffffea) &&
                (((pending.syscall_num == 90 || pending.syscall_num == 192) &&
                  (!pending.size || ((pending.flags & GUEST_MAP_FIXED) &&
                                      (pending.requested_addr & (page_size - 1U))))) ||
                 (pending.syscall_num == 91 && (!pending.size ||
                                      (pending.requested_addr & (page_size - 1U)))) ||
                 (pending.syscall_num == 125 &&
                                      (pending.requested_addr & (page_size - 1U))));
            if (!no_effect) {
                stage_clear_producers();
                tf_phase1_profile_lost(&g_phase1, "memory_error_effects_unmodeled");
            }
            fprintf(stderr,
                    "[SYSCALL] memory operation "
                    "failed: num=%ld ret=%ld\n",
                    (long)num, (long)ret);
        } else if (pending.syscall_num == 90 || pending.syscall_num == 192) {
            uint64_t mapped_address = is_i386 ? (uint64_t)(uint32_t)ret : (uint64_t)ret;
            apply_pending_mmap(&pending, mapped_address);
        } else if (pending.syscall_num == 125 || pending.syscall_num == 380) {
            apply_pending_mprotect(&pending);
        } else if (pending.syscall_num == 91) {
            apply_pending_munmap(&pending, cleanup_syscall);
        }
    }
    if (syscall_failed) {
        pending_socketcall_subcall = -1;
        pending_socket_domain = -1;
        pending_socket_type = -1;
        pending_fd_reset();
        pending_open_reset();
        return;
    }
    if (pending_open_path) {
        int32_t fd = (int32_t)(uint32_t)ret;
        stage_bind_open_descriptor(fd, is_i386 && num == 5 ? pending_open_path : NULL,
                                   pending_open_flags, g_stage_syscall_ordinal);
        file_dep_t *file = add_file_dep(pending_open_path, pending_open_is_lib);
        if (file) {
            file->write |= pending_open_write;
            g_hash_table_insert(file_fd, GINT_TO_POINTER(fd), file);
            if (file->resource_id != PROV_RESOURCE_ID_INVALID) {
                if (!prov_fd_table_bind_new(g_prov_fd_table, fd, file->resource_id, 0,
                                            pending_open_flags, NULL)) {
                    fprintf(stderr,
                            "[PROV] failed to bind "
                            "fd=%d resource=%u\n",
                            fd, file->resource_id);
                }
            }
        }
        pending_open_reset();
    }
    apply_pending_fd_success(num, ret);

    if ((is_i386 && num == 359) || (!is_i386 && num == 41)) { // socket
        if (pending_socket_domain != -1) {
            net_dep_t *n = g_new0(net_dep_t, 1);
            n->fd = (int)ret;
            g_strlcpy(n->op, "socket", sizeof(n->op));
            n->domain = pending_socket_domain;
            n->type = pending_socket_type;
            g_hash_table_insert(g_sockets, (gpointer)(uintptr_t)(n->fd), n);
            net_dep_t *event = g_new0(net_dep_t, 1);
            memcpy(event, n, sizeof(net_dep_t));
            event->payload_hex = NULL;
            net_deps = g_list_append(net_deps, event);
            pending_socket_domain = -1;
            pending_socket_type = -1;
        }
    } else if (num == 102) {                   // socketcall
        if (pending_socketcall_subcall == 1) { // SYS_SOCKET
            net_dep_t *n = g_new0(net_dep_t, 1);
            n->fd = (int)ret;
            g_strlcpy(n->op, "socket", sizeof(n->op));
            n->domain = pending_socket_domain;
            n->type = pending_socket_type;
            g_hash_table_insert(g_sockets, (gpointer)(uintptr_t)(n->fd), n);
            pending_socketcall_subcall = -1;
            pending_socket_domain = -1;
            pending_socket_type = -1;
            net_dep_t *event = g_new0(net_dep_t, 1);
            memcpy(event, n, sizeof(net_dep_t));
            event->payload_hex = NULL;
            net_deps = g_list_append(net_deps, event);
            pending_socketcall_subcall = -1;
            pending_socket_domain = -1;
            pending_socket_type = -1;
        }
    }
}

static void vcpu_syscall_ret(qemu_plugin_id_t id, unsigned int vcpu_idx, int64_t num, int64_t ret) {
    TF_RUNTIME_SCOPE(&g_runtime_diag, TF_PHASE_SYSCALL_RETURN);
    vcpu_syscall_ret_impl(id, vcpu_idx, num, ret);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc,
                                           char **argv) {
    for (int i = 0; i < argc; ++i)
        if (g_str_has_prefix(argv[i], "tf-stream"))
            return tf_stream_install(id, info, argc, argv);
    const char scalar[] = "tf-scalar=";
    const char flow[] = "tf-flow=";
    const char flow_fd[] = "tf-flow-fd=";
    bool use_flow = argc && g_str_has_prefix(argv[argc-1], flow);
    for (int i = 0; i < argc; ++i) {
        if (!g_str_has_prefix(argv[i], "tf-flow-fd")) continue;
        if (i || argc != 2 || !use_flow || !g_str_has_prefix(argv[0], flow_fd) ||
            !tf_scalar_configure(info, argv[1] + sizeof(flow) - 1, true)) return -1;
        return tf_flow_attach(id, argv[0] + sizeof(flow_fd) - 1) ? 0 : -1;
    }
    if (use_flow || (argc && g_str_has_prefix(argv[argc-1], scalar))) {
        const char *spec = argv[argc-1] + (use_flow ? sizeof(flow) : sizeof(scalar)) - 1;
        if (!tf_scalar_configure(info, spec, use_flow)) return -1;
        argc--;
    }
    if (argc && (g_str_has_prefix(argv[0], "tf-arm-branch=") ||
                 g_str_has_prefix(argv[0], "tf-thumb-observe=")))
        return tf_arm_branch_install(id, info, argc, argv);
    if (argc && (g_str_has_prefix(argv[0], "tf-arm-oep=") ||
                 g_str_has_prefix(argv[0], "tf-arm-image=")))
        return tf_arm_oep_install(id, info, argc, argv);
    const char replay_prefix[] = "tf-replay-exits=";
    if (argc == 1 && g_str_has_prefix(argv[0], replay_prefix))
        return replay_install(id, info, argv[0] + sizeof(replay_prefix) - 1);
    if (!tf_resources_configure(argc, argv)) return -1;
    g_plugin_id = id;
    if (!dse_plugin_options(argc, argv)) return -1;
    tf_runtime_diag_init(&g_runtime_diag);
    if (!tf_runtime_diag_options(&g_runtime_diag, argc, argv, stderr))
        return -1;
    dse_set_verbose_diagnostics(tf_runtime_log_enabled(&g_runtime_diag, TF_LOG_EVENTS));
    fprintf(stderr, "[RUNTIME] log=%s profile=%s progress=%" PRIu64 "\n",
            tf_runtime_log_name(g_runtime_diag.options.log),
            g_runtime_diag.options.profile ? "on" : "off",
            g_runtime_diag.options.progress_interval);
    if (!tf_phase1_configure(&g_phase1, argc, argv)) {
        tf_phase1_destroy(&g_phase1);
        return -1;
    }
    if (!info || !info->target_name) {
        fprintf(stderr, "[PLUGIN] missing target information\n");
        goto fail;
    }

    if (!tf_retire_configure(&g_retire, &g_phase1, argc, argv, QEMU_PLUGIN_VERSION,
                             info->target_name, info->system_emulation)) {
        fprintf(stderr, "[PHASE1] invalid retirement options/profile\n");
        goto fail;
    }
    g_analysis_scope_id = (uint64_t)id;
    if (g_analysis_scope_id == 0) {
        g_analysis_scope_id = UINT64_C(1);
    }
    g_next_resource_object_id = UINT64_C(1);
    g_main_image_resource_id = PROV_RESOURCE_ID_INVALID;
    g_main_image_object_id = 0;
    __atomic_store_n(&g_unpack_gen, 0, __ATOMIC_RELAXED);
    proc_executable_reset();
    g_clear_pointer(&g_main_image_path, g_free);

    const char *target = info->target_name;
    if (g_phase1.enabled && (strcmp(target, "i386") || info->system_emulation)) {
        tf_phase1_start(&g_phase1, target, info->system_emulation, QEMU_PLUGIN_VERSION, false,
                        false);
        goto fail;
    }
    current_arch = ARCH_UNKNOWN;
    is_i386 = false;
    if (strstr(target, "i386")) {
        current_arch = ARCH_X86_32;
        is_i386 = true;
    } else if (strstr(target, "arm")) {
        current_arch = ARCH_ARM;
    } else if (strstr(target, "mips")) {
        current_arch = ARCH_MIPS;
    } else {
        fprintf(stderr, "[PLUGIN] unsupported architecture: %s\n", target);
        goto fail;
    }

    fprintf(stderr, "[PLUGIN] Loaded for architecture: %s (enum=%d)\n", target, current_arch);
    if (g_phase1.enabled && (!is_i386 || info->system_emulation)) {
        tf_phase1_start(&g_phase1, target, info->system_emulation, QEMU_PLUGIN_VERSION, false,
                        false);
        goto fail;
    }
    if (!dta_shadow_options(argc, argv) || !ir_plugin_options(argc, argv))
        goto fail;
    if (g_ir_enabled && (!is_i386 || info->system_emulation)) {
        fprintf(stderr, "[IR] diagnostics require i386 linux-user and a serialized collector\n");
        goto fail;
    }
    if (!tf_concolic_configure(&g_concolic, argc, argv)) {
        fprintf(stderr, "[CONCOLIC] invalid options or report already exists\n");
        goto fail;
    }
    if (g_concolic && (!g_ir_enabled || !is_i386 || info->system_emulation)) {
        fprintf(stderr, "[CONCOLIC] requires ir-check=on and i386 linux-user\n");
        goto fail;
    }
    const char *flags_receipt = NULL;
    if (!tf_qemu_flags_options(argc, argv, &flags_receipt, stderr))
        goto fail;
    if (flags_receipt && (!is_i386 || info->system_emulation ||
                          !phase1_flags_receipt(flags_receipt)))
        goto fail;
    g_x86_flags_verified = is_i386 && !info->system_emulation &&
                           (flags_receipt || (qemu_plugin_taintforge_x86_flags_v1 &&
                                              qemu_plugin_taintforge_x86_flags_v1()));
    if (flags_receipt)
        fprintf(
            stderr,
            "[REG] EFLAGS verified by PUSHF boundary probe; running executable SHA-256 matched\n");
    const char *es_receipt = NULL;
    if (!tf_qemu_es_options(argc, argv, &es_receipt, stderr))
        goto fail;
    if (es_receipt && (!is_i386 || info->system_emulation ||
                      !tf_qemu_es_receipt_check(es_receipt, "/proc/self/exe", stderr)))
        goto fail;
    g_x86_es_verified = es_receipt != NULL;
    if (es_receipt)
        fprintf(stderr, "[REG] ES cache verified by segment/access probe; executable SHA-256 matched\n");
    if (is_i386) {
        fprintf(stderr, "[REG] x86 flag observation contract: %s\n",
                g_x86_flags_verified ? "verified" : "unverified; EFLAGS unavailable to DSE/REP/IR");
    }
    if (g_phase1.follow_fork && (!g_phase1.capture_at_entry || trace_archive_enabled() ||
                                g_concolic || g_phase1.retirement_enabled)) {
        fprintf(stderr, "[PHASE1] follow-fork requires independent entry captures without IR/DSE/retirement\n");
        goto fail;
    }
    if (!tf_phase1_start(&g_phase1, target, info->system_emulation, QEMU_PLUGIN_VERSION,
                         g_x86_flags_verified, g_ir_enabled))
        goto fail;
    if (!provenance_runtime_init(32)) {
        fprintf(stderr, "[PLUGIN] provenance runtime init failed\n");
        goto fail;
    }
    g_dcfg = dcfg_graph_create(g_prov_registry);
    if (!g_dcfg) {
        fprintf(stderr, "[PLUGIN] DCFG init failed\n");
        goto fail;
    }
    if (cs_open(CS_ARCH_X86, CS_MODE_32, &cs_handle) != CS_ERR_OK) {
        fprintf(stderr, "[PLUGIN] Capstone init failed\n");
        goto fail;
    }
    if (cs_option(cs_handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        fprintf(stderr, "[PLUGIN] failed to enable Capstone detail mode\n");
        goto fail;
    }

    meta_init();
    if (!insn_exec_contexts_init()) {
        fprintf(stderr, "[PLUGIN] instruction context storage init failed\n");
        goto fail;
    }

    pages = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, page_destroy);
    file_fd = g_hash_table_new(g_direct_hash, g_direct_equal);
    g_sockets = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, net_dep_destroy);
    unmapped_pages = g_hash_table_new(g_direct_hash, g_direct_equal);
    resolved_imports_by_slot = g_hash_table_new(g_direct_hash, g_direct_equal);

    if (!pages || !file_fd || !g_sockets || !unmapped_pages || !resolved_imports_by_slot) {
        fprintf(stderr, "[PLUGIN] hash table init failed\n");
        goto fail;
    }
    g_trace = trace_buffer_create(g_trace_capacity);
    if (!g_trace) {
        fprintf(stderr, "[PLUGIN] Trace buffer init failed\n");
        goto fail;
    }
    g_branch_events = branch_event_buffer_create(64U * 1024U);
    if (!g_branch_events) {
        fprintf(stderr, "[PLUGIN] branch event buffer init failed\n");
        goto fail;
    }
    size_t branch_index_bytes = branch_event_buffer_index_bytes(g_branch_events);
    fprintf(stderr, "[BRANCH-INDEX] enabled=%s bytes=%zu\n", branch_index_bytes ? "yes" : "no",
            branch_index_bytes);
    g_aux = dse_aux_create(g_trace_capacity);
    if (g_aux)
        (void)dse_aux_set_source_limit(g_aux, g_ir_enabled ? g_ir_source_history_bytes : 0);
    if (!g_aux) {
        fprintf(stderr, "[PLUGIN] aux ring init failed\n");
        goto fail;
    }
    dse_lift_attach(g_trace, g_aux, &dse_arch_x86);

    if (!i386_base64_options(info, argc, argv)) {
        fputs("[I386-BASE64-DTA] invalid options or report already exists\n", stderr);
        goto fail;
    }
    const TfQemuPluginCallbacks callbacks = {
        .vcpu_init = dse_vcpu_init,
        .translate = vcpu_tb_trans,
        .syscall = vcpu_syscall,
        .syscall_ret = vcpu_syscall_ret,
        .finish = plugin_exit,
    };
    tf_qemu_register_callbacks(id, &callbacks);

    return 0;

fail:
    tf_concolic_destroy(g_concolic);
    g_concolic = NULL;
    if (g_ir_report) {
        fclose(g_ir_report);
        g_ir_report = NULL;
    }
    tf_phase1_event(&g_phase1, "error", "error", "plugin_install_failed", NULL);
    tf_phase1_finish(&g_phase1, "not_attempted");
    phase1_release_owned();
    tf_retire_close(&g_retire);

    return -1;
}
