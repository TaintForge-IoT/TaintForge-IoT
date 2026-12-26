#ifndef TF_STDIN_STARTUP_H
#define TF_STDIN_STARTUP_H

#include <stdbool.h>
#include <stdint.h>

/* Startup is outside the replay window. Bound it separately and match every
 * syscall with its return. Never skip a read, descriptor change, fork or exec. */
enum { TF_STARTUP_STEPS = 1u << 20, TF_STARTUP_CALLS = 64 };

typedef struct {
    uint32_t steps, calls, pending;
} TfStdinStartup;

static inline bool tf_startup_call(TfStdinStartup *s, bool arm, int64_t nr, uint64_t arg0) {
    if (s->pending || s->calls == TF_STARTUP_CALLS)
        return false;
    /* Linux i386 and ARM EABI share the older syscall numbers. */
    switch (nr) {
    case 20:  /* getpid */
    case 45:  /* brk */
    case 125: /* mprotect */
    case 191: /* ugetrlimit */
    case 199: /* getuid32 */
    case 200: /* getgid32 */
    case 201: /* geteuid32 */
    case 202: /* getegid32 */
    /* Static BusyBox sets its group and user IDs before reading stdin. */
    case 213: /* setuid32 */
    case 214: /* setgid32 */
        break;
    case 172: /* prctl(PR_GET_NAME) */
        if (arg0 != 16)
            return false;
        break;
    default:
        if (nr != (arm ? 256 : 258) && /* set_tid_address */
            nr != (arm ? 332 : 305) && /* readlinkat */
            nr != (arm ? 338 : 311) && /* set_robust_list */
            nr != (arm ? 384 : 355) && /* getrandom */
            nr != (arm ? 397 : 383) && /* statx */
            nr != (arm ? 398 : 386) && /* rseq */
            (arm || nr != 243))        /* i386 set_thread_area */
            return false;
    }
    s->pending = (uint32_t)nr;
    ++s->calls;
    return true;
}

#endif
