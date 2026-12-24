package dev.nativeobfuscator.translate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Optional native debugger-detection emitted at protected method entries.
 *
 * <p>When enabled with {@code --native-anti-debug-seed}, every converted method entry calls a
 * generated enforcer before running the translated body. The enforcer combines several
 * independent, platform-specific detection techniques, hardens the process against attachment,
 * and runs a background monitor so a debugger attached after start-up is still caught. On a
 * positive result the process aborts rather than returning a value.
 *
 * <p>The design is deliberately resistant to the common anti-anti-debug bypasses:
 * <ul>
 *   <li><b>Linux</b> reads {@code /proc/self/status} ({@code TracerPid}, parent {@code comm}) with
 *       <em>raw syscalls</em> rather than {@code fopen}/{@code open}, so an {@code LD_PRELOAD} shim
 *       that hooks libc file or {@code ptrace} functions cannot hide the kernel-written tracer.
 *       It also snapshots its own probe code and flags software breakpoints (INT3) placed in it,
 *       and sets {@code PR_SET_DUMPABLE=0} to hinder attachment. It deliberately does <em>not</em>
 *       use {@code PTRACE_TRACEME} self-tracing, which would hijack the host JVM's signal handling.
 *   <li><b>Windows</b> cross-checks {@code IsDebuggerPresent} and {@code CheckRemoteDebuggerPresent}
 *       against a raw PEB {@code BeingDebugged}/{@code NtGlobalFlag} read and three
 *       {@code NtQueryInformationProcess} vectors, so a partial API hook is caught by the others,
 *       and hides its monitor thread with {@code ThreadHideFromDebugger}.
 *   <li><b>macOS</b> reads the {@code P_TRACED} flag via {@code sysctl} and sets
 *       {@code PT_DENY_ATTACH}.
 * </ul>
 * Both the method-entry enforcer and the background monitor terminate on detection, so neutralising
 * one site is not enough. The seed only diversifies the generated symbol names so a build carries no
 * fixed, greppable detection symbol; the detection logic itself is identical across seeds.
 */
public final class AntiDebug {
    private static final String BODY_MARKER = ") {\n";

    private AntiDebug() {}

    /** Stable hexadecimal token derived from the seed and runtime id for generated symbol names. */
    private static String token(long seed, String id) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(("native anti-debug v2\n" + seed + "\n" + id).getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(digest.digest()).substring(0, 16);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Base name shared by every generated anti-debug symbol for this build. */
    public static String probe(long seed, String id) {
        return "antidbg_" + token(seed, id);
    }

    /** The C statement inserted at a method entry; the enforcer aborts when a debugger is detected. */
    public static String guard(long seed, String id) {
        return "    " + probe(seed, id) + "_enforce();\n";
    }

    /** Shared detection support appended to the generated C prelude. */
    public static String support(long seed, String id) {
        String name = probe(seed, id);
        return ("""
            #include <stdatomic.h>
            #include <stdlib.h>
            #include <string.h>

            /* -std=c11 hides POSIX declarations, and this block is appended mid-unit so a feature
               macro would come too late. Declare the few libc entry points we need directly; the
               signatures match libc, so the redeclaration is a no-op where the header is visible. */
            #if defined(__linux__)
            #include <sys/syscall.h>
            #include <sys/prctl.h>
            #include <pthread.h>
            #include <time.h>
            extern long syscall(long, ...);
            extern int nanosleep(const struct timespec *, struct timespec *);
            #ifndef AT_FDCWD
            #define AT_FDCWD (-100)
            #endif
            #ifndef O_RDONLY
            #define O_RDONLY 0
            #endif
            #elif defined(__APPLE__) && defined(__MACH__)
            #include <unistd.h>
            #include <sys/types.h>
            #include <sys/sysctl.h>
            #include <pthread.h>
            #include <time.h>
            extern int nanosleep(const struct timespec *, struct timespec *);
            extern int ptrace(int, int, char *, int);
            #ifndef PT_DENY_ATTACH
            #define PT_DENY_ATTACH 31
            #endif
            #elif defined(_WIN32)
            #include <windows.h>
            #if defined(__x86_64__)
            #include <intrin.h>
            #endif
            #endif

            static _Atomic int NAME_tripped = 0;
            static _Atomic int NAME_init = 0;
            static _Atomic unsigned NAME_ticks = 0;

            #if defined(__linux__)
            static long NAME_raw_open(const char *path) {
                return syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
            }
            static long NAME_slurp(const char *path, char *buffer, unsigned long capacity) {
                long fd = NAME_raw_open(path);
                if (fd < 0) return -1;
                long total = 0, chunk;
                while ((unsigned long)total < capacity - 1
                        && (chunk = syscall(SYS_read, fd, buffer + total, capacity - 1 - (unsigned long)total)) > 0)
                    total += chunk;
                syscall(SYS_close, fd);
                buffer[total > 0 ? total : 0] = '\\0';
                return total;
            }
            static int NAME_field_nonzero(const char *buffer, const char *key) {
                const char *field = strstr(buffer, key);
                if (field == NULL) return 0;
                field += strlen(key);
                while (*field == ' ' || *field == '\\t') field++;
                return *field != '0';
            }
            static int NAME_tracer(void) {
                char buffer[4096];
                if (NAME_slurp("/proc/self/status", buffer, sizeof buffer) < 0) return 0;
                return NAME_field_nonzero(buffer, "TracerPid:");
            }
            static int NAME_parent(void) {
                char buffer[4096];
                if (NAME_slurp("/proc/self/status", buffer, sizeof buffer) < 0) return 0;
                const char *field = strstr(buffer, "PPid:");
                if (field == NULL) return 0;
                field += 5;
                while (*field == ' ' || *field == '\\t') field++;
                long ppid = 0;
                while (*field >= '0' && *field <= '9') ppid = ppid * 10 + (*field++ - '0');
                if (ppid <= 1) return 0;
                char path[64];
                char digits[24];
                int count = 0;
                for (long value = ppid; value > 0 && count < (int)sizeof digits; value /= 10)
                    digits[count++] = (char)('0' + value % 10);
                int at = 0;
                for (const char *prefix = "/proc/"; *prefix;) path[at++] = *prefix++;
                while (count > 0) path[at++] = digits[--count];
                for (const char *suffix = "/comm"; *suffix;) path[at++] = *suffix++;
                path[at] = '\\0';
                char comm[64];
                if (NAME_slurp(path, comm, sizeof comm) <= 0) return 0;
                for (char *c = comm; *c; c++) if (*c == '\\n') { *c = '\\0'; break; }
                static const char *const debuggers[] = {
                    "gdb", "lldb", "strace", "ltrace", "gdbserver", "lldb-server",
                    "valgrind", "edb", "radare2", "rr", "ddd", "drmemory"
                };
                for (unsigned i = 0; i < sizeof debuggers / sizeof debuggers[0]; i++)
                    if (strcmp(comm, debuggers[i]) == 0) return 1;
                return 0;
            }
            static int NAME_probe(void) { return NAME_tracer() || NAME_parent(); }
            static void NAME_harden(void) { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); }

            /* Snapshot our own probe bytes once, then flag any later INT3/patch inside them. */
            static unsigned char NAME_baseline[48];
            static _Atomic int NAME_captured = 0;
            static void NAME_snapshot(void) {
                const unsigned char *code = (const unsigned char *)(void *)&NAME_probe;
                for (int i = 0; i < 48; i++) NAME_baseline[i] = code[i];
                atomic_store_explicit(&NAME_captured, 1, memory_order_release);
            }
            static int NAME_scan(void) {
                if (!atomic_load_explicit(&NAME_captured, memory_order_acquire)) return 0;
                const unsigned char *code = (const unsigned char *)(void *)&NAME_probe;
                for (int i = 0; i < 48; i++) if (code[i] != NAME_baseline[i]) return 1;
                return 0;
            }
            static void NAME_nap(void) {
                struct timespec nap;
                nap.tv_sec = 0;
                nap.tv_nsec = 400L * 1000000L;
                nanosleep(&nap, NULL);
            }

            #elif defined(__APPLE__) && defined(__MACH__)
            static int NAME_query(int pid, struct kinfo_proc *info) {
                int request[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
                size_t length = sizeof *info;
                return sysctl(request, 4, info, &length, NULL, 0) == 0;
            }
            static int NAME_probe(void) {
                struct kinfo_proc info;
                info.kp_proc.p_flag = 0;
                if (!NAME_query(getpid(), &info)) return 0;
                if ((info.kp_proc.p_flag & P_TRACED) != 0) return 1;
                int ppid = info.kp_eproc.e_ppid;
                if (ppid <= 1) return 0;
                if (!NAME_query(ppid, &info)) return 0;
                static const char *const debuggers[] = {
                    "lldb", "gdb", "debugserver", "lldb-rpc-server"
                };
                for (unsigned i = 0; i < sizeof debuggers / sizeof debuggers[0]; i++)
                    if (strcmp(info.kp_proc.p_comm, debuggers[i]) == 0) return 1;
                return 0;
            }
            static void NAME_harden(void) { ptrace(PT_DENY_ATTACH, 0, (char *)0, 0); }
            static void NAME_snapshot(void) { }
            static int NAME_scan(void) { return 0; }
            static void NAME_nap(void) {
                struct timespec nap;
                nap.tv_sec = 0;
                nap.tv_nsec = 400L * 1000000L;
                nanosleep(&nap, NULL);
            }

            #elif defined(_WIN32)
            static int NAME_probe(void) {
                if (IsDebuggerPresent()) return 1;
                BOOL remote = FALSE;
                if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) return 1;
            #if defined(__x86_64__)
                {
                    unsigned char *peb = (unsigned char *)__readgsqword(0x60);
                    if (peb != NULL) {
                        if (peb[2] != 0) return 1;                        /* PEB.BeingDebugged */
                        if ((*(unsigned int *)(peb + 0xBC) & 0x70) != 0) return 1; /* NtGlobalFlag heap bits */
                    }
                }
                {
                    CONTEXT context;
                    memset(&context, 0, sizeof context);
                    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(GetCurrentThread(), &context)
                            && (context.Dr0 != 0 || context.Dr1 != 0
                                || context.Dr2 != 0 || context.Dr3 != 0))
                        return 1;                                         /* hardware breakpoints */
                }
            #endif
                {
                    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
                    if (ntdll != NULL) {
                        typedef LONG (WINAPI *NAME_query_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
                        NAME_query_t query = (NAME_query_t)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
                        if (query != NULL) {
                            HANDLE self = GetCurrentProcess();
                            void *port = NULL;
                            if (query(self, 7, &port, sizeof port, NULL) == 0 && port != NULL) return 1;
                            void *object = NULL;
                            if (query(self, 0x1e, &object, sizeof object, NULL) == 0 && object != NULL) return 1;
                            unsigned int flags = 1;
                            if (query(self, 0x1f, &flags, sizeof flags, NULL) == 0 && flags == 0) return 1;
                        }
                    }
                }
                return 0;
            }
            static void NAME_harden(void) { }
            static void NAME_snapshot(void) { }
            static int NAME_scan(void) { return 0; }
            static void NAME_nap(void) { Sleep(400); }

            #else
            static int NAME_probe(void) { return 0; }
            static void NAME_harden(void) { }
            static void NAME_snapshot(void) { }
            static int NAME_scan(void) { return 0; }
            static void NAME_nap(void) { }
            #endif

            static int NAME_detect(void) { return NAME_probe() || NAME_scan(); }

            #if defined(_WIN32)
            static DWORD WINAPI NAME_monitor(LPVOID argument) {
                (void)argument;
                for (;;) {
                    if (NAME_detect()) { atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed); abort(); }
                    NAME_nap();
                }
                return 0;
            }
            static void NAME_spawn(void) {
                HANDLE thread = CreateThread(NULL, 0, NAME_monitor, NULL, 0, NULL);
                if (thread != NULL) {
                    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
                    if (ntdll != NULL) {
                        typedef LONG (WINAPI *NAME_hide_t)(HANDLE, ULONG, PVOID, ULONG);
                        NAME_hide_t hide = (NAME_hide_t)(void *)GetProcAddress(ntdll, "NtSetInformationThread");
                        if (hide != NULL) hide(thread, 0x11, NULL, 0); /* ThreadHideFromDebugger */
                    }
                    CloseHandle(thread);
                }
            }
            #elif defined(__linux__) || (defined(__APPLE__) && defined(__MACH__))
            static void *NAME_monitor(void *argument) {
                (void)argument;
                for (;;) {
                    if (NAME_detect()) { atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed); abort(); }
                    NAME_nap();
                }
                return NULL;
            }
            static void NAME_spawn(void) {
                pthread_t thread;
                if (pthread_create(&thread, NULL, NAME_monitor, NULL) == 0) pthread_detach(thread);
            }
            #else
            static void NAME_spawn(void) { }
            #endif

            static void NAME_start(void) {
                int expected = 0;
                if (atomic_compare_exchange_strong(&NAME_init, &expected, 1)) {
                    NAME_harden();
                    NAME_snapshot();
                    if (NAME_detect()) atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed);
                    NAME_spawn();
                    atomic_store_explicit(&NAME_init, 2, memory_order_release);
                }
            }

            static void NAME_enforce(void) {
                NAME_start();
                if (!atomic_load_explicit(&NAME_tripped, memory_order_relaxed)) {
                    unsigned tick = atomic_fetch_add_explicit(&NAME_ticks, 1u, memory_order_relaxed);
                    if ((tick & 0xFFu) == 0u && NAME_detect())
                        atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed);
                }
                if (atomic_load_explicit(&NAME_tripped, memory_order_relaxed)) abort();
            }

            """).replace("NAME", name);
    }

    /** Inserts the entry guard into the generated C for the registered entry {@code symbol}. */
    public static String instrument(String code, String symbol, long seed, String id) {
        String marker = "JNICALL " + symbol + "(";
        int signature = code.indexOf(marker);
        if (signature < 0)
            throw new IllegalStateException("Anti-debug cannot locate the entry function for " + symbol);
        int body = code.indexOf(BODY_MARKER, signature);
        if (body < 0)
            throw new IllegalStateException("Anti-debug cannot locate the entry body for " + symbol);
        int at = body + BODY_MARKER.length();
        return code.substring(0, at) + guard(seed, id) + code.substring(at);
    }
}
