package dev.nativeobfuscator.translate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Optional native debugger-detection emitted at protected method entries.
 *
 * <p>When enabled with {@code --native-anti-debug-seed}, every converted method entry calls a
 * shared probe before running the translated body. The probe inspects the host for an attached
 * debugger with the standard, platform-specific technique and caches its first answer. On a
 * positive result the method aborts the process rather than returning a value. The seed only
 * diversifies the generated symbol names so a build carries no fixed, greppable detection symbol;
 * the detection logic itself is identical across seeds.
 */
public final class AntiDebug {
    private static final String BODY_MARKER = ") {\n";

    private AntiDebug() {}

    /** Stable hexadecimal token derived from the seed and runtime id for generated symbol names. */
    private static String token(long seed, String id) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(("native anti-debug v1\n" + seed + "\n" + id).getBytes(StandardCharsets.US_ASCII));
            return HexFormat.of().formatHex(digest.digest()).substring(0, 16);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** Name of the cached probe each protected method entry calls. */
    public static String probe(long seed, String id) {
        return "antidbg_" + token(seed, id);
    }

    /** The C statement inserted at a method entry; aborts when a debugger is detected. */
    public static String guard(long seed, String id) {
        return "    if (" + probe(seed, id) + "()) abort();\n";
    }

    /** Shared detection support appended to the generated C prelude. */
    public static String support(long seed, String id) {
        String name = probe(seed, id);
        return ("""
            #include <stdatomic.h>

            #if defined(_WIN32)
            __declspec(dllimport) int __stdcall IsDebuggerPresent(void);
            #elif defined(__APPLE__) && defined(__MACH__)
            #include <sys/types.h>
            #include <sys/sysctl.h>
            #include <unistd.h>
            #elif defined(__linux__)
            #include <unistd.h>
            #include <fcntl.h>
            #endif

            static _Atomic int NAME_done = 0;
            static _Atomic int NAME_seen = 0;

            static int NAME_probe(void) {
            #if defined(_WIN32)
                return IsDebuggerPresent() ? 1 : 0;
            #elif defined(__APPLE__) && defined(__MACH__)
                int request[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
                struct kinfo_proc info;
                size_t length = sizeof info;
                info.kp_proc.p_flag = 0;
                if (sysctl(request, 4, &info, &length, NULL, 0) != 0) return 0;
                return (info.kp_proc.p_flag & P_TRACED) != 0 ? 1 : 0;
            #elif defined(__linux__)
                int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
                if (fd < 0) return 0;
                char buffer[4096];
                ssize_t total = 0, chunk;
                while (total < (ssize_t)sizeof buffer - 1
                        && (chunk = read(fd, buffer + total, sizeof buffer - 1 - (size_t)total)) > 0)
                    total += chunk;
                close(fd);
                buffer[total > 0 ? (size_t)total : 0] = '\\0';
                const char *field = strstr(buffer, "TracerPid:");
                if (field == NULL) return 0;
                field += 10;
                while (*field == ' ' || *field == '\\t') field++;
                return (*field != '0') ? 1 : 0;
            #else
                return 0;
            #endif
            }

            static int NAME(void) {
                if (!atomic_load_explicit(&NAME_done, memory_order_acquire)) {
                    int seen = NAME_probe();
                    atomic_store_explicit(&NAME_seen, seen, memory_order_relaxed);
                    atomic_store_explicit(&NAME_done, 1, memory_order_release);
                    return seen;
                }
                return atomic_load_explicit(&NAME_seen, memory_order_relaxed);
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
