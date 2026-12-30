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
 * positive result the process waits a short, run-varying interval and then terminates rather than
 * returning a value; the pause keeps the time between a check running and the process dying from
 * itself pointing at which check fired.
 *
 * <p>The design is deliberately resistant to the common anti-anti-debug bypasses:
 * <ul>
 *   <li><b>Linux</b> reads {@code /proc/self/status} ({@code TracerPid}, parent {@code comm}) with
 *       <em>raw syscalls</em> rather than {@code fopen}/{@code open}, parses the result without
 *       libc string functions, and terminates with a direct {@code exit_group} syscall rather than
 *       {@code abort()}, so an {@code LD_PRELOAD} shim that hooks libc file, {@code ptrace},
 *       {@code strstr} or {@code abort} symbols cannot hide the kernel-written tracer or keep the
 *       process alive. It also scans {@code /proc/self/maps} (raw syscalls, streamed) for
 *       dynamic-instrumentation artifacts ({@code frida}, {@code gum-js-loop}), sets
 *       {@code PR_SET_DUMPABLE=0} to hinder attachment, and deliberately does <em>not</em> use
 *       {@code PTRACE_TRACEME} self-tracing, which would hijack the host JVM's signal handling.
 *   <li><b>Windows</b> cross-checks {@code IsDebuggerPresent} and {@code CheckRemoteDebuggerPresent}
 *       against a raw PEB {@code BeingDebugged}/{@code NtGlobalFlag} read, three
 *       {@code NtQueryInformationProcess} vectors, and the {@code Dr7}-enabled hardware-breakpoint
 *       registers, hides its monitor thread with {@code ThreadHideFromDebugger}, and terminates
 *       with {@code TerminateProcess}. It also enumerates running processes through a dynamically
 *       resolved {@code CreateToolhelp32Snapshot} and matches their executable names against a fixed
 *       list of dedicated reverse-engineering tools (x64dbg, OllyDbg, IDA, WinDbg, dnSpy, de4dot,
 *       Scylla, PE-sieve, Cheat Engine, Cutter and similar), catching an analysis tool open
 *       alongside the process rather than only one that is its parent or an attached debugger;
 *       dual-use sysadmin and network tools are deliberately excluded so a clean machine is not
 *       terminated.
 *   <li><b>macOS</b> reads the {@code P_TRACED} flag and the parent process name through
 *       {@code sysctl} and sets {@code PT_DENY_ATTACH}.
 *   <li><b>All platforms</b> also check for a Java-level attacker, not just a native one: the
 *       launch command line and the {@code JAVA_TOOL_OPTIONS}/{@code _JAVA_OPTIONS}/
 *       {@code JDK_JAVA_OPTIONS} environment variables HotSpot also honors are scanned for
 *       {@code -javaagent}, {@code -agentlib}, {@code -agentpath} and {@code -Xrunjdwp}, since a
 *       JVMTI agent or a JDWP debugger is at least as likely an attack on JNI-based protection as
 *       a native debugger. On Linux this reads {@code /proc/self/cmdline} and
 *       {@code /proc/self/environ}; on Windows, {@code GetCommandLineA} and
 *       {@code GetEnvironmentVariableA}; on macOS, the process's own {@code argv} and
 *       {@code environ} through {@code _NSGetArgv}/{@code _NSGetEnviron} rather than linking the
 *       {@code environ} symbol directly, which a loaded bundle should not do.
 *   <li>The method-entry enforcer additionally checks that a handful of representative
 *       {@code JNIEnv} function-table entries ({@code FindClass}, {@code NewObject}, and others)
 *       still resolve into a real loaded module (via {@code dladdr} on Linux/macOS,
 *       {@code GetModuleHandleEx} on Windows) rather than an anonymous or heap-allocated
 *       trampoline, the shape of the JNI-table hook Frida's Java bridge and similar tools install.
 *       This runs only at the entry guard: a {@code JNIEnv} is valid only on the thread that
 *       obtained it, so the background monitor thread, which owns no {@code JNIEnv}, cannot run
 *       it. It proves the pointer lands in some mapped module, not that the module is the
 *       genuine JVM, which is an accepted limit matching the other checks here.
 *   <li><b>All platforms</b> also time a tiny deterministic block ({@code CLOCK_MONOTONIC}, or
 *       {@code QueryPerformanceCounter} on Windows): single-step or heavy instrumentation inflates
 *       the minimum over several runs past a high floor, while the minimum filters preemption so a
 *       clean run never trips it. On <b>Linux</b> a {@code personality} check additionally catches
 *       the {@code ADDR_NO_RANDOMIZE} (disabled-ASLR) setup that gdb and {@code setarch -R} use.
 *       Both target the debugger's effect rather than an OS flag, so the usermode anti-anti-debug
 *       hooks do not address them.
 * </ul>
 * On every platform it also runs a self-integrity (anti-tamper) scan: at start-up it snapshots a
 * window at the entry of each detection, enforcement, and termination routine, and later re-compares
 * them, so a software breakpoint or inline patch on any of those entries trips detection. This is the
 * one vector no usermode, kernel, or hypervisor anti-anti-debug tool hides, because those fake the
 * OS's answers about the debugger, not the target's own code bytes; it catches a debugger patching
 * the live process, not a static on-disk patch of those bytes.
 * <p>Both the method-entry enforcer and the background monitor terminate on detection, so neutralising
 * one call site is not enough; a static patch of the shared predicate still defeats it, which is an
 * accepted limit of any in-process check. The seed only diversifies the generated symbol names so a
 * build carries no fixed, greppable detection symbol; the detection logic is identical across seeds.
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

    /**
     * Per-build names for the three anti-tamper sections, replacing the fixed {@code ndbgcode} /
     * {@code ndbgkey} / {@code ndbgsk}. Each is an 8-character valid C identifier (a letter plus seven
     * lowercase hex digits): a valid ELF section name for the linker's {@code __start_}/{@code __stop_}
     * symbols, within the PE {@code Name[8]} field, and within the Mach-O {@code sectname[16]}. They are
     * distinct by their {@code x}/{@code y}/{@code z} prefixes. Derived from the seed alone so codegen
     * and the post-link {@code TamperSeal} agree without threading the loader id; the names vary across
     * seeds and, in a build that also encrypts the library at rest, never appear in the artifact at all.
     */
    public record SectionNames(String code, String key, String sk) {}

    public static SectionNames sections(long seed) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(("native anti-debug sections v1\n" + seed).getBytes(StandardCharsets.US_ASCII));
            String h = HexFormat.of().formatHex(digest.digest());
            return new SectionNames("x" + h.substring(0, 7), "y" + h.substring(7, 14), "z" + h.substring(14, 21));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    /** The Windows PE locator's name test, expanded to the derived 8-char section name per build. */
    private static String codeSectionMatch(String code) {
        var match = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i != 0) match.append(i == 4 ? "\n                            && " : " && ");
            match.append("n[").append(i).append("] == '").append(code.charAt(i)).append('\'');
        }
        return match.toString();
    }

    /** The C statement inserted at a method entry; the enforcer terminates when a debugger is detected. */
    public static String guard(long seed, String id) {
        return "    " + probe(seed, id) + "_enforce(env);\n";
    }

    /** Name of the runtime key-fold accessor the string decryptor calls when folding is active. */
    public static String keyfold(long seed, String id) {
        return probe(seed, id) + "_keyfold";
    }

    /** Shared detection support appended to the generated C prelude. */
    public static String support(long seed, String id, boolean foldStringKeys, boolean foldVmKey,
                                 Long antiVmSeed, Long antiDumpSeed) {
        String name = probe(seed, id);
        SectionNames sec = sections(seed);
        String vmBlock = antiVmSeed == null
            ? "            NAME_GATED static int NAME_vm(void) { return 0; }\n"
            : """
            #if defined(__x86_64__)
            static inline uint64_t NAME_rdtsc(void) {
                uint32_t lo, hi;
                __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
                return ((uint64_t)hi << 32) | lo;
            }
            static inline void NAME_cpuid(uint32_t leaf, uint32_t sub, uint32_t out[4]) {
                __asm__ __volatile__("cpuid"
                    : "=a"(out[0]), "=b"(out[1]), "=c"(out[2]), "=d"(out[3])
                    : "a"(leaf), "c"(sub));
            }
            #endif
            /* Virtualization detection (enabled with --native-anti-vm-seed). Independent weak
               signals are summed into a conservative score; a clean bare-metal host scores 0,
               and the verdict is cached. It is NAME_GATED, so it shares the entry-window
               self-scan, the monitor thread and the post-link seal with the debugger checks:
               a static patch of a detector is caught by NAME_integrity and corrupts the folded
               string key, not merely a branch an attacker can neutralise. */
            static _Atomic int NAME_vm_cache = -1;
            NAME_GATED static int NAME_vm(void) {
                int cached = atomic_load_explicit(&NAME_vm_cache, memory_order_relaxed);
                if (cached >= 0) return cached;
                int score = 0;
                int firmware_vm = 0, firmware_real = 0;
                static const char *const NAME_vm_marks[] = {
                    "QEMU", "VirtualBox", "innotek", "VMware", "Xen", "Bochs", "Parallels",
                    "Virtual Machine", "Virtual Platform", "KVM", "BHYVE", "Hyper-V" };
                static const char *const NAME_oem_marks[] = {
                    "ASUSTeK", "ASUS", "Dell", "LENOVO", "Hewlett-Packard", "HP Inc", "Gigabyte",
                    "GIGABYTE", "Micro-Star", "ASRock", "Acer", "Apple", "Intel Corporation",
                    "Supermicro", "Framework", "Razer", "Samsung", "Alienware", "Clevo", "TUXEDO",
                    "Microsoft Corporation", "Surface", "LG Electronics", "Dynabook", "TOSHIBA",
                    "SONY", "FUJITSU", "Huawei", "Google", "Panasonic", "MEDION", "GPD" };
                /* Firmware identity is read first and gates the CPUID hypervisor/timing signals
                   below. Modern Windows raises those on genuine hardware (Hyper-V, VBS, WSL2,
                   Credential Guard, memory integrity), and scoring them was the one remaining
                   bare-metal false-positive path. A VM marker in firmware is decisive; a recognized
                   OEM name with no VM marker positively identifies real hardware and suppresses the
                   CPUID guesses. Firmware is far harder for a host OS to misreport than a bit the
                   OS legitimately sets, so it is trusted over the CPUID heuristics. */
            #if defined(__linux__)
                {
                    char fw[256];
                    static const char *const dmi[] = {
                        "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name",
                        "/sys/class/dmi/id/board_vendor", "/sys/class/dmi/id/bios_vendor",
                        "/sys/class/dmi/id/product_version" };
                    for (unsigned f = 0; f < sizeof dmi / sizeof dmi[0]; f++) {
                        if (NAME_slurp(dmi[f], fw, sizeof fw) <= 0) continue;
                        for (unsigned m = 0; m < sizeof NAME_vm_marks / sizeof NAME_vm_marks[0]; m++)
                            if (NAME_find(fw, NAME_vm_marks[m])) { firmware_vm = 1; break; }
                        for (unsigned m = 0; m < sizeof NAME_oem_marks / sizeof NAME_oem_marks[0]; m++)
                            if (NAME_find(fw, NAME_oem_marks[m])) { firmware_real = 1; break; }
                    }
                }
            #elif defined(_WIN32)
                {
                    unsigned char smbios[8192];
                    UINT smbios_len = GetSystemFirmwareTable(0x52534D42u /* 'RSMB' */, 0, smbios, (UINT)sizeof smbios);
                    if (smbios_len > 0 && smbios_len <= sizeof smbios) {
                        for (unsigned m = 0; m < sizeof NAME_vm_marks / sizeof NAME_vm_marks[0]; m++)
                            if (NAME_find_n(smbios, (unsigned long)smbios_len, NAME_vm_marks[m])) { firmware_vm = 1; break; }
                        for (unsigned m = 0; m < sizeof NAME_oem_marks / sizeof NAME_oem_marks[0]; m++)
                            if (NAME_find_n(smbios, (unsigned long)smbios_len, NAME_oem_marks[m])) { firmware_real = 1; break; }
                    }
                }
            #elif defined(__APPLE__) && defined(__MACH__)
                {
                    char model[64];
                    size_t length = sizeof model - 1;
                    if (sysctlbyname("hw.model", model, &length, NULL, 0) == 0) {
                        model[length < sizeof model ? length : sizeof model - 1] = '\\0';
                        for (unsigned m = 0; m < sizeof NAME_vm_marks / sizeof NAME_vm_marks[0]; m++)
                            if (NAME_find(model, NAME_vm_marks[m])) { firmware_vm = 1; break; }
                        if (!firmware_vm) firmware_real = 1;   /* a readable Mac model is real hardware */
                    }
                }
            #endif
                if (firmware_vm) { firmware_real = 0; score += 4; }   /* synthetic firmware: decisive */
            #if defined(__x86_64__)
                {
                    uint32_t r[4];
                    NAME_cpuid(1u, 0u, r);
                    int hv_bit = (r[2] & (1u << 31)) != 0; /* hypervisor-present bit */
                    char vendor[13];
                    vendor[0] = '\\0';
                    int ms_hv = 0, foreign_hv = 0;
                    if (hv_bit) {
                        NAME_cpuid(0x40000000u, 0u, r);           /* hypervisor vendor leaf */
                        memcpy(vendor + 0, &r[1], 4);
                        memcpy(vendor + 4, &r[2], 4);
                        memcpy(vendor + 8, &r[3], 4);
                        vendor[12] = '\\0';
                        if (NAME_find(vendor, "Microsoft Hv")) {
                            ms_hv = 1;
                        } else {
                            /* A non-Microsoft hypervisor identifying itself to us means this
                               process runs inside that monitor as a guest: none of these is ever
                               the VMM of a host that would run a protected desktop application. */
                            static const char *const sigs[] = {
                                "VMwareVMware", "KVMKVMKVM", "VBoxVBoxVBox", "XenVMMXenVMM",
                                "TCGTCGTCGTCG", "prl hyperv", "bhyve bhyve", "ACRNACRNACRN" };
                            for (unsigned i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
                                if (NAME_find(vendor, sigs[i])) { foreign_hv = 1; break; }
                        }
                    }
                    /* Microsoft's hypervisor runs the OS itself on modern Windows (Hyper-V, VBS,
                       WSL2, Credential Guard, memory integrity), all on bare metal, so "Microsoft Hv"
                       and the hypervisor-present bit are not on their own evidence of a guest -
                       scoring them was aborting on the majority of real Windows hosts. The Hyper-V
                       root (parent) partition is granted the CreatePartitions privilege; a guest
                       child partition is not. CPUID leaf 0x40000003 EBX bit 0 (low bit of the high
                       dword of HV_PARTITION_PRIVILEGE_MASK) carries it, so it distinguishes the
                       bare-metal host from a Hyper-V VM. */
                    int hv_root = 0;
                    if (ms_hv) {
                        NAME_cpuid(0x40000003u, 0u, r);
                        if (r[1] & 1u) hv_root = 1;
                    }
                    int benign = ms_hv && hv_root;
                    /* A foreign hypervisor vendor in CPUID is reported by no physical CPU, so it is
                       decisive even when the firmware was spoofed to look like a real OEM machine,
                       and so it is scored regardless of the firmware verdict. */
                    if (foreign_hv) score += 4;
                    /* The rest are hypervisor-presence and VM-exit-timing signals that genuine
                       Windows raises on real hardware; trust the firmware and suppress them once it
                       has positively identified an OEM machine. This is the fix for the bare-metal
                       false positives on hosts with Hyper-V/VBS enabled. */
                    if (!firmware_real) {
                        if (ms_hv && !hv_root) score += 2;        /* Hyper-V child partition */
                        if (hv_bit && !ms_hv) score += 1;         /* a root partition explains its own bit */
                        char brand[49];
                        for (unsigned i = 0; i < 3u; i++) {
                            NAME_cpuid(0x80000002u + i, 0u, r);
                            memcpy(brand + i * 16 + 0,  &r[0], 4);
                            memcpy(brand + i * 16 + 4,  &r[1], 4);
                            memcpy(brand + i * 16 + 8,  &r[2], 4);
                            memcpy(brand + i * 16 + 12, &r[3], 4);
                        }
                        brand[48] = '\\0';
                        if (NAME_find(brand, "QEMU") || NAME_find(brand, "Virtual")) score += 2;
                        /* VM-exit timing: CPUID always traps under hardware virtualization, so its
                           latency dwarfs a non-trapping RDTSC baseline. The minimum over many samples
                           filters scheduler and SMM noise. An extreme ratio cannot occur on bare metal
                           and is decisive on its own; a moderate ratio only corroborates another
                           signal. Skipped on a positively identified bare-metal Hyper-V root, whose
                           CPUID the Microsoft hypervisor synthesizes for the host too. */
                        if (!benign) {
                            uint64_t base = (uint64_t)-1, trap = (uint64_t)-1;
                            for (unsigned i = 0; i < 64u; i++) {
                                uint64_t a = NAME_rdtsc();
                                uint64_t b = NAME_rdtsc();
                                if (b - a < base) base = b - a;
                            }
                            for (unsigned i = 0; i < 64u; i++) {
                                uint32_t t[4];
                                uint64_t a = NAME_rdtsc();
                                NAME_cpuid(0u, 0u, t);
                                uint64_t b = NAME_rdtsc();
                                if (b - a < trap) trap = b - a;
                            }
                            if (trap > 1000u && base != 0u && trap > base * 150u) score += 3;
                            else if (trap > 1000u && base != 0u && trap > base * 50u) score += 2;
                        }
                    }
                }
            #endif
            #if defined(__linux__)
                /* VM device nodes: present only inside the matching guest. DMI/SMBIOS strings are
                   no longer scored here - they feed the firmware verdict in the preamble above. */
                {
                    static const char *const nodes[] = {
                        "/dev/vboxguest", "/dev/vboxuser", "/dev/vmci" };
                    for (unsigned d = 0; d < sizeof nodes / sizeof nodes[0]; d++) {
                        long fd = NAME_raw_open(nodes[d]);
                        if (fd >= 0) { syscall(SYS_close, fd); score += 3; break; }
                    }
                }
                /* Xen sets this sysfs node up for both dom0 and domU regardless of CPU architecture,
                   independent of the x86-only CPUID path above, so it also covers Xen on arm64. */
                {
                    long fd = NAME_raw_open("/sys/hypervisor/type");
                    if (fd >= 0) { syscall(SYS_close, fd); score += 3; }
                }
                /* NIC vendor OUI: a hypervisor commonly assigns a guest's virtual adapter a MAC from
                   its own well-known prefix. Checked against a fixed list of common interface names,
                   matching the fixed DMI path list above, rather than enumerating /sys/class/net, so
                   this stays a plain NAME_slurp like every other signal here; an unusually-named
                   interface is simply missed rather than risking a hand-rolled directory walk.
                   Architecture independent, so together with the hypervisor-type check above it is
                   what still covers an arm64 KVM/QEMU guest whose firmware never populates DMI. */
                {
                    char mac[32];
                    static const char *const ifaces[] = {
                        "/sys/class/net/eth0/address", "/sys/class/net/eth1/address",
                        "/sys/class/net/ens3/address", "/sys/class/net/ens4/address",
                        "/sys/class/net/ens5/address", "/sys/class/net/ens160/address",
                        "/sys/class/net/enp0s3/address", "/sys/class/net/enp0s8/address",
                        "/sys/class/net/enp0s17/address", "/sys/class/net/wlan0/address" };
                    static const char *const ouis[] = {
                        "00:05:69", "00:0c:29", "00:1c:14", "00:50:56",   /* VMware */
                        "08:00:27", "0a:00:27",                          /* VirtualBox */
                        "52:54:00",                                      /* QEMU/KVM default */
                        "00:16:3e",                                      /* Xen */
                        "00:1c:42" };                                    /* Parallels */
                    for (unsigned f = 0; f < sizeof ifaces / sizeof ifaces[0]; f++) {
                        if (NAME_slurp(ifaces[f], mac, sizeof mac) <= 0) continue;
                        for (unsigned m = 0; m < sizeof ouis / sizeof ouis[0]; m++)
                            if (NAME_starts(mac, ouis[m])) { score += 2; break; }
                    }
                }
            #endif
                /* Windows SMBIOS and macOS hw.model are read in the firmware preamble above, where
                   they set the firmware verdict rather than adding a raw score. */
                int verdict = score >= 3 ? 1 : 0;
                atomic_store_explicit(&NAME_vm_cache, verdict, memory_order_relaxed);
                return verdict;
            }
            """;
        String dumpCall = antiDumpSeed == null ? "" : "NAME_antidump();";
        String dumpBlock = antiDumpSeed == null ? "" : """
            #if defined(__linux__)
            #ifndef PROT_READ
            #define PROT_READ 0x1
            #endif
            #ifndef PROT_WRITE
            #define PROT_WRITE 0x2
            #endif
            #ifndef MADV_DONTFORK
            #define MADV_DONTFORK 10
            #endif
            #ifndef MADV_DONTDUMP
            #define MADV_DONTDUMP 16
            #endif
            extern int mprotect(void *, unsigned long, int);
            extern int madvise(void *, unsigned long, int);
            struct NAME_phdr { uint32_t p_type; uint32_t p_flags; uint64_t p_offset; uint64_t p_vaddr;
                               uint64_t p_paddr; uint64_t p_filesz; uint64_t p_memsz; uint64_t p_align; };
            struct NAME_dlpi { uintptr_t dlpi_addr; const char *dlpi_name; const void *dlpi_phdr; uint16_t dlpi_phnum; };
            struct NAME_baseq { uintptr_t target; uintptr_t base; uint32_t prot; int exec; };
            extern int dl_iterate_phdr(int (*)(struct NAME_dlpi *, unsigned long, void *), void *);
            static int NAME_base_cb(struct NAME_dlpi *info, unsigned long size, void *data) {
                (void)size;
                struct NAME_baseq *q = (struct NAME_baseq *)data;
                const struct NAME_phdr *ph = (const struct NAME_phdr *)info->dlpi_phdr;
                int mine = 0;
                for (uint16_t i = 0; i < info->dlpi_phnum; i++)
                    if (ph[i].p_type == 1u) {               /* PT_LOAD */
                        uintptr_t start = info->dlpi_addr + ph[i].p_vaddr;
                        if (q->target >= start && q->target < start + ph[i].p_memsz) { mine = 1; break; }
                    }
                if (!mine) return 0;
                q->base = info->dlpi_addr;
                /* Record the flags of the segment that maps the ELF header (file offset 0): restore
                   them exactly after the edit, and leave the header untouched if that segment is
                   executable, so we never drop execute permission on a page that also holds code. */
                for (uint16_t i = 0; i < info->dlpi_phnum; i++)
                    if (ph[i].p_type == 1u && ph[i].p_offset == 0u) {
                        uint32_t f = ph[i].p_flags;         /* PF_X=1, PF_W=2, PF_R=4 */
                        q->exec = (f & 1u) ? 1 : 0;
                        q->prot = ((f & 4u) ? PROT_READ : 0) | ((f & 2u) ? PROT_WRITE : 0);
                    }
                /* Exclude the entire library (code and data, not only the detector section) from any
                   core or live dump, and keep it out of a fork child's address space. MADV_DONTDUMP
                   affects only dump capture, so it never changes execution; applied to every PT_LOAD
                   so a snapshot of the process carries none of our mapped image. */
                for (uint16_t i = 0; i < info->dlpi_phnum; i++)
                    if (ph[i].p_type == 1u) {
                        uintptr_t s = (info->dlpi_addr + ph[i].p_vaddr) & ~(uintptr_t)4095u;
                        uintptr_t e = (info->dlpi_addr + ph[i].p_vaddr + ph[i].p_memsz + 4095u) & ~(uintptr_t)4095u;
                        madvise((void *)s, (unsigned long)(e - s), MADV_DONTDUMP);
                    }
                return 1;
            }
            #endif
            /* Anti-dump hardening, run once at start-up (enabled with --native-anti-dump-seed). It
               denies the usual acquisition paths and spoils what a reconstructor would rebuild from,
               while the payload it would recover is already native, virtualized and encrypted. It is
               NAME_GATED, so the self-scan, the monitor and the seal protect it like the other checks. */
            NAME_GATED static void NAME_antidump(void) {
            #if defined(__linux__)
                /* No usable core dump (prctl dumpable is already cleared by NAME_harden, which also
                   gates /proc/self/mem and process_vm_readv for non-root); cap the core size too. */
                uint64_t rlim[2] = { 0, 0 };
                syscall(SYS_prlimit64, 0, 4, rlim, (void *)0);     /* RLIMIT_CORE = 0 */
                /* Defense in depth beyond the core-dump denial above: exclude the sealed detector
                   section from any dump mechanism that does not go through RLIMIT_CORE at all (a
                   live memory snapshot, or /proc/[pid]/coredump_filter widened by a ptrace-capable
                   attacker), and keep it out of a child's address space, closing the fork-then-dump-
                   the-child trick some memory-forensics tools use. Reuses NAME_code_region, the same
                   section lookup the integrity check already trusts, so this covers exactly the
                   bytes that check hashes -- no separate region-finding logic to keep in sync. */
                {
                    const unsigned char *p;
                    size_t n;
                    if (NAME_code_region(&p, &n)) {
                        uintptr_t start = (uintptr_t)p & ~(uintptr_t)4095u;
                        uintptr_t end = ((uintptr_t)p + n + 4095u) & ~(uintptr_t)4095u;
                        madvise((void *)start, (unsigned long)(end - start), MADV_DONTDUMP);
                        madvise((void *)start, (unsigned long)(end - start), MADV_DONTFORK);
                    }
                }
                /* Scramble runtime-unused fields of our own in-memory ELF header: the section-header
                   table and e_ident padding are never read after loading, so a memory dump cannot be
                   carved into a section-annotated image. Program headers and the dynamic segment are
                   left intact, so the loader, dl_iterate_phdr and stack unwinding keep working. */
                struct NAME_baseq q;
                q.target = (uintptr_t)(const void *)&NAME_antidump;
                q.base = 0;
                q.prot = PROT_READ;
                q.exec = 1;
                dl_iterate_phdr(NAME_base_cb, &q);
                if (q.base != 0 && !q.exec) {           /* only a non-executable header page is safe to edit */
                    unsigned char *base = (unsigned char *)q.base;
                    int prot = q.prot ? (int)q.prot : PROT_READ;
                    if (base[0] == 0x7f && base[1] == 'E' && base[2] == 'L' && base[3] == 'F'
                            && mprotect(base, 64, PROT_READ | PROT_WRITE) == 0) {
                        memset(base + 9, 0, 7);        /* e_ident padding (EI_PAD) */
                        memset(base + 0x28, 0, 8);     /* e_shoff */
                        memset(base + 0x3a, 0, 6);     /* e_shentsize, e_shnum, e_shstrndx */
                        mprotect(base, 64, prot);      /* restore the segment's original protection */
                    }
                }
            #elif defined(_WIN32)
                /* Suppress Windows Error Reporting's "stopped working" dialog on a later fault, so a
                   crash or a probe that trips a fault does not hand a casual attacker an easy "Debug"
                   button or an automatic minidump. This is process-wide error-mode state, not an
                   exception handler, so it cannot interfere with the host JVM's own SEH/VEH use
                   (safepoint polling, null-check fast paths) the way installing a handler would. */
                SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
                /* Locate our own image base. GetModuleHandleExA finds it for a normally loaded
                   library; the in-memory (reflectively mapped) payload is absent from the loader's
                   module list, so fall back to scanning page-aligned downward from this function to
                   the MZ/PE header. Every page between this code and the base belongs to our own
                   contiguous mapping, so the walk never touches an unmapped page, and a bounded step
                   count stops it regardless. */
                unsigned char *base = NULL;
                HMODULE self = NULL;
                if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                            | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)(const void *)&NAME_antidump, &self) && self != NULL) {
                    base = (unsigned char *)self;
                } else {
                    uintptr_t p = (uintptr_t)(const void *)&NAME_antidump & ~(uintptr_t)0xFFFu;
                    for (unsigned steps = 0; steps < 8192u && p != 0u; steps++, p -= 0x1000u) {
                        unsigned char *c = (unsigned char *)p;
                        if (c[0] == 'M' && c[1] == 'Z') {
                            LONG e_lfanew = *(LONG *)(c + 0x3c);
                            if (e_lfanew > 0 && e_lfanew < 0x1000) {
                                unsigned char *nt = c + e_lfanew;
                                if (nt[0] == 'P' && nt[1] == 'E' && nt[2] == 0 && nt[3] == 0) { base = c; break; }
                            }
                        }
                    }
                }
                /* Scrub the PE header fields a dump reconstructor (pe-sieve, Scylla) rebuilds from.
                   The loader has already applied relocations, resolved imports, and - for the
                   in-memory payload - resolved the exports RegisterNatives needed, so none of these
                   is read again in-process. The x64 unwind table (registered via RtlAddFunctionTable),
                   TLS, base relocations and Load Config are left intact so execution is unaffected. */
                if (base != NULL && base[0] == 'M' && base[1] == 'Z') {
                    LONG e_lfanew = *(LONG *)(base + 0x3c);
                    unsigned char *nt = base + e_lfanew;
                    DWORD old;
                    if (nt[0] == 'P' && nt[1] == 'E' && VirtualProtect(base, 0x1000, PAGE_READWRITE, &old)) {
                        uint16_t sections = *(uint16_t *)(nt + 6);
                        uint16_t opt_size = *(uint16_t *)(nt + 20);
                        unsigned char *opt = nt + 24;
                        memset(base, 0, 0x3c);                 /* DOS stub; e_lfanew region re-zeroed below is fine */
                        /* PE32+ data directory begins at optional-header offset 0x70. Zero Export(0),
                           Import(1), IAT(12) and Debug(6) RVA+size entries only. */
                        if (opt_size >= 0x70u + 16u * 8u) {
                            unsigned char *dd = opt + 0x70;
                            static const int dir[] = { 0, 1, 12, 6 };
                            for (unsigned k = 0; k < sizeof dir / sizeof dir[0]; k++)
                                memset(dd + dir[k] * 8, 0, 8);
                        }
                        unsigned char *sec = opt + opt_size;   /* section table */
                        for (uint16_t i = 0; i < sections; i++) memset(sec + (unsigned)i * 40u, 0, 8);
                        nt[0] = 0; nt[1] = 0;                  /* PE signature, last (walk above is done) */
                        VirtualProtect(base, 0x1000, old, &old);
                    }
                }
            #elif defined(__APPLE__) && defined(__MACH__)
                /* The Mach-O header is in a read-only, ad-hoc-signed __TEXT segment, so it cannot be
                   scrambled without breaking the signature; deny the core dump instead. */
                struct rlimit rl;
                rl.rlim_cur = 0;
                rl.rlim_max = 0;
                setrlimit(RLIMIT_CORE, &rl);
            #endif
            }
            """;
        return (("""
            #include <stdatomic.h>
            #include <stdint.h>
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
            #include <dlfcn.h>
            extern long syscall(long, ...);
            extern int nanosleep(const struct timespec *, struct timespec *);
            /* dladdr and Dl_info are __USE_GNU-gated in glibc's <dlfcn.h>, which this -std=c11 unit
               does not enable, so declare them directly here matching glibc's layout (as with the
               entry points above). macOS declares them through its own <dlfcn.h> below. */
            typedef struct { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; } Dl_info;
            extern int dladdr(const void *, Dl_info *);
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
            #include <dlfcn.h>
            #include <crt_externs.h>
            /* zig's bundled macOS headers omit <mach-o/getsect.h>; declare the two libSystem entry
               points used to locate the detector section in the loaded image at run time. */
            struct mach_header_64;
            extern const struct mach_header_64 _mh_dylib_header;
            extern const unsigned char *getsectiondata(const struct mach_header_64 *mhp,
                const char *segname, const char *sectname, unsigned long *size);
            extern int nanosleep(const struct timespec *, struct timespec *);
            extern int ptrace(int, int, char *, int);
            extern void _exit(int);
            #ifndef PT_DENY_ATTACH
            #define PT_DENY_ATTACH 31
            #endif
            #elif defined(_WIN32)
            #include <windows.h>
            #include <tlhelp32.h>
            #if defined(__x86_64__)
            #include <intrin.h>
            #endif
            #endif

            static _Atomic int NAME_tripped = 0;
            static _Atomic int NAME_init = 0;
            static _Atomic unsigned NAME_ticks = 0;

            /* Static anti-tamper. The detector functions are placed in a dedicated code section; at
               build time the tool computes the FNV-1a of that section from the linked library and
               bakes it into NAME_expected (a slot in its own data section). At run time NAME_integrity
               recomputes the hash over the loaded section and compares. A static on-disk patch of any
               detector changes the section, so the hash no longer matches and the process is
               terminated through the same path as a live-debugger detection. NAME_code_region locates
               the loaded section per format: Linux (ELF) uses the linker's __start/__stop symbols;
               Windows (PE) walks its own image headers from __ImageBase; macOS reads the __TEXT
               section through getsectiondata. Linux (-fPIC) and Windows both place the detector code's
               bytes identically on disk and in memory (it carries no load-time relocations), and macOS
               keeps it in read-only __TEXT, which the loader never rewrites, so a clean build matches
               exactly. If the tool did not bake a value (NAME_expected still holds the placeholder) or
               the section cannot be located, the check fails open and never kills a clean process.
               This closes the static-patch gap the live self-scan (NAME_scan) cannot, for the detector
               code; patching the enforcer or terminator themselves remains the accepted limit of any
               in-process check. */
            /* uint64_t (not unsigned long) throughout: unsigned long is 32-bit on Windows (LLP64),
               which would shrink the hash and the baked slot; TamperSeal always writes an 8-byte
               little-endian value. */
            #if defined(__linux__)
            #define NAME_GATED __attribute__((section("ndbgcode"), used))
            extern const unsigned char __start_ndbgcode[];
            extern const unsigned char __stop_ndbgcode[];
            static volatile uint64_t NAME_expected
                __attribute__((section("ndbgkey"), used)) = UINT64_C(0xD15AB1ED1A9DEBA6);
            static int NAME_code_region(const unsigned char **start, size_t *length) {
                *start = __start_ndbgcode;
                *length = (size_t)(__stop_ndbgcode - __start_ndbgcode);
                return *length != 0;
            }
            #elif defined(__APPLE__) && defined(__MACH__)
            #define NAME_GATED __attribute__((section("__TEXT,ndbgcode"), used))
            static volatile uint64_t NAME_expected
                __attribute__((section("__DATA,ndbgkey"), used)) = UINT64_C(0xD15AB1ED1A9DEBA6);
            static int NAME_code_region(const unsigned char **start, size_t *length) {
                unsigned long size = 0;
                const unsigned char *data =
                    getsectiondata(&_mh_dylib_header, "__TEXT", "ndbgcode", &size);
                if (data == NULL || size == 0) return 0;
                *start = data;
                *length = (size_t)size;
                return 1;
            }
            #elif defined(_WIN32)
            #define NAME_GATED __attribute__((section("ndbgcode"), used))
            extern IMAGE_DOS_HEADER __ImageBase;
            static volatile uint64_t NAME_expected
                __attribute__((section("ndbgkey"), used)) = UINT64_C(0xD15AB1ED1A9DEBA6);
            static int NAME_code_region(const unsigned char **start, size_t *length) {
                const unsigned char *base = (const unsigned char *)&__ImageBase;
                const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
                if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
                const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
                if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
                const IMAGE_SECTION_HEADER *section = IMAGE_FIRST_SECTION(nt);
                for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                    const char *n = (const char *)section[i].Name;
                    if (__CODESEC_MATCH__) {
                        *start = base + section[i].VirtualAddress;
                        *length = section[i].Misc.VirtualSize;
                        return *length != 0;
                    }
                }
                return 0;
            }
            #else
            #define NAME_GATED
            static volatile uint64_t NAME_expected = UINT64_C(0xD15AB1ED1A9DEBA6);
            static int NAME_code_region(const unsigned char **start, size_t *length) {
                (void)start; (void)length; return 0;
            }
            #endif
            static int NAME_integrity(void) {
                uint64_t want = NAME_expected;
                if (want == UINT64_C(0xD15AB1ED1A9DEBA6)) return 0;
                const unsigned char *p;
                size_t n;
                if (!NAME_code_region(&p, &n)) return 0;
                uint64_t h = UINT64_C(0xcbf29ce484222325);     /* FNV-1a 64 basis; must match TamperSeal */
                for (size_t i = 0; i < n; i++) {
                    h ^= p[i];
                    h *= UINT64_C(0x00000100000001b3);
                }
                return h != want;
            }

            static int NAME_probe(void);
            static int NAME_detect(void);
            static void NAME_die(void);
            static void NAME_start(void);
            static void NAME_enforce(JNIEnv *env);

            /* Self-integrity (anti-tamper) tripwire. At start-up it snapshots a window at the entry
               of each detection, enforcement, and termination routine; later it re-compares them, so
               an INT3 breakpoint or inline patch on any of those entries trips detection. This is the
               one vector no usermode, kernel, or hypervisor anti-anti-debug tool hides, because those
               fake the OS's answers about the debugger, not the target's own code. Each read starts
               at a real function entry (every supported target lays code out flat), stays well inside
               .text, and reads bytes that do not change after load, so a clean process never trips.
               It watches entry regions, not whole bodies, and does not catch a static on-disk patch.
               Casting a function pointer to read its bytes is implementation-defined but holds on
               every supported target. */
            #define NAME_WATCH 5
            #define NAME_WINDOW 64
            static const void *NAME_watch(unsigned i) {
                switch (i) {
                    case 0:  return (const void *)&NAME_probe;
                    case 1:  return (const void *)&NAME_detect;
                    case 2:  return (const void *)&NAME_enforce;
                    case 3:  return (const void *)&NAME_start;
                    default: return (const void *)&NAME_die;
                }
            }
            static unsigned char NAME_baseline[NAME_WATCH][NAME_WINDOW];
            static _Atomic int NAME_captured = 0;
            static void NAME_snapshot(void) {
                for (unsigned i = 0; i < NAME_WATCH; i++) {
                    const unsigned char *p = (const unsigned char *)NAME_watch(i);
                    for (unsigned j = 0; j < NAME_WINDOW; j++) NAME_baseline[i][j] = p[j];
                }
                atomic_store_explicit(&NAME_captured, 1, memory_order_release);
            }
            static int NAME_scan(void) {
                if (!atomic_load_explicit(&NAME_captured, memory_order_acquire)) return 0;
                for (unsigned i = 0; i < NAME_WATCH; i++) {
                    const unsigned char *p = (const unsigned char *)NAME_watch(i);
                    for (unsigned j = 0; j < NAME_WINDOW; j++)
                        if (p[j] != NAME_baseline[i][j]) return 1;
                }
                return 0;
            }

            /* Hand-rolled so detection does not route through hookable libc string symbols. */
            static __attribute__((unused)) const char *NAME_find(const char *hay, const char *needle) {
                for (; *hay; hay++) {
                    const char *h = hay;
                    const char *n = needle;
                    while (*n && *h == *n) { h++; n++; }
                    if (!*n) return hay;
                }
                return NULL;
            }
            static __attribute__((unused)) int NAME_streq(const char *a, const char *b) {
                while (*a && *a == *b) { a++; b++; }
                return *a == *b;
            }
            /* Prefix match, for a fixed-width field (a sysfs MAC address) where a needle matched
               anywhere but the start would name the wrong vendor. */
            static __attribute__((unused)) int NAME_starts(const char *hay, const char *prefix) {
                while (*prefix) { if (*hay != *prefix) return 0; hay++; prefix++; }
                return 1;
            }
            /* Length-bounded substring search over a byte buffer that is not one NUL-terminated C
               string (/proc/self/cmdline and /proc/self/environ pack several, back to back; Windows
               firmware-table data is raw binary): NAME_find would stop at the first embedded zero
               byte and silently miss everything after it. */
            static __attribute__((unused)) int NAME_find_n(const unsigned char *hay, unsigned long hlen,
                                                            const char *needle) {
                unsigned long nlen = 0;
                while (needle[nlen]) nlen++;
                if (nlen == 0 || nlen > hlen) return 0;
                for (unsigned long i = 0; i + nlen <= hlen; i++) {
                    unsigned long j = 0;
                    while (j < nlen && hay[i + j] == (unsigned char)needle[j]) j++;
                    if (j == nlen) return 1;
                }
                return 0;
            }

            /* Timing vector: a tiny deterministic block runs in well under a microsecond, but under
               single-step or heavy instrumentation every instruction traps to the debugger, so the
               minimum over several runs balloons past a high floor. Taking the minimum filters
               scheduler preemption, so a clean (even loaded) process never trips it. This is the one
               vector the usermode anti-anti-debug hooks do not address: they fake the OS's answers
               about a debugger (TracerPid, PEB, NtQueryInformationProcess), not execution latency. */
            #ifndef CLOCK_MONOTONIC
            #define CLOCK_MONOTONIC 1
            #endif
            #if defined(__linux__)
            /* -std=c11 hides this POSIX declaration on Linux; macOS/BSD headers declare it with a
               clockid_t argument, so redeclaring there would conflict. */
            extern int clock_gettime(int, struct timespec *);
            #endif
            NAME_GATED static int NAME_timing(void) {
            #if defined(__linux__) || (defined(__APPLE__) && defined(__MACH__))
                uint64_t best = (uint64_t)-1;
                for (int r = 0; r < 8; r++) {
                    struct timespec a, b;
                    volatile unsigned acc = 0;
                    clock_gettime(CLOCK_MONOTONIC, &a);
                    for (int i = 0; i < 256; i++) acc += (unsigned)i * 2654435761u;
                    clock_gettime(CLOCK_MONOTONIC, &b);
                    long long d = (long long)(b.tv_sec - a.tv_sec) * 1000000000ll
                                + (long long)(b.tv_nsec - a.tv_nsec);
                    if (d >= 0 && (uint64_t)d < best) best = (uint64_t)d;
                }
                return best > 2000000ull;              /* 2 ms for 256 trivial ops */
            #elif defined(_WIN32)
                LARGE_INTEGER freq;
                if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) return 0;
                uint64_t best = (uint64_t)-1;
                for (int r = 0; r < 8; r++) {
                    LARGE_INTEGER a, b;
                    volatile unsigned acc = 0;
                    QueryPerformanceCounter(&a);
                    for (int i = 0; i < 256; i++) acc += (unsigned)i * 2654435761u;
                    QueryPerformanceCounter(&b);
                    uint64_t d = (uint64_t)(b.QuadPart - a.QuadPart);
                    if (d < best) best = d;
                }
                return best > (uint64_t)freq.QuadPart / 500ull;   /* ~2 ms worth of ticks */
            #else
                return 0;
            #endif
            }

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
            NAME_GATED static int NAME_field_nonzero(const char *buffer, const char *key) {
                const char *field = NAME_find(buffer, key);
                if (field == NULL) return 0;
                while (*key) { field++; key++; }
                while (*field == ' ' || *field == '\\t') field++;
                return *field != '0';
            }
            NAME_GATED static int NAME_tracer(void) {
                char buffer[4096];
                if (NAME_slurp("/proc/self/status", buffer, sizeof buffer) < 0) return 0;
                return NAME_field_nonzero(buffer, "TracerPid:");
            }
            NAME_GATED static int NAME_parent(void) {
                char buffer[4096];
                if (NAME_slurp("/proc/self/status", buffer, sizeof buffer) < 0) return 0;
                const char *field = NAME_find(buffer, "PPid:");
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
                    if (NAME_streq(comm, debuggers[i])) return 1;
                return 0;
            }
            /* Scan /proc/self/maps for dynamic-instrumentation artifacts (Frida injects a
               frida-agent / libfrida-gum mapping and a gum-js-loop region). Read with raw syscalls
               so an LD_PRELOAD file hook cannot hide them, and stream the file in chunks with a small
               carry so a signature split across a read boundary is still found. The signatures are
               specific enough that a clean process does not carry them (unlike gmain/gdbus, which
               legitimate GLib programs use, so those are deliberately not matched). */
            NAME_GATED static int NAME_instrumented(void) {
                long fd = NAME_raw_open("/proc/self/maps");
                if (fd < 0) return 0;
                static const char *const marks[] = { "frida", "gum-js-loop", "linjector" };
                char buf[8192];
                long carry = 0;
                int found = 0;
                for (;;) {
                    long room = (long)sizeof buf - 1 - carry;
                    long n = syscall(SYS_read, fd, buf + carry, room);
                    if (n <= 0) break;
                    long total = carry + n;
                    buf[total] = '\\0';
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find(buf, marks[m])) { found = 1; break; }
                    if (found) break;
                    long keep = 31;
                    if (keep > total) keep = total;
                    for (long i = 0; i < keep; i++) buf[i] = buf[total - keep + i];
                    carry = keep;
                }
                syscall(SYS_close, fd);
                return found;
            }
            /* gdb (and setarch -R) run the target with ADDR_NO_RANDOMIZE; a normal launch does not.
               personality(0xffffffff) queries the current persona without changing it. This catches
               the common "disable ASLR to debug" setup, which the OS-answer hooks do not touch. */
            NAME_GATED static int NAME_persona(void) {
                long p = syscall(SYS_personality, 0xffffffffUL);
                return p >= 0 && (p & 0x0040000L) != 0;      /* ADDR_NO_RANDOMIZE */
            }
            /* Java-level agent/debugger detection (-javaagent, -agentlib, -agentpath, -Xrunjdwp),
               independent of and complementary to the native ptrace/PEB-style checks above: a cracker
               studying the protected bytecode is at least as likely to attach a JVMTI agent or JDWP
               debugger as a native one. Checks both the literal launch command line and the three
               environment variables HotSpot also honors for the same flags, since JAVA_TOOL_OPTIONS
               in particular is a common way to inject an agent without it showing in a casual `ps`.
               Both /proc files pack several NUL-terminated fields back to back, so this scans the
               whole read length with NAME_find_n rather than stopping at the first embedded zero. */
            NAME_GATED static int NAME_agent(void) {
                char buffer[4096];
                static const char *const marks[] = { "-javaagent", "-agentlib", "-agentpath", "-Xrunjdwp" };
                long n = NAME_slurp("/proc/self/cmdline", buffer, sizeof buffer);
                if (n > 0)
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find_n((const unsigned char *)buffer, (unsigned long)n, marks[m])) return 1;
                n = NAME_slurp("/proc/self/environ", buffer, sizeof buffer);
                if (n > 0)
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find_n((const unsigned char *)buffer, (unsigned long)n, marks[m])) return 1;
                return 0;
            }
            NAME_GATED static int NAME_probe(void) {
                return NAME_tracer() || NAME_parent() || NAME_instrumented()
                    || NAME_persona() || NAME_timing() || NAME_agent();
            }
            static void NAME_harden(void) { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); }
            static void NAME_nap(void) {
                struct timespec nap;
                nap.tv_sec = 0;
                nap.tv_nsec = 400L * 1000000L;
                nanosleep(&nap, NULL);
            }

            #elif defined(__APPLE__) && defined(__MACH__)
            NAME_GATED static int NAME_query(int pid, struct kinfo_proc *info) {
                int request[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
                size_t length = sizeof *info;
                return sysctl(request, 4, info, &length, NULL, 0) == 0;
            }
            /* Java-level agent/debugger detection, matching the Linux NAME_agent above: argv and the
               environment are each a plain array of NUL-terminated C strings on Darwin (unlike the one
               packed /proc blob on Linux), so NAME_find on each entry is enough; no bounded scan
               needed. A loaded bundle must not link directly against the environ symbol, so this goes
               through _NSGetEnviron rather than an extern char **environ declaration. */
            NAME_GATED static int NAME_agent(void) {
                static const char *const marks[] = { "-javaagent", "-agentlib", "-agentpath", "-Xrunjdwp" };
                int argc = *_NSGetArgc();
                char **argv = *_NSGetArgv();
                for (int i = 0; i < argc; i++) {
                    if (argv[i] == NULL) continue;
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find(argv[i], marks[m])) return 1;
                }
                char **variables = *_NSGetEnviron();
                for (; variables != NULL && *variables != NULL; variables++)
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find(*variables, marks[m])) return 1;
                return 0;
            }
            NAME_GATED static int NAME_probe(void) {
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
                    if (NAME_streq(info.kp_proc.p_comm, debuggers[i])) return 1;
                if (NAME_timing()) return 1;
                return NAME_agent();
            }
            static void NAME_harden(void) { ptrace(PT_DENY_ATTACH, 0, (char *)0, 0); }
            static void NAME_nap(void) {
                struct timespec nap;
                nap.tv_sec = 0;
                nap.tv_nsec = 400L * 1000000L;
                nanosleep(&nap, NULL);
            }

            #elif defined(_WIN32)
            /* Java-level agent/debugger detection, matching the Linux/macOS NAME_agent. The launch
               command line is one NUL-terminated string (not NUL-packed fields), so NAME_find is
               enough; each of the three environment variables HotSpot also honors for -javaagent,
               -agentlib, -agentpath and -Xrunjdwp is read and scanned the same way. */
            NAME_GATED static int NAME_agent(void) {
                static const char *const marks[] = { "-javaagent", "-agentlib", "-agentpath", "-Xrunjdwp" };
                const char *line = GetCommandLineA();
                if (line != NULL)
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find(line, marks[m])) return 1;
                static const char *const vars[] = { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" };
                for (unsigned v = 0; v < sizeof vars / sizeof vars[0]; v++) {
                    char value[1024];
                    DWORD got = GetEnvironmentVariableA(vars[v], value, (DWORD)sizeof value);
                    if (got == 0 || got >= (DWORD)sizeof value) continue;
                    for (unsigned m = 0; m < sizeof marks / sizeof marks[0]; m++)
                        if (NAME_find(value, marks[m])) return 1;
                }
                return 0;
            }
            /* Enumerate running processes for dedicated reverse-engineering tools that are present
               alongside this process rather than as its parent or an attached debugger (the common
               Windows RE setup: open the target, then attach x64dbg / inspect in IDA). Toolhelp is
               resolved dynamically so the import table carries no give-away, exe names are matched
               case-insensitively against a fixed list restricted to clearly-RE tools (dual-use
               sysadmin and network tools are deliberately excluded so a clean machine is not killed).
               A failed snapshot contributes nothing (fail open, like every other signal here). */
            NAME_GATED static int NAME_tooling(void) {
                HMODULE k32 = GetModuleHandleA("kernel32.dll");
                if (k32 == NULL) return 0;
                typedef HANDLE (WINAPI *snap_t)(DWORD, DWORD);
                typedef BOOL (WINAPI *walk_t)(HANDLE, LPPROCESSENTRY32);
                snap_t snap = (snap_t)(void *)GetProcAddress(k32, "CreateToolhelp32Snapshot");
                walk_t first = (walk_t)(void *)GetProcAddress(k32, "Process32First");
                walk_t next = (walk_t)(void *)GetProcAddress(k32, "Process32Next");
                if (snap == NULL || first == NULL || next == NULL) return 0;
                HANDLE h = snap(0x00000002u /* TH32CS_SNAPPROCESS */, 0);
                if (h == INVALID_HANDLE_VALUE) return 0;
                static const char *const tools[] = {
                    "x64dbg", "x32dbg", "x96dbg", "ollydbg", "ida", "ida64", "idaq", "idaq64",
                    "idag", "idaw", "windbg", "windbgx", "immunitydebugger", "dnspy", "dnspy-x86",
                    "de4dot", "pe-sieve", "pe-sieve64", "scylla", "scylla_x64", "scylla_x86",
                    "cheatengine", "cheatengine-x86_64", "cheatengine-i386", "cutter", "radare2",
                    "reclass", "reclass.net", "megadumper", "hyperdbg", "x64dbgpy" };
                PROCESSENTRY32 entry;
                entry.dwSize = sizeof entry;
                int found = 0;
                if (first(h, &entry)) {
                    do {
                        char name[260];
                        unsigned k = 0;
                        for (; entry.szExeFile[k] != '\\0' && k < (unsigned)(sizeof name - 1); k++) {
                            char c = entry.szExeFile[k];
                            name[k] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
                        }
                        name[k] = '\\0';
                        if (k > 4u && NAME_streq(name + k - 4u, ".exe")) name[k - 4u] = '\\0';
                        for (unsigned t = 0; t < sizeof tools / sizeof tools[0]; t++)
                            if (NAME_streq(name, tools[t])) { found = 1; break; }
                    } while (!found && next(h, &entry));
                }
                CloseHandle(h);
                return found;
            }
            /* Verify the OS answers the debugger checks rely on have not been neutralised. The
               generic checks below (IsDebuggerPresent, PEB.BeingDebugged, NtQueryInformationProcess)
               all trust a usermode API, and the standard reverse-engineering workflow is to defeat
               exactly those with an anti-anti-debug tool (ScyllaHide, TitanHide, x64dbg's hide) or a
               breakpoint. This inspects the prologues of the very exports those checks call:
                 - a 0xCC (INT3) first byte is a software breakpoint a debugger placed on the API to
                   intercept it - no clean export begins with one, so this is essentially noise-free;
                 - an 0xE9 relative jump at the entry is an inline hook; it is followed to its target
                   and flagged only when the target lies in anonymous/private memory (a hand-built
                   trampoline), while a jump into a mapped, named module is tolerated so endpoint
                   protection / compatibility shims on a managed machine do not trip it.
               This turns "trust the OS answer" into "detect that the answer was tampered with", the
               one gap the generic checks cannot see. Fail-open on anything it cannot resolve. */
            NAME_GATED static int NAME_api_hooked(void) {
                HMODULE k32 = GetModuleHandleA("kernel32.dll");
                HMODULE nt = GetModuleHandleA("ntdll.dll");
                struct { HMODULE mod; const char *fn; } probes[] = {
                    { k32, "IsDebuggerPresent" }, { k32, "CheckRemoteDebuggerPresent" },
                    { nt, "NtQueryInformationProcess" }, { nt, "NtSetInformationThread" },
                    { nt, "NtQueryInformationThread" }, { nt, "NtClose" },
                    { nt, "DbgUiRemoteBreakin" } };
                for (unsigned i = 0; i < sizeof probes / sizeof probes[0]; i++) {
                    if (probes[i].mod == NULL) continue;
                    const unsigned char *f = (const unsigned char *)(void *)GetProcAddress(probes[i].mod, probes[i].fn);
                    if (f == NULL) continue;
                    if (f[0] == 0xCCu) return 1;                /* software breakpoint on the export */
                    if (f[0] == 0xE9u) {                        /* inline jump - check its destination */
                        int rel = *(const int *)(f + 1);
                        const unsigned char *dst = f + 5 + rel;
                        HMODULE owner = NULL;
                        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)dst, &owner)
                                || owner == NULL)
                            return 1;                          /* jumps into unmapped/anonymous memory */
                    }
                }
                return 0;
            }
            NAME_GATED static int NAME_probe(void) {
                if (IsDebuggerPresent()) return 1;
                if (NAME_api_hooked()) return 1;
                if (NAME_tooling()) return 1;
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
                    /* Require an enabled slot (Dr7 L/G bits) and a set address register, so a stale
                       or partial context read cannot trip detection on a clean thread. */
                    if (GetThreadContext(GetCurrentThread(), &context)
                            && (context.Dr7 & 0xFF) != 0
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
                if (NAME_timing()) return 1;
                return NAME_agent();
            }
            static void NAME_harden(void) { }
            static void NAME_nap(void) { Sleep(400); }

            #else
            static int NAME_probe(void) { return 0; }
            static void NAME_harden(void) { }
            static void NAME_nap(void) { }
            #endif

            /* Terminate without the easily-hooked abort() symbol: a direct kernel exit where one is
               reachable, with a trap instruction (no symbol to interpose) as the fallback. */
            /* A bounded, run-varying pause before terminating (the vendor's "delayed response"; see
               the anti-debug option in the usage guide), so the gap between a check running and the
               process dying does not itself point at which check fired. Derived from a monotonic
               clock reading XORed with the baked integrity constant, so it varies from run to run
               without depending on anything an attacker controls, and is bounded (20-419ms) so a
               clean process is never kept waiting noticeably. Reuses the clock and sleep calls
               NAME_timing and NAME_nap already use; no new platform dependency. */
            static void NAME_pause_before_death(void) {
                unsigned jitter = 0u;
            #if defined(__linux__) || (defined(__APPLE__) && defined(__MACH__))
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                jitter = ((unsigned)now.tv_nsec ^ (unsigned)NAME_expected) % 400u;
                struct timespec nap;
                nap.tv_sec = 0;
                nap.tv_nsec = (long)(20u + jitter) * 1000000L;
                nanosleep(&nap, NULL);
            #elif defined(_WIN32)
                LARGE_INTEGER now;
                QueryPerformanceCounter(&now);
                jitter = ((unsigned)now.QuadPart ^ (unsigned)NAME_expected) % 400u;
                Sleep(20u + jitter);
            #endif
                (void)jitter;
            }
            static void NAME_die(void) {
                NAME_pause_before_death();
            #if defined(__linux__)
                syscall(SYS_exit_group, 134);
            #elif defined(_WIN32)
                TerminateProcess(GetCurrentProcess(), 134u);
            #elif defined(__APPLE__) && defined(__MACH__)
                _exit(134);
            #else
                abort();
            #endif
                __builtin_trap();
            }

__NAME_VM_BLOCK__
            NAME_GATED static int NAME_detect(void) { return NAME_probe() || NAME_scan() || NAME_vm(); }

            /* JNI anti-hook (--native-anti-debug-seed): a Java-level instrumentation tool (Frida's
               Java bridge and similar) commonly intercepts the native<->Java boundary by overwriting
               entries in the JNINativeInterface_ table *env points at, so calls like FindClass or
               NewObject land in its own injected trampoline first. This takes a handful of
               representative entries by name (so it needs no struct-layout or JNI-version knowledge)
               and checks each resolves into a real loaded module rather than an anonymous or
               heap/VirtualAlloc'd region, which is what a hand-rolled trampoline looks like. It proves
               only that a function pointer lands in *some* mapped module, not that it is the genuine,
               unpatched JVM implementation; a hook built as its own named, mapped module would still
               pass, which is the accepted limit of this check, matching the file's other checks. It
               runs only from NAME_enforce (a JNIEnv is valid only on the thread that obtained it, so
               the background monitor thread, which owns no JNIEnv, cannot run it). */
            #if defined(__linux__) || (defined(__APPLE__) && defined(__MACH__))
            NAME_GATED static int NAME_hooked(JNIEnv *env) {
                if (env == NULL) return 0;
                void *probes[] = {
                    (void *)(*env)->FindClass, (void *)(*env)->GetMethodID,
                    (void *)(*env)->CallObjectMethodV, (void *)(*env)->NewObject,
                    (void *)(*env)->GetStringUTFChars, (void *)(*env)->ExceptionCheck
                };
                for (unsigned i = 0; i < sizeof probes / sizeof probes[0]; i++) {
                    Dl_info info;
                    if (probes[i] == NULL || dladdr(probes[i], &info) == 0 || info.dli_fname == NULL) return 1;
                }
                return 0;
            }
            #elif defined(_WIN32)
            NAME_GATED static int NAME_hooked(JNIEnv *env) {
                if (env == NULL) return 0;
                void *probes[] = {
                    (void *)(*env)->FindClass, (void *)(*env)->GetMethodID,
                    (void *)(*env)->CallObjectMethodV, (void *)(*env)->NewObject,
                    (void *)(*env)->GetStringUTFChars, (void *)(*env)->ExceptionCheck
                };
                for (unsigned i = 0; i < sizeof probes / sizeof probes[0]; i++) {
                    HMODULE module = NULL;
                    if (probes[i] == NULL || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                            | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)probes[i], &module)
                            || module == NULL)
                        return 1;
                }
                return 0;
            }
            #else
            static int NAME_hooked(JNIEnv *env) { (void)env; return 0; }
            #endif

            #if defined(_WIN32)
            static DWORD WINAPI NAME_monitor(LPVOID argument) {
                (void)argument;
                for (;;) {
                    if (NAME_detect() || NAME_integrity()) { atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed); NAME_die(); }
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
                    if (NAME_detect() || NAME_integrity()) { atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed); NAME_die(); }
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

__NAME_ANTIDUMP_BLOCK__
            static void NAME_start(void) {
                int expected = 0;
                if (atomic_compare_exchange_strong(&NAME_init, &expected, 1)) {
                    NAME_harden();
                    __NAME_ANTIDUMP_CALL__
                    NAME_snapshot();
                    if (NAME_detect() || NAME_integrity()) atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed);
                    NAME_spawn();
                    atomic_store_explicit(&NAME_init, 2, memory_order_release);
                }
            }

            static void NAME_enforce(JNIEnv *env) {
                NAME_start();
                if (!atomic_load_explicit(&NAME_tripped, memory_order_relaxed)) {
                    unsigned tick = atomic_fetch_add_explicit(&NAME_ticks, 1u, memory_order_relaxed);
                    // tick is 0 on the very first call (before the increment), so this also covers
                    // the entry guard's own first run, not only every 256th call after it.
                    if ((tick & 0xFFu) == 0u && (NAME_detect() || NAME_integrity() || NAME_hooked(env)))
                        atomic_store_explicit(&NAME_tripped, 1, memory_order_relaxed);
                }
                if (atomic_load_explicit(&NAME_tripped, memory_order_relaxed)) NAME_die();
            }

            """) + (!(foldStringKeys || foldVmKey) ? "" : """

            /* Key-fold accessor for the string decryptor. Folds the detector code hash into the
               ChaCha key so a static patch of the detector section yields garbage plaintext, not a
               branch an attacker can patch out. Returns 0 (no fold) when the tool did not bake a hash
               — a hand-compiled --emit-c build, or a target where the section could not be located —
               so decryption is unchanged. The value is computed once and cached; the hash matches the
               one the post-link seal XORs into the key material, so an intact build cancels to the
               real key. NAME_code_region supplies the same bytes NAME_integrity hashes, per format. */
            static _Atomic int NAME_fold_state = 0;             /* 0 none, 1 claimed, 2 ready */
            static uint32_t NAME_fold[8];
            static void NAME_fold_words(uint32_t out[8]) {
                const unsigned char *p;
                size_t n;
                if (NAME_expected == UINT64_C(0xD15AB1ED1A9DEBA6) || !NAME_code_region(&p, &n)) {
                    for (int i = 0; i < 8; i++) out[i] = 0;
                    return;
                }
                uint64_t h = UINT64_C(0xcbf29ce484222325);      /* FNV-1a 64; matches NAME_integrity + TamperSeal */
                for (size_t i = 0; i < n; i++) {
                    h ^= p[i];
                    h *= UINT64_C(0x00000100000001b3);
                }
                static const uint64_t NAME_fold_mul[8] = {
                    UINT64_C(0x9E3779B97F4A7C15), UINT64_C(0xC2B2AE3D27D4EB4F),
                    UINT64_C(0x165667B19E3779F9), UINT64_C(0xD6E8FEB86659FD93),
                    UINT64_C(0xA0761D6478BD642F), UINT64_C(0xE7037ED1A0B428DB),
                    UINT64_C(0x8EBC6AF09C88C6E3), UINT64_C(0x589965CC75374CC3) };
                for (int i = 0; i < 8; i++) out[i] = (uint32_t)((h * NAME_fold_mul[i]) >> 32);
            }
            static uint32_t NAME_keyfold(unsigned i) {
                if (atomic_load_explicit(&NAME_fold_state, memory_order_acquire) != 2) {
                    uint32_t local[8];
                    NAME_fold_words(local);
                    int expected = 0;
                    if (atomic_compare_exchange_strong_explicit(&NAME_fold_state, &expected, 1,
                            memory_order_acq_rel, memory_order_acquire)) {
                        for (int k = 0; k < 8; k++) NAME_fold[k] = local[k];
                        atomic_store_explicit(&NAME_fold_state, 2, memory_order_release);
                    } else {
                        return local[i & 7u];
                    }
                }
                return NAME_fold[i & 7u];
            }
            """)).replace("__NAME_VM_BLOCK__", vmBlock)
                .replace("__NAME_ANTIDUMP_BLOCK__", dumpBlock)
                .replace("__NAME_ANTIDUMP_CALL__", dumpCall)
                .replace("__CODESEC_MATCH__", codeSectionMatch(sec.code()))
                .replace("ndbgcode", sec.code())
                .replace("ndbgkey", sec.key())
                .replace("NAME", name);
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
