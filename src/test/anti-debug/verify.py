#!/usr/bin/env python3
"""Verify --native-anti-debug-seed guards protected entries and aborts under a tracer."""

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]

# A self-contained launcher that traces its child so the JVM sees a nonzero
# TracerPid, matching what a debugger would produce. It avoids depending on
# strace or gdb being installed. The child exits 126 when the kernel forbids
# PTRACE_TRACEME so the detection assertion is skipped rather than failing.
LAUNCHER = r"""
#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    pid_t child = fork();
    if (child < 0) return 3;
    if (child == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) _exit(126);
        execv(argv[1], &argv[1]);
        _exit(127);
    }
    int status;
    for (;;) {
        if (waitpid(child, &status, 0) < 0) return 5;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        int sig = WIFSTOPPED(status) ? WSTOPSIG(status) : 0;
        ptrace(PTRACE_CONT, child, 0, (long)(sig == SIGTRAP ? 0 : sig));
    }
}
"""


def run(argv, expected=0, env=None):
    result = subprocess.run([str(part) for part in argv], capture_output=True, text=True, timeout=120, env=env)
    if result.returncode != expected:
        raise AssertionError(
            f"Expected exit {expected}, got {result.returncode} for {argv}\n{result.stdout}\n{result.stderr}"
        )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    args = parser.parse_args()
    java_bin = Path(os.environ["JAVA_HOME"]) / "bin"
    cc = os.environ.get("CC", "cc")
    tool = args.tool.resolve()

    with tempfile.TemporaryDirectory(prefix="anti-debug-check-") as directory:
        work = Path(directory)
        classes = work / "classes"
        classes.mkdir()
        run([java_bin / "javac", "--release", "21", "-d", classes, ROOT / "src/test/fixtures/Arithmetic.java"])
        jar = work / "original.jar"
        run([java_bin / "jar", "--create", "--file", jar, "--main-class", "Arithmetic", "-C", classes, "."])
        expected = run([java_bin / "java", "-jar", jar]).stdout

        select = ["--input", jar, "--include", "Arithmetic#calcInt(III)I"]

        # The generated C carries one seed-named probe, an enforcer at the entry, a background
        # monitor, and the hardened multi-technique detection the v2 design relies on.
        emitted = work / "translated.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--emit-c", "--output", emitted])
        source = emitted.read_text()
        probes = set(re.findall(r"static int (antidbg_[0-9a-f]{16})_probe\(void\)", source))
        assert len(probes) == 1, probes
        probe = probes.pop()
        assert f"{probe}_enforce(env);" in source, "entry enforcer missing"
        assert f"{probe}_monitor" in source and f"{probe}_spawn" in source, "background monitor missing"
        assert f"{probe}_scan" in source and f"{probe}_harden" in source, "self-scan or hardening missing"
        # Termination avoids the easily-hooked abort() symbol (raw exit syscall / TerminateProcess).
        assert f"{probe}_die()" in source and "SYS_exit_group" in source, "hook-resistant termination missing"
        # Static anti-tamper: the detector functions live in a hashed code section whose FNV-1a is
        # baked post-link into a data slot; the runtime integrity check kills on an on-disk patch.
        # (The clean-run assertion below is the end-to-end gate: a bad bake would abort it with 134.)
        assert f"{probe}_integrity" in source, "static integrity check missing"
        # The three anti-tamper sections are named per-build (derived from the seed), not fixed
        # literals, so a static scan keyed on a section name cannot generalise across builds. Mirror
        # AntiDebug#sections here to assert the exact derived names appear (and cross-check the KDF).
        sdig = hashlib.sha256(b"native anti-debug sections v1\n42").hexdigest()
        code_sec, key_sec, sk_sec = "x" + sdig[0:7], "y" + sdig[7:14], "z" + sdig[14:21]
        assert f'section("{code_sec}")' in source and f'section("{key_sec}")' in source, "integrity code/key sections missing"
        assert f"__start_{code_sec}" in source and f"__stop_{code_sec}" in source, "integrity section bounds missing"
        # The integrity check covers all three formats through one per-format locator: Linux
        # __start/__stop, Windows __ImageBase header walk, macOS getsectiondata. The hash is 64-bit
        # (uint64_t, since unsigned long is 32-bit on Windows) and the baked slot is uint64_t.
        assert f"{probe}_code_region" in source, "per-format section locator missing"
        assert f'section("__TEXT,{code_sec}")' in source, "macOS detector section missing"
        assert "getsectiondata" in source and "_mh_dylib_header" in source, "macOS section bounds missing"
        assert "__ImageBase" in source and "IMAGE_FIRST_SECTION" in source, "Windows section bounds missing"
        assert f"uint64_t {probe}_expected" in source, "integrity slot must be uint64_t (unsigned long is 32-bit on Windows)"
        # Detection vectors across all three platforms, and the bypass-resistant Linux path
        # (raw syscalls for the /proc reads so an LD_PRELOAD file/ptrace hook cannot hide a tracer).
        for technique in ("TracerPid:", "PPid:", "SYS_openat", "PR_SET_DUMPABLE",
                          "/proc/self/maps", "gum-js-loop", "frida",
                          "P_TRACED", "PT_DENY_ATTACH", "debugserver",
                          "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                          "GetThreadContext",
                          # Less-generic vectors the usermode anti-anti-debug hooks do not address:
                          # single-step/instrumentation timing and the gdb ADDR_NO_RANDOMIZE persona.
                          "SYS_personality", "ADDR_NO_RANDOMIZE", "clock_gettime", "QueryPerformanceCounter"):
            assert technique in source, f"missing {technique} detection"
        assert f"{probe}_persona" in source and f"{probe}_timing" in source, "hardened detection vectors missing"
        assert f"|| {probe}_timing()" in source, "timing vector not wired into the probe"

        # The virtualization detector is a no-op stub until --native-anti-vm-seed is set, and
        # carries no x86 timing/CPUID code in that case.
        assert f"{probe}_vm(void) {{ return 0; }}" in source, "anti-vm stub missing without the seed"
        assert f"{probe}_rdtsc" not in source, "VM timing code emitted without the anti-vm seed"
        assert f"{probe}_antidump" not in source, "anti-dump code emitted without the seed"

        # With string encryption the anti-debug code hash is folded into the ChaCha key (Linux and
        # Windows), so a static patch of a detector garbles decryption instead of a bypassable branch.
        folded = work / "folded.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--native-string-seed", "42",
             "--emit-c", "--output", folded])
        fsrc = folded.read_text()
        assert f'section("{sk_sec}")' in fsrc, "key-material section missing"
        assert f'section("__TEXT,{sk_sec}")' in fsrc, "macOS key-material section missing"
        assert "_keyfold(unsigned i)" in fsrc, "string key-fold accessor missing"
        assert "_keyfold(i)" in fsrc, "code hash not folded into the ChaCha key"
        assert "NAME_fold" not in fsrc, "unsubstituted NAME token leaked into the key fold"

        # The lazy-decrypt VM program key is bound to the same seal as the string key: with
        # anti-debug and string masking on, vm_cipher is placed in the ndbgsk section and the
        # program decrypter folds the code hash back into the key, so a patched or dumped library
        # decrypts the virtualized program to garbage. (The clean-run assertion below is the gate.)
        bound = work / "vm-bound.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--native-string-seed", "42",
             "--native-vm-seed", "3", "--native-vm-lazy-decrypt", "--emit-c", "--output", bound])
        bsrc = bound.read_text()
        bprobe = re.search(r"(antidbg_[0-9a-f]{16})_keyfold\(unsigned", bsrc).group(1)
        assert "NDBG_SK static const volatile uint32_t vm_cipher[11]" in bsrc, "VM key material not placed in the sealed section"
        assert f"state[4 + i] = params[i] ^ {bprobe}_keyfold(i);" in bsrc, "VM program key not folded with the code hash"

        # The VM binding does not require string masking: with anti-debug and the lazy-decrypt VM but
        # no string seed, vm_cipher still lands in the sealed section and the program decrypter still
        # folds the code hash, and no string key material is emitted.
        vmonly = work / "vm-bound-nostrings.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42",
             "--native-vm-seed", "3", "--native-vm-lazy-decrypt", "--emit-c", "--output", vmonly])
        vsrc2 = vmonly.read_text()
        vprobe2 = re.search(r"(antidbg_[0-9a-f]{16})_keyfold\(unsigned", vsrc2).group(1)
        assert f'section("{sk_sec}")' in vsrc2, "sealed section missing for the strings-off VM binding"
        assert "NDBG_SK static const volatile uint32_t vm_cipher[11]" in vsrc2, "VM key material not placed in the sealed section without strings"
        assert f"state[4 + i] = params[i] ^ {vprobe2}_keyfold(i);" in vsrc2, "VM program key not folded without strings"
        assert "chacha_archive_share" not in vsrc2, "string key material emitted without a string seed"

        # Without anti-debug the VM key is a plain constant and the decrypter does not fold, so the
        # binding is a no-op and non-bound builds are unaffected.
        unbound = work / "vm-unbound.c"
        run([tool, "protect", *select, "--native-vm-seed", "3", "--native-vm-lazy-decrypt",
             "--emit-c", "--output", unbound])
        usrc = unbound.read_text()
        assert "state[4 + i] = params[i];" in usrc, "VM program decrypter folds without anti-debug"
        assert "keyfold" not in usrc, "key-fold accessor emitted without anti-debug"

        # --native-anti-vm-seed adds a virtualization detector to the same enforcer. It is GATED
        # into the hashed code section and routed through _detect(), so the entry guard, the monitor
        # thread, the static integrity check and the key-fold all cover it like the debugger checks.
        # The centrepiece is CPUID VM-exit timing (rdtsc/cpuid) — the signal the VM-hiding tools
        # cannot scrub — backed by the hypervisor CPUID leaves and Linux DMI/device artifacts.
        vm = work / "antivm.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--native-anti-vm-seed", "7",
             "--emit-c", "--output", vm])
        vsrc = vm.read_text()
        # The anti-vm seed changes the build config, so its symbol token differs from the
        # anti-debug-only emit above; derive it from this source.
        vprobes = set(re.findall(r"static int (antidbg_[0-9a-f]{16})_vm\(void\)", vsrc))
        assert len(vprobes) == 1, vprobes
        vprobe = vprobes.pop()
        assert f"{vprobe}_GATED static int {vprobe}_vm(void)" in vsrc, "VM detector not gated into the sealed section"
        assert f"|| {vprobe}_vm()" in vsrc, "VM detector not routed through _detect()"
        assert f"{vprobe}_rdtsc" in vsrc and f"{vprobe}_cpuid" in vsrc, "VM-exit timing primitives missing"
        for technique in ("1u << 31", "0x40000000u", "VMwareVMware", "KVMKVMKVM", "XenVMMXenVMM",
                          "/sys/class/dmi/id/sys_vendor", "Virtual Machine", "/dev/vboxguest"):
            assert technique in vsrc, f"missing {technique} VM detection"
        # Microsoft's hypervisor runs the OS itself on bare-metal Windows (Hyper-V, VBS, WSL2,
        # Credential Guard), so the hypervisor-present bit and the "Microsoft Hv" vendor must not on
        # their own be scored as a guest, or the detector aborts on most real Windows hosts. The
        # emit must distinguish the Hyper-V root partition (CreatePartitions privilege, CPUID leaf
        # 0x40000003) from a guest child partition, and must still recognize Microsoft Hv.
        assert "0x40000003u" in vsrc, "Hyper-V root/guest partition discriminator missing"
        assert "Microsoft Hv" in vsrc, "Microsoft Hv vendor no longer recognized"
        assert '"Microsoft Hv", "TCGTCGTCGTCG"' not in vsrc, "Microsoft Hv wrongly grouped with unconditional foreign-VMM signatures"
        assert "__NAME_VM_BLOCK__" not in vsrc and "NAME_vm" not in vsrc, "unsubstituted token leaked into the VM block"

        # Anti-vm requires anti-debug: it shares the enforcer, the kill path and the seal.
        run([tool, "protect", *select, "--native-anti-vm-seed", "7", "--emit-c", "--output", work / "reject.c"],
            expected=2)

        # --native-anti-dump-seed hardens the native library against memory dumping, run once at
        # start-up from the shared enforcer. It denies core dumps and scrambles the runtime-unused
        # fields of the in-memory ELF/PE header (section-header table), leaving the program headers
        # and dynamic segment intact so the loader and JVM keep working. It only touches a
        # non-executable header page (p_offset == 0 segment), and is GATED into the sealed section.
        dump = work / "antidump.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--native-anti-dump-seed", "9",
             "--emit-c", "--output", dump])
        dsrc = dump.read_text()
        dprobes = set(re.findall(r"static void (antidbg_[0-9a-f]{16})_antidump\(void\)", dsrc))
        assert len(dprobes) == 1, dprobes
        dprobe = dprobes.pop()
        assert f"{dprobe}_GATED static void {dprobe}_antidump(void)" in dsrc, "anti-dump not gated into the sealed section"
        assert f"{dprobe}_antidump();" in dsrc, "anti-dump not invoked from start-up"
        for technique in ("dl_iterate_phdr", "SYS_prlimit64", "e_shoff", "p_offset == 0u",
                          "GetModuleHandleExA", "setrlimit", "0x7f"):
            assert technique in dsrc, f"missing {technique} anti-dump marker"
        assert "__NAME_ANTIDUMP" not in dsrc, "unsubstituted anti-dump token leaked"

        # Anti-dump requires anti-debug too (shared enforcer and seal).
        run([tool, "protect", *select, "--native-anti-dump-seed", "9", "--emit-c", "--output", work / "reject2.c"],
            expected=2)

        # Without the seed the probe is absent.
        plain = work / "plain.c"
        run([tool, "protect", *select, "--emit-c", "--output", plain])
        assert "antidbg_" not in plain.read_text(), "probe emitted without the seed"
        assert not re.search(r'section\("(?:__TEXT,|__DATA,)?[xyz][0-9a-f]{7}"\)', plain.read_text()), \
            "key-material section emitted without anti-debug"

        # A protected JAR runs normally and reproduces byte-for-byte under a fixed seed.
        protected = work / "protected.jar"
        build = [tool, "protect", *select, "--padding", "off", "--native-anti-debug-seed", "42", "--output", protected]
        run(build)
        got = run([java_bin / "java", "--enable-native-access=ALL-UNNAMED", "-jar", protected])
        assert got.stdout == expected, "protected output changed under anti-debug"
        assert not got.stderr, got.stderr
        first = protected.read_bytes()
        run(build)
        assert protected.read_bytes() == first, "anti-debug build is not reproducible"

        # An anti-vm build must not false-positive on bare metal, and must abort cleanly in a VM.
        # On bare metal (score 0) it reproduces the output; in a VM (e.g. CI) the shared kill path
        # fires before the guarded entry runs, so output is suppressed, not corrupted. Either is a
        # pass; a native crash or leaked wrong output is not.
        protected_vm = work / "protected-vm.jar"
        run([tool, "protect", *select, "--padding", "off", "--native-anti-debug-seed", "42",
             "--native-anti-vm-seed", "7", "--output", protected_vm])
        got_vm = subprocess.run(
            [str(java_bin / "java"), "--enable-native-access=ALL-UNNAMED", "-jar", str(protected_vm)],
            capture_output=True, text=True, timeout=120)
        if got_vm.returncode == 0:
            assert got_vm.stdout == expected, "anti-vm build changed output on bare metal"
            assert not got_vm.stderr, got_vm.stderr
        else:
            assert got_vm.stdout.strip() != expected.strip(), "anti-vm aborted but leaked output"
            print("Anti-vm end-to-end: virtualization detected on this host; abort path exercised")

        # An anti-dump build hardens at start-up (it does not abort), so it must run clean on any
        # host with matching output: a crash here would mean the header scramble broke the library.
        protected_dump = work / "protected-dump.jar"
        run([tool, "protect", *select, "--padding", "off", "--native-anti-debug-seed", "42",
             "--native-anti-dump-seed", "9", "--output", protected_dump])
        got_dump = run([java_bin / "java", "--enable-native-access=ALL-UNNAMED", "-jar", protected_dump])
        assert got_dump.stdout == expected, "anti-dump build changed output or aborted a clean run"
        assert not got_dump.stderr, got_dump.stderr

        # End-to-end gate for the VM key binding: a bound build must decrypt and run correctly, which
        # it can only do if the post-link seal folded vm_cipher at rest and the runtime folded it
        # back. A broken binding would decrypt the program to garbage and change or crash the output.
        protected_bind = work / "protected-vmbind.jar"
        run([tool, "protect", *select, "--padding", "off", "--native-anti-debug-seed", "42",
             "--native-string-seed", "42", "--native-vm-seed", "3", "--native-vm-lazy-decrypt",
             "--output", protected_bind])
        got_bind = run([java_bin / "java", "--enable-native-access=ALL-UNNAMED", "-jar", protected_bind])
        assert got_bind.stdout == expected, "bound VM build changed output or failed to decrypt"
        assert not got_bind.stderr, got_bind.stderr

        # The same gate without string masking: the strings-off VM binding must also decrypt and run
        # correctly, proving the seal folds vm_cipher in its own section independent of the string key.
        protected_bind_only = work / "protected-vmbind-nostrings.jar"
        run([tool, "protect", *select, "--padding", "off", "--native-anti-debug-seed", "42",
             "--native-vm-seed", "3", "--native-vm-lazy-decrypt", "--output", protected_bind_only])
        got_bind_only = run([java_bin / "java", "--enable-native-access=ALL-UNNAMED", "-jar", protected_bind_only])
        assert got_bind_only.stdout == expected, "strings-off bound VM build changed output or failed to decrypt"
        assert not got_bind_only.stderr, got_bind_only.stderr

        # Under a tracer the guarded entry aborts before producing output.
        if sys.platform.startswith("linux"):
            launcher = work / "trace-launch"
            launcher_source = work / "trace-launch.c"
            launcher_source.write_text(LAUNCHER)
            run([cc, "-O2", "-o", launcher, launcher_source])
            traced = subprocess.run(
                [str(launcher), str(java_bin / "java"), "--enable-native-access=ALL-UNNAMED", "-jar", str(protected)],
                capture_output=True, text=True, timeout=120)
            if traced.returncode == 126:
                print("Anti-debug tracer check skipped: PTRACE_TRACEME denied by the kernel")
            else:
                assert traced.returncode != 0, "protected JAR did not abort under a tracer"
                assert traced.stdout != expected, "protected output leaked under a tracer"

    print("Anti-debug detection passed")


if __name__ == "__main__":
    main()
