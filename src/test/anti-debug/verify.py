#!/usr/bin/env python3
"""Verify --native-anti-debug-seed guards protected entries and aborts under a tracer."""

import argparse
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
        assert f"{probe}_enforce();" in source, "entry enforcer missing"
        assert f"{probe}_monitor" in source and f"{probe}_spawn" in source, "background monitor missing"
        assert f"{probe}_scan" in source and f"{probe}_harden" in source, "self-scan or hardening missing"
        # Termination avoids the easily-hooked abort() symbol (raw exit syscall / TerminateProcess).
        assert f"{probe}_die()" in source and "SYS_exit_group" in source, "hook-resistant termination missing"
        # Static anti-tamper: the detector functions live in a hashed code section whose FNV-1a is
        # baked post-link into a data slot; the runtime integrity check kills on an on-disk patch.
        # (The clean-run assertion below is the end-to-end gate: a bad bake would abort it with 134.)
        assert f"{probe}_integrity" in source, "static integrity check missing"
        assert "ndbgcode" in source and "ndbgkey" in source, "integrity code/key sections missing"
        assert "__start_ndbgcode" in source and "__stop_ndbgcode" in source, "integrity section bounds missing"
        # The integrity check covers all three formats through one per-format locator: Linux
        # __start/__stop, Windows __ImageBase header walk, macOS getsectiondata. The hash is 64-bit
        # (uint64_t, since unsigned long is 32-bit on Windows) and the baked slot is uint64_t.
        assert f"{probe}_code_region" in source, "per-format section locator missing"
        assert 'section("__TEXT,ndbgcode")' in source, "macOS detector section missing"
        assert "getsectiondata" in source and "_mh_dylib_header" in source, "macOS section bounds missing"
        assert "__ImageBase" in source and "IMAGE_FIRST_SECTION" in source, "Windows section bounds missing"
        assert f"uint64_t {probe}_expected" in source, "integrity slot must be uint64_t (unsigned long is 32-bit on Windows)"
        # Detection vectors across all three platforms, and the bypass-resistant Linux path
        # (raw syscalls for the /proc reads so an LD_PRELOAD file/ptrace hook cannot hide a tracer).
        for technique in ("TracerPid:", "PPid:", "SYS_openat", "PR_SET_DUMPABLE",
                          "/proc/self/maps", "gum-js-loop", "frida",
                          "P_TRACED", "PT_DENY_ATTACH", "debugserver",
                          "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
                          "GetThreadContext"):
            assert technique in source, f"missing {technique} detection"

        # With string encryption the anti-debug code hash is folded into the ChaCha key (Linux and
        # Windows), so a static patch of a detector garbles decryption instead of a bypassable branch.
        folded = work / "folded.c"
        run([tool, "protect", *select, "--native-anti-debug-seed", "42", "--native-string-seed", "42",
             "--emit-c", "--output", folded])
        fsrc = folded.read_text()
        assert 'section("ndbgsk")' in fsrc, "key-material section missing"
        assert 'section("__TEXT,ndbgsk")' in fsrc, "macOS key-material section missing"
        assert "_keyfold(unsigned i)" in fsrc, "string key-fold accessor missing"
        assert "_keyfold(i)" in fsrc, "code hash not folded into the ChaCha key"
        assert "NAME_fold" not in fsrc, "unsubstituted NAME token leaked into the key fold"

        # Without the seed the probe is absent.
        plain = work / "plain.c"
        run([tool, "protect", *select, "--emit-c", "--output", plain])
        assert "antidbg_" not in plain.read_text(), "probe emitted without the seed"
        assert "ndbgsk" not in plain.read_text(), "key-material section emitted without anti-debug"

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
