#!/usr/bin/env python3
"""Check numeric intrinsic lowering, guarded fallbacks and differential output."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def run(*command):
    result = subprocess.run(command, text=True, capture_output=True, timeout=90)
    assert result.returncode == 0, (command, result.returncode, result.stdout, result.stderr)
    return result


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixture = Path(__file__).with_name("IntrinsicFixture.java")

with tempfile.TemporaryDirectory(prefix="native-obfuscator-intrinsics-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    emitted = work / "intrinsics.c"
    staged = work / "intrinsics.jar"
    run(jdk / "javac", "--release", "21", "-d", work, fixture)
    run(jdk / "jar", "--create", "--file", original, "--main-class", "IntrinsicFixture", "-C", work, "IntrinsicFixture.class")
    options = ["--input", original, "--include", "IntrinsicFixture#probe*"]
    run(tool, "protect", *options, "--emit-c", "--output", emitted)
    source = emitted.read_text(encoding="utf-8")
    assert len(re.findall(r"jboolean intrinsic_ready_\d+ = JNI_FALSE;", source)) == 102
    assert source.count("&& (raw_f_bits(") == 13
    assert source.count("&& (raw_d_bits(") == 13
    assert source.count("&& ((uint32_t)s[") == 2
    assert source.count("&& ((uint64_t)s[") == 2
    assert source.count("&& !__builtin_add_overflow(") == 2
    assert source.count("&& !__builtin_sub_overflow(") == 2
    assert source.count("&& !__builtin_mul_overflow(") == 3
    run(tool, "harden", *options, "--padding", "off", "--output", staged)
    run(tool, "verify", *options, "--padding", "off", "--staged", staged)
    jvm_options = ["-Xint", "-Xverify:all"]
    expected = run(jdk / "java", *jvm_options, "-jar", original)
    actual = run(jdk / "java", *jvm_options, "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", staged, "native")
    assert actual.stdout == expected.stdout, (actual.stdout, actual.stderr, expected.stdout)
    assert "WARNING in native method" not in actual.stderr
    jvm_options = ["-Xverify:all", "-XX:-OmitStackTraceInFastThrow"]
    expected = run(jdk / "java", *jvm_options, "-jar", original, "ordered")
    actual = run(jdk / "java", *jvm_options, "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                 "-jar", staged, "native", "ordered")
    assert actual.stdout == expected.stdout, (actual.stdout, actual.stderr, expected.stdout)
    assert "WARNING in native method" not in actual.stderr

print("Numeric intrinsics matched the JVM, including checked arithmetic exceptions, NaNs and signed zeros.")
