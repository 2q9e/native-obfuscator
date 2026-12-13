#!/usr/bin/env python3
"""Check JNI intrinsic lowering, guarded fallbacks, reference identity and differential output."""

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


def assert_integer_arithmetic(source):
    division_sites = re.findall(
        r"if \((intrinsic_ready_\d+) && (s\[\d+\]\.[ij]) != 0\) \{\n"
        r"(.*?)\n +\} else \{\n(.*?)\1 = JNI_TRUE;", source, re.S)
    assert len(division_sites) == 28
    division_code = "\n".join(fast for _, _, fast, _ in division_sites)
    for _, divisor, fast, bridge in division_sites:
        assert "(*env)" not in fast
        assert re.search(r"[/%] (?:\(uint(?:32|64)_t\))?" + re.escape(divisor), fast)
        result = re.search(r"^ +s\[\d+\]\.([ij]) = ", fast, re.M)[1]
        jni_type = "Int" if result == "i" else "Long"
        assert f"CallStatic{jni_type}MethodA(" in bridge
        assert "ExceptionCheck(env)" in bridge.split(f"CallStatic{jni_type}MethodA(", 1)[1]

    for bits, width in (("i", 32), ("j", 64)):
        for operator in ("/", "%"):
            assert len(re.findall(rf"bits_{bits}\(\(uint{width}_t\)s\[\d+\]\.{bits} {operator} "
                                  rf"\(uint{width}_t\)s\[\d+\]\.{bits}\)", division_code)) == 1
    assert division_code.count("== INT32_MIN") == 4
    assert division_code.count("== INT64_MIN") == 8
    assert division_code.count("== -1 ? 0 :") == 12
    assert division_code.count(".i = (jint)intrinsic_remainder;") == 4
    for sign_comparison in ("!=", "=="):
        assert len(re.findall(rf"< 0\) {sign_comparison} \(s\[\d+\]\.[ij] < 0\)", division_code)) == 12

    product_sites = re.findall(
        r"if \((intrinsic_ready_\d+)\) \{\n"
        r"( +(?:s\[\d+\]\.j = \(int64_t\)|uint64_t intrinsic_x = ).*?)"
        r"\n +\} else \{\n(.*?)\1 = JNI_TRUE;", source, re.S)
    assert len(product_sites) == 6
    product_code = "\n".join(fast for _, fast, _ in product_sites)
    for _, fast, bridge in product_sites:
        assert "(*env)" not in fast
        assert "CallStaticLongMethodA(" in bridge
    assert product_code.count(".j = (int64_t)") == 2
    assert product_code.count("bits_j(intrinsic_high)") == 4
    assert product_code.count("intrinsic_high -= intrinsic_y;") == 2
    assert product_code.count("intrinsic_high -= intrinsic_x;") == 2


def assert_bit_permutations(source):
    sites = re.findall(
        r"if \((intrinsic_ready_\d+)\) \{\n"
        r" +uint(32|64)_t intrinsic_input = (.*?)\n +\} else \{\n(.*?)\1 = JNI_TRUE;", source, re.S)
    assert len(sites) == 4
    seen = set()
    for _, width, fast, bridge in sites:
        assert "(*env)" not in fast
        assert "while (intrinsic_mask != 0)" in fast
        movement = re.search(r"if \(\(intrinsic_input & intrinsic_(mask|packed)_bit\) != 0\) "
                             r"intrinsic_result \|= intrinsic_(mask|packed)_bit;", fast)
        assert movement and movement[1] != movement[2]
        seen.add((width, movement[1]))
        jni_type = "Int" if width == "32" else "Long"
        jni_call = f"CallStatic{jni_type}MethodA("
        assert jni_call in bridge and "ExceptionCheck(env)" in bridge.split(jni_call, 1)[1]
    assert seen == {(width, source_bit) for width in ("32", "64") for source_bit in ("mask", "packed")}


def assert_reference_identity(source):
    conditions = re.findall(
        r"if \((!?)\((s\[\d+\]\.r) == (s\[\d+\]\.r) \|\| "
        r"\(\2 != NULL && \3 != NULL && \(\*env\)->IsSameObject\(env, \2, \3\)\)\)\)", source)
    assert len(conditions) == 4 and {negated for negated, _, _ in conditions} == {"", "!"}


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixture = Path(__file__).with_name("IntrinsicFixture.java")

with tempfile.TemporaryDirectory(prefix="native-obfuscator-intrinsics-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    emitted = work / "intrinsics.c"
    staged = work / "intrinsics.jar"
    run(jdk / "javac", "--release", "21", "-Xlint:all", "-Werror", "-d", work, fixture)
    run(jdk / "jar", "--create", "--file", original, "--main-class", "IntrinsicFixture", "-C", work, "IntrinsicFixture.class")
    options = ["--input", original, "--include", "IntrinsicFixture#probe*"]
    run(tool, "protect", *options, "--emit-c", "--output", emitted)
    source = emitted.read_text(encoding="utf-8")
    assert len(re.findall(r"jboolean intrinsic_ready_\d+ = JNI_FALSE;", source)) == 140
    assert source.count("&& (raw_f_bits(") == 13
    assert source.count("&& (raw_d_bits(") == 13
    assert source.count("&& ((uint32_t)s[") == 2
    assert source.count("&& ((uint64_t)s[") == 2
    assert source.count("&& !__builtin_add_overflow(") == 2
    assert source.count("&& !__builtin_sub_overflow(") == 2
    assert source.count("&& !__builtin_mul_overflow(") == 3
    assert_integer_arithmetic(source)
    assert_bit_permutations(source)
    assert_reference_identity(source)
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

print("Numeric intrinsics and reference identity matched the JVM, including bit permutations, arithmetic exceptions, "
      "NaNs, signed zeros, nulls and aliased references.")
