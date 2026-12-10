#!/usr/bin/env python3
"""Check trusted custom C intrinsics, Java linkage and exact configuration binding."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*command, expected=0):
    result = subprocess.run(command, text=True, capture_output=True, timeout=90)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixture = Path(__file__).resolve().parent
mappings = {
    "IntrinsicLibrary#mix(II)I": "mapped_mix",
    "IntrinsicLibrary#mix(JD)J": {"function": "mapped_wide", "jniEnv": False},
    "IntrinsicLibrary#env(I)I": {"function": "mapped_env", "jniEnv": True},
}

with tempfile.TemporaryDirectory(prefix="native-obfuscator-custom-intrinsics-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    staged = work / "protected.jar"
    emitted = work / "protected.c"
    config = work / "mapping.json"
    hook_source = work / "hooks.c"
    source_bytes = (fixture / "hooks.c").read_bytes()
    config_bytes = json.dumps({"source": hook_source.name, "mappings": mappings}).encode()
    hook_source.write_bytes(source_bytes)
    config.write_bytes(config_bytes)
    run(jdk / "javac", "--release", "21", "-d", work, fixture / "IntrinsicFixture.java")
    run(jdk / "jar", "--create", "--file", original, "--main-class", "IntrinsicFixture", "-C", work, "IntrinsicFixture.class",
        "-C", work, "IntrinsicLibrary.class")
    common = ("--input", original, "--include", "IntrinsicFixture#hot*", "--include", "IntrinsicFixture#cold*",
              "--native-intrinsics", config)
    run(tool, "protect", *common, "--emit-c", "--output", emitted)
    c = emitted.read_text(encoding="utf-8")
    assert c.count(" = mapped_mix(s[") == 1 and c.count(" = mapped_wide(s[") == 1
    assert c.count(" = mapped_env(env, s[") == 2
    assert "jint (*)(jint, jint)" in c and "jlong (*)(jlong, jdouble)" in c
    assert "jint (*)(JNIEnv *, jint)" in c
    run(tool, "harden", *common, "--padding", "off", "--output", staged)
    run(tool, "verify", *common, "--padding", "off", "--staged", staged)
    run(tool, "verify", *common[:-2], "--padding", "off", "--staged", staged, expected=1)

    java = (jdk / "java", "-Xint", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar")
    expected = run(*java, original).stdout.splitlines()
    actual = run(*java, staged)
    assert actual.stdout.splitlines() == [expected[0], "5 2", expected[2], "2 1030"], (expected, actual.stdout, actual.stderr)
    assert expected[1] == "11 10" and expected[3] == "1030 1030"
    assert "WARNING in native method" not in actual.stderr

    stable = staged.read_bytes()
    hook_source.write_bytes(source_bytes + b"\n")
    run(tool, "verify", *common, "--padding", "off", "--staged", staged, expected=1)
    hook_source.write_bytes(source_bytes)
    config.write_bytes(config_bytes + b"\n")
    run(tool, "verify", *common, "--padding", "off", "--staged", staged, expected=1)
    config.write_bytes(config_bytes)
    hook_source.write_bytes(source_bytes.replace(b"static jint mapped_mix", b"static jlong mapped_mix"))
    bad_abi = run(tool, "protect", *common, "--padding", "off", "--output", staged, expected=1)
    assert "Custom intrinsic signature mismatch" in bad_abi.stderr and staged.read_bytes() == stable
    hook_source.write_bytes(source_bytes)
    wrong_env = dict(mappings)
    wrong_env["IntrinsicLibrary#env(I)I"] = {"function": "mapped_env", "jniEnv": False}
    config.write_text(json.dumps({"source": hook_source.name, "mappings": wrong_env}), encoding="utf-8")
    run(tool, "verify", *common, "--padding", "off", "--staged", staged, expected=1)
    bad_env = run(tool, "protect", *common, "--padding", "off", "--output", staged, expected=1)
    assert "Custom intrinsic signature mismatch" in bad_env.stderr and staged.read_bytes() == stable

    invalid_cases = [
        (b'{"source":"hooks.c","source":"hooks.c","mappings":{}}', "Duplicate"),
        (b'{"source":"../hooks.c","mappings":{"IntrinsicLibrary#mix(II)I":"mapped_mix"}}', "sibling"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#mix([I)I":"mapped_mix"}}', "primitive method signature"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#mix(II)I":"mapped()"}}', "C identifier"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#mix(II)I":"hook","IntrinsicLibrary#mix(II)I":"other"}}', "Duplicate"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env"}}}', "requires function and jniEnv"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":"true"}}}', "must be a boolean"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":true,"jniEnv":false}}}', "Duplicate"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":true,"unknown":1}}}', "Unknown"),
        (config_bytes + b" {}", None),
        (b" " * (64 * 1024 + 1), "byte limit"),
    ]
    for invalid, message in invalid_cases:
        config.write_bytes(invalid)
        failure = run(tool, "protect", *common, "--emit-c", "--output", emitted, expected=1)
        if message:
            assert message in failure.stderr, failure.stderr
    config.write_bytes(config_bytes)
    hook_source.write_bytes(b'#include "unbound.h"\n' + source_bytes)
    rejected_source = run(tool, "protect", *common, "--emit-c", "--output", emitted, expected=1)
    assert "self-contained" in rejected_source.stderr
    if os.name == "posix":
        hook_source.unlink()
        hook_source.symlink_to(fixture / "hooks.c")
        rejected_link = run(tool, "protect", *common, "--emit-c", "--output", emitted, expected=1)
        assert "regular file" in rejected_link.stderr

print("Custom C intrinsics passed native linkage, exception, ABI, input and fingerprint checks.")
