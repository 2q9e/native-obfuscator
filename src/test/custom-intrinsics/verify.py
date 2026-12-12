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
    "IntrinsicLibrary#array([II)[I": {"function": "mapped_array", "jniEnv": True},
    "IntrinsicLibrary#borrow([I)[I": "mapped_borrow",
    "IntrinsicLibrary#choose([Ljava/lang/Object;[[IB)Ljava/lang/Object;": {"function": "mapped_choose", "jniEnv": True},
    "IntrinsicInterface#matrix([[I)[[I": "mapped_matrix",
    "IntrinsicLibrary#tick()V": "mapped_tick",
    "IntrinsicLibrary#record(Ljava/lang/Object;S)V": {"function": "mapped_record", "jniEnv": True},
    "IntrinsicBroken#array()[I": "mapped_broken",
}

with tempfile.TemporaryDirectory(prefix="native-obfuscator-custom-intrinsics-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    staged = work / "protected.jar"
    release = work / "release.jar"
    emitted = work / "protected.c"
    config = work / "mapping.json"
    hook_source = work / "hooks.c"
    source_bytes = (fixture / "hooks.c").read_bytes()
    config_bytes = json.dumps({"source": hook_source.name, "mappings": mappings}).encode()
    hook_source.write_bytes(source_bytes)
    config.write_bytes(config_bytes)
    run(jdk / "javac", "--release", "21", "-d", work, fixture / "IntrinsicFixture.java")
    classes = ("IntrinsicFixture", "IntrinsicLibrary", "IntrinsicInterface", "IntrinsicBroken")
    run(jdk / "jar", "--create", "--file", original, "--main-class", "IntrinsicFixture",
        *(part for name in classes for part in ("-C", work, name + ".class")))
    common = ("--input", original, "--include", "IntrinsicFixture#hot*", "--include", "IntrinsicFixture#cold*",
              "--native-intrinsics", config)
    run(tool, "protect", *common, "--emit-c", "--output", emitted)
    c = emitted.read_text(encoding="utf-8")
    assert c.count(" = mapped_mix(s[") == 1 and c.count(" = mapped_wide(s[") == 1
    assert c.count(" = mapped_env(env, s[") == 2
    assert "jint (*)(jint, jint)" in c and "jlong (*)(jlong, jdouble)" in c
    assert "jint (*)(JNIEnv *, jint)" in c
    assert c.count("jobject result = mapped_array(env, s[") == 2
    assert c.count(" = mapped_borrow(s[") == 1 and c.count("jobject result = mapped_choose(env, s[") == 1
    assert c.count(" = mapped_matrix(s[") == 1 and c.count(" = mapped_broken();") == 1
    assert c.count("    mapped_tick();") == 1 and c.count("    mapped_record(env, s[") == 1
    assert "_Generic(&mapped_array, jintArray (*)(JNIEnv *, jintArray, jint)" in c
    assert "_Generic(&mapped_choose, jobject (*)(JNIEnv *, jobjectArray, jobjectArray, jbyte)" in c
    assert "_Generic(&mapped_matrix, jobjectArray (*)(jobjectArray)" in c
    assert "_Generic(&mapped_tick, void (*)(void)" in c
    assert "_Generic(&mapped_record, void (*)(JNIEnv *, jobject, jshort)" in c
    assert "PopLocalFrame(env, result)" in c
    for call in ("mapped_choose", "mapped_record"):
        call_start = c.index(call + "(env, s[")
        assert " && s[" in c[c.rindex("if (intrinsic_ready_", 0, call_start):call_start]

    run(tool, "protect", *common[:-2], "--emit-c", "--output", emitted)
    assert "mapped_" not in emitted.read_text(encoding="utf-8")
    run(tool, "harden", *common, "--padding", "off", "--output", staged)
    run(tool, "verify", *common, "--padding", "off", "--staged", staged)
    run(tool, "verify", *common[:-2], "--padding", "off", "--staged", staged, expected=1)
    run(tool, "apply", *common, "--padding", "off", "--staged", staged, "--output", release,
        "--state-dir", work / "state")
    assert release.read_bytes() == staged.read_bytes()

    java = (jdk / "java", "-Xint", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar")
    expected = run(*java, original).stdout.splitlines()
    actual = run(*java, release)
    expected_protected = expected.copy()
    expected_protected[1] = "5 2"
    expected_protected[3] = "2 1030"
    expected_protected[5] = "5 2"
    expected_protected[6] = "2 2 1"
    expected_protected[8] = "2 2"
    assert actual.stdout.splitlines() == expected_protected, (expected, actual.stdout, actual.stderr)
    assert expected[1] == "11 10" and expected[3] == "1030 1030"
    assert expected[5:7] == ["2056 1792", "2048 2048 1"]
    assert expected[7].startswith("16 16 ") and expected[8:] == ["2048 2048", "21"]
    assert "WARNING in native method" not in actual.stdout + actual.stderr

    stable = staged.read_bytes()
    hook_source.write_bytes(source_bytes + b"\n")
    run(tool, "verify", *common, "--padding", "off", "--staged", staged, expected=1)
    hook_source.write_bytes(source_bytes)
    config.write_bytes(config_bytes + b"\n")
    run(tool, "verify", *common, "--padding", "off", "--staged", staged, expected=1)
    config.write_bytes(config_bytes)
    for prototype, wrong in (
        (b"jint mapped_mix", b"jlong mapped_mix"),
        (b"jintArray mapped_array", b"jint mapped_array"),
        (b"jobjectArray objects,", b"jint objects,"),
        (b"void mapped_record", b"jint mapped_record"),
    ):
        hook_source.write_bytes(source_bytes.replace(prototype, wrong))
        bad_abi = run(tool, "protect", *common, "--padding", "off", "--output", staged, expected=1)
        assert "Custom intrinsic signature mismatch" in bad_abi.stderr and staged.read_bytes() == stable, bad_abi.stderr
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
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#mix(II)I":"mapped()"}}', "C identifier"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#mix(II)I":"hook","IntrinsicLibrary#mix(II)I":"other"}}', "Duplicate"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env"}}}', "requires function and jniEnv"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":"true"}}}', "must be a boolean"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":true,"jniEnv":false}}}', "Duplicate"),
        (b'{"source":"hooks.c","mappings":{"IntrinsicLibrary#env(I)I":{"function":"mapped_env","jniEnv":true,"unknown":1}}}', "Unknown"),
        (config_bytes + b" {}", None),
        (b" " * (64 * 1024 + 1), "byte limit"),
    ]
    invalid_signatures = ["(V)V", "([V)V", "()[V", "()", "(I", "()VV", "(I))I", "(L;)I", "(L/foo;)I",
                          "(Lfoo/;)I", "(Lfoo//Bar;)I", "(Ljava.lang.String;)I", "(Ljava/lang/Object)I",
                          "()Ljava/lang/Object", "()[L;", "(Qfoo;)I", "([)I", "(Lfoo/[Bar;)V"]
    invalid_descriptors = [(desc, "Invalid custom intrinsic method signature") for desc in invalid_signatures]
    invalid_descriptors += [
        ("(" + "J" * 128 + ")V", "JVM argument slots"),
        ("(" + "[" * 256 + "I)V", "JVM array dimensions"),
        ("()" + "[" * 256 + "I", "JVM array dimensions"),
    ]
    for descriptor, message in invalid_descriptors:
        invalid = {"source": hook_source.name, "mappings": {"IntrinsicLibrary#test" + descriptor: "hook"}}
        invalid_cases.append((json.dumps(invalid).encode(), message))
    for invalid, message in invalid_cases:
        config.write_bytes(invalid)
        failure = run(tool, "protect", *common, "--emit-c", "--output", emitted, expected=1)
        if message:
            assert message in failure.stderr, failure.stderr

    max_slots = "(" + "J" * 127 + "[D)V"
    max_dimensions = "(" + "[" * 255 + "I)Ljava/lang/Void;"
    config.write_text(json.dumps({"source": hook_source.name, "mappings": {
        "IntrinsicLibrary#maxSlots" + max_slots: "max_slots",
        "IntrinsicLibrary#maxDimensions" + max_dimensions: "max_dimensions",
    }}), encoding="utf-8")
    run(tool, "protect", *common, "--emit-c", "--output", emitted)
    c = emitted.read_text(encoding="utf-8")
    assert "_Generic(&max_slots, void (*)(" + "jlong, " * 127 + "jdoubleArray)" in c
    assert "_Generic(&max_dimensions, jobject (*)(jobjectArray)" in c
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
