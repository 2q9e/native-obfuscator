#!/usr/bin/env python3
"""Compare VM exception dispatch with original JVM execution and ordinary JNI."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixtures = Path(__file__).parent
classpath = tool.parent.parent / "lib" / "*"
selected = {
    "VmExceptionFixture#vmDistinct(II[I)I",
    "VmExceptionFixture#vmIdentity(Ljava/lang/RuntimeException;I)Ljava/lang/Throwable;",
    "VmExceptionFixture#vmUncaught(Ljava/lang/RuntimeException;)V",
    "VmExceptionFixture#vmNested([IJJ)J",
    "VmExceptionFixture#vmOwnedLoop([Ljava/lang/Object;Ljava/lang/RuntimeException;I)Ljava/lang/Object;",
    "VmExceptionFixture#vmAllocation(I)I",
    "VmExceptionBytecode#vmBackward(Ljava/lang/RuntimeException;I)Ljava/lang/RuntimeException;",
    "VmExceptionBytecode#vmPriority(Ljava/lang/RuntimeException;)I",
}

with tempfile.TemporaryDirectory(prefix="native-obfuscator-vm-exceptions-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    run(jdk / "javac", "--release", "21", "-cp", classpath, "-d", work, fixtures / "GenerateVmExceptionChecks.java")
    run(jdk / "java", "-cp", f"{work}{os.pathsep}{classpath}", "GenerateVmExceptionChecks", work)
    run(jdk / "javac", "--release", "21", "-cp", work, "-d", work, fixtures / "VmExceptionFixture.java")
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VmExceptionFixture",
        "-C", work, "VmExceptionFixture.class", "-C", work, "VmExceptionBytecode.class")
    expected = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    includes = [part for method in sorted(selected) for part in ("--include", method)]
    common = ["--input", original, *includes, "--padding", "off"]
    for mode in ("jni", "stack", "register", "dual"):
        options = common if mode == "jni" else [*common, "--native-vm-seed", "42", "--native-vm-mode", mode]
        staged = work / (mode + ".jar")
        result = run(tool, "harden", *options, "--output", staged)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert {row["method"] for row in rows if row.get("result") == "selected"} == selected, mode
        virtualized = {row["method"] for row in rows if row.get("result") == "native-vm-selected"}
        assert virtualized == (set() if mode == "jni" else selected), (mode, virtualized)
        run(tool, "verify", *options, "--staged", staged)
        result = run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                     "-jar", staged, "native")
        assert result.stdout == expected and "WARNING" not in result.stderr, (mode, result)

print(f"{len(selected)} exception methods matched the JVM in ordinary JNI and all three VM modes.")
