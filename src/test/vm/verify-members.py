#!/usr/bin/env python3
"""Compare VM member bindings with ordinary JNI and Java."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    assert "WARNING in native method" not in result.stderr, result.stderr
    return result.stdout


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixture = Path(__file__).with_name("VmMemberFixture.java")
names = {"vmInstanceFields", "vmDispatch", "vmSymbolic", "vmCallback", "vmTypeCheck", "vmCast", "vmConcat",
         "vmLiteral", "vmAllocations", "vmThrow"}
java = [jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]

with tempfile.TemporaryDirectory(prefix="native-obfuscator-vm-members-") as directory:
    work = Path(directory)
    classes = work / "classes"
    run(jdk / "javac", "--release", "21", "-Xlint:all", "-Werror", "-d", classes, fixture)
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VmMemberFixture", "-C", classes, ".")
    expected = run(*java, "-jar", original)
    common = ["--input", original, "--include", "VmMemberFixture#vm*", "--padding", "off", "--native-string-seed", "42"]
    for mode in ("jni", "stack", "register", "dual"):
        options = common if mode == "jni" else [*common, "--native-vm-seed", "42", "--native-vm-mode", mode]
        staged = work / (mode + ".jar")
        records = [json.loads(line) for line in run(tool, "harden", *options, "--output", staged).splitlines()]
        decisions = {row["method"].split("#")[1].split("(")[0]: row for row in records if row.get("result") == "selected"}
        assert set(decisions) == names, decisions
        selected = {row["method"].split("#")[1].split("(")[0] for row in records if row.get("result") == "native-vm-selected"}
        assert selected == (set() if mode == "jni" else names), selected
        for name in ("vmInstanceFields", "vmDispatch", "vmLiteral"):
            assert decisions[name]["jvmBridges"]["instructions"] == 0
        assert decisions["vmSymbolic"]["jvmBridges"]["operations"]["fieldAccesses"] == 2
        if mode != "jni":
            assert decisions["vmAllocations"]["jvmBridges"]["operations"]["allocations"] == 3
        run(tool, "verify", *options, "--staged", staged)
        assert run(*java, "-jar", staged, "native") == expected
        with ZipFile(staged) as archive:
            images = [name for name in archive.namelist() if name.endswith((".class", ".so", ".dll", ".dylib"))]
            assert all(b"vm-encrypted-member-literal-" not in archive.read(name) for name in images), mode

print(f"VM JNI linkage matched ordinary JNI and Java across all modes ({len(names)} methods).")
