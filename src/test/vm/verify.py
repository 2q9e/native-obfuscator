#!/usr/bin/env python3
"""Compare the optional integer VM with the original JVM on a bounded fixture."""

import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile

tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixtures = Path(__file__).resolve().parent
classpath = tool.parent.parent / "lib" / "*"
seed = "18446744073709551615"


def run(*args, expected=0):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


def vm_methods(result):
    decisions = (json.loads(line) for line in result.stdout.splitlines())
    return {decision["method"] for decision in decisions if decision.get("result") == "native-vm-selected"}


def instruction_tables(path):
    source = path.read_text(encoding="utf-8")
    programs = re.findall(r"static const volatile uint32_t program\[\]\[2\] = \{(.*?)\};", source, re.S)
    tables = []
    for program in programs:
        words = [int(word) for pair in re.findall(r"\{(\d+)U, UINT32_C\((\d+)\)\}", program) for word in pair]
        assert len(words) >= 4, "VM instruction table is missing its instructions"
        tables.append(struct.pack(f"<{len(words)}I", *words))
    return tables


with tempfile.TemporaryDirectory(prefix="native-obfuscator-integer-vm-") as directory:
    work = Path(directory)
    run(jdk / "javac", "--release", "21", "-cp", classpath, "-d", work, fixtures / "GenerateVmChecks.java")
    run(jdk / "java", "-cp", f"{work}{os.pathsep}{classpath}", "GenerateVmChecks", work)
    run(jdk / "javac", "--release", "21", "-cp", work, "-d", work, fixtures / "VirtualFixture.java")
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VirtualFixture",
        "-C", work, "VirtualFixture.class", "-C", work, "StackFixture.class")
    selected = {
        "VirtualFixture#kernel(III)I", "VirtualFixture#vmBranch(II)I", "VirtualFixture#vmLoop(II)I",
        "VirtualFixture#vmPair(II)I", "VirtualFixture#vmDense(I)I", "VirtualFixture#vmSparse(II)I", "VirtualFixture#vmWide(JJI)J",
        "VirtualFixture#vmWideDivide(JJ)J", "VirtualFixture#vmWideRemainder(JJ)J", "VirtualFixture#vmDivide(II)I", "VirtualFixture#vmRemainder(II)I",
        *(f"VirtualFixture#vm{name}(I)I" for name in ("Byte", "Char", "Short", "Increment")),
        *(f"StackFixture#vm{name}(IIII)I" for name in
          ("Nop", "Pop", "Pop2", "Swap", "Dup", "DupX1", "DupX2", "Dup2", "Dup2X1", "Dup2X2")),
    }
    config = work / "vm.json"
    config.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": sorted(selected), "maxJvmBridgeInstructions": 0},
        "native": {"vmSeed": seed},
        "padding": {"count": 0},
    }), encoding="utf-8")
    common = ["--config", config]
    stage, replica = work / "stage.jar", work / "replica.jar"
    build = run(tool, "harden", *common, "--output", stage)
    assert vm_methods(build) == selected
    if platform.system() == "Linux":
        architecture = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
        target = architecture + "-linux"
        emitted = work / "vm.c"
        includes = [part for method in sorted(selected) for part in ("--include", method)]
        emit = [tool, "protect", "--input", original, *includes, "--max-jvm-bridge-instructions", "0",
                "--target", target, "--emit-c", "--output", emitted]
        run(*emit, "--native-vm-seed", seed)
        tables = instruction_tables(emitted)
        assert len(tables) == len(selected), "generated C is missing a VM instruction table"
        with ZipFile(stage) as jar:
            library, = (name for name in jar.namelist() if name.endswith(".so"))
            native_image = jar.read(library)
            assert all(table in native_image for table in tables), "linked library lost a VM instruction table"
        run(*emit, "--native-vm-seed", "17")
        assert instruction_tables(emitted) != tables, "VM instruction tables did not change with the seed"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmPair(II)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed)
        pair, = instruction_tables(emitted)
        assert len(pair) == 3 * 2 * 4, "two local loads should share one program row"
    run(tool, "verify", *common, "--staged", stage)
    run(tool, "protect", *common, "--output", replica)
    assert stage.read_bytes() == replica.read_bytes()
    native_opts = ["-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]
    baseline = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    output = run(jdk / "java", *native_opts, "-jar", stage, "native")
    assert output.stdout == baseline and "WARNING in native method" not in output.stderr
    run(tool, "protect", *common, "--native-vm-seed", "17", "--output", replica)
    assert stage.read_bytes() != replica.read_bytes()
    reseeded = run(jdk / "java", *native_opts, "-jar", replica, "native")
    assert reseeded.stdout == baseline and "WARNING in native method" not in reseeded.stderr
    rejected = work / "rejected.jar"
    failed = run(tool, "harden", *common, "--include", "VirtualFixture#unsupportedCall(I)I", "--output", rejected, expected=1)
    assert not rejected.exists() and '"result":"rejected"' in failed.stdout
    assert not vm_methods(failed)
    run(tool, "protect", *common, "--native-flow-seed", "1", "--output", rejected, expected=2)
    assert not rejected.exists()

print("Integer VM matched JVM behavior for 25 kernels across two seeds and reproduced its staged JAR.")
