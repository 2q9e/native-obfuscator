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


def run(*args, expected=0):
    result = subprocess.run(args, text=True, capture_output=True, timeout=90)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


with tempfile.TemporaryDirectory(prefix="native-obfuscator-integer-vm-") as directory:
    work = Path(directory)
    source = work / "VirtualFixture.java"
    source.write_text("""\
public final class VirtualFixture {
    static int kernel(int a, int b, int shift) {
        return -((a + b) * 0x76543210 ^ (a >> shift)) + (b >>> shift) - (a << shift)
            + (a & b) - (a | b);
    }

    static int branch(int x) { return x < 0 ? 1 : -2; }

    public static void main(String[] args) throws Exception {
        boolean expectedNative = args.length == 1;
        var method = VirtualFixture.class.getDeclaredMethod("kernel", int.class, int.class, int.class);
        if (java.lang.reflect.Modifier.isNative(method.getModifiers()) != expectedNative)
            throw new AssertionError("unexpected JNI declaration");
        long checksum = 0;
        for (int value : new int[]{0, -1, Integer.MIN_VALUE, Integer.MAX_VALUE})
            for (int shift = -33; shift <= 33; shift++)
                checksum = checksum * 31 + kernel(value, ~value, shift);
        var random = new java.util.Random(42);
        for (int i = 0; i < 40000; i++)
            checksum = checksum * 31 + kernel(random.nextInt(), random.nextInt(), random.nextInt());
        System.out.println(checksum);
    }
}
""", encoding="utf-8")
    run(jdk / "javac", "--release", "21", "-d", work, source)
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VirtualFixture",
        "-C", work, "VirtualFixture.class")
    config = work / "vm.json"
    config.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": ["VirtualFixture#kernel(III)I"], "maxJvmBridgeInstructions": 0},
        "native": {"vmSeed": "18446744073709551615"},
        "padding": {"count": 0},
    }), encoding="utf-8")
    common = ["--config", config]
    stage, replica = work / "stage.jar", work / "replica.jar"
    build = run(tool, "harden", *common, "--output", stage)
    assert any(json.loads(line).get("result") == "native-vm-selected" for line in build.stdout.splitlines())
    if platform.system() == "Linux":
        architecture = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
        target = architecture + "-linux"
        emitted = work / "vm.c"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#kernel(III)I",
            "--native-vm-seed", "18446744073709551615", "--target", target, "--emit-c", "--output", emitted)
        program = re.search(r"static const volatile uint32_t program\[\]\[2\] = \{(.*?)\};",
                            emitted.read_text(encoding="utf-8"), re.S)
        assert program, "generated C is missing the VM instruction table"
        words = [int(word) for pair in re.findall(r"\{(\d+)U, UINT32_C\((\d+)\)\}", program[1]) for word in pair]
        assert len(words) >= 4
        with ZipFile(stage) as jar:
            library, = (name for name in jar.namelist() if name.endswith(".so"))
            assert struct.pack(f"<{len(words)}I", *words) in jar.read(library), "linked library lost its VM instruction table"
    run(tool, "verify", *common, "--staged", stage)
    run(tool, "protect", *common, "--output", replica)
    assert stage.read_bytes() == replica.read_bytes()
    native_opts = ["-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]
    baseline = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    output = run(jdk / "java", *native_opts, "-jar", stage, "native")
    assert output.stdout == baseline and "WARNING in native method" not in output.stderr
    run(tool, "protect", *common, "--native-vm-seed", "17", "--output", replica)
    assert stage.read_bytes() != replica.read_bytes()
    assert run(jdk / "java", *native_opts, "-jar", replica, "native").stdout == baseline
    rejected = work / "rejected.jar"
    failed = run(tool, "harden", *common, "--include", "VirtualFixture#branch(I)I", "--output", rejected, expected=1)
    assert not rejected.exists() and '"result":"rejected"' in failed.stdout
    assert not any(json.loads(line).get("result") == "native-vm-selected" for line in failed.stdout.splitlines())
    run(tool, "protect", *common, "--native-flow-seed", "1", "--output", rejected, expected=2)
    assert not rejected.exists()

print("Integer VM matched JVM behavior on 40,268 inputs and reproduced its staged JAR.")
