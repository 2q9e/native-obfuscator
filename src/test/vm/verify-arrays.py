#!/usr/bin/env python3
"""Compare array and reference execution across the JVM, ordinary JNI, and all VM modes."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result


tool = Path(sys.argv[1]).resolve()
jdk = Path(os.environ["JAVA_HOME"]) / "bin"
fixture = Path(__file__).with_name("VmArrayFixture.java")
selected = {
    "vmBoolean([ZII)Z", "vmByte([BII)I", "vmChar([CII)I", "vmShort([SII)I",
    "vmInt([III)I", "vmLong([JIJ)J", "vmFloat([FIF)F", "vmDouble([DID)D",
    "vmStoreOrder([III)V", "vmLoop([I[II)I", "vmSame([I[I)Z", "vmPresent([I)Z",
    "vmOnlyNull(I)I", "vmInstance([II)I",
    "vmBorrowed(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", "vmReceiver()LVmArrayFixture;",
    "vmString([Ljava/lang/String;I)Ljava/lang/String;", "vmJoinedArray([Ljava/lang/String;[Ljava/lang/Object;I)Ljava/lang/Object;",
    "vmNested([[JIIJ)J", "vmObjectStore([Ljava/lang/Object;ILjava/lang/Object;)V", "vmNestedStore([[II[I)V",
    "vmAllocationLength(I)I", "vmAllocationResult(IJ)[J", "vmOwnedLoop([Ljava/lang/Object;I)Ljava/lang/Object;",
    "vmAllocationLoop(I)I", "vmMixedLoop([Ljava/lang/Object;I)Ljava/lang/Object;",
}
selected = {"VmArrayFixture#" + signature for signature in selected}
constructors = {
    "VmArrayFixture#vmConstructValue(JI)Ljava/lang/Object;": (2, 2),
    "VmArrayFixture#vmConstructString([CII)Ljava/lang/String;": (1, 2),
    "VmArrayFixture#vmConstructNarrow()Ljava/lang/Object;": (1, 1),
}
selected.update(constructors)

with tempfile.TemporaryDirectory(prefix="native-obfuscator-vm-arrays-") as directory:
    work = Path(directory)
    original = work / "original.jar"
    run(jdk / "javac", "--release", "21", "-d", work, fixture)
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VmArrayFixture", "-C", work, "VmArrayFixture.class")
    expected = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    includes = [part for method in sorted(selected) for part in ("--include", method)]
    common = ["--input", original, *includes, "--padding", "off"]
    for mode in ("jni", "stack", "register", "dual"):
        options = common if mode == "jni" else [*common, "--max-jvm-bridge-instructions", "12",
            "--native-vm-seed", "42", "--native-vm-mode", mode]
        staged = work / (mode + ".jar")
        result = run(tool, "harden", *options, "--output", staged)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        assert {row["method"] for row in rows if row.get("result") == "selected"} == selected, mode
        virtualized = {row["method"] for row in rows if row.get("result") == "native-vm-selected"}
        assert virtualized == (set() if mode == "jni" else selected), (mode, virtualized)
        if mode != "jni":
            bridges = {row["method"]: row["jvmBridges"] for row in rows if row.get("result") == "selected"}
            for method in selected - constructors.keys():
                assert bridges[method]["instructions"] == 0, (mode, method, bridges[method])
            for method, (count, bridge_count) in constructors.items():
                footprint = bridges[method]
                assert footprint["methods"] == bridge_count, (mode, method, footprint)
                assert footprint["operations"]["allocations"] == footprint["operations"]["constructorCalls"] == count, (
                    mode, method, footprint)
        run(tool, "verify", *options, "--staged", staged)
        result = run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
                     "-jar", staged, "native")
        assert result.stdout == expected and "WARNING in native method" not in result.stderr, (mode, result)

    unsupported = {
        "VmArrayFixture#unsupportedObjectAllocation(I)Ljava/lang/Object;",
        "VmArrayFixture#unsupportedMonitor(Ljava/lang/Object;)I",
    }
    includes = [part for method in sorted(unsupported) for part in ("--include", method)]
    analysis = run(tool, "analyze", "--input", original, *includes, "--native-vm-seed", "42", "--unsupported", "retain")
    rows = [json.loads(line) for line in analysis.stdout.splitlines()]
    retained = {row["method"]: row["reason"] for row in rows if row.get("result") == "retained"}
    assert set(retained) == unsupported, rows

    classpath = tool.parent.parent / "lib" / "*"
    malformed = work / "malformed.jar"
    run(jdk / "javac", "--release", "21", "-cp", classpath, "-d", work, fixture.with_name("GenerateVmArrayChecks.java"))
    run(jdk / "java", "-cp", f"{work}{os.pathsep}{classpath}", "GenerateVmArrayChecks", work)
    run(jdk / "jar", "--create", "--file", malformed, "-C", work, "MalformedVmArrays.class")
    checked = run(tool, "analyze", "--input", malformed, "--include", "MalformedVmArrays#*",
                  "--native-vm-seed", "42", "--unsupported", "retain")
    rows = [json.loads(line) for line in checked.stdout.splitlines()]
    retained = {row["method"] for row in rows if row.get("result") == "retained" and "verification failed" in row["reason"]}
    assert retained == {"MalformedVmArrays#wrongArray([Z)I",
                        "MalformedVmArrays#wrongReturn(Ljava/lang/Object;)Ljava/lang/String;"}, rows

print(f"Array and reference methods matched the JVM in JNI and all three VM modes ({len(selected)} methods).")
