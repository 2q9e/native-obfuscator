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


def expect_vm_policy_mismatch(staged, *options):
    result = run(tool, "verify", *options, "--staged", staged, expected=1)
    assert "mismatched staged VM options" in result.stdout + result.stderr


def instruction_tables(path, mode="stack"):
    source = path.read_text(encoding="utf-8")
    table_name = "register_program" if mode == "register" else "program"
    table_pattern = rf"static const volatile uint32_t {table_name}\[\]\[2\] = \{{(.*?)\}};"
    row_pattern = r"\{UINT32_C\((\d+)\), UINT32_C\((\d+)\)\}"
    programs = re.findall(table_pattern, source, re.S)
    tables = []
    for program in programs:
        words = [int(word) for row in re.findall(row_pattern, program) for word in row]
        assert len(words) >= 2, "VM instruction table is missing its instructions"
        tables.append(struct.pack(f"<{len(words)}I", *words))
    return tables


def check_backend_routing(work):
    source = work / "RoutingFixture.java"
    source.write_text("""
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.CLASS) @interface RunInVm {}
@Retention(RetentionPolicy.RUNTIME) @interface DirectJni {}

public class RoutingFixture {
    @RunInVm static int scoreStack(int x) { return x + 5; }
    @RunInVm static int scoreRegister(int x) { return x * 7; }
    @RunInVm static int scoreDual(int x) { return x ^ 19; }
    @RunInVm @DirectJni static int scoreDenied(int x) { return x - 17; }
    @RunInVm static int scoreGlobDenied(int x) { return x & 27; }
    static int scoreUnmarked(int x) { return x | 9; }

    public static void main(String[] args) {
        int total = 0;
        for (int i = 0; i < 129; i++) {
            total = total * 31 + scoreStack(i) + scoreRegister(i) + scoreDual(i)
                + scoreDenied(i) + scoreGlobDenied(i) + scoreUnmarked(i) + MarkedGroup.score(i);
        }
        System.out.println(total);
    }
}

@RunInVm class MarkedGroup {
    static int score(int x) { return x >>> 2; }
}
""", encoding="utf-8")
    classes = work / "routing-classes"
    run(jdk / "javac", "--release", "21", "-d", classes, source)
    original, protected, replica = (work / f"routing-{name}.jar" for name in ("original", "protected", "replica"))
    run(jdk / "jar", "--create", "--file", original, "--main-class", "RoutingFixture", "-C", classes, ".")
    config = work / "routing.json"
    config.write_text(json.dumps({
        "files": {"input": str(original)},
        "selection": {"include": ["RoutingFixture#score*", "MarkedGroup#score*"]},
        "native": {
            "vmSeed": seed,
            "vmIncludeAnnotation": "RunInVm",
            "vmExcludeAnnotation": "DirectJni",
            "vmAnnotationMatch": "simple",
            "vmExclude": ["RoutingFixture#scoreGlobDenied*"],
            "vmDualRatio": 100,
            "vmBackend": ["register=RoutingFixture#score*", "stack=RoutingFixture#scoreStack(I)I",
                          "dual=RoutingFixture#scoreDual(I)I"],
        },
        "padding": {"count": 1},
    }), encoding="utf-8")
    options = ["--config", config]

    def routed(result):
        return {row["method"]: row["reason"].split("(")[1][:-1]
                for row in map(json.loads, result.stdout.splitlines())
                if row.get("result") in ("native-vm-eligible", "native-vm-selected")}

    expected = {
        "RoutingFixture#scoreStack(I)I": "stack",
        "RoutingFixture#scoreRegister(I)I": "register",
        "RoutingFixture#scoreDual(I)I": "dual",
        "MarkedGroup#score(I)I": "dual",
    }
    assert routed(run(tool, "analyze", *options)) == expected
    assert routed(run(tool, "harden", *options, "--output", protected)) == expected
    run(tool, "verify", *options, "--staged", protected)
    run(tool, "protect", *options, "--output", replica)
    assert protected.read_bytes() == replica.read_bytes()
    assert run(jdk / "java", "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED",
               "-jar", protected).stdout == run(jdk / "java", "-jar", original).stdout
    expect_vm_policy_mismatch(protected, *options, "--native-vm-include-annotation", "DifferentMarker")
    expect_vm_policy_mismatch(protected, *options, "--native-vm-backend", "stack=RoutingFixture#score*")
    expected["MarkedGroup#score(I)I"] = "stack"
    assert routed(run(tool, "analyze", *options, "--native-vm-dual-ratio", "0")) == expected
    for extra in (["--native-vm-backend", "unknown=RoutingFixture#*"],
                  ["--native-vm-backend", "register="], ["--native-vm-dual-ratio", "101"],
                  ["--compare-native-vm"]):
        run(tool, "analyze", *options, *extra, expected=2)


with tempfile.TemporaryDirectory(prefix="native-obfuscator-integer-vm-") as directory:
    work = Path(directory)
    check_backend_routing(work)
    run(jdk / "javac", "--release", "21", "-cp", classpath, "-d", work, fixtures / "GenerateVmChecks.java")
    run(jdk / "java", "-cp", f"{work}{os.pathsep}{classpath}", "GenerateVmChecks", work)
    run(jdk / "javac", "--release", "21", "-cp", work, "-d", work, fixtures / "VirtualFixture.java")
    original = work / "original.jar"
    run(jdk / "jar", "--create", "--file", original, "--main-class", "VirtualFixture",
        "-C", work, "VirtualFixture.class", "-C", work, "StackFixture.class")
    selected = {
        "VirtualFixture#kernel(III)I", "VirtualFixture#vmBranch(II)I", "VirtualFixture#vmLoop(II)I",
        "VirtualFixture#vmPair(II)I", "VirtualFixture#vmStoreResult(II)I",
        "VirtualFixture#vmDeferredLoad(III)I", "VirtualFixture#vmLoadBeforeIncrement(I)I",
        "VirtualFixture#vmLoadBeforeBranch(II)I",
        "VirtualFixture#vmSubtractLiteral(I)I", "VirtualFixture#vmBranchOperand(II)I",
        "VirtualFixture#vmShiftLiteral(J)J",
        "VirtualFixture#vmConstant()I", "VirtualFixture#vmDense(I)I",
        "VirtualFixture#vmSparse(II)I", "VirtualFixture#vmWide(JJI)J",
        "VirtualFixture#vmWideDivide(JJ)J", "VirtualFixture#vmWideRemainder(JJ)J", "VirtualFixture#vmDivide(II)I", "VirtualFixture#vmRemainder(II)I",
        "VirtualFixture#vmInstance(IJ)J", "VirtualFixture#vmSynchronized(I)I", "VirtualFixture#vmVoid(I)V",
        "VirtualFixture#vmStateful(JFDI)J", "VirtualFixture#vmInstanceState(I)J",
        *(f"VirtualFixture#vm{name}(I)I" for name in ("Byte", "Char", "Short", "Increment")),
        *(f"StackFixture#vm{name}(IIII)I" for name in
          ("Nop", "Pop", "Pop2", "Swap", "Dup", "DupX1", "DupX2", "Dup2", "Dup2X1", "Dup2X2")),
        *(f"StackFixture#vmWide{name}(JDII)J" for name in
          ("Pop2", "DupX2", "Dup2", "Dup2X1", "Dup2X2Bottom", "Dup2X2Top", "Dup2X2Both")),
        "StackFixture#vmRawReturnZ(I)Z", "StackFixture#vmRawReturnB(I)B",
        "StackFixture#vmRawReturnC(I)C", "StackFixture#vmRawReturnS(I)S",
        "StackFixture#vmExtraInt(II)I", "StackFixture#vmExtraLong(JD)J", "StackFixture#vmExtraVoid(I)V",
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
    native_opts = ["-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED"]
    baseline = run(jdk / "java", "-Xverify:all", "-jar", original).stdout
    ratio_options = [*common, "--native-vm-ratio", "50"]
    ratio_stage, ratio_replica = work / "ratio-stage.jar", work / "ratio-replica.jar"
    ratio_build = run(tool, "harden", *ratio_options, "--output", ratio_stage)
    ratio_selected = vm_methods(ratio_build)
    assert ratio_selected < selected and ratio_selected, (len(ratio_selected), len(selected))
    assert any(line.get("result") == "native-vm-skipped" for line in
               (json.loads(row) for row in ratio_build.stdout.splitlines()))
    run(tool, "verify", *ratio_options, "--staged", ratio_stage)
    run(tool, "protect", *ratio_options, "--output", ratio_replica)
    assert ratio_stage.read_bytes() == ratio_replica.read_bytes(), "VM ratio selection was not reproducible"
    run(tool, "verify", *common, "--staged", ratio_stage, expected=1)
    run(tool, "harden", *common, "--native-vm-ratio", "101", "--output", work / "invalid-ratio.jar", expected=2)
    mixed_options = [*common, "--native-vm-ratio", "50", "--native-vm-register-ratio", "50"]
    mixed_stage = work / "mixed.jar"
    mixed_build = run(tool, "harden", *mixed_options, "--output", mixed_stage)
    assert vm_methods(mixed_build) == ratio_selected
    mixed_modes = {row["reason"] for row in map(json.loads, mixed_build.stdout.splitlines())
                   if row.get("result") == "native-vm-selected"}
    assert mixed_modes == {"numeric virtual machine (stack)", "numeric virtual machine (register)"}, mixed_modes
    run(tool, "verify", *mixed_options, "--staged", mixed_stage)
    run(tool, "verify", *ratio_options, "--staged", mixed_stage, expected=1)
    run(tool, "protect", *mixed_options, "--output", ratio_replica)
    assert mixed_stage.read_bytes() == ratio_replica.read_bytes()
    assert run(jdk / "java", *native_opts, "-jar", mixed_stage, "native").stdout == baseline
    run(tool, "analyze", *common, "--native-vm-register-ratio", "50", "--native-vm-mode", "stack", expected=2)

    jni_only = "VirtualFixture#unsupportedCall(I)I"
    pair = "VirtualFixture#vmPair(II)I"
    member = "VirtualFixture#vmStateful(JFDI)J"
    volatile_member = "VirtualFixture#unsupportedVolatile()I"
    coverage = run(tool, "analyze", "--input", original, "--compare-native-vm", "--native-vm-seed", seed,
                   "--include", pair, "--include", jni_only, "--include", member, "--include", volatile_member)
    *methods, summary = map(json.loads, coverage.stdout.splitlines())
    compared = {row["method"]: row for row in methods}
    assert summary["status"] == "native-coverage-compared"
    assert summary["bothEligible"] == 3 and summary["jniOnly"] == 1, summary
    assert compared[pair]["vm"]["result"] == "eligible" and "bridges" in compared[pair]["jni"]
    assert compared[jni_only]["vm"]["result"] == "retained"
    assert compared[jni_only]["vm"]["reason"] in summary["vmRejections"]
    assert compared[member]["vm"]["result"] == "eligible"
    assert compared[volatile_member]["vm"]["result"] == "eligible"
    assert compared[volatile_member]["vm"]["bridges"]["operations"]["fieldAccesses"] == 1

    encrypted_options = [*common, "--native-string-seed", "42"]
    encrypted = work / "vm-encrypted.jar"
    result = run(tool, "harden", *encrypted_options, "--output", encrypted)
    assert vm_methods(result) == selected
    assert any(row.get("method") == member and row.get("result") == "native-lookup-protected"
               for row in map(json.loads, result.stdout.splitlines()))
    run(tool, "verify", *encrypted_options, "--staged", encrypted)
    assert run(jdk / "java", *native_opts, "-jar", encrypted, "native").stdout == baseline
    with ZipFile(encrypted) as archive:
        image = archive.read(next(name for name in archive.namelist() if name.endswith((".so", ".dll", ".dylib"))))
        assert b"vmMemberNumericContributions" not in image

    zero_config = work / "vm-ratio-zero.json"
    zero_settings = json.loads(config.read_text(encoding="utf-8"))
    zero_settings["native"]["vmRatio"] = 0
    zero_config.write_text(json.dumps(zero_settings), encoding="utf-8")
    zero_options = ["--config", zero_config]
    zero_stage = work / "ratio-zero.jar"
    zero_build = run(tool, "harden", *zero_options, "--output", zero_stage)
    assert not vm_methods(zero_build)
    run(tool, "verify", *zero_options, "--staged", zero_stage)
    assert run(jdk / "java", *native_opts, "-jar", zero_stage, "native").stdout == baseline
    missing_seed = run(tool, "analyze", "--input", original, "--include", "VirtualFixture#vmLoop(II)I",
                       "--native-vm-lazy-decrypt", expected=2)
    assert "requires --native-vm-seed" in missing_seed.stderr
    for mode in ("stack", "register", "dual"):
        options = [*common, "--native-vm-mode", mode, "--native-vm-lazy-decrypt"]
        if mode == "dual":
            options += ["--native-string-seed", "42"]
        staged_lazy = work / f"{mode}-lazy.jar"
        assert vm_methods(run(tool, "harden", *options, "--output", staged_lazy)) == selected
        run(tool, "verify", *options, "--staged", staged_lazy)
        result = run(jdk / "java", *native_opts, "-jar", staged_lazy, "native")
        assert result.stdout == baseline and "WARNING in native method" not in result.stderr
        if mode == "stack":
            rejected = run(tool, "verify", *common, "--staged", staged_lazy, expected=1)
            assert "VM" in rejected.stdout or "VM" in rejected.stderr
            run(tool, "protect", *options, "--output", replica)
            assert staged_lazy.read_bytes() == replica.read_bytes()

    rotate = "--native-vm-rotate-dispatch"
    no_rotate = "--native-vm-no-rotate-dispatch"
    lazy = "--native-vm-lazy-decrypt"
    missing_seed = run(tool, "analyze", "--input", original, "--include", "VirtualFixture#vmLoop(II)I",
                       rotate, expected=2)
    assert "requires --native-vm-seed" in missing_seed.stderr
    expect_vm_policy_mismatch(stage, *common, no_rotate)

    # Exercise long loops, backward exception handlers and simultaneous calls to one interpreter.
    run(jdk / "javac", "--release", "21", "-cp", classpath, "-d", work,
        fixtures / "GenerateVmExceptionChecks.java")
    run(jdk / "java", "-cp", f"{work}{os.pathsep}{classpath}", "GenerateVmExceptionChecks", work)
    rotation_fixture = work / "VmRotationFixture.java"
    rotation_fixture.write_text("""
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class VmRotationFixture {
    static void vmReturn() {}

    public static void main(String[] args) throws Exception {
        if (Modifier.isNative(VmRotationFixture.class.getDeclaredMethod("vmReturn").getModifiers())
                != (args.length != 0)) throw new AssertionError("single-handler VM");
        vmReturn();

        int workers = 4;
        var start = new CyclicBarrier(workers);
        try (var pool = Executors.newFixedThreadPool(workers)) {
            var checks = new ArrayList<Future<Long>>();
            for (int worker = 0; worker < workers; worker++) {
                int offset = worker * 1009;
                checks.add(pool.submit(() -> {
                    start.await();
                    long checksum = 0;
                    for (int i = 0; i < 2000; i++) {
                        int limit = 24 + (i & 7);
                        checksum = checksum * 31 + VirtualFixture.vmLoop(offset + i, (i << 5) | limit);
                    }
                    return checksum;
                }));
            }
            for (var check : checks) System.out.println(check.get());
        }
        VirtualFixture.main(args);
        VmExceptionFixture.main(args);
    }
}
""", encoding="utf-8")
    run(jdk / "javac", "--release", "21", "-cp", work, "-d", work,
        fixtures / "VmExceptionFixture.java", rotation_fixture)
    rotation_input = work / "rotation-original.jar"
    rotation_classes = ("VirtualFixture", "StackFixture", "VmRotationFixture",
                        "VmExceptionFixture", "VmExceptionBytecode")
    run(jdk / "jar", "--create", "--file", rotation_input, "--main-class", "VmRotationFixture",
        *(part for name in rotation_classes for part in ("-C", work, name + ".class")))
    rotation_baseline = run(jdk / "java", "-Xverify:all", "-jar", rotation_input).stdout
    rotation_selected = selected | {
        "VmRotationFixture#vmReturn()V",
        "VmExceptionFixture#vmDistinct(II[I)I",
        "VmExceptionFixture#vmIdentity(Ljava/lang/RuntimeException;I)Ljava/lang/Throwable;",
        "VmExceptionFixture#vmUncaught(Ljava/lang/RuntimeException;)V",
        "VmExceptionFixture#vmNested([IJJ)J",
        "VmExceptionFixture#vmOwnedLoop([Ljava/lang/Object;Ljava/lang/RuntimeException;I)Ljava/lang/Object;",
        "VmExceptionFixture#vmAllocation(I)I",
        "VmExceptionBytecode#vmBackward(Ljava/lang/RuntimeException;I)Ljava/lang/RuntimeException;",
        "VmExceptionBytecode#vmPriority(Ljava/lang/RuntimeException;)I",
    }
    rotation_config = work / "vm-rotation.json"
    settings = json.loads(config.read_text(encoding="utf-8"))
    settings["files"]["input"] = str(rotation_input)
    settings["selection"] = {"include": sorted(rotation_selected)}
    rotation_config.write_text(json.dumps(settings), encoding="utf-8")
    for mode in ("stack", "register", "dual"):
        options = ["--config", rotation_config, "--native-vm-mode", mode]
        for encryption in ([], [lazy]):
            rotated = work / f"rotated-{mode}.jar"
            flags = [*options, *encryption, rotate]
            assert vm_methods(run(tool, "harden", *flags, "--output", rotated)) == rotation_selected
            run(tool, "verify", *flags, "--staged", rotated)
            result = run(jdk / "java", *native_opts, "-jar", rotated, "native")
            assert result.stdout == rotation_baseline and "WARNING" not in result.stderr, (mode, encryption, result)
            expect_vm_policy_mismatch(rotated, *options, *encryption, no_rotate)
            if encryption:
                expect_vm_policy_mismatch(rotated, *options, rotate)
            if mode == "dual":
                run(tool, "protect", *flags, "--output", replica)
                assert rotated.read_bytes() == replica.read_bytes(), ("dispatch rotation reproducibility", encryption)

    if platform.system() == "Linux":
        architecture = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine(), platform.machine())
        target = architecture + "-linux"
        emitted = work / "vm.c"
        includes = [part for method in sorted(selected) for part in ("--include", method)]
        emit = [tool, "protect", "--input", original, *includes, "--max-jvm-bridge-instructions", "0",
                "--target", target, "--emit-c", "--output", emitted]
        run(*emit, "--native-vm-seed", seed, no_rotate)
        tables = instruction_tables(emitted)
        assert len(tables) == len(selected), "generated C is missing a VM instruction table"
        source = emitted.read_text(encoding="utf-8")
        # The opt-out path keeps the plain switch and no chunk cipher; rotating dispatch is the default.
        assert "vm_program_chunk" not in source and "vm_dispatch_targets" not in source
        run(*emit, "--native-vm-seed", seed)
        assert "vm_dispatch_targets" in emitted.read_text(encoding="utf-8"), \
            "rotating, decoy-seeded dispatch must be the VM default"
        lazy_c = work / "vm-lazy.c"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmLoop(II)I",
            "--target", target, "--emit-c", "--output", lazy_c, "--native-vm-seed", seed,
            "--native-vm-mode", "dual", "--native-vm-lazy-decrypt")
        source = lazy_c.read_text(encoding="utf-8")
        parameters = re.findall(r"vm_cipher\[11\] = \{([^}]+)\}", source)
        assert len(parameters) == len(set(parameters)) == 2, "dual interpreters reused cipher material"
        assert source.count("vm_program_chunk(vm_cipher, vm_chunk + 1U, vm_stream);") == 2
        assert len(instruction_tables(lazy_c)[0]) > 8 * 2 * 4
        rotated_c = work / "vm-rotated.c"
        emit_rotated = [tool, "protect", "--input", original, "--include", "VirtualFixture#vmLoop(II)I",
                        "--target", target, "--emit-c", "--output", rotated_c, "--native-vm-mode", "dual",
                        lazy, rotate, "--native-vm-seed"]
        run(*emit_rotated, seed)
        source = rotated_c.read_text(encoding="utf-8")
        layouts = re.findall(r"void \*vm_dispatch_targets\[\] = \{([^}]+)\}", source)
        keys = re.findall(r"uint32_t vm_dispatch_state = UINT32_C\((\d+)\)", source)
        assert len(layouts) == len(set(keys)) == 2, "dual interpreters must initialize dispatch independently"
        for dispatch in source.split("switch (0) {")[1:]:
            assert dispatch.index("vm_dispatch_tag >=") < dispatch.index("vm_dispatch_slots[vm_dispatch_tag]")
            assert dispatch.index("vm_dispatch_slot == 0U") < dispatch.index("goto *vm_dispatch_targets[")
        assert source.count("vm_program_chunk(vm_cipher, vm_chunk + 1U, vm_stream);") == 2
        assert source.count("goto *vm_dispatch_targets[") == 2
        run(*emit_rotated, seed)
        assert rotated_c.read_text(encoding="utf-8") == source
        run(*emit_rotated, "17")
        assert re.findall(r"uint32_t vm_dispatch_state = UINT32_C\((\d+)\)",
                          rotated_c.read_text(encoding="utf-8")) != keys
        with ZipFile(stage) as jar:
            library, = (name for name in jar.namelist() if name.endswith(".so"))
            native_image = jar.read(library)
            assert all(table in native_image for table in tables), "linked library lost a VM instruction table"
        run(*emit, "--native-vm-seed", "17")
        assert instruction_tables(emitted) != tables, "VM instruction tables did not change with the seed"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmPair(II)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed)
        pair, = instruction_tables(emitted)
        assert len(pair) == 2 * 2 * 4, "both local loads and the subtraction should share one program row"
        reads = re.findall(r"\bencoded\[[01]\]", emitted.read_text(encoding="utf-8"))
        assert len(reads) == 1, "the fused subtraction and return should read only the opcode word"
    run(tool, "verify", *common, "--staged", stage)
    run(tool, "protect", *common, "--output", replica)
    assert stage.read_bytes() == replica.read_bytes()
    output = run(jdk / "java", *native_opts, "-jar", stage, "native")
    assert output.stdout == baseline and "WARNING in native method" not in output.stderr
    run(tool, "protect", *common, "--native-vm-seed", "17", "--output", replica)
    assert stage.read_bytes() != replica.read_bytes()
    reseeded = run(jdk / "java", *native_opts, "-jar", replica, "native")
    assert reseeded.stdout == baseline and "WARNING in native method" not in reseeded.stderr
    for mode in ("register", "dual"):
        options = [*common, "--native-vm-mode", mode]
        staged_mode = work / f"{mode}.jar"
        assert vm_methods(run(tool, "harden", *options, "--output", staged_mode)) == selected
        run(tool, "verify", *options, "--staged", staged_mode)
        run(tool, "protect", *options, "--output", replica)
        assert staged_mode.read_bytes() == replica.read_bytes()
        run(tool, "protect", *options, "--native-vm-seed", "17", "--output", replica)
        assert staged_mode.read_bytes() != replica.read_bytes()
        for artifact in (staged_mode, replica):
            result = run(jdk / "java", *native_opts, "-jar", artifact, "native")
            assert result.stdout == baseline and "WARNING in native method" not in result.stderr
        if platform.system() == "Linux":
            run(*emit, "--native-vm-seed", seed, "--native-vm-mode", mode)
            register_tables = instruction_tables(emitted, "register")
            assert len(register_tables) == len(selected)
            assert len(instruction_tables(emitted)) == (len(selected) if mode == "dual" else 0)
            source = emitted.read_text(encoding="utf-8")
            assert ("unsigned sp =" in source) == (mode == "dual")
            assert ("atomic_fetch_add_explicit" in source) == (mode == "dual")
            with ZipFile(staged_mode) as jar:
                library, = (name for name in jar.namelist() if name.endswith(".so"))
                image = jar.read(library)
                assert all(table in image for table in register_tables), "linked library lost a register instruction table"
    if platform.system() == "Linux":
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmPair(II)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed, "--native-vm-mode", "register")
        pair, = instruction_tables(emitted, "register")
        assert len(pair) == 2 * 2 * 4, "register arithmetic should name both input locals directly"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmStoreResult(II)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed, "--native-vm-mode", "register")
        stored, = instruction_tables(emitted, "register")
        assert len(stored) == len(pair), "register arithmetic should write the result local directly"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmDeferredLoad(III)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed, "--native-vm-mode", "register")
        deferred, = instruction_tables(emitted, "register")
        assert len(deferred) == 3 * 2 * 4, "the shift, XOR and return should each use a single register instruction"
        run(tool, "protect", "--input", original, "--include", "VirtualFixture#vmSubtractLiteral(I)I",
            "--target", target, "--emit-c", "--output", emitted, "--native-vm-seed", seed, "--native-vm-mode", "register")
        literal, = instruction_tables(emitted, "register")
        assert len(literal) == len(pair), "the literal should share the subtraction's register instruction"
        reads = re.findall(r"\bencoded\[[01]\]", emitted.read_text(encoding="utf-8"))
        assert len(reads) == 1, "the literal subtraction and return should read only the packed header"
    rejected = work / "rejected.jar"
    failed = run(tool, "harden", *common, "--include", "VirtualFixture#unsupportedCall(I)I", "--output", rejected, expected=1)
    assert not rejected.exists() and '"result":"rejected"' in failed.stdout
    assert not vm_methods(failed)
    run(tool, "protect", *common, "--native-flow-seed", "1", "--output", rejected, expected=2)
    assert not rejected.exists()

    # Exercise the float and double opcodes and conversions on edge and seeded random values.
    numeric = work / "numeric-original.jar"
    numeric_methods = {
        "NumericFixture#vmFloatArithmetic(FFI)F", "NumericFixture#vmDoubleArithmetic(DDI)D",
        "NumericFixture#vmFloatOrder(FF)I", "NumericFixture#vmDoubleOrder(DD)I",
        "NumericFixture#vmIntToFloat(I)F", "NumericFixture#vmIntToDouble(I)D",
        "NumericFixture#vmLongToFloat(J)F", "NumericFixture#vmLongToDouble(J)D",
        "NumericFixture#vmFloatToInt(F)I", "NumericFixture#vmFloatToLong(F)J",
        "NumericFixture#vmDoubleToInt(D)I", "NumericFixture#vmDoubleToLong(D)J",
        "NumericFixture#vmFloatToDouble(F)D", "NumericFixture#vmDoubleToFloat(D)F",
        "NumericFixture#vmInternalFloat(I)I", "NumericFixture#vmInternalDouble(J)J",
        "StackFixture#vmRawReturnZ(I)Z", "StackFixture#vmRawReturnB(I)B",
        "StackFixture#vmRawReturnC(I)C", "StackFixture#vmRawReturnS(I)S",
    }
    run(jdk / "javac", "--release", "21", "-cp", work, "-d", work, fixtures / "NumericFixture.java")
    run(jdk / "jar", "--create", "--file", numeric, "--main-class", "NumericFixture",
        "-C", work, "NumericFixture.class", "-C", work, "StackFixture.class")
    numeric_config = work / "numeric-vm.json"
    numeric_config.write_text(json.dumps({
        "files": {"input": str(numeric)},
        "selection": {"include": sorted(numeric_methods), "maxJvmBridgeInstructions": 0},
        "native": {"vmSeed": seed},
        "padding": {"count": 0},
    }), encoding="utf-8")
    numeric_baseline = run(jdk / "java", "-Xverify:all", "-jar", numeric).stdout
    numeric_common = ["--config", numeric_config]
    for mode in ("stack", "register", "dual"):
        options = [*numeric_common, "--native-vm-mode", mode]
        staged_numeric = work / f"numeric-{mode}.jar"
        result = run(tool, "harden", *options, "--output", staged_numeric)
        assert vm_methods(result) == numeric_methods
        run(tool, "verify", *options, "--staged", staged_numeric)
        actual = run(jdk / "java", *native_opts, "-jar", staged_numeric).stdout
        assert actual == numeric_baseline, (mode, actual, numeric_baseline)

print(f"Stack, register and dual VMs matched {len(selected)} integer kernels and {len(numeric_methods)} numeric kernels across two seeds.")
print(f"Rotated dispatch matched the JVM for {len(rotation_selected)} methods, including concurrent calls and exception transfers.")
