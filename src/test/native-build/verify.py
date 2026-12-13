#!/usr/bin/env python3
"""Exercise native compilation limits and preset scoping through the installed CLI."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[3]


def run(argv, expected=0, env=None, cwd=None):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=90, env=env, cwd=cwd)
    if result.returncode != expected:
        raise AssertionError(
            f"Expected exit {expected}, got {result.returncode} for {argv}\n{result.stdout}\n{result.stderr}"
        )
    return result


def limits(tool, common, work, original, java):
    output = work / "budget.jar"
    placeholder = b"prior artifact"
    output.write_bytes(placeholder)
    for action in ("protect", "harden"):
        result = run([tool, action, *common, "--output", output, "--max-native-bytes", "1"], expected=1)
        assert "Native library size limit exceeded" in result.stderr and "(limit 1)" in result.stderr
        assert output.read_bytes() == placeholder and not list(work.glob(".native-obfuscator-stage-*"))

    wait_compiler = work / "wait-compiler"
    wait_compiler.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")
    wait_compiler.chmod(0o700)
    result = run([tool, "protect", *common, "--output", output, "--native-timeout-seconds", "1"],
                 expected=1, env={**os.environ, "CC": str(wait_compiler)})
    assert "timed out after 1 second" in result.stderr and output.read_bytes() == placeholder
    result = run([tool, "protect", *common, "--output", output, "--native-timeout-seconds", "0"], expected=2)
    assert "--native-timeout-seconds must be a positive integer" in result.stderr

    command = [tool, "protect", *common, "--output", output]
    run(command)
    with zipfile.ZipFile(output) as archive:
        library, = (item for item in archive.infolist() if item.filename.endswith((".so", ".dylib")))
    run([*command, "--max-native-bytes", str(library.file_size)])
    result = run([*command, "--require-llvm-change"], expected=2)
    assert "--require-llvm-change needs an LLVM protection profile and toolchain" in result.stderr
    assert execute(java, output) == original
    reject_mismatched_library(tool, common, output, library.filename, work)
    first = output.read_bytes()
    if library.filename.endswith(".dylib"):
        result = run([*command, "--report-native-sizes"], expected=2)
        assert "--report-native-sizes requires at least one Linux JAR target" in result.stderr
        assert output.read_bytes() == first
    else:
        result = run([*command, "--report-native-sizes"])
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        sizes = [row["nativeBytes"] for row in rows if row["result"] == "native-size"]
        assert len(sizes) == 1 and sizes[0] > 0, rows
        with zipfile.ZipFile(output) as with_sizes:
            with zipfile.ZipFile(io.BytesIO(first)) as without_sizes:
                assert with_sizes.read(library.filename) == without_sizes.read(library.filename)

    timeout_retries(tool, common, work, output, original, java, wait_compiler)
    target_optimization(tool, common, work, output, library.filename.split("/")[-2], original, java)


def recording_compiler(work, name, real_compiler):
    compiler = work / name
    log = work / f"{name}-flags.jsonl"
    compiler.write_text("""#!/usr/bin/env python3
import json
import os
import sys

with open(os.environ["FLAG_LOG"], "a", encoding="utf-8") as log:
    print(json.dumps(sys.argv[1:]), file=log)
os.execvp(os.environ["REAL_CC"], [os.environ["REAL_CC"], *sys.argv[1:]])
""", encoding="utf-8")
    compiler.chmod(0o700)
    env = {**os.environ, "CC": str(compiler), "FLAG_LOG": str(log), "REAL_CC": real_compiler}
    return compiler, log, env


def target_optimization(tool, common, work, output, target, original, java):
    _, log, env = recording_compiler(work, "recording-compiler", os.environ.get("CC", "cc"))
    command = [tool, "protect", *common, "--output", output, "--native-target-optimization"]
    run([*command, f"{target}=size"], env=env)
    flags = [json.loads(line) for line in log.read_text().splitlines()]
    assert flags and all("-Os" in args and "-O2" not in args and "-fno-fast-math" in args for args in flags), flags
    assert execute(java, output) == original
    sized = output.read_bytes()
    config = work / "target-optimization.json"
    config.write_text(json.dumps({"native": {"targetOptimization": [f"{target}=size"]}}), encoding="utf-8")
    run([tool, "protect", *common, "--output", output, "--config", config], env=env)
    assert output.read_bytes() == sized
    for extra in ([f"{target}=invalid"], [f"{target}=size", "--native-target-optimization", f"{target}=speed"]):
        run([*command, *extra], expected=2, env=env)
        assert output.read_bytes() == sized


def timeout_retries(tool, common, work, output, original, java, wait_compiler):
    compiler = work / "retry-compiler"
    compiler.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import subprocess
import sys

log = Path(os.environ["RETRY_LOG"])
first = not log.exists()
args = sys.argv[1:]
output = Path(args[args.index("-o") + 1])
with log.open("a", encoding="utf-8") as record:
    record.write(str(output) + "\\n")
if os.environ.get("RETRY_FAIL"):
    sys.exit(7)
if first:
    output.write_bytes(b"partial target")
    (output.parent / "stale.txt").write_bytes(b"stale compiler output")
    child = subprocess.Popen(["sleep", "30"])
    Path(os.environ["RETRY_CHILD"]).write_text(str(child.pid), encoding="utf-8")
    sys.exit(child.wait())
assert not output.exists() and not (output.parent / "stale.txt").exists()
actual = os.environ["RETRY_REAL_CC"]
os.execvp(actual, [actual, *args])
""", encoding="utf-8")
    compiler.chmod(0o700)
    log = work / "retry.log"
    child_file = work / "retry-child.pid"
    env = {**os.environ, "CC": str(compiler), "RETRY_LOG": str(log), "RETRY_CHILD": str(child_file),
           "RETRY_REAL_CC": os.environ.get("CC", "cc")}
    command = [tool, "protect", *common, "--output", output,
               "--native-timeout-seconds", "2", "--native-retries", "1"]
    previous = output.read_bytes()
    result = run(command, env=env)
    assert "retrying target" in result.stderr and "timed out after 2 seconds" in result.stderr
    attempts = [Path(path) for path in log.read_text(encoding="utf-8").splitlines()]
    assert len(attempts) == 2 and attempts[0].parent != attempts[1].parent, attempts
    assert all(not path.exists() for path in attempts), attempts
    child_pid = child_file.read_text(encoding="utf-8")
    process = subprocess.run(["ps", "-o", "stat=", "-p", child_pid], capture_output=True, text=True, timeout=5)
    assert not process.stdout.strip() or process.stdout.strip().startswith("Z"), process.stdout
    assert execute(java, output) == original
    assert output.read_bytes() == previous, "Retry changed the release artifact"

    log.unlink()
    permanent = run(command, expected=1, env={**env, "RETRY_FAIL": "1"})
    assert "failed (exit 7)" in permanent.stderr and "retrying target" not in permanent.stderr
    assert len(log.read_text(encoding="utf-8").splitlines()) == 1 and output.read_bytes() == previous

    missing = run(command, expected=1, env={**env, "CC": str(work / "missing-compiler")})
    assert "could not start" in missing.stderr and "retrying target" not in missing.stderr
    assert output.read_bytes() == previous

    exhausted = run(command, expected=1, env={**env, "CC": str(wait_compiler)})
    assert exhausted.stderr.count("retrying target") == 1 and "timed out after 2 seconds" in exhausted.stderr
    assert output.read_bytes() == previous
    invalid = run([*command[:-1], "3"], expected=2, env=env)
    assert "--native-retries requires 0, 1, or 2" in invalid.stderr and output.read_bytes() == previous


def reject_mismatched_library(tool, common, staged, library_name, work):
    donor = work / "other-method.jar"
    selection = ["Arithmetic#calcLong(JJI)J" if arg == "Arithmetic#calcInt(III)I" else arg for arg in common]
    run([tool, "protect", *selection, "--output", donor])
    with zipfile.ZipFile(donor) as other:
        donor_library, = (name for name in other.namelist() if name.endswith((".so", ".dylib")))
        assert donor_library != library_name
        replacement = other.read(donor_library)
    changes = {library_name: replacement,
               library_name + ".sha256": hashlib.sha256(replacement).hexdigest().encode("ascii")}
    mismatch = work / "mismatched-library.jar"
    with zipfile.ZipFile(staged) as original, zipfile.ZipFile(mismatch, "w") as archive:
        for item in original.infolist():
            data = changes[item.filename] if item.filename in changes else original.read(item)
            archive.writestr(item, data)
    result = run([tool, "verify", *common, "--staged", mismatch], expected=1)
    report = json.loads(result.stdout.splitlines()[-1])["verification"]
    expected_error = ("Missing Mach-O export _Java_" if library_name.endswith(".dylib")
                      else "Expected exactly one native export Java_")
    assert not report["structurallyValid"] and any(expected_error in error for error in report["errors"]), report


def execute(java, jar):
    result = run([java, "-Xverify:all", "-Xcheck:jni", "--enable-native-access=ALL-UNNAMED", "-jar", jar])
    assert not result.stderr, result.stderr
    return result.stdout


def scoped(tool, original_jar, original, java, work, options):
    output = work / "scoped.jar"
    config = work / "scoped.json"
    values = {
        "input": str(original_jar),
        "output": str(output),
        "include": ["Arithmetic#calcInt(III)I", "Arithmetic#calcLong*"],
        "llvm-include": ["Arithmetic#calcInt(III)I", "Arithmetic#calcLong*"],
        "llvm-exclude": ["Arithmetic#calcLong*"],
        "padding": "off",
        **options,
    }
    config.write_text(json.dumps(values), encoding="utf-8")
    command = [tool, "protect", "--config", config]
    result = run(command)
    function_line = re.compile(r"native-obfuscator-function: pass=native-encode .* transformed=(\d+) .* method=(\S+)")
    reports = [(method, int(sites)) for sites, method in function_line.findall(result.stderr)]
    assert ("Arithmetic#calcInt(III)I",) == tuple(method for method, sites in reports if sites > 0), reports
    records = [json.loads(line) for line in result.stdout.splitlines()]
    assert all(row["result"] == "selected" for row in records[:-1]), records
    assert any(row["method"].startswith("Arithmetic#calcLong") for row in records[:-1]), records
    report = records[-1]
    assert "native-encode" in report["llvmPipeline"], report
    target, = report["targets"]
    assert target["executableBytes"] > 0 and target["libraryBytes"] > 0, target
    assert any(entry["transformed"] > 0 for entry in target["llvmPasses"]), target
    assert execute(java, output) == original
    first = output.read_bytes()
    run(command)
    assert first == output.read_bytes(), "Identical LLVM builds produced different JAR bytes"
    compiler, flag_log, env = recording_compiler(work, "recording-clang", options["clang"])
    sized = work / "scoped-size.jar"
    run([*command, "--output", sized, "--clang", compiler, "--native-optimization", "size"], env=env)
    invocations = [json.loads(line) for line in flag_log.read_text().splitlines()]
    compilation = [invocation for invocation in invocations if "-c" in invocation]
    assert len(compilation) == 3, invocations  # Frontend and baseline/transformed code generation.
    assert all("-Os" in invocation and "-O2" not in invocation for invocation in compilation), compilation
    assert execute(java, sized) == original
    if target["target"].endswith("-linux"):
        measured = run([*command, "--report-native-sizes"])
        measured_target, = json.loads(measured.stdout.splitlines()[-1])["targets"]
        methods = measured_target["llvmComparison"]["methods"]
        assert {row["method"] for row in methods} == {row["method"] for row in records[:-1]}, methods
        assert any(row["status"] == "changed" for row in methods), methods
        assert all(row["baseline"]["bytes"] and row["output"]["bytes"] for row in methods), methods
        assert first == output.read_bytes(), "Native-size reporting changed the release JAR"

    values["llvm-exclude"] = ["Arithmetic#*"]
    config.write_text(json.dumps(values), encoding="utf-8")
    result = run(command)
    assert not any(int(sites) for sites, _ in function_line.findall(result.stderr))
    assert "LLVM pipeline left final executable sections unchanged" in result.stderr
    target, = json.loads(result.stdout.splitlines()[-1])["targets"]
    assert not target["llvmComparison"]["executableChanged"], target
    assert target["llvmPasses"] and all(entry["transformed"] == 0 for entry in target["llvmPasses"]), target
    assert execute(java, output) == original
    if target["target"].endswith("-linux"):
        measured = run([*command, "--report-native-sizes"])
        measured_target, = json.loads(measured.stdout.splitlines()[-1])["targets"]
        methods = measured_target["llvmComparison"]["methods"]
        assert methods and all(row["status"] == "unchanged" and row["baseline"] == row["output"]
                               for row in methods), methods

    previous = output.read_bytes()
    values["requireLlvmChange"] = True
    config.write_text(json.dumps(values), encoding="utf-8")
    result = run(command, expected=1)
    assert "LLVM pipeline left final executable sections unchanged" in result.stderr
    assert output.read_bytes() == previous
    del values["requireLlvmChange"]

    values.update({"analysisResistance": "balanced", "analysisHelperMethods": 0, "analysisDecoyMethods": 0})
    config.write_text(json.dumps(values), encoding="utf-8")
    result = run([tool, "harden", "--config", config])
    records = [json.loads(line) for line in result.stdout.splitlines()]
    target, = next(record["targets"] for record in records if "analysisResistance" in record)
    assert not target["llvmComparison"]["executableChanged"], target
    passes = target["llvmPasses"]
    assert passes and all(entry["transformed"] == 0 and entry["rejections"] for entry in passes), passes
    assert records[-1]["verification"]["structurallyValid"], records[-1]


def custom_functions(tool, common, work, llvm, zig):
    # The basename also used for generated C must resolve to the caller's file.
    selection = work / "translated.c"
    output = work / "custom.jar"
    command = [tool, "protect", *common, "--output", output,
               "--llvm-passes", "native-encode<functions-file=translated.c>,native-mix<functions-file=translated.c>"]
    for key, value in llvm.items():
        command.extend((f"--{key}", value))
    if zig:
        command.extend(("--target", "x86_64-linux", "--target", "aarch64-linux",
                        "--zig", zig, "--native-jobs", "2"))

    selection.write_bytes(b"no_matching_function\r\n")
    result = run(command, cwd=work)
    reports = [json.loads(line) for line in result.stdout.splitlines()]
    targets = next(record["targets"] for record in reports if "llvmPipeline" in record)
    assert len(targets) == (2 if zig else 1), targets
    for target in targets:
        assert all(entry["transformed"] == 0 for entry in target["llvmPasses"]), target
    original = output.read_bytes()
    for content, diagnostic in ((b"same\nsame\n", "invalid function list"),
                                (b" leading-space\n", "invalid function list"),
                                (None, "LLVM function list is missing")):
        if content is None:
            selection.unlink()
        else:
            selection.write_bytes(content)
        failure = run(command, expected=1, cwd=work)
        assert diagnostic in failure.stderr, failure.stderr
        assert output.read_bytes() == original


def dispatch_switches(tool, java_bin, work, options):
    source = Path(__file__).with_name("SwitchRun.java")
    classes = work / "switch-classes"
    classes.mkdir()
    original = work / "switch-original.jar"
    protected = work / "switch-protected.jar"
    run([java_bin / "javac", "--release", "21", "-d", classes, source])
    run([java_bin / "jar", "--create", "--file", original, "--main-class", "SwitchRun", "-C", classes, "."])
    command = [tool, "protect", "--input", original, "--output", protected, "--include", "SwitchRun#dense*",
               "--include", "SwitchRun#sparse*", "--padding", "off", "--profile", "maximum", "--seed", "42"]
    for key, value in options.items():
        command.extend((f"--{key}", value))
    result = run(command)
    pattern = re.compile(r"native-obfuscator-function: pass=native-dispatch .* candidates=(\d+) eligible=(\d+)"
                         r" transformed=(\d+) .* method=(SwitchRun#\S+)")
    counts = {method: tuple(map(int, (candidates, eligible, transformed)))
              for candidates, eligible, transformed, method in pattern.findall(result.stderr)}
    assert set(counts) == {"SwitchRun#dense(II)I", "SwitchRun#sparse(II)I"}, counts
    for candidates, eligible, transformed in counts.values():
        assert candidates == eligible == transformed > 0, counts
    assert execute(java_bin / "java", protected) == execute(java_bin / "java", original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", type=Path)
    parser.add_argument("--clang")
    parser.add_argument("--llvm-opt")
    parser.add_argument("--llvm-plugin", type=Path)
    parser.add_argument("--zig", type=Path, help="also exercise parallel custom selection across two Linux targets")
    args = parser.parse_args()
    llvm = (args.clang, args.llvm_opt, args.llvm_plugin)
    if any(llvm) and not all(llvm):
        parser.error("Specify --clang, --llvm-opt and --llvm-plugin together")
    java_bin = Path(os.environ["JAVA_HOME"]) / "bin"
    tool = args.tool.resolve()
    with tempfile.TemporaryDirectory(prefix="native-build-check-") as directory:
        work = Path(directory)
        classes = work / "classes"
        classes.mkdir()
        source = ROOT / "src/test/fixtures/Arithmetic.java"
        run([java_bin / "javac", "--release", "21", "-d", classes, source])
        jar = work / "original.jar"
        run([java_bin / "jar", "--create", "--file", jar, "--main-class", "Arithmetic", "-C", classes, "."])
        original = execute(java_bin / "java", jar)
        common = ["--input", jar, "--include", "Arithmetic#calcInt(III)I", "--padding", "off"]
        limits(tool, common, work, original, java_bin / "java")
        if all(llvm):
            options = {
                "clang": args.clang, "llvm-opt": args.llvm_opt, "llvm-plugin": str(args.llvm_plugin.resolve())
            }
            scoped(tool, jar, original, java_bin / "java", work, options)
            dispatch_switches(tool, java_bin, work, options)
            custom_functions(tool, common, work, options, args.zig.resolve() if args.zig else None)
    print("Native build limits passed" + (" with deterministic LLVM scoping and switch dispatch" if all(llvm) else ""))


if __name__ == "__main__":
    main()
