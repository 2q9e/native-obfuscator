#!/usr/bin/env python3
"""Exercise benchmark reporting and the comparison runner's semantic and budget checks."""

import argparse
from importlib import import_module
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from tool_environment import tool_environment
from compare import METHODS, OWNER, Runner, bridge_footprint, budget_errors, compare, java_tool, kernel_encodings, summarize_timings
from workload_output import BATCH_SWEEP_SIZES, BATCH_SWEEP_WORKLOADS, COMMON_PROBES, JAVA_PROBES, WORKLOADS, read_samples


HERE = Path(__file__).resolve().parent


def check_bridge_reporting():
    selected = f"{OWNER}#{METHODS[0]}"
    footprint = {"methods": 1, "instructions": 2, "operations": {"fieldAccesses": 1}}
    rows = [
        "unstructured competitor output",
        json.dumps({"method": "Other#value()I", "result": "selected", "jvmBridges": footprint}),
        json.dumps({"method": f"{OWNER}#{METHODS[1]}", "result": "selected"}),
        json.dumps({"method": selected, "result": "selected", "jvmBridges": footprint}),
    ]
    assert bridge_footprint("\n".join(rows[:-1])) is None
    assert bridge_footprint("\n".join(rows)) == {
        "requestedMethods": len(METHODS), "reportedMethods": 1,
        "methodsWithBridges": 1, "methods": {selected: footprint},
    }


def check_disassembly():
    measurements = kernel_encodings(
        "00000000400818 <workload_step>:\n"
        "  400818: d65f03c0     \tret\n"
        "0000000040081c <_workload_mix>:\n"
        "  40081c: 89 f8        \tmovl %edi, %eax\n"
        "  40081e: c3           \tretq\n"
        "0000000040081f <other>:\n"
        "  40081f: c3           \tretq\n"
    )
    assert set(measurements) == {"workload_step", "workload_mix"}
    assert measurements["workload_step"]["encodedBytes"] == 4
    assert measurements["workload_mix"]["encodedBytes"] == 3
    assert measurements["workload_mix"]["instructions"] == 2
    assert measurements["workload_step"]["encodingSha256"] != measurements["workload_mix"]["encodingSha256"]
    original = {"lane": "c", "artifact": {"linkedKernel": {"symbols": measurements}}}
    modified = {"lane": "c", "artifact": {"linkedKernel": {"symbols": {
        **measurements, "workload_mix": {"encodingSha256": "changed"},
    }}}}
    assert compare(modified, original)["workloadKernelEncodingStatus"] == {
        "step": "unchanged", "per_call": "changed", "batched_32": "unavailable",
    }


def check_analysis_reporting():
    analysis = import_module("analysis-resistance")
    targets = (
        ("x86_64-macos", "mach-o 64-bit x86-64", "e9 0b 00 00 00 jmp", "c3 ret", 5, 1),
        ("aarch64-macos", "mach-o arm64", "14000004 b", "d65f03c0 ret", 4, 4),
    )
    for target, image_format, branch, ret, root_bytes, helper_bytes in targets:
        disassembly = (
            f"fixture.dylib:\tfile format {image_format}\n"
            f"  0 .nar8123 {root_bytes:08x} 0000000000001000 TEXT\n"
            f"  1 .nah4532 {helper_bytes:08x} 0000000000001010 TEXT\n"
            "SYMBOL TABLE:\n"
            "0000000000001000 g     F __TEXT,.nar8123 _registerFixture\n"
            "0000000000000000         *UND* _malloc\n"
            "Disassembly of section __TEXT,.nar8123:\n"
            f"    1000: {branch} 0x1010 <.nah4532>\n"
            "Disassembly of section __TEXT,.nah4532:\n"
            f"    1010: {ret}\n"
        )
        exports = "fixture.dylib:\r\n\r\nExports trie:\r\n0x00001000  _registerFixture\r\n"
        metrics = analysis.linked_metrics(disassembly, target, set(), exports_trie=exports)
        assert metrics["wholeLibraryExecutableTotals"]["instructions"] == 2, metrics
        assert metrics["symbols"] == {"definedExportNames": ["_registerFixture"],
                                      "namedStaticCodeSymbols": ["_registerFixture"]}, metrics
        assert metrics["decodedSectionTransfers"] == [{"sourceSection": ".nar8123", "targetSection": ".nah4532",
                                                      "edgeOffset": 0, "kind": "branch"}], metrics
    assert analysis.java_host("    os.arch = aarch64\n    os.name = Mac OS X\n") == "aarch64-macos"
    assert analysis.java_host("    os.arch = amd64\n    os.name = Darwin\n") == "x86_64-macos"

    def recall(intervening, extra_label=""):
        disassembly = (
            "fixture.so: file format elf64-littleaarch64\n"
            "  0 .text 00000010 0000000000001000 TEXT\n"
            "Disassembly of section .text:\n"
            "1000 <.text>:\n"
            "  1000: 52832a60 mov w0, #0x1953\n"
            f"  1004: {intervening}\n"
            f"{extra_label}"
            "  1008: 72a264e0 movk w0, #0x1327, lsl #16\n"
            "  100c: d65f03c0 ret\n"
        )
        metrics = analysis.linked_metrics(disassembly, "aarch64-linux", {0x13271953})
        return metrics["moveWideLiteralRecall"]["distinctFixtureLiteralsSeen"]

    assert recall("2a0203e1 mov w1, w2") == 1
    assert recall("aa0203e0 mov x0, x2") == 0
    assert recall("11000400 add w0, w0, #1") == 0
    assert recall("2a0203e1 mov w1, w2", "1008 <other-entry>:\n") == 0

    decisions = [{"method": f"{analysis.OWNER}#{method}", "result": "selected"}
                 for method in analysis.NATIVE_METHODS]
    decisions.append({"method": f"{analysis.OWNER}#{analysis.EXCLUDED}", "result": "excluded"})
    comparison = {"baselineExecutableBytes": 64, "baselineLibraryBytes": 256,
                  "baselineExecutableSha256": "a" * 64, "executableSha256": "b" * 64, "executableChanged": True}
    passes = [{"pass": "native-encode", "candidates": 20, "eligible": 11, "transformed": 11},
              {"pass": "native-encode", "candidates": 49, "eligible": 40, "transformed": 0}]
    target = {"target": "aarch64-linux", "libraryBytes": 288, "executableBytes": 80,
              "llvmComparison": comparison, "llvmPasses": passes}
    report = {"llvmPipeline": "native-encode<max=4>,native-encode<max=0>", "targets": [target]}
    stats = {"javaKernel": {"nativeMethodNames": sorted(method.split("(")[0] for method in analysis.NATIVE_METHODS)},
             "analysisResourceEntries": 0, "nativeTargets": {
                 "aarch64-linux": {"libraryBytes": 288, "wholeLibraryExecutableTotals": {"bytes": 80}},
             }}
    stdout = "\n".join(json.dumps(record) for record in [*decisions, report])
    analysis.checked_build(stdout, stats, "off", None, llvm_enabled=True)
    llvm = stats["nativeTargets"]["aarch64-linux"]
    assert llvm["llvmPasses"] == passes and llvm["llvmTransformedSitesByPass"] == {"native-encode": 11}, llvm
    assert llvm["llvmComparison"] == comparison, llvm
    assert llvm["llvmGrowth"] == {"frontendExecutableBytes": 64, "transformedExecutableBytes": 80,
                                  "frontendLibraryBytes": 256, "transformedLibraryBytes": 288}, llvm

    target_prefix = "target=aarch64-linux native-obfuscator"
    method = f"{analysis.OWNER}#step(I)I"
    diagnostics = "\n".join([
        f"{target_prefix}-function: pass=native-encode function=method_a candidates=3 eligible=2 transformed=2 method={method}",
        f"{target_prefix}-function: pass=native-encode function=register candidates=17 eligible=9 transformed=9",
        f"{target_prefix}: native-encode candidates=20 eligible=11 transformed=11",
        f"{target_prefix}-function: pass=native-encode function=method_a candidates=49 eligible=40 transformed=0 method={method}",
        f"{target_prefix}: native-encode candidates=49 eligible=40 transformed=0",
    ])
    other = f"{analysis.OWNER}#conditional(I)I"
    analysis.llvm_application_evidence(diagnostics, stats["nativeTargets"], {method, other})
    assert llvm["llvmApplicationTransformedSitesByMethod"] == {method: 2, other: 0}, llvm
    assert [entry["methods"][method]["transformed"] for entry in llvm["llvmApplicationPasses"]] == [2, 0], llvm
    assert not analysis.llvm_protection_checks({"off": stats}, 1)
    assert "transformed 1 application methods" in analysis.llvm_protection_checks({"off": stats}, 2)[0]
    llvm["llvmComparison"] = {**comparison, "executableChanged": False}
    assert "left linked executable bytes unchanged" in analysis.llvm_protection_checks({"off": stats}, 1)[0]
    for broken in (diagnostics.replace("transformed=9", "transformed=8"), diagnostics.split("\n", 1)[1]):
        try:
            analysis.llvm_application_evidence(broken, stats["nativeTargets"], {method, other})
        except ValueError as error:
            assert "function counts do not add up" in str(error)
        else:
            raise AssertionError("Accepted incomplete LLVM function diagnostics")


def check_timing_dispersion():
    startup = [{"processMs": value, "samplesNs": {"startup": [1_000_000]}} for value in (100, 10, 20, 14)]
    steady = [
        {"peakRssKiB": 256, "samplesNs": {
            "step": [value - 1, value, value + 1000],
            "per_call": [1, 2 * value, 10000],
            "batched_32": [200 + value, 200, 201 + value],
        }}
        for value in (1000, 100, 200, 140)
    ]
    summary = summarize_timings(startup, steady, iterations=10)
    assert summary["startup"]["medianProcessMs"] == 17, summary
    assert summary["startup"]["madProcessMs"] == 5, summary
    assert summary["steady"]["medianNsPerUpdate"] == {"step": 17, "per_call": 34, "batched_32": 37}, summary
    assert summary["steady"]["madNsPerUpdate"] == {"step": 5, "per_call": 10, "batched_32": 5}, summary


def check_workload_budgets():
    def semantic_case(step, call, batch):
        return {
            "semanticMatch": True, "startup": {"medianProcessMs": 0},
            "steady": {"medianNsPerUpdate": {"step": step, "per_call": call, "batched_32": batch},
                       "medianPeakRssKiB": None},
        }
    measurement = compare(semantic_case(7.5, 7.5, 1.3), semantic_case(0.5, 1.5, 1.3))
    limits = {"maxStepOverheadNs": 12, "maxPerCallOverheadPercent": 700, "maxBatchOverheadPercent": 100}
    assert not budget_errors({"name": "fixture", "limits": limits}, measurement)
    for metric, too_low in (("maxStepOverheadNs", 6), ("maxPerCallOverheadPercent", 399)):
        errors = budget_errors({"name": "fixture", "limits": {metric: too_low}}, measurement)
        assert len(errors) == 1 and f"violates {metric}" in errors[0], errors
    errors = budget_errors({"name": "fixture", "limits": limits}, {})
    assert len(errors) == 3 and all("required measurement unavailable" in error for error in errors), errors


def check_batch_checksums():
    lines = [
        f"{name} 1 {'00000001' if name == 'batched_4' else '00000000'}"
        for name in BATCH_SWEEP_WORKLOADS
    ]
    try:
        read_samples("\n".join(lines), "", "steady", 1, "fixture", lane="java", workloads=BATCH_SWEEP_WORKLOADS)
    except ValueError as error:
        assert "Batched recurrence differs for batched_4" in str(error), error
    else:
        raise AssertionError("Accepted a batch with a different checksum")


def check_conditional_probe(root):
    source = (HERE / "analysis-workload.java").read_text(encoding="utf-8")
    original = "return value < 0 ? value ^ 0x97c364b1 : value + 0x29abf15d;"
    mutant = "return (value < 0 ? value ^ 0x97c364b1 : value + 0x29abf15d) ^ 1;"
    assert source.count(original) == 1
    programs = []
    for name, program in (("original", source), ("mutant", source.replace(original, mutant))):
        directory = root / name
        directory.mkdir()
        path = directory / "analysis-workload.java"
        path.write_text(program, encoding="utf-8")
        subprocess.run([java_tool("javac"), "--release", "21", "-d", str(directory), str(path)], env=tool_environment(), check=True)
        programs.append([java_tool("java"), "-Xverify:all", "-cp", str(directory), "AnalysisWorkload"])

    def checksums(program, phase, seed, *args):
        result = subprocess.run([*program, phase, str(seed), *args], env=tool_environment(), check=True, capture_output=True, text=True)
        return read_samples(result.stdout, result.stderr, phase, 1, root, lane="java")[0]

    for seed in (0, 637, 2309737967, 4294967295):
        good, bad = [checksums(program, "probe", seed) for program in programs]
        assert {name for name in good if good[name] != bad[name]} == {"probe_conditional"}, (seed, good, bad)
    for phase, args in (("startup", ()), ("steady", ("32", "1", "1"))):
        good, bad = [checksums(program, phase, 637, *args) for program in programs]
        assert good == bad, (phase, good, bad)


def run(args, root, name, entries, *options):
    manifest = root / (name + ".json")
    manifest.write_text(json.dumps(entries), encoding="utf-8")
    output = root / name
    command = [
        sys.executable, "-B", str(HERE / "compare.py"), "--distribution", str(args.distribution),
        "--cc", args.cc, "--adapters", str(manifest), "--output", str(output), "--include-c",
        "--build-runs", "2", "--startup-runs", "1", "--forks", "1", "--warmups", "2",
        "--trials", "3", "--iterations", "65536", *options,
    ]
    if args.zig:
        command += ["--zig", str(args.zig)]
    result = subprocess.run(command, env=tool_environment(), check=False, capture_output=True, text=True)
    assert (output / "summary.json").is_file(), result.stderr
    return result, json.loads((output / "summary.json").read_text(encoding="utf-8"))


def check_compiler_version():
    padding = import_module("compare-padding")

    class Probe:
        def run(self, command, log):
            self.command = command
            return {"returnCode": 0, "log": log}, "fixture", ""

    probe = Probe()
    for name, option in (("zig", "version"), ("cc", "--version")):
        compiler = Path(name)
        zig = compiler if name == "zig" else None
        assert padding.compiler_version(probe, compiler, zig, Path(".")) == "fixture"
        assert probe.command == [compiler, option]


def main():
    check_compiler_version()
    parent = {"PATH": "fixture", "NATIVE_OBFUSCATOR_KEY": "synthetic", "Native_Obfuscator_Key": "synthetic"}
    assert Runner(parent, 1, None).env == {"PATH": "fixture"}
    assert tool_environment(parent) == {"PATH": "fixture"} and len(parent) == 3
    check_timing_dispersion()
    check_workload_budgets()
    check_batch_checksums()
    check_analysis_reporting()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", type=Path, default=HERE.parent / "build/install/native-obfuscator")
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--zig", type=Path)
    args = parser.parse_args()
    check_bridge_reporting()
    check_disassembly()
    cc = shutil.which(args.cc) or args.cc
    clone = {
        "name": "jar-control", "lane": "java", "relativeTo": "native-obfuscator",
        "version": [sys.executable, "--version"],
        "build": [sys.executable, "-c", "import shutil, sys; shutil.copyfile(*sys.argv[1:])", "{input}", "{output}"],
        "limits": {"minBuildSuccessPercent": 100},
    }
    c_clone = {
        "name": "c-control", "lane": "c", "version": [cc, "--version"],
        "build": [cc, "-std=c11", "-O2", "{input}", "-o", "{output}"],
        "limits": {"maxArtifactGrowthPercent": 0},
    }
    with tempfile.TemporaryDirectory(prefix="benchmark-regression-") as tmp:
        root = Path(tmp)
        check_conditional_probe(root)
        result, report = run(args, root, "control", [clone, c_clone],
                             "--batch-sweep",
                             "--native-limit", "minNativeCoveragePercent=100")
        assert result.returncode == 0 and report["status"] == "passed", report
        assert report["commonLaneChecksums"], report
        assert report["settings"]["javaBatchSizes"] == list(BATCH_SWEEP_SIZES), report
        cases = report["cases"]
        assert set(report["commonLaneChecksums"]["probe-637-1"]) == set(COMMON_PROBES), report
        assert set(cases["java-original"]["checksums"]["probe-637-1"]) == set(JAVA_PROBES), report
        assert all(case["semanticMatch"] for case in cases.values()), report
        for case in cases.values():
            assert case["startup"]["madProcessMs"] == 0, case
            workloads = BATCH_SWEEP_WORKLOADS if case["lane"] == "java" else WORKLOADS
            assert case["steady"]["madNsPerUpdate"] == dict.fromkeys(workloads, 0), case
        control = cases["jar-control"]["buildMetrics"]
        assert control["reproducibleBytes"] and control["artifactAttempt"] == 2, report
        assert all(attempt["semanticMatch"] for attempt in control["attempts"]), report
        assert len({attempt["artifact"] for attempt in control["attempts"]}) == 1, report
        bridge_report = cases["native-obfuscator"]["artifact"]["jvmBridgeFootprint"]
        assert bridge_report["requestedMethods"] == bridge_report["reportedMethods"] == len(METHODS), bridge_report
        attempts = cases["native-obfuscator"]["buildMetrics"]["attempts"]
        assert all(attempt["jvmBridgeFootprint"] == bridge_report for attempt in attempts), attempts
        assert "jvmBridgeFootprint" not in cases["jar-control"]["artifact"], cases["jar-control"]
        retained = cases["jar-control"]["artifact"]["coverage"]
        native = cases["native-obfuscator"]["artifact"]["coverage"]
        assert retained["percent"] == 0 and native["percent"] == 100, report
        assert {name: value["status"] for name, value in retained["workloads"].items()} == dict.fromkeys(
            BATCH_SWEEP_WORKLOADS, "retained"), retained
        assert all(value["status"] == "native" for value in native["workloads"].values()), native
        assert native["workloads"]["batched_128"]["method"] == "batch(III)I", native
        assert cases["native-obfuscator"]["buildMetrics"]["minimumTimedNativeCoveragePercent"] == 100, report
        assert set(cases["c-control"]["comparison"]["workloadKernelEncodingStatus"].values()) == {"unavailable"}, report

        mutant = {
            "name": "c-mutant", "lane": "c", "version": [cc, "--version"],
            "build": [
                sys.executable, "-c",
                "from pathlib import Path; import subprocess, sys; "
                "source = Path('mutant.c'); "
                "original = Path(sys.argv[1]).read_text(); "
                "bad = sys.argv[4] == 'all' or not source.exists(); "
                "source.write_text(original.replace('0x13271953', '0x13271952') if bad else original); "
                "subprocess.run([sys.argv[3], '-std=c11', '-O2', str(source), '-o', sys.argv[2]], check=True)",
                "{input}", "{output}", cc, "all",
            ],
        }
        intermittent = {**mutant, "name": "c-intermittent",
                        "build": [*mutant["build"][:-1], "first"]}
        fail = {**clone, "name": "empty-build", "build": [sys.executable, "-c", "pass", "{input}", "{output}"]}
        coverage_limit = {**clone, "limits": {"minNativeCoveragePercent": 1}}
        varied_coverage = {
            **clone, "name": "varied-coverage",
            "build": [
                sys.executable, "-c",
                "from pathlib import Path; import shutil, subprocess, sys\n"
                "marker = Path('built-once')\n"
                "if not marker.exists():\n"
                "    shutil.copyfile(*sys.argv[1:3])\n"
                "    marker.touch()\n"
                "else:\n"
                "    subprocess.run([*sys.argv[3:], '--input', sys.argv[1], '--output', sys.argv[2]], check=True)\n",
                "{input}", "{output}", java_tool("java"), "-cp", str(args.distribution.resolve() / "lib" / "*"),
                "dev.nativeobfuscator.Main", "protect", "--padding", "off", "--include", "AnalysisWorkload$Kernel#*",
                "--unsupported", "retain", "--exclude", "AnalysisWorkload$Kernel#excluded(I)I",
                *(["--zig", str(args.zig.resolve())] if args.zig else []),
            ],
            "limits": {"minNativeCoveragePercent": 100, "minTimedNativeCoveragePercent": 100},
        }
        result, report = run(args, root, "failures", [mutant, intermittent, fail, coverage_limit, varied_coverage],
                             "--native-limit", "maxArtifactGrowthPercent=0")
        assert result.returncode == 1 and report["status"] == "failed", report
        assert report["cases"]["c-mutant"]["semanticMatch"] is False, report
        assert "steady" not in report["cases"]["c-mutant"], report
        mixed = report["cases"]["c-intermittent"]
        assert mixed["semanticMatch"] is False and "steady" not in mixed, mixed
        build = mixed["buildMetrics"]
        bad, good = build["attempts"]
        assert build["successPercent"] == 100 and build["reproducibleBytes"] is False, mixed
        assert build["artifactAttempt"] == 2 and good["sha256"] == mixed["artifact"]["sha256"], mixed
        assert bad["semanticMatch"] is False and "checksum mismatch" in bad["semanticFailure"], mixed
        assert good["semanticMatch"] is True and bad["artifact"] != good["artifact"], mixed
        assert all(Path(attempt["artifact"]).is_file() for attempt in (bad, good)), mixed
        assert any(error.startswith("c-intermittent build-1: checksum mismatch") for error in report["errors"]), report
        assert report["cases"]["empty-build"]["buildMetrics"]["successPercent"] == 0, report
        varied = report["cases"]["varied-coverage"]
        assert varied["semanticMatch"] and varied["artifact"]["coverage"]["percent"] == 100, varied
        assert [attempt["coverage"]["percent"] for attempt in varied["buildMetrics"]["attempts"]] == [0, 100], varied
        assert varied["buildMetrics"]["minimumNativeCoveragePercent"] == 0, varied
        assert varied["buildMetrics"]["minimumTimedNativeCoveragePercent"] == 0, varied
        for metric in ("minNativeCoveragePercent", "minTimedNativeCoveragePercent"):
            assert any(error.startswith("varied-coverage") and metric in error
                       for error in report["budgetViolations"]), report
        assert any("checksum mismatch" in error for error in report["errors"]), report
        assert any("minNativeCoveragePercent=1" in error for error in report["budgetViolations"]), report
        assert any(error.startswith("native-obfuscator") for error in report["budgetViolations"]), report
    print("Comparison benchmark accepted equivalent builds and rejected wrong results, missing artifacts and budget violations.")


if __name__ == "__main__":
    main()
