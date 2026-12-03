#!/usr/bin/env python3
"""Build, verify, and measure the analysis profiles on all supported native targets."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[3]
BUILD = ROOT / "build"
RESOURCE_ROOT = "META-INF/native-obfuscator/"
TARGETS = {
    "x86_64-linux": ("libprotected.so", "elf64-x86-64"),
    "aarch64-linux": ("libprotected.so", "elf64-littleaarch64"),
    "x86_64-windows": ("protected.dll", "coff-x86-64"),
    "aarch64-windows": ("protected.dll", "coff-arm64"),
    "x86_64-macos": ("libprotected.dylib", "mach-o 64-bit x86-64"),
    "aarch64-macos": ("libprotected.dylib", "mach-o arm64"),
}
SECTION = re.compile(r"\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+TEXT(?:\s.*)?")
PASS_TOTAL = re.compile(r"^target=(\S+) native-obfuscator: (\S+) .*?\btransformed=([0-9]+)", re.MULTILINE)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def java_tool(name):
    java_home = os.environ.get("JAVA_HOME")
    executable = name + (".exe" if os.name == "nt" else "")
    return Path(java_home) / "bin" / executable if java_home else name


def run(command, log, *, env=None, timeout=900, check=True):
    argv = [str(value) for value in command]
    try:
        result = subprocess.run(argv, cwd=log.parent, env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as failure:
        log.with_suffix(".stdout").write_bytes(failure.stdout or b"")
        log.with_suffix(".stderr").write_bytes(failure.stderr or b"")
        raise RuntimeError(f"Command timed out after {timeout} seconds. See {log}.*") from failure
    log.with_suffix(".stdout").write_bytes(result.stdout)
    log.with_suffix(".stderr").write_bytes(result.stderr)
    if check and result.returncode:
        raise RuntimeError(f"Command exited {result.returncode}. See {log}.*\n{argv}")
    return result


def read_json_lines(result):
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def tool_version(command, log, *, check=True):
    result = run(command, log, check=check, timeout=30)
    output = result.stdout + result.stderr
    return {"status": result.returncode, "output": output.decode("utf-8", errors="replace").strip()}


def host_target(java, work):
    result = run([java, "-XshowSettings:properties", "-version"], work / "java-properties", timeout=30)
    settings = dict(re.findall(r"^\s*(os.arch|os.name)\s*=\s*(.+)$",
                               result.stderr.decode("utf-8", errors="replace"), re.MULTILINE))
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
        settings.get("os.arch", "").strip().lower()
    )
    system = settings.get("os.name", "").strip().lower()
    if system.startswith("windows"):
        system = "windows"
    elif system in ("mac os x", "darwin"):
        system = "macos"
    target = f"{arch}-{system}"
    require(target in TARGETS, f"Unsupported Java host. See {work / 'java-properties.stderr'}")
    return target


def jar_stats(path, archive):
    entries = archive.infolist()
    names = {entry.filename for entry in entries}
    require(len(entries) == len(names), f"Duplicate entries in {path}")
    analysis = [entry for entry in entries
                if entry.filename.startswith(RESOURCE_ROOT) and "/analysis/" in entry.filename]
    require(all(re.search(r"/analysis/(manifest\.bin|[0-9a-f]{9}\.dat)$", entry.filename) for entry in analysis),
            "Analysis archive exposes a catalog or a descriptive resource name")
    return {
        "archiveBytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "compressedEntryBytes": sum(entry.compress_size for entry in entries),
        "expandedEntryBytes": sum(entry.file_size for entry in entries),
        "entries": len(entries),
        "analysisResourceBytes": sum(entry.file_size for entry in analysis),
        "analysisResourceEntries": len(analysis),
    }


def native_stats(archive, directory, objdump):
    contents = archive.infolist()
    results = {}
    for target, (filename, file_format) in TARGETS.items():
        resource = f"/{target}/{filename}"
        matches = [entry for entry in contents
                   if entry.filename.startswith(RESOURCE_ROOT) and entry.filename.endswith(resource)]
        require(len(matches) == 1, f"Expected one packaged library for {target}")
        entry = matches[0]
        output = directory / f"{target}-{filename}"
        output.write_bytes(archive.read(entry))
        result = run([objdump, "-h", output], directory / f"{target}-sections", timeout=30)
        sections_text = result.stdout.decode("utf-8")
        require(any(line.rstrip().endswith(f"file format {file_format}") for line in sections_text.splitlines()),
                f"Unexpected native library format for {target}")
        sections = {match[1]: int(match[2], 16) for line in sections_text.splitlines()
                    if (match := SECTION.fullmatch(line))}
        executable_bytes = sum(sections.values())
        require(0 < executable_bytes <= entry.file_size, f"Invalid executable section sizes for {target}")
        results[target] = {
            "libraryBytes": entry.file_size,
            "compressedLibraryBytes": entry.compress_size,
            "executableBytes": executable_bytes,
            "executableSections": sections,
            "analysisBindingSection": bool(re.search(r"^\s*\d+\s+\.noab\s+", sections_text, re.MULTILINE)),
        }
    return results


def run_application(java, java_tmp, jar, log):
    result = run([java, f"-Djava.io.tmpdir={java_tmp}", "-Xverify:all", "-Xcheck:jni",
                  "--enable-native-access=ALL-UNNAMED", "-jar", jar], log, timeout=120)
    require(b"WARNING in native method" not in result.stdout + result.stderr, f"JNI warnings. See {log}.*")
    return result.stdout


def check_analysis(profile, seed, build_reports, verification, jar_metrics, native_metrics, selected):
    reports = [item for item in build_reports if "analysisResistance" in item]
    if profile == "off":
        require(not reports and not verification.get("analysis") and not verification.get("nativeHelpers"),
                "Off profile emitted analysis reports")
        require(jar_metrics["analysisResourceEntries"] == 0, "Off profile emitted analysis resources")
        for metrics in native_metrics.values():
            require(not metrics["analysisBindingSection"], "Off profile emitted a binding section")
            require(not any(re.fullmatch(r"\.[0-9a-f]{7}", name) for name in metrics["executableSections"]),
                    "Off profile emitted an analysis code section")
        return []

    require(len(reports) == 1, f"Expected one protect analysis report for {profile}")
    report = reports[0]
    analysis = verification["analysis"]
    require(report["analysisResistance"] == profile and report["analysisSeed"] == seed, "Protect analysis settings")
    require(report["artifact"]["bytes"] == jar_metrics["archiveBytes"]
            and report["artifact"]["sha256"] == verification["stagedSha256"] == jar_metrics["sha256"],
            "Packaged artifact evidence differs from final JAR")
    require(analysis["profile"] == profile and analysis["seed"] == seed and analysis["resourcesVerified"],
            "Verify analysis settings or resource checks")
    require(set(analysis["anchoredNativeTargets"]) == set(TARGETS), "Unverified native analysis binding")
    require(report["resourceBytes"] == analysis["expectedResourceBytes"] == jar_metrics["analysisResourceBytes"]
            and report["resourceEntries"] == analysis["expectedResourceEntries"] == jar_metrics["analysisResourceEntries"],
            "Analysis resource measurements differ from protect or verify")
    require(0 < report["resourceBytes"] <= report["resourceBudget"]
            and 1 < report["resourceEntries"] <= report["entryBudget"], "Analysis resource budget exceeded")

    build_targets = {item["target"]: item for item in report["targets"]}
    require(len(report["targets"]) == len(TARGETS) and set(build_targets) == set(TARGETS),
            "Protect analysis report did not measure every target")
    verify_targets = {item["target"]: item["helpers"] for item in verification.get("nativeHelpers", [])}
    planned = sorted({item["method"] for item in build_reports if item.get("result") == "native-helper-planned"})
    helper_count = report["nativeHelperMethods"]
    require(len(planned) == helper_count and set(planned) <= set(selected), "Protect helper planning report")
    helper_functions = report["nativeHelperFunctions"]
    expected_depth = 1 if profile == "balanced" else 3
    require(helper_count > 0 and set(verify_targets) == set(TARGETS),
            f"{profile} must outline and verify helpers for every target")
    require(helper_functions == expected_depth * helper_count, f"Unexpected linked helper depth for {profile}")
    utility_names = report["utilitySections"]
    require(report["generatedUtilityMethods"] == (2 if profile == "balanced" else 6)
            and not report["utilityCatalogIncluded"] and utility_names == analysis["utilitySections"],
            f"Unexpected utility mapping for {profile}")

    observed_roots = None
    for target, metrics in native_metrics.items():
        measured = build_targets[target]
        require(metrics["analysisBindingSection"], f"Missing binding section for {target}")
        require(metrics["libraryBytes"] == measured["libraryBytes"]
                and metrics["executableBytes"] == measured["executableBytes"], f"Native size mismatch for {target}")
        helpers = measured["helpers"]
        require(len(helpers) == helper_count and helpers == verify_targets.get(target, []),
                f"Protect and verify helper evidence differ for {target}")
        sections = metrics["executableSections"]
        utility_sizes = measured["utilityCodeBytes"]
        require(len(utility_sizes) == report["generatedUtilityMethods"]
                and utility_sizes == analysis["utilityCodeBytes"][target]
                and utility_sizes == {method: sections.get(name) for method, name in utility_names.items()},
                f"Native utility links differ from build or staged measurements for {target}")
        metrics["utilityCodeBytes"] = utility_sizes
        comparison = measured.get("llvmComparison")
        if report["llvmStatus"] == "configured":
            require(comparison and comparison["baselineExecutableBytes"] > 0
                    and comparison["executableChanged"]
                    and comparison["baselineExecutableSha256"] != comparison["executableSha256"],
                    f"The linked fixture did not retain a measurable LLVM change for {target}")
            metrics["llvmComparison"] = comparison
        else:
            require(comparison is None, f"Unexpected comparison from a C-only build for {target}")
        expected_sections = {*utility_names.values(), *(item["edges"][0]["sourceSection"] for item in helpers),
                             *(edge["targetSection"] for item in helpers for edge in item["edges"])}
        require(len(expected_sections) == len(utility_names) + helper_count + helper_functions
                and expected_sections == {name for name in sections if re.fullmatch(r"\.[0-9a-f]{7}", name)}
                and not any(name.startswith((".nar", ".nah", ".nou")) for name in sections),
                f"Missing or recognizable analysis code sections for {target}")
        roots = {item["root"] for item in helpers}
        require(len(roots) == helper_count, f"Duplicate native helper roots for {target}")
        require(observed_roots is None or observed_roots == roots, f"Outlined methods differ across targets for {profile}")
        observed_roots = roots
        for item in helpers:
            edges = item["edges"]
            require(item["status"] == "verified" and len(edges) == expected_depth
                    and item["edgeOffset"] == edges[0]["edgeOffset"], f"Linked helper graph for {target}: {item}")
            for index, edge in enumerate(edges):
                require(edge["status"] == "verified" and 0 <= edge["edgeOffset"] < edge["sourceBytes"]
                        and sections.get(edge["sourceSection"]) == edge["sourceBytes"]
                        and sections.get(edge["targetSection"]) == edge["targetBytes"]
                        and (index == 0 or edges[index - 1]["targetSection"] == edge["sourceSection"]),
                        f"Broken linked helper edge for {target}: {edge}")
        metrics["helpers"] = helpers
    return planned


def measure_case(profile, compiler_args, *, work, tool, java, java_tmp, original, baseline, host, args, env):
    label = f"{profile}-llvm" if compiler_args else profile
    directory = work / label
    directory.mkdir()
    jar = directory / "protected.jar"
    common = ["--input", original, "--include", "Arithmetic#calc*", "--unsupported", "retain",
              "--padding", "off", "--target", "all", "--analysis-resistance", profile]
    if profile != "off":
        common.extend(["--analysis-seed", args.analysis_seed])
    started = time.perf_counter()
    build = run([*tool, "protect", *common, "--output", jar, "--zig", args.zig, *compiler_args],
                directory / "protect", env=env)
    build_seconds = time.perf_counter() - started

    started = time.perf_counter()
    verified = run([*tool, "verify", *common, "--staged", jar], directory / "verify", env=env)
    verify_seconds = time.perf_counter() - started
    verify_report = read_json_lines(verified)[-1]
    verification = verify_report["verification"]
    require(verify_report["status"] == "verified" and verification["structurallyValid"],
            f"Structural verification failed for {label}")
    require(verification["nativeLibraryCount"] == len(TARGETS) and set(verification["nativeTargets"]) == set(TARGETS),
            f"Structural verification did not check all targets for {label}")

    build_reports = read_json_lines(build)
    selected = sorted({item["method"] for item in build_reports if item.get("result") == "selected"})
    require(selected and selected == sorted(verification["verifiedMethods"]),
            f"Build selected methods differ from verify results for {label}")
    with zipfile.ZipFile(jar) as archive:
        jar_metrics = jar_stats(jar, archive)
        native_metrics = native_stats(archive, directory, args.llvm_objdump)
    utilities = sorted(row["method"] for row in build_reports if row.get("result") == "analysis-utility")
    require(set(utilities) <= set(selected), f"Utility methods were omitted for {label}")
    planned = check_analysis(profile, args.analysis_seed, build_reports, verification, jar_metrics, native_metrics,
                             selected)
    output = run_application(java, java_tmp, jar, directory / "application")
    require(output == baseline, f"Application output differs for {label}. See {directory / 'application.stdout'}")
    result = {
        "analysisProfile": profile,
        "compileSeconds": round(build_seconds, 3),
        "verifySeconds": round(verify_seconds, 3),
        "selectedMethods": sorted(set(selected) - set(utilities)),
        "generatedUtilityMethods": utilities,
        "nativeHelperMethods": len(planned),
        "plannedHelperMethods": planned,
        "verifiedNativeTargets": sorted(verification["nativeTargets"]),
        "runtimeComparedTarget": host,
        "runtimeMatchesOriginal": True,
        "jar": jar_metrics,
        "nativeTargets": native_metrics,
    }
    if compiler_args:
        transformed = {target: {} for target in TARGETS}
        for target, pass_name, sites in PASS_TOTAL.findall(build.stderr.decode("utf-8", errors="replace")):
            transformed[target][pass_name] = transformed[target].get(pass_name, 0) + int(sites)
        require(all(sum(passes.values()) for passes in transformed.values()),
                f"LLVM emitted no transforms for at least one target: {transformed}")
        if profile != "off":
            report = next(row for row in build_reports if row.get("analysisResistance") == profile)
            for target in report["targets"]:
                by_pass = {}
                for record in target["llvmPasses"]:
                    require(record["transformed"] <= record["eligible"] <= record["candidates"],
                            f"Invalid LLVM pass counts: {record}")
                    name = record["pass"]
                    by_pass[name] = by_pass.get(name, 0) + record["transformed"]
                require(by_pass == transformed[target["target"]], f"JSON and log pass counts differ for {target['target']}")
        if profile == "maximum" and args.llvm_passes is None:
            advanced = ("native-mix", "native-route", "native-compare")
            require(all(passes.get(name, 0) > 0 for passes in transformed.values() for name in advanced),
                    f"Advanced passes did not transform each target: {transformed}")
        result["llvmTransformedSitesByPass"] = transformed
    print(f"{label}: verified all {len(TARGETS)} targets; matched runtime on {host}; {len(planned)} helper methods", flush=True)
    return result


def check_llvm_noop(tool, original, directory, env, args):
    directory.mkdir()
    passes = ["native-encode", "native-compare", "native-encode"]
    pipeline = ",".join(f"{name}<seed=42;max=0;prefix=method_>" for name in passes)
    result = run([*tool, "protect", "--input", original, "--output", directory / "protected.jar",
                  "--include", "Arithmetic#calc*", "--unsupported", "retain", "--padding", "off",
                  "--target", "all", "--analysis-resistance", "balanced", "--analysis-helper-methods", "0",
                  "--analysis-decoy-methods", "0", "--zig", args.zig, "--clang", args.clang, "--llvm-opt",
                  args.llvm_opt, "--llvm-plugin", args.llvm_plugin,
                  "--llvm-passes", pipeline],
                 directory / "protect", env=env)
    reports = [row for row in read_json_lines(result) if row.get("analysisResistance") == "balanced"]
    require(len(reports) == 1 and reports[0]["llvmStatus"] == "configured", "Missing LLVM no-op report")
    targets = reports[0]["targets"]
    require({row["target"] for row in targets} == set(TARGETS), "Missing LLVM no-op targets")
    for row in targets:
        target = row["target"]
        require([entry["pass"] for entry in row["llvmPasses"]] == passes
                and all(entry["transformed"] == 0 for entry in row["llvmPasses"]),
                f"Missing or misordered zero-site passes in the {target} LLVM report")
        comparison = row["llvmComparison"]
        require(not comparison["executableChanged"]
                and comparison["baselineExecutableSha256"] == comparison["executableSha256"],
                f"A zero-site LLVM pipeline changed the executable fingerprint for {target}")
        warning = f"{target} LLVM pipeline left final executable sections unchanged".encode()
        require(warning in result.stderr, f"Missing LLVM no-op diagnostic for {target}")


def check_unverified_maximum(tool, original, work, env, seed, target_key):
    source = work / "maximum" / "protected.jar"
    tampered = work / f"missing-helper-root-{target_key}.jar"
    with zipfile.ZipFile(source) as verified, zipfile.ZipFile(tampered, "w", zipfile.ZIP_DEFLATED) as changed:
        native_library = TARGETS[target_key][0]
        target = next(name for name in verified.namelist() if name.endswith(f"/{target_key}/{native_library}"))
        binary = verified.read(target)
        verification_log = work / "maximum" / "verify.stdout"
        verification = json.loads(verification_log.read_text(encoding="utf-8").splitlines()[-1])["verification"]
        helpers = next(item["helpers"] for item in verification["nativeHelpers"] if item["target"] == target_key)
        header = helpers[0]["edges"][0]["sourceSection"].encode("ascii")
        require(len(header) == 8 and binary.count(header) == 1, f"Expected a unique root section header for {target_key}")
        binary = binary.replace(header, b".bad0000", 1)
        for name in verified.namelist():
            if name == target:
                data = binary
            elif name == target + ".sha256":
                data = hashlib.sha256(binary).hexdigest().encode("ascii")
            else:
                data = verified.read(name)
            changed.writestr(name, data)

    release = work / f"guarded-release-{target_key}.jar"
    shutil.copyfile(source, release)
    state = work / "guarded-state"
    result = run([*tool, "apply", "--input", original, "--staged", tampered, "--output", release,
                  "--state-dir", state, "--confirm-overwrite", "--include", "Arithmetic#calc*",
                  "--unsupported", "retain", "--target", "all", "--analysis-resistance", "maximum",
                  "--analysis-seed", seed], work / f"missing-helper-apply-{target_key}", env=env, check=False)
    report = read_json_lines(result)[-1]
    require(result.returncode == 1 and report["status"] == "verification-failed"
            and any("root executable section missing" in error for error in report["verification"]["errors"]),
            f"Modified {target_key} helper root unexpectedly passed staged verification")
    require(release.read_bytes() == source.read_bytes() and not state.exists(),
            "Helper verification failure changed the release or rollback state")


def existing_file(parser, option, value):
    path = Path(value).resolve()
    if not path.is_file():
        parser.error(f"{option} must point to an existing file")
    return path


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path, nargs="?", default=BUILD / "install" / "native-obfuscator")
    parser.add_argument("--zig", required=True, help="path to the Zig executable")
    parser.add_argument("--llvm-objdump", default=os.environ.get("LLVM_OBJDUMP") or shutil.which("llvm-objdump"),
                        help="LLVM objdump executable (or set LLVM_OBJDUMP)")
    parser.add_argument("--analysis-seed", default="18446744073709551615", help="unsigned 64-bit decimal seed")
    parser.add_argument("--clang", help="Clang executable for an optional maximum profile LLVM build")
    parser.add_argument("--llvm-opt", help="opt executable for the optional LLVM build")
    parser.add_argument("--llvm-plugin", help="trusted native pass plugin for the optional LLVM build")
    parser.add_argument("--llvm-passes", help="override the profile-selected LLVM pipeline")
    args = parser.parse_args()
    args.distribution = args.distribution.resolve()
    if not (args.distribution / "lib" / "native-obfuscator.jar").is_file():
        parser.error("Build installDist or pass an installed distribution directory")
    if not args.llvm_objdump:
        parser.error("Pass --llvm-objdump or set LLVM_OBJDUMP")
    args.zig = existing_file(parser, "--zig", args.zig)
    args.llvm_objdump = existing_file(parser, "--llvm-objdump", args.llvm_objdump)
    if not re.fullmatch(r"[0-9]{1,20}", args.analysis_seed) or int(args.analysis_seed) >= 1 << 64:
        parser.error("--analysis-seed must be an unsigned 64-bit decimal integer")
    args.analysis_seed = str(int(args.analysis_seed))
    llvm_options = [args.clang, args.llvm_opt, args.llvm_plugin]
    if any(llvm_options) and not all(llvm_options):
        parser.error("Pass --clang, --llvm-opt, and --llvm-plugin together")
    if args.clang:
        args.clang = existing_file(parser, "--clang", args.clang)
        args.llvm_opt = existing_file(parser, "--llvm-opt", args.llvm_opt)
        args.llvm_plugin = existing_file(parser, "--llvm-plugin", args.llvm_plugin)
    return args


def main():
    args = arguments()
    BUILD.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="analysis-targets-", dir=BUILD))
    print(f"Writing cross-target artifacts to {work}", flush=True)
    java_tmp = work / "tmp"
    java_tmp.mkdir()
    java = java_tool("java")
    javac = java_tool("javac")
    env = {**os.environ, "LLVM_OBJDUMP": str(args.llvm_objdump), "LC_ALL": "C"}
    tool = [java, f"-Djava.io.tmpdir={java_tmp}", "-cp", args.distribution / "lib" / "*", "dev.nativeobfuscator.Main"]
    host = host_target(java, work)
    versions = {
        "java": tool_version([java, "-version"], work / "java-version"),
        "javac": tool_version([javac, "-version"], work / "javac-version"),
        "zig": tool_version([args.zig, "version"], work / "zig-version"),
        "llvmObjdump": tool_version([args.llvm_objdump, "--version"], work / "llvm-objdump-version"),
    }
    compiler_args = []
    if args.clang:
        versions["clang"] = tool_version([args.clang, "--version"], work / "clang-version")
        versions["llvmOpt"] = tool_version([args.llvm_opt, "--version"], work / "llvm-opt-version", check=False)
        versions["llvmOpt"]["sha256"] = hashlib.sha256(args.llvm_opt.read_bytes()).hexdigest()
        versions["llvmPluginSha256"] = hashlib.sha256(args.llvm_plugin.read_bytes()).hexdigest()
        compiler_args = ["--clang", args.clang, "--llvm-opt", args.llvm_opt, "--llvm-plugin", args.llvm_plugin,
                         "--profile", "balanced"]
        if args.llvm_passes:
            compiler_args.extend(["--llvm-passes", args.llvm_passes])
        else:
            compiler_args.extend(["--seed", "42"])

    classes = work / "classes"
    classes.mkdir()
    original = work / "original.jar"
    run([javac, "--release", "21", "-encoding", "UTF-8", "-Xlint:all", "-Werror", "-d", classes,
         ROOT / "src" / "test" / "fixtures" / "Arithmetic.java"], work / "compile-fixture")
    run([java_tool("jar"), "--create", "--file", original, "--main-class", "Arithmetic", "-C", classes, "."],
        work / "package-fixture")
    baseline = run_application(java, java_tmp, original, work / "original-application")
    require(baseline.strip(), "Arithmetic fixture did not produce output")
    with zipfile.ZipFile(original) as archive:
        original_stats = jar_stats(original, archive)

    cases = [("off", "off", []), ("balanced", "balanced", []), ("maximum", "maximum", [])]
    if compiler_args:
        cases.extend([("off-llvm", "off", compiler_args), ("balanced-llvm", "balanced", compiler_args),
                      ("maximum-llvm", "maximum", compiler_args)])
        check_llvm_noop(tool, original, work / "llvm-noop", env, args)
    results = {}
    for label, profile, flags in cases:
        results[label] = measure_case(profile, flags, work=work, tool=tool, java=java, java_tmp=java_tmp,
                                      original=original, baseline=baseline, host=host, args=args, env=env)
        require(results[label]["selectedMethods"] == results["off"]["selectedMethods"],
                f"Application method selection changed in {label}")
        if profile != "off":
            comparison = "off-llvm" if flags else "off"
            results[label]["sizeComparisonBaseline"] = comparison
            results[label]["jarByteGrowthFromOff"] = (results[label]["jar"]["archiveBytes"]
                                                       - results[comparison]["jar"]["archiveBytes"])
            for target, metrics in results[label]["nativeTargets"].items():
                before = results[comparison]["nativeTargets"][target]
                metrics["libraryByteGrowthFromOff"] = metrics["libraryBytes"] - before["libraryBytes"]
                metrics["executableByteGrowthFromOff"] = metrics["executableBytes"] - before["executableBytes"]
    for target_key in ("x86_64-windows", "aarch64-macos"):
        check_unverified_maximum(tool, original, work, env, args.analysis_seed, target_key)
    summary = {
        "result": "pass",
        "unverifiedHelperPromotionRejected": True,
        "hostTarget": host,
        "crossBuildOnlyTargets": sorted(set(TARGETS) - {host}),
        "analysisSeed": args.analysis_seed,
        "versions": versions,
        "originalJar": original_stats,
        "originalApplicationOutputSha256": hashlib.sha256(baseline).hexdigest(),
        "profiles": results,
    }
    if compiler_args:
        summary["llvmPasses"] = args.llvm_passes or "profile presets"
        summary["llvmNoopDetectedForAllTargets"] = True
    output = work / "summary.json"
    output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Cross-target analysis checks passed. Summary at {output}")


if __name__ == "__main__":
    main()
