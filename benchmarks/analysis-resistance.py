#!/usr/bin/env python3
"""Compare original Java and three analysis profiles on one local JAR fixture."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns
import zipfile

from tool_environment import tool_environment
from workload_output import WORKLOADS, read_samples, require


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).with_name("analysis-workload.java")
NATIVE_METHODS = ["step(I)I", "mix(II)I", "batch(III)I", "conditional(I)I", "accumulate(I)I", "arrayUpdate([III)I",
                  "retainedWithMonitor([II)I"]
EXCLUDED = "excluded(I)I"
OWNER = "AnalysisWorkload$Kernel"
TARGETS = {
    "x86_64-linux": "elf64-x86-64",
    "aarch64-linux": "elf64-littleaarch64",
    "x86_64-windows": "coff-x86-64",
    "aarch64-windows": "coff-arm64",
    "x86_64-macos": "mach-o 64-bit x86-64",
    "aarch64-macos": "mach-o arm64",
}
LIBRARIES = {"linux": "libprotected.so", "windows": "protected.dll", "macos": "libprotected.dylib"}
BATCH = 32
SECTION = re.compile(r"\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+TEXT(?:\s.*)?", re.I)
INSTRUCTION = re.compile(r"\s*([0-9a-f]+):\s+([0-9a-f]{8}\s+|(?:[0-9a-f]{2}\s+)+)(\S+)\s*(.*)", re.I)
LABEL = re.compile(r"([0-9a-f]+) <.+>:", re.I)
STATIC_SYMBOL = re.compile(r"[0-9a-f]+\s+.*?\s(\.[\w.]+)\s+[0-9a-f]+\s+(\S+)", re.I)
MACHO_STATIC_SYMBOL = re.compile(r"[0-9a-f]+\s+.*?\s+\S+,(\S+)\s+(\S+)", re.I)
MACHO_EXPORT = re.compile(r"\s*0x[0-9a-f]+\s+(\S+)(?:\s+.*)?", re.I)
DYNAMIC_SYMBOL = re.compile(r"[0-9a-f]+\s+[gw]\s+.*?\s(\.[\w.]+)\s+[0-9a-f]+\s+(.*)", re.I)
IMMEDIATE = re.compile(r"(?:\$|#)(-?(?:0x[0-9a-f]+|[0-9]+))\b", re.I)
BRANCH_TARGET = re.compile(r"(?:^|,)\s*0x([0-9a-f]+)(?=\s|$)", re.I)
ARM_REGISTER_COPY = re.compile(r"[wx](\d+),\s*[wx](?:\d+|zr)", re.I)
LLVM_COUNTS = ("candidates", "eligible", "transformed")
LLVM_COUNTS_PATTERN = r" candidates=(\d+) eligible=(\d+) transformed=(\d+)(?: |$)"
LLVM_FUNCTION = re.compile(r"^target=(\S+) native-obfuscator-function: pass=(\S+) function=(\S+)"
                           + LLVM_COUNTS_PATTERN)
LLVM_SUMMARY = re.compile(r"^target=(\S+) native-obfuscator: (\S+)" + LLVM_COUNTS_PATTERN)
LLVM_METHOD = re.compile(r" method=(\S+)$")


def run(argv, log, env, timeout=180):
    command = [str(argument) for argument in argv]
    start = perf_counter_ns()
    try:
        result = subprocess.run(command, env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        log.with_suffix(".stdout").write_bytes(error.stdout or b"")
        log.with_suffix(".stderr").write_bytes(error.stderr or b"")
        raise ValueError(f"Command timed out after {timeout} seconds. See {log}.*") from error
    elapsed = perf_counter_ns() - start
    log.with_suffix(".stdout").write_bytes(result.stdout)
    log.with_suffix(".stderr").write_bytes(result.stderr)
    require(result.returncode == 0, f"Command exited {result.returncode}. See {log}.*")
    return result.stdout.decode("utf-8", errors="replace"), result.stderr.decode("utf-8", errors="replace"), elapsed


def java_tool(name):
    home = os.environ.get("JAVA_HOME")
    return Path(home) / "bin" / (name + (".exe" if os.name == "nt" else "")) if home else name


def java_host(properties):
    values = {key: value.strip().lower()
              for key, value in re.findall(r"^\s*(os.arch|os.name)\s*=\s*(.+)$", properties, re.M)}
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(values.get("os.arch"), values.get("os.arch"))
    system = values.get("os.name", "")
    if system.startswith("windows"):
        system = "windows"
    elif system in {"mac os x", "darwin"}:
        system = "macos"
    host = f"{arch}-{system}"
    require(host in TARGETS, f"Unsupported Java host {host}")
    return host


def unsigned(bits):
    def parse(value):
        if not re.fullmatch(r"[0-9]+", value) or int(value) >= 1 << bits:
            raise argparse.ArgumentTypeError(f"expected an unsigned {bits}-bit decimal integer")
        return int(value)

    return parse


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path, nargs="?", default=ROOT / "build/install/native-obfuscator")
    parser.add_argument("--baseline-distribution", type=Path,
                        help="compare a second installed distribution under the same protection settings")
    parser.add_argument("--zig", default=shutil.which("zig"), help="Zig path, required on Windows and for cross-builds")
    parser.add_argument("--llvm-objdump", default=os.environ.get("LLVM_OBJDUMP") or shutil.which("llvm-objdump"),
                        help="LLVM objdump path (or set LLVM_OBJDUMP)")
    parser.add_argument("--target", choices=TARGETS, action="append", default=[], help="additional cross-build target")
    parser.add_argument("--analysis-seed", type=unsigned(64), action="append", help="repeatable, defaults to 0 and 42")
    parser.add_argument("--input-seed", type=unsigned(32), action="append",
                        help="repeatable probe seed, defaults to 637 and 2309737967. First seed is timed")
    parser.add_argument("--startup-runs", type=int, default=7, help="fresh JVMs per case (default: 7)")
    parser.add_argument("--forks", type=int, default=3, help="fresh steady-state JVMs per case (default: 3)")
    parser.add_argument("--warmups", type=int, default=5, help="warmup iterations per workload and JVM (default: 5)")
    parser.add_argument("--trials", type=int, default=9, help="timed samples per workload and JVM (default: 9)")
    parser.add_argument("--iterations", type=int, default=524288,
                        help="arithmetic updates per sample, multiple of 32 (default: 524288)")
    parser.add_argument("--clang", help="Clang path for an optional matched LLVM build")
    parser.add_argument("--llvm-opt", help="matching opt executable")
    parser.add_argument("--llvm-plugin", help="matching local LLVM pass plugin")
    parser.add_argument("--max-growth", type=int, help="cap executable growth against each LLVM build's frontend baseline")
    parser.add_argument("--min-llvm-application-methods", type=int,
                        help="require this many fixture methods with LLVM rewrites and changed linked executable bytes")
    parser.add_argument("--max-runtime-overhead-percent", type=float,
                        help="optional per-workload steady-state median limit relative to native off")
    parser.add_argument("--max-startup-overhead-ms", type=float,
                        help="optional first invocation median increase limit relative to native off")
    llvm = parser.add_mutually_exclusive_group()
    llvm.add_argument("--llvm-profile", choices=("compatibility", "balanced", "aggressive", "maximum"))
    llvm.add_argument("--llvm-passes", help="explicit pipeline shared by every protected case")
    args = parser.parse_args()
    args.distribution = args.distribution.resolve()
    if not (args.distribution / "lib/native-obfuscator.jar").is_file():
        parser.error("run installDist or pass an installed distribution directory")
    if args.baseline_distribution is not None:
        args.baseline_distribution = args.baseline_distribution.resolve()
        if not (args.baseline_distribution / "lib/native-obfuscator.jar").is_file():
            parser.error("--baseline-distribution must name an installed distribution directory")
    if not args.llvm_objdump:
        parser.error("pass --llvm-objdump or set LLVM_OBJDUMP")
    compiler = (args.clang, args.llvm_opt, args.llvm_plugin)
    if (any(compiler) or args.llvm_profile or args.llvm_passes or args.max_growth is not None) and not all(compiler):
        parser.error("pass --clang, --llvm-opt, and --llvm-plugin together")
    if args.max_growth is not None and (args.max_growth < 0 or args.llvm_profile == "compatibility"):
        parser.error("--max-growth requires a non-negative percentage and an LLVM transformation profile")
    if args.min_llvm_application_methods is not None:
        if not 1 <= args.min_llvm_application_methods <= len(NATIVE_METHODS):
            parser.error(f"--min-llvm-application-methods must be between 1 and {len(NATIVE_METHODS)}")
        if not all(compiler) or args.llvm_profile == "compatibility":
            parser.error("--min-llvm-application-methods requires an LLVM transformation profile and toolchain")
    for limit in (args.max_runtime_overhead_percent, args.max_startup_overhead_ms):
        if limit is not None and (not math.isfinite(limit) or limit < 0):
            parser.error("overhead limits must be finite and non-negative")
    for option in ("zig", "llvm_objdump", "clang", "llvm_opt", "llvm_plugin"):
        value = getattr(args, option)
        if value:
            path = Path(shutil.which(value) or value).resolve()
            if not path.is_file():
                parser.error(f"--{option.replace('_', '-')} must name an existing file")
            setattr(args, option, path)
    if min(args.startup_runs, args.forks, args.warmups, args.trials) < 1:
        parser.error("startup runs, forks, warmups, and trials must be positive")
    if not BATCH <= args.iterations < 1 << 31 or args.iterations % BATCH:
        parser.error(f"--iterations must be a positive signed 32-bit multiple of {BATCH}")
    args.analysis_seed = list(dict.fromkeys(args.analysis_seed or [0, 42]))
    args.input_seed = list(dict.fromkeys(args.input_seed or [637, 2309737967]))
    return args


def flow(mnemonic, arm):
    if arm:
        if mnemonic.startswith(("b.", "bc.")) or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
            return "conditional"
        if mnemonic.startswith("bl"):
            return "call"
        if mnemonic == "b" or mnemonic in {"br", "braa", "braaz", "brab", "brabz"}:
            return "branch"
        if mnemonic.startswith(("ret", "eret")) or mnemonic in {"brk", "udf", "hlt"}:
            return "stop"
    else:
        if mnemonic in {"call", "callq", "calll", "callw", "lcall"}:
            return "call"
        if mnemonic in {"jmp", "jmpq", "jmpl", "jmpw", "ljmp"}:
            return "branch"
        if mnemonic.startswith(("j", "loop")):
            return "conditional"
        if mnemonic.startswith(("ret", "lret", "iret")) or mnemonic in {"int3", "ud0", "ud1", "ud2", "hlt"}:
            return "stop"
    return "next"


def static_code_metrics(instructions, labels):
    known = set(instructions)
    starts = labels & known
    result = Counter(dict.fromkeys(["instructions", "directConditionalBranches", "directUnconditionalBranches",
                                    "indirectBranches", "directCalls", "indirectCalls", "blockLeaderEstimate"], 0))
    result["instructions"] = len(known)
    for address, (size, kind, dest) in instructions.items():
        if kind == "call":
            result["directCalls" if dest is not None else "indirectCalls"] += 1
        if kind in {"conditional", "branch"}:
            count = "directConditionalBranches" if kind == "conditional" else "directUnconditionalBranches"
            result[count if dest is not None else "indirectBranches"] += 1
            if dest in known:
                starts.add(dest)
        if kind in {"conditional", "branch", "stop"} and address + size in known:
            starts.add(address + size)
    if known:
        starts.add(min(known))
    result["blockLeaderEstimate"] = len(starts)
    return dict(result)


def score_literals(observations, truth):
    matches = observations.keys() & truth
    return {
        "fixtureLiteralCount": len(truth),
        "distinctImmediateCandidates": len(observations),
        "distinctFixtureLiteralsSeen": len(matches),
        "matchedLiteralOccurrences": {f"0x{value:08x}": observations[value] for value in sorted(matches)},
        "missingFixtureLiterals": [f"0x{value:08x}" for value in sorted(truth - matches)],
    }


def arm_move_wide(raw):
    # Decode the instruction word because objdump can print MOVZ and MOVN as MOV.
    parts = raw.split()
    word = int(parts[0], 16) if len(parts) == 1 else int.from_bytes(bytes.fromhex(raw), "little")
    opcode = (word >> 29) & 3
    register = word & 31
    if word & 0x9fc00000 != 0x12800000 or opcode == 1 or register == 31:
        return None
    shift = ((word >> 21) & 1) * 16
    value = ((word >> 5) & 0xffff) << shift
    if opcode == 0:  # MOVN initializes with the complemented immediate.
        value ^= 0xffffffff
    patch_mask = (0xffff << shift) if opcode == 3 else 0
    return register, patch_mask, value


def move_wide_literals(moves, entries, register_copies):
    observations = Counter()
    pending = {}
    previous = -4
    for address in sorted(moves.keys() | register_copies.keys()):
        # Recognize only contiguous sequences of known writes. Clear at any
        # possible entry or unrecognized instruction, including calls.
        if address != previous + 4 or address in entries:
            pending.clear()
        previous = address
        if address in register_copies:
            pending.pop(register_copies[address], None)
            continue
        register, patch_mask, value = moves[address]
        if not patch_mask:
            pending[register] = value
        elif (initial := pending.pop(register, None)) is not None:
            observations[(initial & ~patch_mask) | value] += 1
    return observations


def bytecode_metrics(disassembly, truth):
    opcodes = re.findall(r"^\s*\d+:\s+(\w+)", disassembly, re.M)
    observations = Counter(int(value) & 0xffffffff
                           for value in re.findall(r"\bldc(?:_w)?\s+#\d+\s+// int (-?\d+)", disassembly))
    return {
        "kernelClassInstructions": len(opcodes),
        "kernelClassBranchInstructions": sum(op.startswith(("if", "goto")) or op.endswith("switch") for op in opcodes),
        "kernelClassInvokeInstructions": sum(op.startswith("invoke") for op in opcodes),
        "nativeMethodNames": sorted(re.findall(r"\bnative\s+\S+\s+(\w+)\(", disassembly)),
        "integerLiteralRecall": score_literals(observations, truth),
    }


def symbol_metrics(lines, sections, exports_trie):
    table = ""
    static = set()
    exports = set()
    static_symbol = MACHO_STATIC_SYMBOL if exports_trie is not None else STATIC_SYMBOL
    for line in lines:
        if line in {"SYMBOL TABLE:", "DYNAMIC SYMBOL TABLE:", "Export Table:"}:
            table = line
        elif line.startswith("Disassembly of section "):
            break
        elif table == "SYMBOL TABLE:" and (match := static_symbol.fullmatch(line)) and match[1] in sections:
            static.add(match[2])
        elif table == "DYNAMIC SYMBOL TABLE:" and (match := DYNAMIC_SYMBOL.fullmatch(line)):
            exports.add(match[2].split()[-1])
        elif table == "Export Table:" and (match := re.fullmatch(r"\s+\d+\s+0x[0-9a-f]+\s+(\S+)\s*", line, re.I)):
            exports.add(match[1])
    if exports_trie is not None:
        export_lines = exports_trie.splitlines()
        require("Exports trie:" in export_lines, "Missing Mach-O exports trie")
        entries = export_lines[export_lines.index("Exports trie:") + 1:]
        exports.update(match[1] for line in entries if (match := MACHO_EXPORT.fullmatch(line)))
    return {"definedExportNames": sorted(exports), "namedStaticCodeSymbols": sorted(static)}


def linked_metrics(disassembly, target, truth, *, exports_trie=None):
    lines = disassembly.splitlines()
    require(any(line.rstrip().endswith(f"file format {TARGETS[target]}") for line in lines), f"Unexpected format for {target}")
    macos = target.endswith("-macos")
    require(not macos or exports_trie is not None, "Missing Mach-O export disassembly")
    sections = {match[1]: (int(match[2], 16), int(match[3], 16)) for line in lines if (match := SECTION.fullmatch(line))}
    require(sections, f"No executable sections for {target}")
    instructions = defaultdict(dict)
    labels = defaultdict(set)
    arm = target.startswith("aarch64-")
    wide_moves = defaultdict(dict)
    register_copies = defaultdict(dict)
    observations = Counter()
    active = None
    for line in lines:
        if line.startswith("Disassembly of section "):
            name = line.removeprefix("Disassembly of section ").rstrip(":")
            if macos:
                name = name.split(",", 1)[-1]
            active = name if name in sections else None
        elif active and (label := LABEL.fullmatch(line)):
            labels[active].add(int(label[1], 16))
        elif active and (match := INSTRUCTION.fullmatch(line)):
            address, size = int(match[1], 16), len("".join(match[2].split())) // 2
            section_size, section_start = sections[active]
            if match[3].startswith((".", "<")) or not section_start <= address <= section_start + section_size - size:
                continue
            mnemonic = match[3].lower()
            operands = re.split(r"\s+(?:#(?:\s|$)|//)", match[4], maxsplit=1)[0]
            kind = flow(mnemonic, arm)
            dest = BRANCH_TARGET.search(operands)
            instructions[active][address] = (size, kind, int(dest[1], 16) if dest else None)
            if arm and size == 4 and mnemonic in {"mov", "movn", "movz", "movk"}:
                if (move := arm_move_wide(match[2])) is not None:
                    wide_moves[active][address] = move
                elif mnemonic == "mov" and (copy := ARM_REGISTER_COPY.fullmatch(operands.strip())):
                    register_copies[active][address] = int(copy[1])
            for operand in IMMEDIATE.findall(operands):
                value = int(operand, 16 if "0x" in operand.lower() else 10)
                if -(1 << 31) <= value < 1 << 32:
                    observations[value & 0xffffffff] += 1

    metrics = {name: {"bytes": size, **static_code_metrics(instructions[name], labels[name])}
               for name, (size, _) in sections.items()}
    totals = Counter()
    for section in metrics.values():
        totals.update(section)
    require(totals["instructions"] > 0, f"No executable instructions decoded for {target}")
    section_entries = {address: name for name, (_, address) in sections.items()}
    section_transfers = []
    for source, (_, entry) in sections.items():
        for address, (_, kind, destination) in sorted(instructions[source].items()):
            if kind in {"branch", "call"} and destination in section_entries and section_entries[destination] != source:
                section_transfers.append({"sourceSection": source, "targetSection": section_entries[destination],
                                          "edgeOffset": address - entry, "kind": kind})
    result = {
        "wholeLibraryExecutableTotals": dict(totals),
        "executableSections": metrics,
        "decodedSectionTransfers": section_transfers,
        "symbols": symbol_metrics(lines, sections, exports_trie),
        "integerLiteralRecall": score_literals(observations, truth),
    }
    if arm:
        destinations = {dest for section in instructions.values() for _, kind, dest in section.values()
                        if kind in {"conditional", "branch", "call"} and dest is not None}
        reconstructed = Counter()
        for name, moves in wide_moves.items():
            reconstructed.update(move_wide_literals(moves, destinations | labels[name], register_copies[name]))
        result["moveWideLiteralRecall"] = score_literals(reconstructed, truth)
    return result


def jar_metrics(jar, directory, targets, objdump, truth, env):
    stats = {"jarBytes": jar.stat().st_size, "jarSha256": hashlib.sha256(jar.read_bytes()).hexdigest()}
    bytecode, _, _ = run([java_tool("javap"), "-p", "-c", "-classpath", jar, OWNER], directory / "javap", env)
    stats["javaKernel"] = bytecode_metrics(bytecode, truth)
    with zipfile.ZipFile(jar) as archive:
        native = {}
        resources = [entry for entry in archive.infolist()
                     if entry.filename.startswith("META-INF/native-obfuscator/") and "/analysis/" in entry.filename]
        stats["analysisResourceEntries"] = len(resources)
        stats["analysisResourceBytes"] = sum(entry.file_size for entry in resources)
        for target in targets:
            system = target.split("-", 1)[1]
            suffix = LIBRARIES[system]
            matches = [entry for entry in archive.infolist()
                       if entry.filename.startswith("META-INF/native-obfuscator/")
                       and entry.filename.endswith(f"/{target}/{suffix}")]
            require(len(matches) == 1, f"Expected one library in {jar} for {target}")
            entry = matches[0]
            binary = directory / f"{target}-{suffix}"
            binary.write_bytes(archive.read(entry))
            flags = ["-h", "-t", "-d", "--print-imm-hex"]
            if system in {"linux", "windows"}:
                flags.append("-p")
            if system == "linux":
                flags.append("-T")
            asm, _, _ = run([objdump, *flags, binary], directory / f"{target}-objdump", env, timeout=30)
            exports = None
            if system == "macos":
                exports, _, _ = run([objdump, "--macho", "--exports-trie", binary],
                                    directory / f"{target}-exports", env, timeout=30)
            native[target] = {"libraryBytes": entry.file_size,
                              **linked_metrics(asm, target, truth, exports_trie=exports)}
    stats["nativeTargets"] = native
    return stats


def checked_targets(report, native_targets, llvm_enabled):
    targets = report["targets"]
    require(len(targets) == len(native_targets) and {target["target"] for target in targets} == native_targets.keys(),
            "CLI target metrics differ from packaged targets")
    for target in targets:
        metrics = native_targets[target["target"]]
        require(target["libraryBytes"] == metrics["libraryBytes"]
                and target["executableBytes"] == metrics["wholeLibraryExecutableTotals"]["bytes"],
                "Packaged size metrics differ from CLI")
        comparison = target.get("llvmComparison")
        require((comparison is not None) == llvm_enabled, "Unexpected per-target LLVM linked comparison status")
        if llvm_enabled:
            require(comparison["executableChanged"] ==
                    (comparison["baselineExecutableSha256"] != comparison["executableSha256"]),
                    "LLVM executable fingerprints contradict the change result")
            require(isinstance(target["llvmPasses"], list), "Missing ordered LLVM pass metrics")
            metrics["llvmComparison"] = comparison
            metrics["llvmPasses"] = target["llvmPasses"]
            transformed = Counter()
            for entry in target["llvmPasses"]:
                transformed[entry["pass"]] += entry["transformed"]
            metrics["llvmTransformedSitesByPass"] = dict(transformed)
            metrics["llvmGrowth"] = {
                "frontendExecutableBytes": comparison["baselineExecutableBytes"],
                "transformedExecutableBytes": target["executableBytes"],
                "frontendLibraryBytes": comparison["baselineLibraryBytes"],
                "transformedLibraryBytes": target["libraryBytes"],
            }


def llvm_application_evidence(stderr, native_targets, application_methods):
    """Attribute LLVM diagnostics to application methods and check them against the build report."""
    pending = defaultdict(dict)
    passes = defaultdict(list)
    for line in stderr.splitlines():
        if match := LLVM_FUNCTION.match(line):
            target, name, symbol, *values = match.groups()
            require(target in native_targets and symbol not in pending[target],
                    f"Unexpected LLVM function diagnostic for {target}: {symbol}")
            method = LLVM_METHOD.search(line)
            pending[target][symbol] = name, method[1] if method else None, tuple(map(int, values))
        elif match := LLVM_SUMMARY.match(line):
            target, name, *values = match.groups()
            require(target in native_targets, f"Unexpected LLVM pass target {target}")
            functions = pending.pop(target, {})
            index = len(passes[target])
            summaries = native_targets[target]["llvmPasses"]
            require(index < len(summaries), f"Unexpected LLVM pass {name} for {target}")
            summary = summaries[index]
            counts = tuple(map(int, values))
            require(name == summary["pass"] and counts == tuple(summary[key] for key in LLVM_COUNTS),
                    f"LLVM pass diagnostics differ from the build report for {target}: {name}")
            require(all(entry[0] == name for entry in functions.values())
                    and counts == tuple(sum(entry[2][i] for entry in functions.values()) for i in range(len(LLVM_COUNTS))),
                    f"LLVM function counts do not add up for {target}: {name}")
            methods = {}
            for _, method, function_counts in functions.values():
                if method in application_methods:
                    require(method not in methods, f"Multiple LLVM functions attributed to {method} for {target}: {name}")
                    methods[method] = dict(zip(LLVM_COUNTS, function_counts))
            passes[target].append({"pass": name, "methods": methods})
    require(not pending, "LLVM diagnostics ended before a pass summary")
    for target, metrics in native_targets.items():
        require(len(passes[target]) == len(metrics["llvmPasses"]), f"Missing LLVM diagnostics for {target}")
        totals = dict.fromkeys(sorted(application_methods), 0)
        for entry in passes[target]:
            for method, counts in entry["methods"].items():
                totals[method] += counts["transformed"]
        metrics["llvmApplicationPasses"] = passes[target]
        metrics["llvmApplicationTransformedSitesByMethod"] = totals


def llvm_protection_checks(cases, minimum):
    violations = []
    if minimum is None:
        return violations
    for label, stats in cases.items():
        for target, metrics in stats["nativeTargets"].items():
            transformed = sum(count > 0 for count in metrics["llvmApplicationTransformedSitesByMethod"].values())
            if transformed < minimum:
                violations.append(f"{label} {target}: LLVM transformed {transformed} application methods, need {minimum}")
            if not metrics["llvmComparison"]["executableChanged"]:
                violations.append(f"{label} {target}: LLVM left linked executable bytes unchanged")
    return violations


def checked_build(stdout, stats, profile, seed, *, llvm_enabled):
    records = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    decisions = [record for record in records if "method" in record and "result" in record]
    selected = sorted(record["method"] for record in decisions if record["result"] == "selected")
    application = [record for record in decisions if record["method"].startswith(f"{OWNER}#")]
    app_selected = [method for method in selected if method.startswith(f"{OWNER}#")]
    utilities = sorted(record["method"] for record in decisions if record["result"] == "analysis-utility")
    require(app_selected == sorted(f"{OWNER}#{method}" for method in NATIVE_METHODS), "Unexpected selected fixture methods")
    require([method for method in selected if method not in app_selected] == utilities, "Unexpected selected utilities")
    require(stats["javaKernel"]["nativeMethodNames"] == sorted(method.split("(")[0] for method in NATIVE_METHODS),
            "Packaged native declarations differ from the fixture selection")
    counts = Counter(record["result"] for record in application)
    require(counts["excluded"] == 1, "Explicit exclusion was not reported")
    require(counts["retained"] == 0, "Unexpected retained fixture method")
    reports = [item for item in records if "analysisResistance" in item]
    llvm_reports = [item for item in records if "llvmPipeline" in item and "analysisResistance" not in item]
    require(len(llvm_reports) == int(profile == "off" and llvm_enabled), "Unexpected standalone LLVM report count")
    if profile == "off":
        require(not reports and not utilities and stats["analysisResourceEntries"] == 0, "Analysis output appeared in off")
        if llvm_enabled:
            checked_targets(llvm_reports[0], stats["nativeTargets"], llvm_enabled)
            stats["llvmPipeline"] = llvm_reports[0]["llvmPipeline"]
    else:
        require(len(reports) == 1 and reports[0]["analysisResistance"] == profile, "Missing analysis profile report")
        report = reports[0]
        require(int(report["analysisSeed"]) == seed, "CLI reported a different analysis seed")
        require(report["selectedApplicationMethods"] == len(app_selected)
                and report.get("generatedUtilityMethods", 0) == len(utilities), "CLI method counts differ from decisions")
        require(report["resourceEntries"] == stats["analysisResourceEntries"]
                and report["resourceBytes"] == stats["analysisResourceBytes"], "Resource metrics differ from CLI")
        limit = report.get("nativeMethodLimit", 8 if profile == "maximum" else 0)
        depth = report.get("nativeHelpersPerMethod", 1 if profile == "maximum" else 0)
        helper_candidates = {"step(I)I", "mix(II)I"}
        if profile == "maximum":
            helper_candidates.add("arrayUpdate([III)I")
        roots = min(len(helper_candidates), limit) if depth else 0
        planned_roots = {record["method"] for record in application if record["result"] == "native-helper-planned"}
        require(len(planned_roots) == roots and planned_roots <= {f"{OWNER}#{method}" for method in helper_candidates},
                "Unexpected methods selected for native helpers")
        functions = roots * depth
        require(report["nativeHelperMethods"] == counts["native-helper-planned"] == roots, "Unexpected helper root count")
        require(report.get("nativeHelperFunctions", roots) == functions, "Unexpected helper function count")
        require(counts["native-helper-skipped"] == (len(app_selected) - roots if limit else 0), "Unexpected helper skip count")
        checked_targets(report, stats["nativeTargets"], llvm_enabled)
        for target in report["targets"]:
            metrics = stats["nativeTargets"][target["target"]]
            sections = metrics["executableSections"]
            utility_names = report.get("utilitySections")
            if utility_names is None:  # Compare against builds made before neutral section naming.
                utility_sections = {name: sizes["bytes"] for name, sizes in sections.items() if name.startswith(".nou")}
                require(len(utility_sections) == len(utilities)
                        and sorted(utility_sections.values()) == sorted(target["utilityCodeBytes"].values()),
                        "Linked utility sections differ from the build report")
            else:
                require(set(utility_names) == set(utilities) and all(name in sections for name in utility_names.values()),
                        "Missing utility section names in the build report or image")
                utility_sections = {name: sections[name]["bytes"] for name in utility_names.values()}
                require({method: utility_sections[name] for method, name in utility_names.items()}
                        == target["utilityCodeBytes"], "Linked utility sizes differ from the build report")
            metrics["detectableUtilitySections"] = utility_sections
            helper_evidence = target["helpers"]
            require(len(helper_evidence) == roots
                    and all(helper["status"] == "verified" for helper in helper_evidence), "Unverified helper roots")
            root_sections = {helper["edges"][0]["sourceSection"] for helper in helper_evidence if helper.get("edges")}
            helper_sections = {edge["targetSection"] for helper in helper_evidence for edge in helper.get("edges", [])}
            require(len(root_sections) == roots and len(helper_sections) == functions
                    and root_sections.isdisjoint(helper_sections) and root_sections | helper_sections <= sections.keys(),
                    "Unexpected linked helper sections")
            require((root_sections | helper_sections).isdisjoint(utility_sections), "Helper section overlaps a utility")
            edge_fields = ("sourceSection", "targetSection", "edgeOffset")
            transfers = [edge for edge in metrics["decodedSectionTransfers"]
                         if edge["sourceSection"] in root_sections | helper_sections
                         and edge["targetSection"] in helper_sections]
            metrics["decodedHelperTransfers"] = transfers
            decoded = {tuple(edge[key] for key in edge_fields) for edge in transfers}
            require(len(decoded) >= functions, "Linked disassembly is missing planned helper transfers")
            for helper in helper_evidence:
                edges = helper.get("edges")
                if edges is not None:
                    require(len(edges) == depth, "CLI helper depth differs from the plan")
                    for edge in edges:
                        require(edge["status"] == "verified" and tuple(edge[key] for key in edge_fields) in decoded,
                                "CLI verified edge is missing from independent disassembly")
            metrics["verifiedHelperEvidence"] = helper_evidence
            metrics["verifiedHelperEdges"] = functions
        stats["analysisPlan"] = {key: value for key, value in report.items() if key not in {"artifact", "targets"}}
    eligible = counts["selected"]
    candidates = eligible + counts["retained"]
    stats["methodSelection"] = {"applicationCounts": dict(counts), "generatedUtilityCount": len(utilities),
                                "eligibleApplicationCoveragePercent": 100.0 * len(app_selected) / eligible,
                                "requestedApplicationCoveragePercent": 100.0 * len(app_selected) / candidates,
                                "decisions": decisions}


def samples(argv, phase, log, env, trials):
    stdout, stderr, elapsed = run(argv, log, env)
    checksums, measurements = read_samples(stdout, stderr, phase, trials, log, lane="java")
    return checksums, measurements, elapsed


def timed_cases(cases, args, work, jvm, env):
    rng = random.Random(0)
    measured = defaultdict(lambda: defaultdict(list))
    expected = {}
    sweeps = [("probe", seed, 1) for seed in args.input_seed]
    sweeps.extend([("startup", args.input_seed[0], args.startup_runs), ("steady", args.input_seed[0], args.forks)])
    for phase, seed, repeats in sweeps:
        for repeat in range(repeats):
            order = list(cases)
            rng.shuffle(order)
            run_checksums = {}
            for case in order:
                directory = work / case
                argv = list(jvm)
                if phase == "probe":
                    argv.extend(["-Xverify:all", "-Xcheck:jni"])
                argv.extend(["-jar", directory / "fixture.jar", phase, seed])
                if phase == "steady":
                    argv.extend([args.iterations, args.warmups, args.trials])
                log = directory / f"{phase}-{seed}-{repeat + 1}"
                checksum, timings, elapsed = samples(argv, phase, log, env, args.trials)
                run_checksums[case] = checksum, log
                if phase == "startup":
                    measured[case]["processMs"].append(elapsed / 1e6)
                    measured[case]["firstInvocationMs"].append(timings["startup"][0] / 1e6)
                if phase == "steady":
                    for name in WORKLOADS:
                        measured[case][name].append(median(timings[name]) / args.iterations)
            reference = expected.setdefault((phase, seed), run_checksums["original"][0])
            for case, (checksum, log) in run_checksums.items():
                require(checksum == reference, f"Fixture behavior for {case} differs from the original. See {log}.*")
    for case, stats in cases.items():
        timing = measured[case]
        stats["startup"] = {name: {"median": median(timing[name]), "samples": timing[name]}
                            for name in ("processMs", "firstInvocationMs")}
        stats["steadyState"] = {}
        for name in WORKLOADS:
            ns = median(timing[name])
            require(ns > 0, f"Zero steady-state measurement for {case} {name}")
            stats["steadyState"][name] = {
                "medianNsPerUpdate": ns,
                "updatesPerSecond": 1e9 / ns,
                "forkMedianNsPerUpdate": timing[name],
                "protectedCallsPerUpdate": (1 / BATCH if name == "batched_32" else 1) if case != "original" else 0,
            }
        per_call_ns = stats["steadyState"]["per_call"]["medianNsPerUpdate"]
        batched_ns = stats["steadyState"]["batched_32"]["medianNsPerUpdate"]
        stats["steadyState"]["perCallToBatchedTimeRatio"] = per_call_ns / batched_ns
    return {phase + "-" + str(seed): checksums for (phase, seed), checksums in expected.items()}


def overhead_checks(cases, args):
    baseline = cases["off"]
    violations = []
    for label, stats in cases.items():
        if stats.get("analysisProfile") not in {"balanced", "maximum"}:
            continue
        startup = stats["startup"]["firstInvocationMs"]["median"] - baseline["startup"]["firstInvocationMs"]["median"]
        steady = {}
        for name in WORKLOADS:
            reference = baseline["steadyState"][name]["medianNsPerUpdate"]
            steady[name] = 100 * (stats["steadyState"][name]["medianNsPerUpdate"] / reference - 1)
            limit = args.max_runtime_overhead_percent
            if limit is not None and steady[name] > limit:
                violations.append(f"{label} {name} overhead {steady[name]:.2f}% exceeds {limit:g}%")
        limit = args.max_startup_overhead_ms
        if limit is not None and startup > limit:
            violations.append(f"{label} first invocation increase {startup:.2f} ms exceeds {limit:g} ms")
        stats["overheadAgainstNativeOff"] = {"firstInvocationIncreaseMs": startup, "steadyStateIncreasePercent": steady}
    return violations


def compare_versions(candidate, baseline):
    """Compare matched profiles after their runtime samples have been interleaved."""
    def visible_literals(target):
        return (target["integerLiteralRecall"]["matchedLiteralOccurrences"].keys()
                | target.get("moveWideLiteralRecall", {}).get("matchedLiteralOccurrences", {}).keys())

    linked = {}
    for target, after in candidate["nativeTargets"].items():
        before = baseline["nativeTargets"][target]
        before_literals, after_literals = visible_literals(before), visible_literals(after)
        linked[target] = {
            "executableBytesDelta": after["wholeLibraryExecutableTotals"]["bytes"]
            - before["wholeLibraryExecutableTotals"]["bytes"],
            "visibleFixtureLiteralsRemoved": sorted(before_literals - after_literals),
            "visibleFixtureLiteralsAdded": sorted(after_literals - before_literals),
            "verifiedHelperEdgesBefore": before.get("verifiedHelperEdges", 0),
            "verifiedHelperEdgesAfter": after.get("verifiedHelperEdges", 0),
        }
    return {
        "startupMedianDeltaMs": {name: candidate["startup"][name]["median"] - baseline["startup"][name]["median"]
                                 for name in ("processMs", "firstInvocationMs")},
        "steadyMedianDeltaNsPerUpdate": {
            name: candidate["steadyState"][name]["medianNsPerUpdate"] - baseline["steadyState"][name]["medianNsPerUpdate"]
            for name in WORKLOADS},
        "nativeTargets": linked,
    }


def main():
    args = arguments()
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="analysis-benchmark-", dir=build))
    print(f"Writing analysis benchmark artifacts to {work}", flush=True)
    java_tmp = work / "tmp"
    java_tmp.mkdir()
    env = {**tool_environment(), "LLVM_OBJDUMP": str(args.llvm_objdump), "LC_ALL": "C"}
    jvm = [java_tool("java"), f"-Djava.io.tmpdir={java_tmp}", "--enable-native-access=ALL-UNNAMED"]
    distributions = {"": args.distribution}
    if args.baseline_distribution is not None:
        distributions["reference-"] = args.baseline_distribution
    tools = {}
    digests = {}
    for prefix, distribution in distributions.items():
        libs = work / (prefix + "distribution") / "lib"
        shutil.copytree(distribution / "lib", libs)
        tools[prefix] = [*jvm, "-cp", libs / "*", "dev.nativeobfuscator.Main"]
        digests[prefix] = hashlib.sha256((libs / "native-obfuscator.jar").read_bytes()).hexdigest()
    _, properties, _ = run([java_tool("java"), "-XshowSettings:properties", "-version"], work / "java-properties", env)
    host = java_host(properties)
    targets = list(dict.fromkeys([host, *args.target]))
    require(args.zig or (not host.endswith("-windows") and len(targets) == 1),
            "Pass --zig on Windows or for cross-builds")
    commands = {"java": [java_tool("java"), "-version"], "llvmObjdump": [args.llvm_objdump, "--version"]}
    if args.zig:
        commands["zig"] = [args.zig, "version"]
    elif not args.clang:
        commands["cc"] = [os.environ.get("CC") or "cc", "--version"]
    compiler = []
    llvm_enabled = bool(args.llvm_plugin) and args.llvm_profile != "compatibility"
    if args.clang:
        commands["clang"] = [args.clang, "--version"]
        compiler = ["--clang", args.clang, "--llvm-opt", args.llvm_opt, "--llvm-plugin", args.llvm_plugin]
        if args.llvm_passes:
            compiler.extend(["--llvm-passes", args.llvm_passes])
        else:
            compiler.extend(["--profile", args.llvm_profile or "balanced"])
        if args.max_growth is not None:
            compiler.extend(["--max-growth", args.max_growth])
    versions = {}
    for name, command in commands.items():
        stdout, stderr, _ = run(command, work / f"version-{name}", env, timeout=30)
        lines = (stdout + stderr).strip().splitlines()
        versions[name] = next((line.strip() for line in lines if "version" in line.lower()), lines[0])
    if args.llvm_opt:
        for name, path in (("llvmOpt", args.llvm_opt), ("llvmPlugin", args.llvm_plugin)):
            versions[name] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    original = work / "original"
    original.mkdir()
    classes = work / "classes"
    classes.mkdir()
    jar = original / "fixture.jar"
    run([java_tool("javac"), "--release", 21, "-encoding", "UTF-8", "-d", classes, FIXTURE], work / "javac", env)
    run([java_tool("jar"), "--create", "--date=2020-01-01T00:00:00Z", "--file", jar, "--main-class",
         "AnalysisWorkload", "-C", classes, "."], work / "jar", env)
    truth = {int(value, 16) for value in re.findall(r"\b0x[0-9a-f]{8}\b", FIXTURE.read_text(encoding="utf-8"), re.I)}
    require(truth, "No fixture literals to score")
    cases = {"original": jar_metrics(jar, original, [], args.llvm_objdump, truth, env)}
    require(cases["original"]["javaKernel"]["integerLiteralRecall"]["distinctFixtureLiteralsSeen"] == len(truth),
            "Original bytecode scan did not find all fixture literals")
    selections = ["--unsupported", "retain", "--exclude", f"{OWNER}#{EXCLUDED}"]
    for method in (*NATIVE_METHODS, EXCLUDED):
        selections.extend(["--include", f"{OWNER}#{method}"])
    common = ["--input", jar, "--padding", "off", *selections, *compiler]
    for target in targets:
        common.extend(["--target", target])
    if args.zig:
        common.extend(["--zig", args.zig])
    matrix = [("off", None)] + [(profile, seed) for seed in args.analysis_seed for profile in ("balanced", "maximum")]
    for profile, seed in matrix:
        label = profile if seed is None else f"{profile}-{seed}"
        options = ["--analysis-resistance", profile]
        if seed is not None:
            options.extend(["--analysis-seed", seed])
        for prefix, tool in tools.items():
            case = prefix + label
            directory = work / case
            directory.mkdir()
            output = directory / "fixture.jar"
            print(f"Building {case}", flush=True)
            stdout, stderr, elapsed = run([*tool, "protect", *common, *options, "--output", output],
                                          directory / "protect", env, timeout=900)
            stats = jar_metrics(output, directory, targets, args.llvm_objdump, truth, env)
            checked_build(stdout, stats, profile, seed, llvm_enabled=llvm_enabled)
            if llvm_enabled:
                application_methods = {f"{OWNER}#{method}" for method in NATIVE_METHODS}
                llvm_application_evidence(stderr, stats["nativeTargets"], application_methods)
            cases[case] = {"analysisProfile": profile, "analysisSeed": seed, "protectMs": elapsed / 1e6, **stats}

    print("Timing startup and steady state in fresh JVMs", flush=True)
    checksums = timed_cases(cases, args, work, jvm, env)
    candidate_cases = {label: stats for label, stats in cases.items() if not label.startswith("reference-")}
    if args.baseline_distribution is not None:
        for label, stats in candidate_cases.items():
            if label != "original":
                stats["comparedToReference"] = compare_versions(stats, cases["reference-" + label])
    violations = overhead_checks(candidate_cases, args)
    protection_violations = llvm_protection_checks(candidate_cases, args.min_llvm_application_methods)
    report = {
        "result": "protection-failed" if protection_violations else "budget-failed" if violations else "pass",
        "llvmProtectionViolations": protection_violations,
        "minLlvmApplicationMethods": args.min_llvm_application_methods,
        "overheadBudgetViolations": violations,
        "maxRuntimeOverheadPercent": args.max_runtime_overhead_percent,
        "maxStartupOverheadMs": args.max_startup_overhead_ms,
        "hostTarget": host,
        "crossBuiltTargets": targets[1:],
        "toolVersions": versions,
        "distributionJarSha256": digests[""],
        "referenceDistributionJarSha256": digests.get("reference-"),
        "llvmCompilerOptions": [str(item) for item in compiler],
        "llvmEnabled": llvm_enabled,
        "benchmarkScriptSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "workloadOutputSha256": hashlib.sha256(Path(__file__).with_name("workload_output.py").read_bytes()).hexdigest(),
        "fixtureSourceSha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
        "analysisSeeds": args.analysis_seed,
        "probeInputSeeds": args.input_seed,
        "timedInputSeed": args.input_seed[0],
        "startupRuns": args.startup_runs,
        "steadyForks": args.forks,
        "steadyWarmupsPerFork": args.warmups,
        "steadySamplesPerFork": args.trials,
        "updatesPerSample": args.iterations,
        "batchUpdatesPerCall": BATCH,
        "matchedChecksums": checksums,
        "scope": {
            "probe": "Untimed runs verify bytecode and JNI, compare 64-bit digests per operation, and check the batch recurrence for counts 1 through 32.",
            "startup": "Fresh JVMs. Process time runs from spawn through exit. First invocation includes kernel class initialization and, in protected cases, native registration. Filesystem caches may be warm.",
            "steadyState": "Median of per-fork medians after warmup. The per_call and batched_32 kernels run the same recurrence with one protected call per update or per 32 updates. JIT and native optimization can also affect the difference.",
            "nativeCode": "Linear disassembly of executable sections includes registration, toolchain code, and padding. Block-leader estimates count section entries, visible labels, local branch targets, and decoded successors after branches and returns. Decoded helper transfers match section entries directly, with reachability checked by the protection CLI.",
            "utilityDetection": "Checks the utility code sections named in the local build report against the linked image.",
            "llvmApplicationEvidence": "Per-method counts come from LLVM IR diagnostics. The matched linked comparison fingerprints whole executable sections and cannot attribute a byte change to a specific method.",
            "literalRecall": "Counts exact 32-bit fixture literals in javap ldc entries or native disassembly immediate operands. On ARM64, moveWideLiteralRecall also counts MOVZ or MOVN followed by MOVK to the same 32-bit register. It allows recognized writes to other registers in between and stops at unknown instructions or known entries. These metrics report presence anywhere in the scanned code.",
        },
        "cases": cases,
    }
    output = work / "summary.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Analysis benchmark complete. Summary at {output}")
    if protection_violations or violations:
        raise SystemExit("\n".join(protection_violations + violations))


if __name__ == "__main__":
    main()
