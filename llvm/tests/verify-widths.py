#!/usr/bin/env python3
"""Check integer transform eligibility, semantics, and object lowering by width."""

import argparse
import os
from pathlib import Path
import random
import re
import subprocess
import tempfile


WIDTHS = (4, 5, 7, 9, 17, 24, 33, 48, 63, 64)
ARITHMETIC = ("add", "sub", "mul")
BITWISE = ("and", "or", "xor")
SHIFTS = ("shl", "lshr", "ashr")
RELATIONS = ("eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge")
INTEGER_PASSES = ("native-encode", "native-diversify", "native-mix", "native-route")


def run(*command, cwd=None, timeout=120):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                            timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{command} exited {result.returncode}\n"
                           f"{result.stdout}{result.stderr}")
    return result.stdout, result.stderr


def llvm_binary(directory, name):
    return directory / (name + (".exe" if os.name == "nt" else ""))


def function_bodies(ir):
    return {match[1]: match[0] for match in re.finditer(
        r"(?ms)^define\b[^\n]*?@([\w.$]+)\(.*?^}", ir
    )}


def llvm_binary_function(opcode, width):
    name = f"method_{opcode}_{width}"
    size = f"i{width}"
    narrow = "" if width == 64 else (
        f"  %a = trunc i64 %left to {size}\n"
        f"  %b = trunc i64 %right to {size}\n"
    )
    left = "%left" if width == 64 else "%a"
    right = "%right" if width == 64 else "%b"
    widened = "" if width == 64 else f"  %wide = zext {size} %value to i64"
    result = "%value" if width == 64 else "%wide"
    left_attributes = "" if opcode in SHIFTS else "noundef "
    return f"""define {size} @{name}({size} {left_attributes}%left, {size} noundef %right) {{
entry:
  %value = {opcode} {size} %left, %right
  ret {size} %value
}}

define i64 @api_{opcode}_{width}(i64 noundef %left, i64 noundef %right) {{
entry:
{narrow}  %value = call {size} @{name}({size} noundef {left}, {size} noundef {right})
{widened}
  ret i64 {result}
}}"""


def comparison_cases(width):
    # A threshold with both the sign bit and low bits set exercises signed
    # upper comparison as well as the unsigned lower comparison on a tie.
    threshold = (1 << (width - 1)) | 3
    for predicate in RELATIONS:
        yield f"cmp_{predicate}_{width}", predicate, None, None
        yield f"cmp_{predicate}_{width}_left", predicate, threshold, None
        yield f"cmp_{predicate}_{width}_right", predicate, None, threshold


def llvm_compare_function(name, predicate, width, left_constant, right_constant):
    size = f"i{width}"
    narrow = "" if width == 64 else (
        f"  %a = trunc i64 %left to {size}\n"
        f"  %b = trunc i64 %right to {size}\n"
    )
    left = "%left" if width == 64 else "%a"
    right = "%right" if width == 64 else "%b"
    left_input = "%left" if left_constant is None else left_constant
    right_input = "%right" if right_constant is None else right_constant
    return f"""define i32 @method_{name}({size} noundef %left, {size} noundef %right) {{
entry:
  %condition = icmp {predicate} {size} {left_input}, {right_input}
  br i1 %condition, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}}

define i64 @api_{name}(i64 noundef %left, i64 noundef %right) {{
entry:
{narrow}  %value = call i32 @method_{name}({size} noundef {left}, {size} noundef {right})
  %wide = zext i32 %value to i64
  ret i64 %wide
}}"""


def rejected_integer_function(width):
    size = f"i{width}"
    return f"""define {size} @method_reject{width}({size} noundef %left, {size} noundef %right) {{
entry:
  %value = add {size} %left, %right
  ret {size} %value
}}"""


def rejected_compare_function(width):
    name = f"method_cmp_reject{width}"
    size = f"i{width}"
    return f"""define i32 @{name}({size} noundef %left, {size} noundef %right) {{
entry:
  %condition = icmp slt {size} %left, %right
  br i1 %condition, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}}"""


def make_ir():
    functions = []
    for width in WIDTHS:
        for opcode in (*ARITHMETIC, *BITWISE, *SHIFTS):
            functions.append(llvm_binary_function(opcode, width))
        for name, predicate, left_constant, right_constant in comparison_cases(width):
            functions.append(llvm_compare_function(name, predicate, width,
                                                   left_constant, right_constant))
    for width in (3, 65):
        functions.extend((rejected_integer_function(width),
                          rejected_compare_function(width)))
    functions.append(llvm_compare_function("cmp_constant_pair", "eq", 32, 7, 9))
    return 'source_filename = "native-widths"\n\n' + "\n\n".join(functions) + "\n"


def number(value):
    return f"UINT64_C(0x{value:016x})"


def cases_for_width(width):
    mask = (1 << width) - 1
    sign = 1 << (width - 1)
    edges = {
        0, 1, 2, 3, mask, max(0, mask - 1), mask // 2,
        sign - 1, sign, sign + 1, sign + 2, sign + 3, sign + 4, (1 << 63), (1 << 64) - 1,
    }
    if width < 64:
        edges.add(1 << width)
    rng = random.Random(0x57494454 + width)
    pairs = [(left, right) for left in sorted(edges) for right in sorted(edges)]
    if width <= 5:
        # Every pair at the narrowest widths, in addition to the upper-bit
        # truncation and wider boundary cases used by the linked check.
        pairs.extend((left, right) for left in range(mask + 1) for right in range(mask + 1))
    pairs.extend((rng.getrandbits(64), rng.getrandbits(64)) for _ in range(256))
    return list(dict.fromkeys(pairs))


def expected_expression(opcode, width):
    mask = number((1 << width) - 1)
    if opcode == "add":
        return f"(left + right) & {mask}"
    if opcode == "sub":
        return f"(left - right) & {mask}"
    if opcode == "mul":
        return f"(left * right) & {mask}"
    if opcode == "and":
        return f"left & right"
    if opcode == "or":
        return f"left | right"
    if opcode == "xor":
        return f"left ^ right"
    if opcode == "shl":
        return f"(left << right) & {mask}"
    if opcode == "lshr":
        return "left >> right"
    if opcode == "ashr":
        sign = number(1 << (width - 1))
        return (f"(left >> right) | ((left & {sign}) "
                f"? ({mask} ^ ({mask} >> right)) : UINT64_C(0))")

    relations = {"eq": "==", "ne": "!=", "lt": "<", "le": "<=", "gt": ">", "ge": ">="}
    relation = relations[opcode if opcode in ("eq", "ne") else opcode[1:]]
    if opcode.startswith("s"):
        sign = number(1 << (width - 1))
        left, right = f"(left ^ {sign})", f"(right ^ {sign})"
    else:
        left, right = "left", "right"
    return f"({left} {relation} {right}) ? UINT64_C(1) : UINT64_C(0)"


def make_c_harness():
    declarations = []
    tests = []
    checks = []
    arrays = []
    total_pairs = 0

    for width in WIDTHS:
        pairs = cases_for_width(width)
        total_pairs += len(pairs)
        values = ",\n  ".join(
            "{" + number(left) + ", " + number(right) + "}"
            for left, right in pairs
        )
        arrays.append(f"static const struct Pair pairs_{width}[] = {{\n  {values}\n}};")

        operations = [(f"{opcode}_{width}", opcode, None, None)
                      for opcode in (*ARITHMETIC, *BITWISE, *SHIFTS)]
        for operation, opcode, left_constant, right_constant in (
                *operations, *comparison_cases(width)):
            name = f"api_{operation}"
            checks.append(f"  result |= check_{name}();")
            declarations.append(f"extern uint64_t {name}(uint64_t, uint64_t);")
            left = "raw_left & mask" if left_constant is None else number(left_constant)
            right = "raw_right & mask" if right_constant is None else number(right_constant)
            shift_count = f" % {width}" if opcode in SHIFTS else ""
            expected = expected_expression(opcode, width)
            tests.append(f"""static int check_{name}(void) {{
  const uint64_t mask = {number((1 << width) - 1)};
  for (size_t index = 0; index < sizeof(pairs_{width}) / sizeof(pairs_{width}[0]); ++index) {{
    uint64_t raw_left = pairs_{width}[index].left;
    uint64_t raw_right = pairs_{width}[index].right{shift_count};
    uint64_t left = {left};
    uint64_t right = {right};
    uint64_t expected = {expected};
    uint64_t observed = {name}(raw_left, raw_right);
    if (observed != expected) {{
      fprintf(stderr, "{name} mismatch at pair %zu: got %016llx expected %016llx\\n",
              index, (unsigned long long)observed, (unsigned long long)expected);
      return 1;
    }}
  }}
  return 0;
}}""")

    source = """#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct Pair { uint64_t left; uint64_t right; };

""" + "\n".join(declarations) + "\n\n" + "\n\n".join(arrays) + "\n\n" + \
        "\n\n".join(tests) + "\n\nint main(void) {\n  int result = 0;\n" + \
        "\n".join(checks) + "\n  if (result) return 1;\n" + \
        f'  printf("all width checks passed ({total_pairs} total input pairs)\\n");\n' + \
        "  return 0;\n}\n"
    return source, total_pairs


def parse_reports(log, pass_name):
    prefix = f"native-obfuscator-function: pass={pass_name} function="
    reports = {}
    for line in log.splitlines():
        if not line.startswith(prefix):
            continue
        name, fields = line[len(prefix):].split(" ", maxsplit=1)
        if name in reports:
            raise AssertionError(f"duplicate {pass_name} report for {name}")
        reports[name] = {key: int(value) for key, value in
                         re.findall(r"\b(\w+)=(\d+)\b", fields)}
    summary_prefix = f"native-obfuscator: {pass_name} "
    summary = next((line for line in log.splitlines()
                    if line.startswith(summary_prefix)), None)
    if summary is None:
        raise AssertionError(f"missing {pass_name} summary in opt output:\n{log}")
    totals = {key: int(value) for key, value in
              re.findall(r"\b(\w+)=(\d+)\b", summary)}
    return reports, totals


def verify_isolated(pass_name, log, original, transformed):
    reports, totals = parse_reports(log, pass_name)
    if totals.get("transformed", 0) == 0:
        raise AssertionError(f"{pass_name} transformed no sites\n{log}")

    if pass_name in INTEGER_PASSES:
        expected = [f"method_{opcode}_{width}"
                    for width in WIDTHS
                    for opcode in ((*ARITHMETIC, *BITWISE, *SHIFTS)
                                   if pass_name == "native-mix" else ARITHMETIC)]
        rejected = ("method_reject3", "method_reject65")
    else:
        expected = [f"method_{name}" for width in WIDTHS
                    for name, *_ in comparison_cases(width)]
        rejected = ("method_cmp_reject3", "method_cmp_reject65")
        constant = "method_cmp_constant_pair"
        report = reports.get(constant, {})
        if (report.get("skipped_guard") != 1 or report.get("transformed") != 0 or
                original[constant] != transformed[constant]):
            raise AssertionError(f"{pass_name} changed fully constant comparison: {report}")

    for name in expected:
        if reports.get(name, {}).get("transformed") != 1:
            raise AssertionError(f"{pass_name} did not transform {name}: {reports.get(name)}")
    for name in rejected:
        report = reports.get(name, {})
        if report.get("skipped_type") != 1 or report.get("transformed") != 0:
            raise AssertionError(f"{pass_name} did not reject {name}: {report}")
        if original[name] != transformed[name]:
            raise AssertionError(f"{pass_name} changed rejected function {name}")
    return reports, totals


def target_backends(llc):
    stdout, stderr = run(llc, "--version")
    version = stdout + stderr
    section = version.split("Registered Targets:", maxsplit=1)
    if len(section) != 2:
        return set()
    return {match.group(1).lower() for match in
            re.finditer(r"(?m)^\s*([a-zA-Z0-9_]+)\s+-", section[1])}


def compile_cross_targets(llc, variants, work):
    backends = target_backends(llc)
    targets = (
        ("x86", "x86_64-linux-gnu"),
        ("x86", "x86_64-windows-gnu"),
        ("x86", "x86_64-apple-macos11.0"),
        ("aarch64", "aarch64-linux-gnu"),
        ("aarch64", "aarch64-windows-gnu"),
        ("aarch64", "aarch64-apple-macos11.0"),
    )
    compiled = []
    skipped = []
    for backend, triple in targets:
        if backend not in backends:
            skipped.append(triple)
            continue
        for name, bitcode in variants.items():
            output = work / f"{name}-{triple}.o"
            run(llc, "-O=2", "-filetype=obj", "-relocation-model=pic",
                f"-mtriple={triple}", bitcode, "-o", output)
        compiled.append(triple)
    for triple in compiled:
        print(f"compiled {len(variants)} transformed modules for {triple}", flush=True)
    if skipped:
        print("LLVM backend unavailable; skipped object targets: " + ", ".join(skipped),
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()

    opt = llvm_binary(args.llvm_bin, "opt")
    llc = llvm_binary(args.llvm_bin, "llc")
    with tempfile.TemporaryDirectory(prefix="native-llvm-widths-") as temporary:
        work = Path(temporary)
        source = work / "widths.ll"
        source.write_text(make_ir(), encoding="utf-8")
        baseline = work / "baseline.bc"
        run(opt, "-passes=verify", source, "-o", baseline)
        baseline_ir, _ = run(opt, "-S", "-passes=verify", baseline, "-o", "-")
        original = function_bodies(baseline_ir)

        harness_text, pair_count = make_c_harness()
        harness = work / "check.c"
        harness.write_text(harness_text, encoding="utf-8")
        variants = {"baseline": baseline}

        pass_names = (*INTEGER_PASSES, "native-compare")
        for pass_name in pass_names:
            output = work / f"{pass_name}.bc"
            pipeline = (f"{pass_name}<seed=42;max=4;prefix=method_>,verify")
            _, log = run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                         f"-passes={pipeline}", baseline, "-o", output)
            ir, _ = run(opt, "-S", "-passes=verify", output, "-o", "-")
            transformed = function_bodies(ir)
            verify_isolated(pass_name, log, original, transformed)
            variants[pass_name] = output
            if pass_name == "native-mix":
                repeat = work / "native-mix-repeat.bc"
                run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                    f"-passes={pipeline}", baseline, "-o", repeat)
                assert output.read_bytes() == repeat.read_bytes()

                alternate = work / "native-mix-other-seed.bc"
                other_pipeline = pipeline.replace("seed=42", "seed=43")
                run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                    f"-passes={other_pipeline}", baseline, "-o", alternate)
                alternate_ir, _ = run(opt, "-S", alternate, "-o", "-")
                assert function_bodies(alternate_ir)["method_shl_64"] != transformed["method_shl_64"]
                variants["native-mix-other-seed"] = alternate

        composed = work / "native-encode-native-mix.bc"
        composition = (
            "native-encode<seed=42;max=4;prefix=method_>,"
            "native-mix<seed=42;max=1;prefix=method_>,verify"
        )
        _, log = run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                     f"-passes={composition}", baseline, "-o", composed)
        for pass_name in ("native-encode", "native-mix"):
            _, totals = parse_reports(log, pass_name)
            if totals.get("transformed", 0) == 0:
                raise AssertionError(f"composition did not exercise {pass_name}\n{log}")
        variants["native-encode-native-mix"] = composed

        for name, bitcode in variants.items():
            obj = work / f"{name}.host.o"
            executable = work / (name + (".exe" if os.name == "nt" else ""))
            run(llc, "-O=2", "-filetype=obj", "-relocation-model=pic", bitcode, "-o", obj)
            run(args.cc, "-std=c11", "-O2", harness, obj, "-o", executable)
            stdout, _ = run(executable)
            if "all width checks passed" not in stdout:
                raise AssertionError(f"{name} produced unexpected harness output: {stdout}")
            print(f"{name}: linked differential checks passed ({pair_count} total input pairs)",
                  flush=True)

        compile_cross_targets(llc, {name: path for name, path in variants.items()
                                    if name != "baseline"}, work)


if __name__ == "__main__":
    main()
