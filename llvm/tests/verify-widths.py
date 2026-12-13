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
COMPARE_WIDTHS = (2, 3, *WIDTHS)
ARITHMETIC = ("add", "sub", "mul")
BITWISE = ("and", "or", "xor")
SHIFTS = ("shl", "lshr", "ashr")
VECTOR_OPS = (*ARITHMETIC, *BITWISE, *SHIFTS)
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


def exact_shift_cases(width):
    for opcode in ("lshr", "ashr"):
        for count in (1, width - 1):
            yield f"{opcode}_exact_{width}_{count}", opcode, count


def llvm_binary_function(operation, opcode, width, exact_count=None):
    name = f"method_{operation}"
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
    instruction = opcode if exact_count is None else f"{opcode} exact"
    count_or_operand = "%right" if exact_count is None else exact_count
    return f"""define {size} @{name}({size} {left_attributes}%left, {size} noundef %right) {{
entry:
  %value = {instruction} {size} %left, {count_or_operand}
  ret {size} %value
}}

define i64 @api_{operation}(i64 noundef %left, i64 noundef %right) {{
entry:
{narrow}  %value = call {size} @{name}({size} noundef {left}, {size} noundef {right})
{widened}
  ret i64 {result}
}}"""


def vector_cases():
    for opcode in VECTOR_OPS:
        yield f"vector_{opcode}", opcode, None
    # Symmetric counts match packed integer offsets on either host byte order.
    yield "vector_lshr_exact", "lshr", (0, 1, 1, 0)
    yield "vector_ashr_exact", "ashr", (15, 3, 3, 15)
    yield "vector_mul_literal", "mul", (6, 0, 0, 6)


def vector_literal(elements):
    return "<" + ", ".join(f"i16 {element}" for element in elements) + ">"


def llvm_vector_function(operation, opcode, literal):
    size = "<4 x i16>"
    name = f"method_{operation}"
    left_attributes = "" if opcode in SHIFTS or literal is not None else "noundef "
    instruction = f"{opcode} exact" if literal is not None and opcode in SHIFTS else opcode
    right = "%right" if literal is None else vector_literal(literal)
    return f"""define {size} @{name}({size} {left_attributes}%left, {size} noundef %right) {{
entry:
  %value = {instruction} {size} %left, {right}
  ret {size} %value
}}

define i64 @api_{operation}(i64 noundef %left, i64 noundef %right) {{
entry:
  %a = bitcast i64 %left to {size}
  %b = bitcast i64 %right to {size}
  %value = call {size} @{name}({size} noundef %a, {size} noundef %b)
  %packed = bitcast {size} %value to i64
  ret i64 %packed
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
            functions.append(llvm_binary_function(f"{opcode}_{width}", opcode, width))
        for name, opcode, count in exact_shift_cases(width):
            functions.append(llvm_binary_function(name, opcode, width, count))
    for width in COMPARE_WIDTHS:
        for name, predicate, left_constant, right_constant in comparison_cases(width):
            functions.append(llvm_compare_function(name, predicate, width,
                                                   left_constant, right_constant))
    functions.extend(rejected_integer_function(width) for width in (3, 65))
    functions.extend(rejected_compare_function(width) for width in (1, 65))
    functions.append(llvm_compare_function("cmp_constant_pair", "eq", 32, 7, 9))
    functions.extend(llvm_vector_function(*case) for case in vector_cases())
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

    for width in COMPARE_WIDTHS:
        pairs = cases_for_width(width)
        total_pairs += len(pairs)
        values = ",\n  ".join(
            "{" + number(left) + ", " + number(right) + "}"
            for left, right in pairs
        )
        arrays.append(f"static const struct Pair pairs_{width}[] = {{\n  {values}\n}};")

        operations = list(comparison_cases(width))
        if width in WIDTHS:
            operations.extend((f"{opcode}_{width}", opcode, None, None)
                              for opcode in (*ARITHMETIC, *BITWISE, *SHIFTS))
            operations.extend((name, opcode, None, count)
                              for name, opcode, count in exact_shift_cases(width))
        for operation, opcode, left_constant, right_constant in operations:
            name = f"api_{operation}"
            checks.append(f"  result |= check_{name}();")
            declarations.append(f"extern uint64_t {name}(uint64_t, uint64_t);")
            left = "raw_left & mask" if left_constant is None else number(left_constant)
            right = "raw_right & mask" if right_constant is None else number(right_constant)
            exact = opcode in SHIFTS and right_constant is not None
            shift_count = f" % {width}" if opcode in SHIFTS and not exact else ""
            # Exact right shifts are defined only when all discarded bits are zero.
            preserve_exact = (f" & ~{number((1 << right_constant) - 1)}" if exact else "")
            expected = expected_expression(opcode, width)
            tests.append(f"""static int check_{name}(void) {{
  const uint64_t mask = {number((1 << width) - 1)};
  for (size_t index = 0; index < sizeof(pairs_{width}) / sizeof(pairs_{width}[0]); ++index) {{
    uint64_t raw_left = pairs_{width}[index].left{preserve_exact};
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

    for operation, opcode, literal in vector_cases():
        name = f"api_{operation}"
        checks.append(f"  result |= check_{name}();")
        declarations.append(f"extern uint64_t {name}(uint64_t, uint64_t);")
        left_mask = ""
        right_mask = ""
        setup = ""
        right = "(raw_right >> offset) & UINT64_C(0xffff)"
        if literal is not None:
            if opcode in SHIFTS:
                discarded = sum(((1 << count) - 1) << (16 * lane) for lane, count in enumerate(literal))
                left_mask = f" & ~{number(discarded)}"
            setup = f"  const unsigned operands[] = {{{', '.join(map(str, literal))}}};\n"
            right = "operands[offset / 16]"
        elif opcode in SHIFTS:
            right_mask = " & UINT64_C(0x000f000f000f000f)"
        expected = expected_expression(opcode, 16)
        tests.append(f"""static int check_{name}(void) {{
{setup}  for (size_t index = 0; index < sizeof(pairs_64) / sizeof(pairs_64[0]); ++index) {{
    uint64_t raw_left = pairs_64[index].left{left_mask};
    uint64_t raw_right = pairs_64[index].right{right_mask};
    uint64_t packed = 0;
    for (unsigned offset = 0; offset < 64; offset += 16) {{
      uint64_t left = (raw_left >> offset) & UINT64_C(0xffff);
      uint64_t right = {right};
      uint64_t expected = {expected};
      packed |= expected << offset;
    }}
    uint64_t observed = {name}(raw_left, raw_right);
    if (observed != packed) {{
      fprintf(stderr, "{name} mismatch at pair %zu: got %016llx expected %016llx\\n",
              index, (unsigned long long)observed, (unsigned long long)packed);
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
        expected = [f"method_{name}" for width in COMPARE_WIDTHS
                    for name, *_ in comparison_cases(width)]
        rejected = ("method_cmp_reject1", "method_cmp_reject65")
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
    if pass_name == "native-mix":
        for operation, opcode, literal in vector_cases():
            name = f"method_{operation}"
            verify_mix_site(name, reports, original, transformed)
            if literal is not None and opcode in SHIFTS:
                verify_exact_vector_shift(name, transformed[name], opcode, literal)
            if opcode == "mul" and literal is not None:
                assert transformed[name].count("%left") == 2, transformed[name]
        for width in WIDTHS:
            for operation, opcode, count in exact_shift_cases(width):
                name = f"method_{operation}"
                verify_mix_site(name, reports, original, transformed)
                verify_exact_shift(name, transformed[name], opcode, f"i{width}", count)
    return reports, totals


def verify_mix_site(name, reports, original, transformed, rejection=None):
    report = reports[name]
    sites = 1 if rejection is None else 0
    if report["candidates"] != 1 or report["eligible"] != sites or report["transformed"] != sites:
        raise AssertionError(f"native-mix unexpected report for {name}: {report}")
    if rejection is None:
        if original[name] == transformed[name]:
            raise AssertionError(f"native-mix left eligible function {name} unchanged")
    elif report[rejection] != 1 or original[name] != transformed[name]:
        raise AssertionError(f"native-mix did not reject {name} with {rejection}: {report}")


def verify_exact_shift(name, body, opcode, size, count):
    if not re.search(rf"(?m)^  .* = {opcode} exact {size} .+, {re.escape(str(count))}$", body):
        raise AssertionError(f"native-mix lost the exact shift or changed its count in {name}:\n{body}")


def verify_exact_vector_shift(name, body, opcode, counts):
    verify_exact_shift(name, body, opcode, "<4 x i16>", vector_literal(counts))
    match = re.search(r"(?m)^  .* = xor <4 x i16> %left, (.+)$", body)
    if match is None:
        raise AssertionError(f"native-mix did not mask the shift input in {name}:\n{body}")
    masks = [int(mask) for mask in re.findall(r"i16 (-?\d+)", match[1])]
    if match[1].startswith("splat"):
        masks *= len(counts)
    if len(masks) != len(counts) or any(
            mask == 0 or mask & ((1 << count) - 1) for mask, count in zip(masks, counts)):
        raise AssertionError(f"native-mix used an invalid lane mask in {name}:\n{body}")


def verify_nowrap_shift(body, flags, width, counts, count_literal):
    size = f"i{width}" if len(counts) == 1 else f"<{len(counts)} x i{width}>"
    assert body.count("%left") == 2, body  # Parameter and a single use.
    assert f"shl {flags} {size} %native.mix.masked, {count_literal}\n" in body, body
    width_mask = (1 << width) - 1
    sign = 1 << (width - 1)

    def xor_lanes(operand):
        match = re.search(rf"(?m)^  .* = xor {size} {re.escape(operand)}, (.+)$", body)
        assert match is not None, body
        literal = match[1]
        if len(counts) == 1:
            return [int(literal) & width_mask]
        lanes = [int(lane) & width_mask for lane in re.findall(rf"i{width} (-?\d+)", literal)]
        return lanes * len(counts) if literal.startswith("splat") else lanes

    def shift(value, count):
        unsigned = value << count
        signed = (value if value < sign else value - (1 << width)) << count
        if (("nuw" in flags and unsigned > width_mask) or
                ("nsw" in flags and not -sign <= signed < sign)):
            return None
        return unsigned & width_mask

    inputs = xor_lanes("%left")
    corrections = xor_lanes("%native.mix.shifted")
    assert len(inputs) == len(corrections) == len(counts), body
    assert any(count and mask for count, mask in zip(counts, inputs)), body
    for count, mask, correction in zip(counts, inputs, corrections):
        # Exhaust the lane values, including signed and unsigned overflow.
        for value in range(1 << width):
            shifted = shift(value ^ mask, count)
            actual = None if shifted is None else shifted ^ correction
            assert actual == shift(value, count), (body, count, value, actual)


def verify_optimized_keyed_xor(opt, bitcode, transformed, seed):
    ir, _ = run(opt, "-S", "-verify-each", "-passes=default<O2>", bitcode, "-o", "-")
    optimized = function_bodies(ir)
    scalar_key, scalar_opcode, vector_key = {
        42: (-42, "or", -14364),
        49: (53, "and", 29318),
    }[seed]
    for name, size, key, opcode, one in (
            ("method_xor_7", "i7", str(scalar_key), scalar_opcode, "1"),
            ("method_vector_xor", "<4 x i16>", f"splat (i16 {vector_key})",
             "or", "splat (i16 1)")):
        # Six replacement instructions add at most five to the original XOR.
        assert transformed[name].count(" = ") <= 6, transformed[name]
        body = optimized[name]
        results = {instruction: result for result, instruction in
                   re.findall(r"(?m)^  (%[\w.]+) = (.+)$", body)}

        def result_of(instruction):
            assert instruction in results, body
            return results[instruction]

        keyed = result_of(f"xor {size} %left, {key}")
        overlap = result_of(f"{opcode} {size} {keyed}, %right")
        doubled = result_of(f"shl {size} {overlap}, {one}")
        total = result_of(f"add {size} {keyed}, %right")
        minuend, subtrahend = (total, doubled) if opcode == "and" else (doubled, total)
        difference = result_of(f"sub {size} {minuend}, {subtrahend}")
        restored = result_of(f"xor {size} {difference}, {key}")
        assert f"  ret {size} {restored}\n" in body, body


def verify_mix_boundaries(opt, plugin, work):
    # Keep poison-producing inputs and scalable vectors in the opt-only fixture.
    cases = (
        ("exact_constant_left", "i4", "", "lshr exact i4 3, 1", None),
        ("exact_zero", "i4", "i4 %left", "lshr exact i4 %left, 0", "skipped_flags"),
        ("exact_oversized", "i4", "i4 %left", "ashr exact i4 %left, 4", "skipped_flags"),
        ("exact_variable", "i4", "i4 %left, i4 noundef %right",
         "lshr exact i4 %left, %right", "skipped_flags"),
        ("vector_exact_constant_left", "<2 x i8>", "",
         "ashr exact <2 x i8> <i8 3, i8 -128>, <i8 1, i8 7>", None),
        ("vector_exact_zero", "<2 x i8>", "<2 x i8> %left",
         "lshr exact <2 x i8> %left, zeroinitializer", "skipped_flags"),
        ("vector_exact_variable", "<2 x i8>", "<2 x i8> %left, <2 x i8> noundef %right",
         "lshr exact <2 x i8> %left, %right", "skipped_flags"),
        ("vector_exact_oversized", "<2 x i8>", "<2 x i8> %left",
         "ashr exact <2 x i8> %left, <i8 7, i8 8>", "skipped_flags"),
        ("vector_exact_undef", "<2 x i8>", "<2 x i8> %left",
         "lshr exact <2 x i8> %left, <i8 undef, i8 1>", "skipped_flags"),
        ("vector_exact_poison", "<2 x i8>", "<2 x i8> %left",
         "ashr exact <2 x i8> %left, <i8 1, i8 poison>", "skipped_flags"),
        ("shl_nuw_zero", "i4", "i4 %left", "shl nuw i4 %left, 0", "skipped_flags"),
        ("shl_nuw_oversized", "i4", "i4 %left", "shl nuw i4 %left, 4", "skipped_flags"),
        ("shl_nsw_no_mask", "i4", "i4 %left", "shl nsw i4 %left, 3", "skipped_flags"),
        ("shl_dual_no_mask", "<2 x i8>", "<2 x i8> %left",
         "shl nuw nsw <2 x i8> %left, <i8 0, i8 7>", "skipped_flags"),
        ("shl_nuw_nsw_const", "i4", "", "shl nuw nsw i4 7, 1", None),
        ("vector_shl_nsw_oversized", "<2 x i8>", "<2 x i8> %left",
         "shl nsw <2 x i8> %left, <i8 2, i8 8>", "skipped_flags"),
        ("vector_shl_nuw_undef", "<2 x i8>", "<2 x i8> %left",
         "shl nuw <2 x i8> %left, <i8 undef, i8 1>", "skipped_flags"),
        ("vector_shl_nuw_poison", "<2 x i8>", "<2 x i8> %left",
         "shl nuw <2 x i8> %left, <i8 1, i8 poison>", "skipped_flags"),
        ("vector_unknown_count", "<2 x i8>", "<2 x i8> %left, <2 x i8> %right",
         "shl <2 x i8> %left, %right", "skipped_undefined"),
        ("vector_undef_lane", "<2 x i8>", "<2 x i8> %left",
         "lshr <2 x i8> %left, <i8 1, i8 undef>", "skipped_undefined"),
        ("vector_nuw", "<2 x i8>", "<2 x i8> noundef %left, <2 x i8> noundef %right",
         "add nuw <2 x i8> %left, %right", "skipped_flags"),
        ("vector_nsw", "<2 x i8>", "<2 x i8> noundef %left, <2 x i8> noundef %right",
         "sub nsw <2 x i8> %left, %right", "skipped_flags"),
        ("vector_arithmetic_unknown", "<2 x i8>", "<2 x i8> noundef %left, <2 x i8> %right",
         "add <2 x i8> %left, %right", "skipped_undefined"),
        ("vector_arithmetic_poison", "<2 x i8>", "<2 x i8> noundef %left",
         "sub <2 x i8> %left, <i8 1, i8 poison>", "skipped_undefined"),
        ("vector_constant_multiplier_unknown", "<2 x i8>", "<2 x i8> %left",
         "mul <2 x i8> <i8 3, i8 5>, %left", None),
        ("vector_zero_multiplier_unknown", "<2 x i8>", "<2 x i8> %left",
         "mul <2 x i8> %left, zeroinitializer", "skipped_undefined"),
        ("vector_poison_multiplier_unknown", "<2 x i8>", "<2 x i8> %left",
         "mul <2 x i8> %left, <i8 poison, i8 5>", "skipped_undefined"),
        ("vector_narrow", "<2 x i3>", "<2 x i3> %left",
         "shl <2 x i3> %left, zeroinitializer", "skipped_type"),
        ("vector_max_lanes", "<16 x i4>", "<16 x i4> noundef %left, <16 x i4> noundef %right",
         "mul <16 x i4> %left, %right", None),
        ("vector_too_many_lanes", "<17 x i4>", "<17 x i4> noundef %left, <17 x i4> noundef %right",
         "add <17 x i4> %left, %right", "skipped_type"),
        ("vector_scalable", "<vscale x 4 x i16>", "<vscale x 4 x i16> noundef %left",
         "sub <vscale x 4 x i16> %left, zeroinitializer", "skipped_type"),
    )
    nowrap_cases = []
    for flags in ("nuw", "nsw", "nuw nsw"):
        label = flags.replace(" ", "_")
        for count in range(1, 4 if flags == "nuw" else 3):
            nowrap_cases.append((f"shl_{label}_{count}", flags, 4, (count,), str(count), "i4"))
        nowrap_cases.append((f"vector_shl_{label}", flags, 8, (0, 2, 7, 7),
                             "<i8 0, i8 2, i8 7, i8 7>", "<4 x i8>"))
    cases += tuple((name, size, f"{size} %left", f"shl {flags} {size} %left, {literal}", None)
                   for name, flags, _, _, literal, size in nowrap_cases)

    source = work / "mix-boundaries.ll"
    source.write_text("\n\n".join(f"""define {size} @method_{name}({parameters}) {{
entry:
  %value = {instruction}
  ret {size} %value
}}""" for name, size, parameters, instruction, _ in cases) + """

define <2 x i8> @method_vector_product_correction(<2 x i8> %x) {
  %product = mul <2 x i8> %x, <i8 3, i8 0>
  %result = add <2 x i8> %product, <i8 1, i8 2>
  ret <2 x i8> %result
}
""", encoding="utf-8")
    before, _ = run(opt, "-S", "-passes=verify", source, "-o", "-")
    after, log = run(opt, f"-load-pass-plugin={plugin}", "-verify-each", "-S",
                     "-passes=native-mix<seed=42;max=4;prefix=method_>,verify", source, "-o", "-")
    original, transformed = function_bodies(before), function_bodies(after)
    reports, _ = parse_reports(log, "native-mix")
    for name, _, _, _, rejection in cases:
        verify_mix_site(f"method_{name}", reports, original, transformed, rejection)
    for name, flags, width, counts, literal, _ in nowrap_cases:
        verify_nowrap_shift(transformed[f"method_{name}"], flags, width, counts, literal)
    assert "shl nuw nsw i4 " in transformed["method_shl_nuw_nsw_const"]
    corrected = transformed["method_vector_product_correction"]
    assert corrected.count(" = xor ") == 1, corrected
    assert "add <2 x i8> %product, <i8 -127, i8 2>" in corrected, corrected
    for name, opcode, size, count in (
            ("method_exact_constant_left", "lshr", "i4", 1),
            ("method_vector_exact_constant_left", "ashr", "<2 x i8>", "<i8 1, i8 7>")):
        verify_exact_shift(name, transformed[name], opcode, size, count)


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
        verify_mix_boundaries(opt, args.plugin, work)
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
                verify_optimized_keyed_xor(opt, output, transformed, seed=42)
                repeat = work / "native-mix-repeat.bc"
                run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                    f"-passes={pipeline}", baseline, "-o", repeat)
                assert output.read_bytes() == repeat.read_bytes()

                alternate = work / "native-mix-other-seed.bc"
                # Seed 49 exercises the other identities for the three vector arithmetic cases.
                other_pipeline = pipeline.replace("seed=42", "seed=49")
                _, alternate_log = run(opt, f"-load-pass-plugin={args.plugin}", "-verify-each",
                                       f"-passes={other_pipeline}", baseline, "-o", alternate)
                alternate_ir, _ = run(opt, "-S", alternate, "-o", "-")
                alternate_bodies = function_bodies(alternate_ir)
                verify_isolated(pass_name, alternate_log, original, alternate_bodies)
                verify_optimized_keyed_xor(opt, alternate, alternate_bodies, seed=49)
                for name in ("method_shl_64", *(f"method_vector_{op}" for op in ARITHMETIC)):
                    assert alternate_bodies[name] != transformed[name]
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
