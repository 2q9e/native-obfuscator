#!/usr/bin/env python3
"""Check integer intrinsic expansion against native baseline and reference arithmetic."""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import tempfile


ZERO_COUNTS = ("ctlz", "ctlz_poison", "cttz", "cttz_poison")
OPERATIONS = ("smin", "smax", "umin", "umax", "fshl", "fshr", "ctpop", "abs", "abs_poison", *ZERO_COUNTS)
OPERANDS = {"fshl": "abc", "fshr": "abc", "ctpop": "a", "abs": "a", "ctlz": "a", "cttz": "a"}
WIDTHS = (4, 5, 7, 8, 17, 24, 32, 63, 64)
VECTOR_SHAPES = ((4, 13), (4, 32), (16, 17))
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-windows-gnu",
           "aarch64-windows-gnu", "x86_64-apple-macos11.0", "aarch64-apple-macos11.0")


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{command} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout, result.stderr


def signature(operation, kind, suffix):
    name = operation.split("_")[0]
    poison = operation.endswith("_poison")
    intrinsic = f"llvm.{name}.{suffix}"
    arguments = OPERANDS.get(name, "ab")
    parameters = ", ".join(kind for _ in arguments)
    operands = ", ".join(f"{kind} %{arg}" for arg in arguments)
    if name in ("abs", "ctlz", "cttz"):
        parameters += ", i1"
        operands += f", i1 {'true' if poison else 'false'}"
    declaration = "" if poison else f"declare {kind} @{intrinsic}({parameters})"
    return intrinsic, arguments, declaration, operands


def scalar_ir(operation, width):
    kind = f"i{width}"
    name = f"{operation}_{width}"
    intrinsic, arguments, declaration, operands = signature(operation, kind, kind)
    function_arguments = ", ".join(f"{kind} noundef %{arg}" for arg in arguments)
    conversions = "\n".join(f"  %{arg} = trunc i64 %{arg}64 to {kind}" for arg in arguments) if width < 64 else ""
    wrapper_args = ", ".join(f"{kind} %{arg}{'64' if width == 64 else ''}" for arg in arguments)
    extend_result = f"  %result = zext {kind} %reduced to i64\n" if width < 64 else ""
    return f"""{declaration}
define {kind} @method_{name}({function_arguments}) {{
  %value = tail call {kind} @{intrinsic}({operands})
  ret {kind} %value
}}
define i64 @api_{name}(i64 %a64, i64 %b64, i64 %c64) {{
{conversions}
  %reduced = call {kind} @method_{name}({wrapper_args})
{extend_result}  ret i64 %{'reduced' if width == 64 else 'result'}
}}
"""


def vector_ir(operation, lanes, width):
    kind, widened = f"<{lanes} x i{width}>", f"<{lanes} x i32>"
    suffix = f"v{lanes}i{width}"
    name = f"{operation}_{suffix}"
    intrinsic, arguments, declaration, operands = signature(operation, kind, suffix)
    function_arguments = ", ".join(f"{kind} noundef %{arg}" for arg in arguments)
    loads = "\n".join(f"  %{arg}32 = load {widened}, ptr %{arg}, align 4" for arg in arguments)
    conversions = "\n".join(f"  %{arg}v = trunc {widened} %{arg}32 to {kind}" for arg in arguments) if width < 32 else ""
    wrapper_args = ", ".join(f"{kind} %{arg}{'32' if width == 32 else 'v'}" for arg in arguments)
    result = "%reduced"
    mask_poison = ""
    if operation in ("ctlz_poison", "cttz_poison"):
        # Replace the poison lanes at the ABI boundary and observe their neighbors.
        width_vector = ", ".join(f"i{width} {width}" for _ in range(lanes))
        mask_poison = f"""  %zero = icmp eq {wrapper_args}, zeroinitializer
  %defined = select <{lanes} x i1> %zero, {kind} <{width_vector}>, {kind} %reduced
"""
        result = "%defined"
    extend_result = f"  %result = zext {kind} {result} to {widened}\n" if width < 32 else ""
    return f"""{declaration}
define {kind} @method_{name}({function_arguments}) {{
  %value = call {kind} @{intrinsic}({operands})
  ret {kind} %value
}}
define void @api_{name}(ptr %a, ptr %b, ptr %c, ptr %out) {{
{loads}
{conversions}
  %reduced = call {kind} @method_{name}({wrapper_args})
{mask_poison}{extend_result}  store {widened} {result if width == 32 else '%result'}, ptr %out, align 4
  ret void
}}
"""


def make_ir():
    modules = [scalar_ir(operation, width) for width in WIDTHS for operation in OPERATIONS]
    modules.extend(vector_ir(operation, lanes, width) for lanes, width in VECTOR_SHAPES for operation in OPERATIONS)
    modules.append("""
define i32 @method_cap(i32 noundef %a, i32 noundef %b, i32 noundef %c) {
  %minimum = call i32 @llvm.smin.i32(i32 %a, i32 %b)
  %maximum = call i32 @llvm.umax.i32(i32 %a, i32 %c)
  %shifted = call i32 @llvm.fshr.i32(i32 %a, i32 %b, i32 %c)
  %counted = call i32 @llvm.ctpop.i32(i32 %a)
  %leading = call i32 @llvm.ctlz.i32(i32 %b, i1 false)
  %trailing = call i32 @llvm.cttz.i32(i32 %c, i1 false)
  %combined = xor i32 %minimum, %maximum
  %shifted_sum = add i32 %combined, %shifted
  %counted_sum = add i32 %shifted_sum, %counted
  %leading_sum = add i32 %counted_sum, %leading
  %answer = add i32 %leading_sum, %trailing
  ret i32 %answer
}
""")
    return "\n".join(modules)


def harness():
    declarations = []
    scalar = []
    vectors = []
    for width in WIDTHS:
        for operation in OPERATIONS:
            declarations.append(f"extern uint64_t api_{operation}_{width}(uint64_t, uint64_t, uint64_t);")
        cases = ", ".join(f"api_{operation}_{width}" for operation in OPERATIONS)
        scalar.append(f"    {{{width}, {{{cases}}}}},")
    for lanes, width in VECTOR_SHAPES:
        suffix = f"v{lanes}i{width}"
        for operation in OPERATIONS:
            declarations.append(f"extern void api_{operation}_{suffix}(const uint32_t *, const uint32_t *, const uint32_t *, uint32_t *);")
        cases = ", ".join(f"api_{operation}_{suffix}" for operation in OPERATIONS)
        vectors.append(f"    {{{lanes}, {width}, {{{cases}}}}},")
    named_operations = ", ".join(f"{name} = {OPERATIONS.index(name)}" for name in ("abs_poison", *ZERO_COUNTS))
    return "\n".join(("#include <stdint.h>", "#include <stdio.h>", *declarations,
        "extern uint32_t method_cap(uint32_t, uint32_t, uint32_t);",
        f"enum {{ operation_count = {len(OPERATIONS)}, {named_operations} }};",
        f"enum {{ max_lanes = {max(lanes for lanes, _ in VECTOR_SHAPES)} }};",
        "static const struct { unsigned width; uint64_t (*run[operation_count])(uint64_t, uint64_t, uint64_t); } scalars[] = {", *scalar, "};",
        "static const struct { unsigned lanes, width; void (*run[operation_count])(const uint32_t *, const uint32_t *, const uint32_t *, uint32_t *); } vectors[] = {", *vectors, "};", """
static uint64_t expected(unsigned operation, unsigned width, uint64_t left, uint64_t right, uint64_t count) {
    uint64_t mask = UINT64_MAX >> (64 - width);
    uint64_t sign = UINT64_C(1) << (width - 1);
    left &= mask;
    right &= mask;
    unsigned shift = (count & mask) % width;
    switch (operation) {
        case 0: return (left ^ sign) < (right ^ sign) ? left : right;
        case 1: return (left ^ sign) > (right ^ sign) ? left : right;
        case 2: return left < right ? left : right;
        case 3: return left > right ? left : right;
        case 4: return shift ? ((left << shift) | (right >> (width - shift))) & mask : left;
        case 5: return shift ? ((left << (width - shift)) | (right >> shift)) & mask : right;
        case 6: {
            unsigned bits = 0;
            for (; left; left >>= 1)
                bits += left & 1;
            return bits;
        }
        case 7:
        case abs_poison: return (left & sign) ? (-left) & mask : left;
        case ctlz:
        case ctlz_poison:
        case cttz:
        case cttz_poison: {
            unsigned bits = 0;
            for (; bits < width; ++bits) {
                unsigned bit = operation == ctlz || operation == ctlz_poison ? width - 1 - bits : bits;
                if (left & (UINT64_C(1) << bit)) break;
            }
            return bits;
        }
        default: return 0;
    }
}

static uint64_t step(uint64_t *state) {
    *state = *state * UINT64_C(6364136223846793005) + UINT64_C(1);
    return *state ^ (*state >> 31);
}

static int scalar_check(unsigned i, uint64_t left, uint64_t right, uint64_t count) {
    unsigned width = scalars[i].width;
    uint64_t sign = UINT64_C(1) << (width - 1);
    uint64_t mask = UINT64_MAX >> (64 - width);
    for (unsigned op = 0; op < operation_count; ++op) {
        if (op == abs_poison && (left & mask) == sign) continue;
        if ((op == ctlz_poison || op == cttz_poison) && !(left & mask)) continue;
        uint64_t value = scalars[i].run[op](left, right, count);
        if (value != expected(op, scalars[i].width, left, right, count)) {
            fprintf(stderr, "scalar width %u operation %u count %llu\\n", scalars[i].width, op,
                    (unsigned long long)count);
            return 1;
        }
    }
    return 0;
}

int main(void) {
    uint64_t state = 91;
    for (unsigned i = 0; i < sizeof scalars / sizeof scalars[0]; ++i) {
        unsigned width = scalars[i].width;
        if (width <= 5) {
            unsigned limit = 1U << width;
            for (unsigned a = 0; a < limit; ++a)
                for (unsigned b = 0; b < limit; ++b)
                    for (unsigned c = 0; c < limit; ++c)
                        if (scalar_check(i, a, b, c)) return 1;
        }
        if (scalar_check(i, 0, 0, 0) || scalar_check(i, UINT64_MAX, 0, 0)) return 1;
        for (unsigned bit = 0; bit < width; ++bit)
            if (scalar_check(i, UINT64_C(1) << bit, 0, 0)) return 1;
        for (unsigned trial = 0; trial < 512; ++trial) {
            uint64_t a = step(&state), b = step(&state), c = step(&state);
            if (scalar_check(i, a, b, c) || scalar_check(i, a, b, 0) ||
                scalar_check(i, a, b, width) || scalar_check(i, a, b, width - 1) ||
                scalar_check(i, a, b, UINT64_MAX)) return 1;
        }
    }
    for (unsigned i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
        unsigned width = vectors[i].width;
        unsigned lanes = vectors[i].lanes;
        for (unsigned trial = 0; trial < 1024; ++trial) {
            uint32_t a[max_lanes], b[max_lanes], counts[max_lanes], out[max_lanes], defined[max_lanes];
            for (unsigned lane = 0; lane < lanes; ++lane) {
                a[lane] = (uint32_t)step(&state);
                b[lane] = (uint32_t)step(&state);
                counts[lane] = (uint32_t)step(&state);
                if (trial < width)
                    a[lane] = UINT32_C(1) << ((trial + lane) % width);
            }
            if (trial == width) {
                a[1] = UINT32_MAX;
                a[2] = UINT32_C(1) << (width - 1);
            }
            if (trial >= width && trial < width + lanes)
                a[trial - width] = 0;
            uint32_t sign = UINT32_C(1) << (width - 1);
            for (unsigned lane = 0; lane < lanes; ++lane)
                defined[lane] = (a[lane] & (UINT32_MAX >> (32 - width))) == sign ? sign + 1 : a[lane];
            counts[trial % lanes] = trial % 3 ? width : 0;
            for (unsigned op = 0; op < operation_count; ++op) {
                const uint32_t *input = op == abs_poison ? defined : a;
                vectors[i].run[op](input, b, counts, out);
                for (unsigned lane = 0; lane < lanes; ++lane) {
                    if (out[lane] != expected(op, width, input[lane], b[lane], counts[lane])) {
                        fprintf(stderr, "vector width %u operation %u lane %u\\n", width, op, lane);
                        return 2;
                    }
                }
            }
        }
    }
    for (unsigned trial = 0; trial < 512; ++trial) {
        uint32_t a = step(&state), b = step(&state), c = step(&state);
        uint64_t combined = expected(0, 32, a, b, c) ^ expected(3, 32, a, c, c);
        uint32_t answer = combined + expected(5, 32, a, b, c) + expected(6, 32, a, b, c);
        answer += expected(ctlz, 32, b, 0, 0) + expected(cttz, 32, c, 0, 0);
        if (method_cap(a, b, c) != answer) {
            fprintf(stderr, "capped method failed at trial %u\\n", trial);
            return 3;
        }
    }
    puts("intrinsic operations matched at nine scalar widths and three vector shapes");
    return 0;
}
"""))


def reports(log):
    return {function: dict(re.findall(r"(\w+)=(\d+)", line))
            for function, line in re.findall(r"^native-obfuscator-function: pass=native-intrinsic function=(\w+) (.*)$",
                                             log, re.M)}


def check_rejections(transform, work):
    source = work / "intrinsic-rejections.ll"
    source.write_text("""
declare i32 @llvm.smax.i32(i32, i32)
declare i32 @llvm.fshr.i32(i32, i32, i32)
declare <17 x i32> @llvm.fshl.v17i32(<17 x i32>, <17 x i32>, <17 x i32>)
declare i32 @llvm.ctpop.i32(i32)
declare i3 @llvm.ctpop.i3(i3)
declare i32 @llvm.abs.i32(i32, i1)
declare i32 @llvm.bswap.i32(i32)
declare i32 @llvm.ctlz.i32(i32, i1)
declare <4 x i13> @llvm.cttz.v4i13(<4 x i13>, i1)
declare <17 x i32> @llvm.cttz.v17i32(<17 x i32>, i1)
declare <vscale x 4 x i32> @llvm.ctlz.nxv4i32(<vscale x 4 x i32>, i1)
declare i65 @llvm.ctlz.i65(i65, i1)
define i32 @method_poison(i32 noundef %val) {
  %out = call i32 @llvm.smax.i32(i32 poison, i32 %val)
  ret i32 %out
}
define i32 @method_undef(i32 noundef %val) {
  %out = call i32 @llvm.fshr.i32(i32 %val, i32 %val, i32 undef)
  ret i32 %out
}
define i32 @method_attributed(i32 noundef %val) {
  %out = call noundef i32 @llvm.smax.i32(i32 %val, i32 0)
  ret i32 %out
}
define i32 @method_bundled(i32 noundef %val) {
  %out = call i32 @llvm.smax.i32(i32 %val, i32 0) ["deopt"(i32 %val)]
  ret i32 %out
}
define i32 @method_annotated(i32 noundef %val) {
  %out = call i32 @llvm.smax.i32(i32 %val, i32 0), !annotation !0
  ret i32 %out
}
define <17 x i32> @method_large_vector(<17 x i32> noundef %a) {
  %out = call <17 x i32> @llvm.fshl.v17i32(<17 x i32> %a, <17 x i32> %a, <17 x i32> %a)
  ret <17 x i32> %out
}
define i32 @method_ctpop_undefined(i32 %val) {
  %out = call i32 @llvm.ctpop.i32(i32 %val)
  ret i32 %out
}
define i3 @method_ctpop_narrow(i3 noundef %val) {
  %out = call i3 @llvm.ctpop.i3(i3 %val)
  ret i3 %out
}
define i32 @method_unrelated(i32 noundef %val) {
  %out = call i32 @llvm.bswap.i32(i32 %val)
  ret i32 %out
}
define i32 @method_abs_min_poison() {
  %out = call i32 @llvm.abs.i32(i32 -2147483648, i1 true)
  ret i32 %out
}
define i32 @method_abs_min_wrap() {
  %out = call i32 @llvm.abs.i32(i32 -2147483648, i1 false)
  ret i32 %out
}
define i32 @method_ctlz_undefined(i32 %val) {
  %out = call i32 @llvm.ctlz.i32(i32 %val, i1 false)
  ret i32 %out
}
define <4 x i13> @method_cttz_poison_lane() {
  %out = call <4 x i13> @llvm.cttz.v4i13(<4 x i13> <i13 9, i13 poison, i13 0, i13 1>, i1 true)
  ret <4 x i13> %out
}
define i32 @method_ctlz_attributed(i32 noundef %val) {
  %out = call noundef i32 @llvm.ctlz.i32(i32 %val, i1 false)
  ret i32 %out
}
define <17 x i32> @method_cttz_large(<17 x i32> noundef %val) {
  %out = call <17 x i32> @llvm.cttz.v17i32(<17 x i32> %val, i1 false)
  ret <17 x i32> %out
}
define <vscale x 4 x i32> @method_ctlz_scalable(<vscale x 4 x i32> noundef %val) {
  %out = call <vscale x 4 x i32> @llvm.ctlz.nxv4i32(<vscale x 4 x i32> %val, i1 true)
  ret <vscale x 4 x i32> %out
}
define i65 @method_ctlz_wide(i65 noundef %val) {
  %out = call i65 @llvm.ctlz.i65(i65 %val, i1 false)
  ret i65 %out
}
!0 = !{!"keep call"}
""")
    ir, info = transform(source, "rejections", "native-intrinsic")
    for method, reason in (("poison", "undefined"), ("undef", "undefined"), ("large_vector", "type"),
                           ("ctpop_undefined", "undefined"), ("ctpop_narrow", "type"),
                           ("attributed", "flags"), ("bundled", "flags"), ("annotated", "flags"),
                           ("ctlz_undefined", "undefined"), ("cttz_poison_lane", "undefined"),
                           ("ctlz_attributed", "flags"), ("cttz_large", "type"),
                           ("ctlz_scalable", "type"), ("ctlz_wide", "type")):
        observed = info[f"method_{method}"]
        assert observed[f"skipped_{reason}"] == "1" and observed["transformed"] == "0", observed
    assert info["method_unrelated"]["candidates"] == "0"
    assert info["method_abs_min_poison"]["transformed"] == "1"
    assert info["method_abs_min_wrap"]["transformed"] == "1"
    assert re.search(r"@method_abs_min_poison\(\) \{[^}]*sub nsw i32 0, -2147483648", ir)
    assert re.search(r"@method_abs_min_wrap\(\) \{[^}]*ret i32 -2147483648", ir)


def check_zero_counts(transform, work):
    source = work / "intrinsic-zeros.ll"
    fixture, returns = [], {}
    for name, low, high in (("ctlz", 6, 0), ("cttz", 0, 6)):
        fixture.append(f"""declare i7 @llvm.{name}.i7(i7, i1)
declare <4 x i7> @llvm.{name}.v4i7(<4 x i7>, i1)""")
        for flag, zero in (("false", "7"), ("true", "poison")):
            scalar, vector = f"{name}_{flag}_scalar", f"{name}_{flag}_vector"
            fixture.append(f"""define i7 @{scalar}() {{
  %out = call i7 @llvm.{name}.i7(i7 0, i1 {flag})
  ret i7 %out
}}
define <4 x i7> @{vector}() {{
  %out = call <4 x i7> @llvm.{name}.v4i7(<4 x i7> <i7 0, i7 1, i7 0, i7 -64>, i1 {flag})
  ret <4 x i7> %out
}}""")
            returns[scalar] = f"ret i7 {zero}"
            returns[vector] = f"ret <4 x i7> <i7 {zero}, i7 {low}, i7 {zero}, i7 {high}>"
    source.write_text("\n".join(fixture))
    baseline, _ = transform(source, "zeros-baseline", "instcombine")
    rewritten, info = transform(source, "zeros-transformed", "native-intrinsic,instcombine")
    assert set(info) == set(returns) and all(site["transformed"] == "1" for site in info.values()), info
    for function, expected in returns.items():
        for ir in (baseline, rewritten):
            assert f"@{function}() {{\n  {expected}\n}}" in ir, (function, ir)


def verify(args, work):
    opt, llc = [args.llvm_bin / name for name in ("opt", "llc")]
    source, harness_path = work / "baseline.ll", work / "harness.c"
    source.write_text(make_ir())
    harness_path.write_text(harness())

    def transform(fixture, name, passes):
        output = work / f"{name}.ll"
        _, log = run(opt, f"-load-pass-plugin={args.plugin}", f"-passes={passes},verify", "-verify-each",
                     "-S", fixture, "-o", output)
        return output.read_text(), reports(log)

    pipeline = "native-intrinsic<seed=42;max=6;prefix=method_>"
    ir, info = transform(source, "transformed", pipeline)
    assert (ir, info) == transform(source, "repeated", pipeline)
    other, _ = transform(source, "reseeded", pipeline.replace("42", "51"))
    assert ir != other and "native.intrinsic.minmax.value" in ir and "native.intrinsic.funnel" in ir
    assert "tail call" not in ir
    assert not re.search(r"\bcall\b[^\n]* @llvm\.(?:[su](?:min|max)|fsh[lr]|abs)\.", ir)
    assert "%native.intrinsic.abs.negated = sub nsw <4 x i32>" in ir
    for operation in ("fshl", "fshr"):
        for suffix in ("32", "v4i32"):
            function = f"method_{operation}_{suffix}"
            keys_by_seed = []
            for variant in (ir, other):
                method = re.search(rf"(?ms)^define [^\n]+ @{function}\(.*?^}}", variant)[0]
                high, low = (re.search(rf"%native.intrinsic.{part} = xor .+ %{arg}, (.+)", method)[1]
                             for part, arg in (("high", "a"), ("low", "b")))
                high_lanes, low_lanes = (re.findall(r"-?\d+", key.replace("i32 ", "")) for key in (high, low))
                assert len(high_lanes) == len(low_lanes) == (4 if suffix == "v4i32" else 1), method
                assert all(a != b for a, b in zip(high_lanes, low_lanes)), method
                keys_by_seed.append((high, low))
            assert keys_by_seed[0] != keys_by_seed[1], function
    types = [*(f"i{width}" for width in WIDTHS), *(f"v{lanes}i{width}" for lanes, width in VECTOR_SHAPES)]
    assert Counter(re.findall(r"^declare .+ @llvm\.ctpop\.(\w+)\(", ir, re.M)) == Counter(types)
    subcalls = re.findall(r"^  .+ = call .+ @llvm\.ctpop\.(\w+)\((.*)$", ir, re.M)
    assert Counter(kind for kind, _ in subcalls) == Counter({
        kind: 4 if kind == "i32" else 2 for kind in types
    })
    assert all(re.search(r", !nativeobfuscator\.ctpop !\d+", call) for _, call in subcalls)
    mask_lines = r"^  %native\.intrinsic\.ctpop\.left = and .+$"
    assert re.findall(mask_lines, ir, re.M) != re.findall(mask_lines, other, re.M)

    for name, opcode in (("ctlz", "lshr"), ("cttz", "shl")):
        shifts = rf"^  %native\.intrinsic\.zero\.shifted\d* = {opcode} .+$"
        assert re.findall(shifts, ir, re.M) != re.findall(shifts, other, re.M)
        calls = re.findall(rf"^  .+ = call .+ @llvm\.{name}\.(\w+)\((.*)$", ir, re.M)
        assert Counter(kind for kind, _ in calls) == Counter({kind: 2 + (kind == "i32") for kind in types})
        for kind in types:
            fixture_type = kind[1:] if kind.startswith("i") else kind
            for suffix, flag in (("", "false"), ("_poison", "true")):
                method = f"method_{name}{suffix}_{fixture_type}"
                match = re.search(rf"^define .+ @{method}\([^\n]+\) \{{\n([^}}]+)\}}", ir, re.M)
                assert match is not None, method
                body = match[1]
                assert len(body.splitlines()) == 7, (method, body)
                assert f", i1 {flag}), !nativeobfuscator.zero-count !" in body, (method, body)

    twice, second_info = transform(source, "twice", f"{pipeline},{pipeline}")
    assert twice == ir
    for name, site in info.items():
        selected = "6" if name == "method_cap" else "1"
        assert site["candidates"] == site["eligible"] == site["transformed"] == selected, (name, site)
        second = second_info[name]
        generated = ("4" if name == "method_cap" else "2" if name.startswith("method_ctpop_")
                     else "1" if name.startswith(("method_ctlz_", "method_cttz_")) else "0")
        assert second["candidates"] == second["skipped_guard"] == generated, (name, second)
        assert second["eligible"] == second["transformed"] == "0", (name, second)
    assert len(info) == len(OPERATIONS) * (len(WIDTHS) + len(VECTOR_SHAPES)) + 1, info
    for cap in (0, 1, 4):
        setting = f"max={cap};" if cap != 4 else ""
        capped_pipeline = f"native-intrinsic<{setting}functions=method_cap>"
        capped, observed = transform(source, f"cap{cap}", capped_pipeline)
        assert observed["method_cap"]["transformed"] == str(cap), observed
        assert observed["method_cap"]["skipped_cap"] == str(6 - cap), observed
        if cap == 1:
            assert capped.count("!nativeobfuscator.zero-count") == 1
            assert (capped, observed) == transform(source, "cap1-repeated", capped_pipeline)
    check_rejections(transform, work)
    check_zero_counts(transform, work)

    run(opt, "-passes=default<O2>,verify", "-S", work / "transformed.ll", "-o", work / "optimized.ll")
    for variant in ("baseline", "transformed", "reseeded", "optimized", "cap1", "cap4"):
        obj, executable = work / f"{variant}.o", work / variant
        run(llc, "-O=2", "-filetype=obj", "-relocation-model=pic", work / f"{variant}.ll", "-o", obj)
        run(args.cc, "-std=c17", "-Wall", "-Wextra", "-Werror", "-O2", harness_path, obj, "-o", executable)
        print(f"{variant}: {run(executable)[0].strip()}")
    for target in TARGETS:
        obj = work / f"{target}.o"
        run(llc, "-O=2", "-filetype=obj", f"-mtriple={target}", work / "transformed.ll", "-o", obj)
        assert obj.stat().st_size > 0
    print("Intrinsic rejection reports, seeds, caps, linked execution, and six cross objects passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-llvm-intrinsics-") as temporary:
        verify(args, Path(temporary))
