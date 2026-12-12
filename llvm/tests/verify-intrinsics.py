#!/usr/bin/env python3
"""Check integer intrinsic expansion against native baseline and reference arithmetic."""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import tempfile


OPERATIONS = ("smin", "smax", "umin", "umax", "fshl", "fshr", "ctpop", "abs", "abs_poison")
OPERANDS = {"fshl": "abc", "fshr": "abc", "ctpop": "a", "abs": "a", "abs_poison": "a"}
WIDTHS = (4, 5, 7, 8, 17, 24, 32, 63, 64)
VECTOR_WIDTHS = (13, 32)
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-windows-gnu",
           "aarch64-windows-gnu", "x86_64-apple-macos11.0", "aarch64-apple-macos11.0")


def run(*command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{command} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout, result.stderr


def signature(operation, kind, suffix):
    name = "abs" if operation == "abs_poison" else operation
    intrinsic = f"llvm.{name}.{suffix}"
    arguments = OPERANDS.get(operation, "ab")
    parameters = ", ".join(kind for _ in arguments)
    operands = ", ".join(f"{kind} %{arg}" for arg in arguments)
    if name == "abs":
        parameters += ", i1"
        operands += f", i1 {'true' if operation == 'abs_poison' else 'false'}"
    declaration = "" if operation == "abs_poison" else f"declare {kind} @{intrinsic}({parameters})"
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


def vector_ir(operation, width):
    kind, widened = f"<4 x i{width}>", "<4 x i32>"
    name = f"{operation}_v{width}"
    intrinsic, arguments, declaration, operands = signature(operation, kind, f"v4i{width}")
    function_arguments = ", ".join(f"{kind} noundef %{arg}" for arg in arguments)
    loads = "\n".join(f"  %{arg}32 = load {widened}, ptr %{arg}, align 4" for arg in arguments)
    conversions = "\n".join(f"  %{arg}v = trunc {widened} %{arg}32 to {kind}" for arg in arguments) if width < 32 else ""
    wrapper_args = ", ".join(f"{kind} %{arg}{'32' if width == 32 else 'v'}" for arg in arguments)
    extend_result = f"  %result = zext {kind} %reduced to {widened}\n" if width < 32 else ""
    return f"""{declaration}
define {kind} @method_{name}({function_arguments}) {{
  %value = call {kind} @{intrinsic}({operands})
  ret {kind} %value
}}
define void @api_{name}(ptr %a, ptr %b, ptr %c, ptr %out) {{
{loads}
{conversions}
  %reduced = call {kind} @method_{name}({wrapper_args})
{extend_result}  store {widened} %{'reduced' if width == 32 else 'result'}, ptr %out, align 4
  ret void
}}
"""


def make_ir():
    modules = [scalar_ir(operation, width) for width in WIDTHS for operation in OPERATIONS]
    modules.extend(vector_ir(operation, width) for width in VECTOR_WIDTHS for operation in OPERATIONS)
    modules.append("""
define i32 @method_cap(i32 noundef %a, i32 noundef %b, i32 noundef %c) {
  %minimum = call i32 @llvm.smin.i32(i32 %a, i32 %b)
  %maximum = call i32 @llvm.umax.i32(i32 %a, i32 %c)
  %shifted = call i32 @llvm.fshr.i32(i32 %a, i32 %b, i32 %c)
  %counted = call i32 @llvm.ctpop.i32(i32 %a)
  %combined = xor i32 %minimum, %maximum
  %shifted_sum = add i32 %combined, %shifted
  %answer = add i32 %shifted_sum, %counted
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
    for width in VECTOR_WIDTHS:
        for operation in OPERATIONS:
            declarations.append(f"extern void api_{operation}_v{width}(const uint32_t *, const uint32_t *, const uint32_t *, uint32_t *);")
        cases = ", ".join(f"api_{operation}_v{width}" for operation in OPERATIONS)
        vectors.append(f"    {{{width}, {{{cases}}}}},")
    return "\n".join(("#include <stdint.h>", "#include <stdio.h>", *declarations,
        "extern uint32_t method_cap(uint32_t, uint32_t, uint32_t);",
        f"enum {{ operation_count = {len(OPERATIONS)}, abs_poison = {OPERATIONS.index('abs_poison')} }};",
        "static const struct { unsigned width; uint64_t (*run[operation_count])(uint64_t, uint64_t, uint64_t); } scalars[] = {", *scalar, "};",
        "static const struct { unsigned width; void (*run[operation_count])(const uint32_t *, const uint32_t *, const uint32_t *, uint32_t *); } vectors[] = {", *vectors, "};", """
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
        if (scalar_check(i, 0, 0, 0) || scalar_check(i, UINT64_MAX, 0, 0) ||
                scalar_check(i, UINT64_C(1) << (width - 1), 0, 0)) return 1;
        for (unsigned trial = 0; trial < 512; ++trial) {
            uint64_t a = step(&state), b = step(&state), c = step(&state);
            if (scalar_check(i, a, b, c) || scalar_check(i, a, b, 0) ||
                scalar_check(i, a, b, width) || scalar_check(i, a, b, width - 1) ||
                scalar_check(i, a, b, UINT64_MAX)) return 1;
        }
    }
    for (unsigned i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
        unsigned width = vectors[i].width;
        for (unsigned trial = 0; trial < 1024; ++trial) {
            uint32_t a[4], b[4], counts[4], out[4], defined[4];
            for (unsigned lane = 0; lane < 4; ++lane) {
                a[lane] = (uint32_t)step(&state);
                b[lane] = (uint32_t)step(&state);
                counts[lane] = (uint32_t)step(&state);
            }
            if (trial == 0) {
                a[0] = 0;
                a[1] = UINT32_MAX;
                a[2] = UINT32_C(1) << (width - 1);
            }
            uint32_t sign = UINT32_C(1) << (width - 1);
            for (unsigned lane = 0; lane < 4; ++lane)
                defined[lane] = (a[lane] & (UINT32_MAX >> (32 - width))) == sign ? sign + 1 : a[lane];
            counts[trial & 3U] = trial % 3 ? width : 0;
            for (unsigned op = 0; op < operation_count; ++op) {
                const uint32_t *input = op == abs_poison ? defined : a;
                vectors[i].run[op](input, b, counts, out);
                for (unsigned lane = 0; lane < 4; ++lane) {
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
        if (method_cap(a, b, c) != answer) {
            fprintf(stderr, "capped method failed at trial %u\\n", trial);
            return 3;
        }
    }
    puts("intrinsic operations matched at nine scalar widths and two vector widths");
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
!0 = !{!"keep call"}
""")
    ir, info = transform(source, "rejections", "native-intrinsic")
    for method, reason in (("poison", "undefined"), ("undef", "undefined"), ("large_vector", "type"),
                           ("ctpop_undefined", "undefined"), ("ctpop_narrow", "type"),
                           ("attributed", "flags"), ("bundled", "flags"), ("annotated", "flags")):
        observed = info[f"method_{method}"]
        assert observed[f"skipped_{reason}"] == "1" and observed["transformed"] == "0", observed
    assert info["method_unrelated"]["candidates"] == "0"
    assert info["method_abs_min_poison"]["transformed"] == "1"
    assert info["method_abs_min_wrap"]["transformed"] == "1"
    assert re.search(r"@method_abs_min_poison\(\) \{[^}]*sub nsw i32 0, -2147483648", ir)
    assert re.search(r"@method_abs_min_wrap\(\) \{[^}]*ret i32 -2147483648", ir)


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

    pipeline = "native-intrinsic<seed=42;prefix=method_>"
    ir, info = transform(source, "transformed", pipeline)
    assert (ir, info) == transform(source, "repeated", pipeline)
    other, _ = transform(source, "reseeded", pipeline.replace("42", "51"))
    assert ir != other and "native.intrinsic.minmax.value" in ir and "native.intrinsic.funnel" in ir
    assert "tail call" not in ir
    assert not re.search(r"\bcall\b[^\n]* @llvm\.(?:[su](?:min|max)|fsh[lr]|abs)\.", ir)
    assert "%native.intrinsic.abs.negated = sub nsw <4 x i32>" in ir
    ctpop_types = [*(f"i{width}" for width in WIDTHS), *(f"v4i{width}" for width in VECTOR_WIDTHS)]
    assert Counter(re.findall(r"^declare .+ @llvm\.ctpop\.(\w+)\(", ir, re.M)) == Counter(ctpop_types)
    subcalls = re.findall(r"^  .+ = call .+ @llvm\.ctpop\.(\w+)\((.*)$", ir, re.M)
    assert Counter(kind for kind, _ in subcalls) == Counter({
        kind: 4 if kind == "i32" else 2 for kind in ctpop_types
    })
    assert all(re.search(r", !nativeobfuscator\.ctpop !\d+", call) for _, call in subcalls)
    mask_lines = r"^  %native\.intrinsic\.ctpop\.left = and .+$"
    assert re.findall(mask_lines, ir, re.M) != re.findall(mask_lines, other, re.M)

    twice, second_info = transform(source, "twice", f"{pipeline},{pipeline}")
    assert twice == ir
    for name, site in info.items():
        selected = "4" if name == "method_cap" else "1"
        assert site["candidates"] == site["eligible"] == site["transformed"] == selected, (name, site)
        second = second_info[name]
        generated = "2" if name.startswith("method_ctpop_") or name == "method_cap" else "0"
        assert second["candidates"] == second["skipped_guard"] == generated, (name, second)
        assert second["eligible"] == second["transformed"] == "0", (name, second)
    assert len(info) == len(OPERATIONS) * (len(WIDTHS) + len(VECTOR_WIDTHS)) + 1, info
    for cap in (0, 1):
        _, observed = transform(source, f"cap{cap}", f"native-intrinsic<max={cap};functions=method_cap>")
        assert observed["method_cap"]["transformed"] == str(cap), observed
        assert observed["method_cap"]["skipped_cap"] == str(4 - cap), observed
    check_rejections(transform, work)

    for variant in ("baseline", "transformed", "reseeded", "cap1"):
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
