import argparse
from collections import Counter
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile


FIXTURES = Path(__file__).resolve().parent
PASSED = "checked 165825 input pairs across 24 operations, a chain, and a PHI"
UNSAFE_ROUTE = (
    "indirect", "convergent", "convergent_call", "returns_twice_call",
    "personality", "naked", "gc",
)


def run(*command, reject=False):
    result = subprocess.run(command, capture_output=True, text=True)
    if (result.returncode != 0) != reject:
        raise RuntimeError(f"Unexpected exit {result.returncode} for {command}\n"
                           f"{result.stdout}\n{result.stderr}")
    return result.stdout, result.stderr


def function_bodies(ir):
    return {match[1]: match[0] for match in re.finditer(
        r"(?ms)^define [^\n]*?@([\w.]+)\(.*?^}", ir
    )}


def counts(line):
    return {key: int(value) for key, value in re.findall(r"\b(\w+)=(\d+)\b", line)}


def verify_reports(log, pass_name, names):
    prefix = f"native-obfuscator-function: pass={pass_name} function="
    reports = {}
    for line in log.splitlines():
        if line.startswith(prefix):
            name, fields = line[len(prefix):].split(" ", maxsplit=1)
            assert name not in reports, f"duplicate {pass_name} report for {name}"
            reports[name] = counts(fields)
    assert set(reports) == {name for name in names if name.startswith("method_")}
    summary = next(line for line in log.splitlines()
                   if line.startswith(f"native-obfuscator: {pass_name} "))
    totals = counts(summary)
    for field in ("candidates", "eligible", "transformed", "skipped_guard", "skipped_cap",
                  "skipped_flags", "skipped_type", "skipped_undefined", "skipped_unsafe_blocks"):
        if field in totals:
            assert totals[field] == sum(report[field] for report in reports.values()), field
    return reports, totals


def test(args, work):
    def tool(name):
        return args.llvm_bin / (name + (".exe" if os.name == "nt" else ""))

    opt = tool("opt")
    driver = ([args.static_opt] if args.static_opt else
              [opt, f"-load-pass-plugin={args.plugin}", "-verify-each"])
    target = [f"--target={args.target}"] if args.target else []
    triple = [f"-mtriple={args.target}"] if args.target else []

    def transform(pass_name, options, source, output, reject=False):
        choice = f"{pass_name}<{options}>" if options is not None else pass_name
        _, log = run(*driver, f"-passes=verify,{choice},verify", source, "-o", output,
                     reject=reject)
        return log

    def get_bodies(source):
        ir, _ = run(opt, "-passes=verify", "-S", source, "-o", "-")
        return function_bodies(ir)

    eligibility = FIXTURES / "extended-eligibility.ll"
    original = get_bodies(eligibility)
    cfg = FIXTURES / "extended-cfg.ll"
    reference_cfg = work / "reference-cfg.bc"
    run(opt, "-passes=verify", cfg, "-o", reference_cfg)
    fixture_c = FIXTURES / "extended.c"
    reference = work / "reference.bc"
    run(tool("clang"), *target, "-ffreestanding", "-DBUILD_FIXTURE", "-O2",
        "-emit-llvm", "-c", fixture_c, "-o", reference)
    reference_bodies = get_bodies(reference)

    def link(variant, code, control_flow):
        objects = [work / f"{variant}-{name}.o" for name in ("ops", "cfg")]
        for source, obj in zip((code, control_flow), objects):
            run(tool("llc"), "-O=2", "-filetype=obj", "-relocation-model=pic",
                *triple, source, "-o", obj)
        exe = work / (variant + (".exe" if os.name == "nt" else ""))
        run(args.cc, *args.cc_arg, "-O2", fixture_c, *objects, "-o", exe)
        result, _ = run(exe)
        assert result.strip() == PASSED, (variant, result)
        print(f"{variant}: {result.strip()}", flush=True)
        return exe

    reference_exe = link("baseline", reference, reference_cfg)
    for pass_name, default_cap, bound in (("native-mix", 4, 5), ("native-route", 1, 13)):
        output = work / f"{pass_name}-eligibility.bc"
        log = transform(pass_name, "seed=42;max=4;prefix=method_", eligibility, output)
        rejected = get_bodies(output)
        reports, totals = verify_reports(log, pass_name, original)
        assert totals["skipped_prefix_functions"] == 1
        assert totals["skipped_optnone_functions"] == 1

        expected = {"flags": "skipped_flags", "width": "skipped_type",
                    "optnone": "skipped_optnone",
                    "naked": "skipped_unsafe_control_flow"}
        no_candidates = ["identity", "exact"]
        if pass_name == "native-mix":
            assert reports["method_vector"]["eligible"] == reports["method_vector"]["transformed"] == 1
            assert original["method_vector"] != rejected["method_vector"]
            expected.update({name: "skipped_undefined" for name in ("unknown", "undef", "poison")})
            expected["disjoint"] = "skipped_flags"
            expected.update(shift_no_wrap="skipped_flags", shift_exact="skipped_flags",
                            shift_undefined_count="skipped_undefined")
            assert reports["method_shift_oversized"]["transformed"] == 1
            simplified, _ = run(opt, "-passes=instcombine,verify", "-S", output, "-o", "-")
            assert "ret i32 poison" in function_bodies(simplified)["method_shift_oversized"]
        else:
            expected.update({name: "skipped_unsafe_control_flow" for name in UNSAFE_ROUTE})
            expected.update(unknown="skipped_guard", constant="skipped_guard",
                            address_taken="skipped_unsafe_blocks", vector="skipped_type")
            no_candidates.extend(("disjoint", "shift_no_wrap", "shift_exact",
                                  "shift_undefined_count", "shift_oversized"))
        for name, reason in expected.items():
            assert reports[f"method_{name}"][reason] == 1, (pass_name, name, reason)
        excluded = [f"method_{name}" for name in (*expected, *no_candidates)]
        for name in (*excluded, "unselected"):
            assert original[name] == rejected[name], (pass_name, name)
        for name in no_candidates:
            assert reports[f"method_{name}"]["candidates"] == 0
        assert reports["method_frozen"]["transformed"] == 1
        if pass_name == "native-route":
            assert reports["method_undef"]["transformed"] == 1
            assert reports["method_poison"]["transformed"] == 1
            assert "ret i32 %value" in rejected["method_poison"]
            assert rejected["method_poison"].count(", poison") == 2

        default = work / f"{pass_name}-default.bc"
        log = transform(pass_name, None, reference_cfg, default)
        _, totals = verify_reports(log, pass_name, get_bodies(reference_cfg))
        assert totals["max_sites_per_function"] == default_cap and totals["seed"] == 0
        disabled = work / f"{pass_name}-disabled.bc"
        transform(pass_name, "max=0;seed=18446744073709551615;prefix=method_",
                  reference_cfg, disabled)
        assert disabled.read_bytes() == reference_cfg.read_bytes()
        for invalid in ("", "max=-1", "max=4294967296", "seed=18446744073709551616",
                        "max=1;max=2", "prefix=", "prefix=bad-prefix", "unknown=1", "max=1;"):
            log = transform(pass_name, invalid, reference_cfg, work / "invalid.bc", reject=True)
            assert f"invalid {pass_name} options" in log, invalid

        capped = work / f"{pass_name}-cap.bc"
        log = transform(pass_name, "seed=42;max=1;prefix=method_", reference_cfg, capped)
        reports, _ = verify_reports(log, pass_name, get_bodies(reference_cfg))
        assert reports["method_chain"]["eligible"] == 3
        assert reports["method_chain"]["transformed"] == 1
        assert reports["method_chain"]["skipped_cap"] == 2

        seeds = (42, 43, 44, 45) if pass_name == "native-mix" else (42, 43)
        for seed in seeds:
            name = f"{pass_name}-{seed}"
            output = work / f"{name}.bc"
            options = f"seed={seed};max=4;prefix=method_"
            log = transform(pass_name, options, reference, output)
            rewritten = get_bodies(output)
            reports, totals = verify_reports(log, pass_name, rewritten)
            assert totals["transformed"] == (24 if pass_name == "native-mix" else 12)
            for function, before in reference_bodies.items():
                after = rewritten[function]
                if reports[function]["transformed"]:
                    assert before != after, (pass_name, function)
                    growth = len(re.findall(r"(?m)^  \S", after)) - len(re.findall(r"(?m)^  \S", before))
                    assert growth <= bound, (pass_name, function, growth)
                    if pass_name == "native-route":
                        assert after.count(" br i1 ") == 1
                        assert after.count(" phi i") == 1
                        assert len(re.findall(r"(?m)^native\.route\.[\w]+:", after)) == 3
                        assert not re.search(r"\b(load|store|volatile|unreachable)\b", after)
                else:
                    assert before == after, (pass_name, function)

            cfg_output = work / f"{name}-cfg.bc"
            transform(pass_name, options, reference_cfg, cfg_output)
            if pass_name == "native-route":
                cfg_bodies = get_bodies(cfg_output)
                assert cfg_bodies["method_chain"].count(" phi i32 ") == 3
                assert cfg_bodies["method_existing_phi"].count(" phi i32 ") == 3
                assert cfg_bodies["method_existing_phi"].count(" br i1 ") == 3

            exe = link(name, output, cfg_output)
            if pass_name == "native-mix" and seed in (42, 44):
                normalized, _ = run(opt, "-passes=instcombine,reassociate,instcombine,verify", "-S", output, "-o", "-")
                product = function_bodies(normalized)["method_mul32"]
                assert len(re.findall(r"\bmul i32\b", product)) == (1 if seed == 42 else 2)
            if pass_name == "native-mix" and seed == 44:
                product = rewritten["method_mul32"]
                assert all(label in product for label in ("native.mix.shifted", "native.mix.selected", "native.mix.complement"))
                assert len(re.findall(r"\bmul i32\b", product)) == 2
                check_linked(tool("llvm-objdump"), pass_name, reference_exe, exe, split_product=True)
            if seed == 42:
                if pass_name == "native-mix":
                    assert "native.mix.adjustment" in rewritten["method_mul32"]
                first_output = output.read_bytes()
                repeated = work / f"{name}-repeat.bc"
                transform(pass_name, options, reference, repeated)
                assert first_output == repeated.read_bytes()
                check_linked(tool("llvm-objdump"), pass_name, reference_exe, exe)
            if seed == 43:
                assert first_output != output.read_bytes()

    test_compare(args, work, tool, driver, triple)
    test_dispatch_sve(work, tool, driver)
    test_duplicate_edges(args, work, tool, driver, triple)


def compare_fixture():
    functions = []
    export = "dllexport " if os.name == "nt" else ""
    for width in (8, 16, 32, 64):
        for predicate in ("slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge"):
            operands = ("%left", "%right")
            body = ""
            if width != 64:
                operands = ("%x", "%y")
                body = (f"  %x = trunc i64 %left to i{width}\n"
                        f"  %y = trunc i64 %right to i{width}\n")
            functions.append(f"""define {export}i32 @method_{predicate}{width}(i64 noundef %left, i64 noundef %right) {{
{body}  %cmp = icmp {predicate} i{width} {operands[0]}, {operands[1]}
  br i1 %cmp, label %yes, label %no
yes:
  %a = call i32 @compare_true()
  ret i32 %a
no:
  %b = call i32 @compare_false()
  ret i32 %b
}}""")
    return "\n\n".join(functions) + """

declare i32 @compare_true()
declare i32 @compare_false()

define i32 @method_compare_loop(i32 %limit) {
entry:
  br label %loop
loop:
  %value = phi i32 [ 0, %entry ], [ %next, %loop ]
  %next = add i32 %value, 1
  %cmp = icmp ult i32 %next, %limit
  br i1 %cmp, label %loop, label %exit
exit:
  %result = phi i32 [ %next, %loop ]
  ret i32 %result
}

define i1 @method_shared(i32 %left, i32 %right) {
  %cmp = icmp slt i32 %left, %right
  br i1 %cmp, label %yes, label %no
yes:
  ret i1 %cmp
no:
  ret i1 false
}

define i32 @method_same_sign(i32 %left, i32 %right) {
  %cmp = icmp samesign ult i32 %left, %right
  br i1 %cmp, label %yes, label %no
yes:
  ret i32 %left
no:
  ret i32 %right
}

define i32 @method_pointer(ptr %left, ptr %right) {
  %cmp = icmp ult ptr %left, %right
  br i1 %cmp, label %yes, label %no
yes:
  ret i32 1
no:
  ret i32 0
}

define i32 @method_constant(i32 %left) {
  %cmp = icmp slt i32 %left, 37
  br i1 %cmp, label %yes, label %no
yes:
  ret i32 -1
no:
  ret i32 %left
}
"""


def test_compare(args, work, tool, driver, triple):
    source = work / "compare.ll"
    source.write_text(compare_fixture() + "\n" + (FIXTURES / "dispatch.ll").read_text(encoding="utf-8"),
                      encoding="utf-8")
    baseline = work / "compare-baseline.bc"
    run(tool("opt"), "-passes=verify", source, "-o", baseline)
    original, _ = run(tool("opt"), "-S", baseline, "-o", "-")
    bodies = function_bodies(original)
    targets = ("x86_64-linux-gnu", "aarch64-linux-gnu",
               "x86_64-windows-gnu", "aarch64-windows-gnu",
               "x86_64-apple-macos11.0", "aarch64-apple-macos11.0")
    expected = "checked 727040 integer relations, 128 loop lengths, and 133 switch inputs"

    def rewrite(seed, output, cap=1):
        pipeline = f"native-compare<seed={seed};max={cap};prefix=method_>"
        _, log = run(*driver, f"-passes=verify,{pipeline},verify", baseline, "-o", output)
        return verify_reports(log, "native-compare", bodies)

    def compile_object(bitcode, obj, target):
        run(tool("llc"), "-O=2", "-filetype=obj", "-relocation-model=pic",
            *target, bitcode, "-o", obj)

    variants = [baseline]
    for seed in (42, 43):
        output = work / f"compare-{seed}.bc"
        reports, totals = rewrite(seed, output)
        assert totals["eligible"] == totals["transformed"] == 34, totals
        assert reports["method_shared"]["skipped_guard"] == 1
        assert reports["method_constant"]["transformed"] == 1
        assert reports["method_same_sign"]["skipped_flags"] == 1
        assert reports["method_pointer"]["skipped_type"] == 1
        ir, _ = run(tool("opt"), "-S", output, "-o", "-")
        rewritten = function_bodies(ir)
        for name, before in bodies.items():
            after = rewritten[name]
            if not reports[name]["transformed"]:
                assert after == before, name
                continue
            assert after.count(" br i1 ") == before.count(" br i1 ") + 1, name
            assert "native.compare.result = phi i1" in after, name
            if name == "method_compare_loop":
                assert after.count("freeze i32") == 2
                assert "[ %next, %native.compare.join ]" in after
            elif name == "method_constant":
                assert after.count("freeze i32") == 1, name
            else:
                assert " freeze " not in after, name
        variants.append(output)

    dispatch = work / "dispatch.bc"
    dispatch_options = "native-dispatch<seed=42;max=16;prefix=method_>"
    _, log = run(*driver, f"-passes=verify,{dispatch_options},verify", baseline, "-o", dispatch)
    reports, totals = verify_reports(log, "native-dispatch", bodies)
    assert totals["transformed"] == 47, totals
    assert reports["method_compare_loop"]["transformed"] == 2
    dispatched_ir, _ = run(tool("opt"), "-S", dispatch, "-o", "-")
    dispatched = function_bodies(dispatched_ir)
    state_store = re.compile(r"store i32 (-?\d+), ptr %dispatch.state")
    state_case = re.compile(r"i32 (-?\d+), label %")

    def dispatch_labels(body):
        stored = state_store.search(body)
        assert stored, body
        return [int(value) for value in (stored[1], *state_case.findall(body))]

    for name, sites in (("method_compare_loop", 2), ("method_switch_dense", 6),
                        ("method_switch_sparse", 3)):
        report = reports[name]
        assert report["candidates"] == report["eligible"] == report["transformed"] == sites, report
        body = dispatched[name]
        assert body.count("switch i32") == 1 and "switch i64" not in body, name
        assert "%dispatch.state = alloca i32" in body and "volatile" not in body, name
        assert " phi " not in body, name
        # The entry store seeds dispatch.first, which also has a case; every
        # encoded case constant stays distinct and nonzero.
        stored, *cases = dispatch_labels(body)
        assert stored in cases and all(cases), (name, stored, cases)
        assert len(cases) == len(set(cases)), (name, cases)
    dense = dispatched["method_switch_dense"]
    assert "icmp eq i32 %value, 0" not in dense, dense
    assert "icmp eq i32 %value, 1" in dense, dense
    assert dispatched["method_switch_caller"] == bodies["method_switch_caller"]
    sparse = dispatched["method_switch_sparse"].splitlines()[0]
    attributes = re.search(r" #([0-9]+)(?= (?:![\w.]+ ![0-9]+ )*\{)", sparse)[1]
    assert re.search(rf"^attributes #{attributes} = \{{ .*\bmemory\(none\)", dispatched_ir, re.M)
    variants.append(dispatch)
    reoptimized = work / "dispatch-reoptimized.bc"
    run(tool("opt"), "-passes=default<O2>,verify", dispatch, "-o", reoptimized)
    variants.append(reoptimized)

    dispatch_repeat = work / "dispatch-repeat.bc"
    run(*driver, f"-passes={dispatch_options},verify", baseline, "-o", dispatch_repeat)
    assert dispatch_repeat.read_bytes() == dispatch.read_bytes()
    dispatch_other = work / "dispatch-other.bc"
    run(*driver, f"-passes={dispatch_options.replace('42', '43')},verify", baseline, "-o", dispatch_other)
    assert dispatch_other.read_bytes() != dispatch.read_bytes()
    other_ir, _ = run(tool("opt"), "-S", dispatch_other, "-o", "-")
    other_dense = function_bodies(other_ir)["method_switch_dense"]
    block_labels = re.compile(r"(?m)^([\w.]+):")
    assert block_labels.findall(other_dense) != block_labels.findall(dense), other_dense
    assert set(dispatch_labels(other_dense)[1:]) != set(dispatch_labels(dense)[1:]), other_dense
    dispatch_reapplied = work / "dispatch-reapplied.bc"
    _, log = run(*driver, f"-passes={dispatch_options},verify", dispatch, "-o", dispatch_reapplied)
    _, totals = verify_reports(log, "native-dispatch", bodies)
    assert totals["transformed"] == 0
    reapplied_ir, _ = run(tool("opt"), "-S", dispatch_reapplied, "-o", "-")
    assert reapplied_ir.splitlines()[1:] == dispatched_ir.splitlines()[1:]
    dispatch_capped = work / "dispatch-capped.bc"
    _, capped_log = run(*driver, f"-passes={dispatch_options.replace('max=16', 'max=1')},verify",
                        baseline, "-o", dispatch_capped)
    capped_reports, _ = verify_reports(capped_log, "native-dispatch", bodies)
    assert capped_reports["method_compare_loop"]["skipped_cap"] == 2
    capped_ir, _ = run(tool("opt"), "-S", dispatch_capped, "-o", "-")
    capped_bodies = function_bodies(capped_ir)
    for name, sites in (("method_compare_loop", 2), ("method_switch_dense", 6),
                        ("method_switch_sparse", 3)):
        assert capped_reports[name]["skipped_cap"] == sites
        assert capped_bodies[name] == bodies[name]

    disabled = work / "compare-disabled.bc"
    _, totals = rewrite(42, disabled, cap=0)
    assert totals["transformed"] == 0 and totals["skipped_cap"] == 34
    disabled_ir, _ = run(tool("opt"), "-S", disabled, "-o", "-")
    assert disabled_ir.splitlines()[1:] == original.splitlines()[1:]

    cap_source = work / "compare-capped.ll"
    cap_source.write_text("""define i32 @method_capped(i32 noundef %value) {
entry:
  %first = icmp slt i32 %value, 17
  br i1 %first, label %small, label %next
next:
  %second = icmp ult i32 %value, 49
  br i1 %second, label %middle, label %large
small:
  ret i32 1
middle:
  ret i32 2
large:
  ret i32 3
}
""", encoding="utf-8")
    chosen = set()
    for seed in range(8):
        pipeline = f"native-compare<seed={seed};max=1>,verify"
        ir, log = run(*driver, f"-passes={pipeline}", "-verify-each", "-S", cap_source, "-o", "-")
        functions = function_bodies(ir)
        capped, _ = verify_reports(log, "native-compare", functions)
        info = capped["method_capped"]
        assert info["eligible"] == 2 and info["transformed"] == info["skipped_cap"] == 1, info
        remaining = re.findall(r"%(first|second) = icmp", functions["method_capped"])
        assert len(remaining) == 1, functions["method_capped"]
        chosen.update(remaining)
    assert chosen == {"first", "second"}, chosen

    repeated = work / "compare-repeat.bc"
    rewrite(42, repeated)
    assert repeated.read_bytes() == variants[1].read_bytes()
    assert variants[2].read_bytes() != variants[1].read_bytes()
    normalized, _ = run(tool("opt"), "-passes=instcombine,simplifycfg,instcombine,verify",
                        "-S", variants[1], "-o", "-")
    normalized_comparison = function_bodies(normalized)["method_slt32"]
    assert normalized_comparison.count("icmp ") >= 3

    def compare_shape(before, after, arch):
        conditions = (r"j(?!mp)[a-z]+" if arch in ("x86_64", "amd64") else
                      r"(tb|cb)n?z|b\.[a-z]{2}|csel|csinc|csinv|csneg")
        counts = [sum(bool(re.fullmatch(conditions, op)) for op in ops)
                  for ops in (before, after)]
        assert counts[1] > counts[0], (arch, before, after)
        return counts

    linked = {}
    for bitcode in variants:
        obj = bitcode.with_suffix(".o")
        compile_object(bitcode, obj, triple)
        exe = bitcode.with_suffix(".exe" if os.name == "nt" else ".test")
        run(args.cc, *args.cc_arg, "-O2", FIXTURES / "compare.c", obj, "-o", exe)
        result, _ = run(exe)
        assert result.strip() == expected, (bitcode, result)
        print(f"{bitcode.stem}: {result.strip()}", flush=True)
        linked[bitcode] = exe

    host = platform.machine().lower()
    if host in ("x86_64", "amd64", "aarch64", "arm64"):
        before, after = (mnemonics(tool("llvm-objdump"), "method_slt32", exe,
                                   macho=platform.system() == "Darwin")
                         for exe in (linked[baseline], linked[variants[1]]))
        base, routed = compare_shape(before, after, host)
        print(f"linked {host} comparison decisions: {base} -> {routed}", flush=True)
        check_dispatch_branches(tool("llvm-objdump"), linked[baseline], linked[dispatch],
                                f"linked {host}", macho=platform.system() == "Darwin")

    for target in targets:
        names = []
        macho = "-apple-" in target
        for bitcode in variants[:2]:
            obj = work / f"{bitcode.stem}-{target}.o"
            compile_object(bitcode, obj, [f"-mtriple={target}"])
            names.append(mnemonics(tool("llvm-objdump"), "method_slt32", obj, macho=macho))
        base, routed = compare_shape(*names, target.split("-", 1)[0])
        print(f"{target} comparison decisions: {base} -> {routed}", flush=True)
        dispatched_obj = work / f"dispatch-{target}.o"
        compile_object(dispatch, dispatched_obj, [f"-mtriple={target}"])
        assert len(mnemonics(tool("llvm-objdump"), "method_compare_loop", dispatched_obj, macho=macho)) > 10
        check_dispatch_branches(tool("llvm-objdump"), work / f"{baseline.stem}-{target}.o",
                                dispatched_obj, target, macho=macho)


def test_duplicate_edges(args, work, tool, driver, triple):
    source = FIXTURES / "dispatch-duplicate-edges.ll"
    harness = work / "duplicate-edges.c"
    harness.write_text("""#include <stdbool.h>
extern int method_repeated_edge(int value, int pivot, bool choice);
extern int method_no_decision(int value, bool choice);
int main(void) {
    for (int x = -127; x <= 127; ++x) {
        for (int y = -127; y <= 127; ++y) {
            for (int c = 0; c <= 1; ++c) {
                int expected = x < y ? x + 77 : -(x + 77);
                if (method_repeated_edge(x, y, c) != expected || method_no_decision(x, c) != x) return 1;
            }
        }
    }
    return 0;
}
""")
    for name, pipeline in (("dispatch", "native-dispatch<seed=42;max=16>"),
                           ("composed", "native-compare<seed=42>,native-dispatch<seed=42;max=16>")):
        result = work / f"duplicate-{name}.bc"
        _, log = run(*driver, f"-passes=verify,{pipeline},verify", source, "-o", result)
        after = function_bodies(run(tool("opt"), "-S", result, "-o", "-")[0])
        reports, _ = verify_reports(log, "native-dispatch", after)
        assert reports["method_repeated_edge"]["transformed"] > 0
        assert reports["method_no_decision"]["transformed"] == 0
        assert "dispatch.state" in after["method_repeated_edge"]
        assert "dispatch.state" not in after["method_no_decision"]
        obj = work / f"duplicate-{name}.o"
        exe = work / (f"duplicate-{name}" + (".exe" if os.name == "nt" else ""))
        run(tool("llc"), *triple, "-O=2", "-filetype=obj", "-relocation-model=pic", result, "-o", obj)
        run(args.cc, *args.cc_arg, "-O2", harness, obj, "-o", exe)
        run(exe)
    print("Duplicate branch edges and PHIs passed linked differential checks", flush=True)


def test_dispatch_sve(work, tool, driver):
    baseline = work / "dispatch-sve.bc"
    dispatched = work / "dispatch-sve-result.bc"
    run(tool("opt"), "-passes=verify", FIXTURES / "dispatch-sve.ll", "-o", baseline)
    _, log = run(*driver, "-passes=native-dispatch,verify", baseline, "-o", dispatched)
    before, after = (function_bodies(run(tool("opt"), "-S", bitcode, "-o", "-")[0])
                     for bitcode in (baseline, dispatched))
    reports, _ = verify_reports(log, "native-dispatch", before)
    for name, sites in (("method_unsized_phi", 2), ("method_unsized_cross_block", 1)):
        report = reports[name]
        assert report["candidates"] == report["skipped_type"] == sites, report
        assert report["eligible"] == report["transformed"] == 0, report
        assert after[name] == before[name], name

    for name, sites in (("method_unsized_local", 1), ("method_sized_phi", 3)):
        report = reports[name]
        assert report["candidates"] == report["eligible"] == report["transformed"] == sites, report
        assert report["skipped_type"] == 0, report
        assert "switch i32" in after[name], name
    assert "alloca %heterogeneous" not in after["method_unsized_local"]
    assert "alloca %homogeneous" in after["method_sized_phi"]
    assert " phi " not in after["method_sized_phi"]

    for bitcode in (baseline, dispatched):
        run(tool("llc"), "-O=2", "-mattr=+sve", "-filetype=obj",
            bitcode, "-o", bitcode.with_suffix(".o"))
    print("AArch64 SVE codegen passed for retained and dispatched functions", flush=True)


def disassembly(objdump, symbol, binary, *, macho=False):
    if macho:
        symbol = f"_{symbol}"
    assembly, _ = run(objdump, "-d", "--no-show-raw-insn",
                      f"--disassemble-symbols={symbol}", binary)
    assert f"<{symbol}>:" in assembly, f"missing symbol {symbol} in {binary}"
    return assembly


def check_dispatch_branches(objdump, baseline, dispatched, label, *, macho=False):
    def shared_back_edges(binary):
        assembly = disassembly(objdump, "method_switch_dense", binary, macho=macho)
        branches = re.findall(
            r"(?m)^ *([0-9a-f]+):\s+(?:j[a-z]+|b(?:\.[a-z]+)?|[ct]bn?z)\s+"
            r"(?:[^,\n]+,\s+)*0x([0-9a-f]+)\b", assembly)
        destinations = Counter(target for origin, target in branches
                               if int(target, 16) < int(origin, 16))
        return max(destinations.values(), default=0)

    before, after = map(shared_back_edges, (baseline, dispatched))
    assert after >= 3 and after > before, (label, before, after)
    print(f"{label} switch branches back to a shared address: {before} -> {after}", flush=True)


def mnemonics(objdump, symbol, binary, *, macho=False):
    assembly = disassembly(objdump, symbol, binary, macho=macho)
    result = re.findall(r"(?m)^ *[0-9a-f]+:\s+([a-z][a-z0-9.]*)", assembly)
    assert result, f"missing instructions in {symbol} from {binary}"
    return result


def check_linked(objdump, pass_name, baseline, transformed, split_product=False):
    arch = platform.machine().lower()
    if arch not in ("x86_64", "amd64", "aarch64", "arm64"):
        print(f"Linked mnemonic check unavailable for {arch}")
        return
    x86 = arch in ("x86_64", "amd64")
    if split_product:
        symbols = ("method_mul32",)
    elif pass_name == "native-mix":
        symbols = ("method_add32",)
    else:
        symbols = ("method_add32", "method_mul32")
    macho = platform.system() == "Darwin"
    for symbol in symbols:
        before = mnemonics(objdump, symbol, baseline, macho=macho)
        after = mnemonics(objdump, symbol, transformed, macho=macho)
        if split_product:
            multiply = r"imul[bwlq]?" if x86 else r"mul|madd"
            assert sum(bool(re.fullmatch(multiply, op)) for op in before) == 1
            assert sum(bool(re.fullmatch(multiply, op)) for op in after) == 2
        elif pass_name == "native-mix":
            mixed = r"(and|xor)[bwlq]?" if x86 else r"and|eor"
            assert not any(re.fullmatch(mixed, op) for op in before)
            assert any(re.fullmatch(mixed, op) for op in after)
        else:
            selector = r"j(?!mp)[a-z]+" if x86 else r"(tb|cb)n?z|b\.[a-z]{2}|csel"
            assert not any(re.fullmatch(selector, op) for op in before)
            assert any(re.fullmatch(selector, op) for op in after)
            multiply = r"imul[bwlq]?" if x86 else r"mul|madd|msub"
            assert sum(bool(re.fullmatch(multiply, op)) for op in after) >= 2
        print(f"{pass_name} linked {symbol}: {' '.join(after)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description="Test LLVM mix and route rewrites")
    parser.add_argument("--llvm-bin", required=True, type=Path)
    driver = parser.add_mutually_exclusive_group(required=True)
    driver.add_argument("--plugin", type=Path)
    driver.add_argument("--static-opt", type=Path)
    parser.add_argument("--target")
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--cc-arg", action="append", default=[])
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
        test(args, args.work_dir.resolve())
    else:
        with tempfile.TemporaryDirectory() as temp:
            test(args, Path(temp))


if __name__ == "__main__":
    main()
