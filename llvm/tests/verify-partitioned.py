#!/usr/bin/env python3
"""Verify partitioned LLVM dispatch, composition guards, and linked behavior."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
TARGETS = ("x86_64-linux-gnu", "aarch64-linux-gnu", "x86_64-windows-gnu",
           "aarch64-windows-gnu", "x86_64-apple-macos11.0", "aarch64-apple-macos11.0")
PASSES = ("native-diversify", "native-route", "native-compare", "native-dispatch")
FUNCTIONS = ("method_nested", "method_partition_switch", "method_irreducible")


def run(*command, failure=False):
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if bool(result.returncode) != failure:
        raise AssertionError(f"{command}: exit {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout, result.stderr


def bodies(ir):
    return dict((match[1], match[0]) for match in re.finditer(r"(?ms)^define [^\n]*@([\w.]+)\(.*?^}", ir))


def instructions(objdump, binary, symbol):
    # 64-bit Mach-O uses an underscore on external C symbols in both objects and executables.
    with binary.open("rb") as stream:
        if stream.read(4) in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            symbol = "_" + symbol
    output, _ = run(objdump, "-d", f"--disassemble-symbols={symbol}", binary)
    # Keep the encoded instruction bytes and discard load addresses.
    values = [match.group(1).split("\t")[0].strip()
              for match in re.finditer(r"(?m)^\s*[0-9a-f]+:[ \t]+([^\n]+)", output)]
    assert values, (binary, symbol, output)
    return values


def spill_fixtures():
    large_type = "<32768 x i8>"
    out = [f"""define i8 @method_big_spill(ptr %p, i1 %choice) {{
entry:
  %large = load {large_type}, ptr %p
  br i1 %choice, label %read, label %exit
read:
  %first = extractelement {large_type} %large, i32 5
  ret i8 %first
exit:
  ret i8 0
}}"""]
    # 29 predecessors times 36 PHIs is over the access ceiling, with
    # fewer than 32 blocks, 384 instructions, and 32 cases.
    paths = [f"p{i}" for i in range(29)]
    labels = " ".join(f"i32 {i}, label %{label}" for i, label in enumerate(paths[1:]))
    out.append(f"define i32 @method_many_spills(i32 %index) {{\nentry:\n  switch i32 %index, label %p0 [{labels}]")
    out.extend(f"{label}:\n  br label %join" for label in paths)
    out.append("join:")
    values = ", ".join(f"[ {i}, %{label} ]" for i, label in enumerate(paths))
    out.extend(f"  %v{i} = phi i32 {values}" for i in range(36))
    out.append("  %sum1 = add i32 %v0, %v1")
    out.extend(f"  %sum{i} = add i32 %sum{i - 1}, %v{i}" for i in range(2, 36))
    out.append("  ret i32 %sum35\n}")
    return "\n".join(out)


def test(args, work):
    def tool(name):
        return args.llvm_bin / (name + (".exe" if os.name == "nt" else ""))

    driver = [tool("opt"), f"-load-pass-plugin={args.plugin}", "-verify-each"]
    original = HERE / "dispatch-partitioned.ll"
    before = bodies(run(tool("opt"), "-S", original, "-o", "-")[0])

    def opt(pipeline, source, destination):
        return run(*driver, f"-passes={pipeline},verify", source, "-o", destination)[1]

    def ir(path):
        return run(tool("opt"), "-S", path, "-o", "-")[0]

    def object_file(path, name, target=None):
        obj = work / (name + ".o")
        triple = [f"-mtriple={target}"] if target else []
        run(tool("llc"), *triple, "-O=2", "-filetype=obj",
            "-relocation-model=pic", path, "-o", obj)
        return obj

    def linked(path, name):
        obj = object_file(path, name)
        exe = work / (name + (".exe" if os.name == "nt" else ""))
        run(args.cc, "-std=c11", "-O2", HERE / "dispatch-partitioned.c", obj, "-o", exe)
        run(exe)
        return exe

    baseline = linked(original, "original")
    selected = None
    for routers in (2, 3, 4):
        pipeline = f"native-dispatch<routers={routers};seed=42;max=32>"
        transformed = work / f"partition-{routers}.bc"
        opt(pipeline, original, transformed)
        transformed_bodies = bodies(ir(transformed))
        assert transformed_bodies["method_timing_fence"] == before["method_timing_fence"]
        assert "dispatch.token" in transformed_bodies["method_nested"]
        assert "dispatch.state" not in transformed_bodies["method_nested"]
        nested = transformed_bodies["method_nested"]
        assert nested.count(" = phi i32 ") == routers, nested
        if routers == 4:
            assert transformed_bodies["method_irreducible"] == before["method_irreducible"]
        exe = linked(transformed, f"linked-{routers}")
        assert any(instructions(tool("llvm-objdump"), baseline, f) !=
                   instructions(tool("llvm-objdump"), exe, f) for f in FUNCTIONS)
        repeated = work / "same-seed.bc"
        opt(pipeline, original, repeated)
        assert repeated.read_bytes() == transformed.read_bytes()
        reapplied = work / "reapplied.bc"
        second_report = opt(pipeline.replace("seed=42", "seed=99"), transformed, reapplied)
        assert "skipped_previous=1" in second_report
        assert bodies(ir(reapplied)) == transformed_bodies
        if routers == 2:
            assert "dispatch.relay" in transformed_bodies["method_partition_switch"]
            selected = transformed
            opt(pipeline.replace("seed=42", "seed=99"), original, repeated)
            assert bodies(ir(repeated)) != transformed_bodies

    assert selected is not None

    # Computed-jump dispatch: the flattened blocks are reached through one
    # indirectbr over XOR-encoded block addresses, with no switch table for a
    # control-flow recovery tool to read. Opt-in and single-router.
    indirect = work / "indirect.bc"
    opt("native-dispatch<seed=42;max=32;jumps=indirect>", original, indirect)
    indirect_bodies = bodies(ir(indirect))
    nested = indirect_bodies["method_nested"]
    assert "indirectbr " in nested, nested
    assert "blockaddress(@method_nested" in nested, nested
    assert "dispatch.state" in nested, nested
    assert "switch i32" not in nested, nested
    assert indirect_bodies["method_timing_fence"] == before["method_timing_fence"]
    linked(indirect, "indirect")
    repeat_indirect = work / "indirect-repeat.bc"
    opt("native-dispatch<seed=42;max=32;jumps=indirect>", original, repeat_indirect)
    assert repeat_indirect.read_bytes() == indirect.read_bytes()

    no_opt_growth = ",".join(f"{name}<once=true;max=1;functions=method_direct_arithmetic>"
                             for name in ("native-diversify", "native-mix", "native-encode"))
    composed = work / "composed.bc"
    report = opt(no_opt_growth + "," + no_opt_growth + ",native-dispatch<routers=2;max=32>",
                 original, composed)
    for name in ("native-diversify", "native-encode", "native-mix"):
        totals = [line for line in report.splitlines() if line.startswith(f"native-obfuscator: {name} ")]
        assert len(totals) == 2 and re.search(r" transformed=[1-9]", totals[0]), totals
        assert " transformed=0 " in totals[1] and re.search(r"skipped_previous=[1-9]", totals[1]), totals
    linked(composed, "composed")
    analysis_checked = work / "analysis-checked.bc"
    opt("function(require<domtree>,require<loops>),native-dispatch<routers=2;max=32>,"
        "function(verify<domtree>,verify<loops>)", original, analysis_checked)
    linked(analysis_checked, "analysis-checked")
    optimized = work / "optimized.bc"
    opt("default<O2>", selected, optimized)
    linked(optimized, "optimized")
    for name in PASSES:
        output = work / "timing-fence.bc"
        report = opt(name + "<functions=method_timing_fence>", original, output)
        assert "skipped_unsafe_control_flow=1" in report
        assert bodies(ir(output))["method_timing_fence"] == before["method_timing_fence"]

    compare = work / "redundant-compare.bc"
    log = opt("native-compare<functions=method_redundant_comparison>", original, compare)
    assert "eligible=0 transformed=0 skipped_guard=1" in log
    assert bodies(ir(compare)) == before

    for option in ("native-dispatch<routers=0>", "native-dispatch<routers=5>",
                   "native-dispatch<routers=2;routers=2>", "native-mix<routers=2>",
                   "native-mix<once=true;once=true>"):
        run(*driver, "-passes=" + option, original, "-disable-output", failure=True)

    spills = work / "spill.ll"
    spills.write_text(spill_fixtures())
    skipped = work / "spill.bc"
    log = opt("native-dispatch<max=64>", spills, skipped)
    for name in ("method_big_spill", "method_many_spills"):
        line = next(line for line in log.splitlines() if f"function={name} " in line)
        assert " transformed=0 " in line and re.search(r"skipped_spill=[1-9]", line), line
    assert bodies(ir(spills)) == bodies(ir(skipped))

    targets, _ = run(tool("llc"), "--version")
    if re.search(r"(?m)^\s+x86-64\s", targets) and re.search(r"(?m)^\s+aarch64\s", targets):
        for target in TARGETS:
            base_obj = object_file(original, f"original-{target}", target)
            transformed_obj = object_file(selected, f"partitioned-{target}", target)
            symbol = "method_partition_switch"
            assert instructions(tool("llvm-objdump"), base_obj, symbol) != instructions(
                tool("llvm-objdump"), transformed_obj, symbol), target
            print(f"{target}: function object code changed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="llvm-partitioned-") as tmp:
        test(args, Path(tmp))
    print("Partitioned dispatch passed linked differential and optimization checks")
