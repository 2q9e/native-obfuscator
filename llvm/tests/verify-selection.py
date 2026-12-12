#!/usr/bin/env python3
"""Check the select and switch passes through IR verification and linked execution."""

import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{args} exited {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout, result.stderr


def body(ir, function):
    match = re.search(rf"(?ms)^define\b[^\n]*?@{function}\(.*?^}}", ir)
    assert match, function
    return match[0]


def counts(log, name, function):
    prefix = f"native-obfuscator-function: pass={name} function={function} "
    line = next(line for line in log.splitlines() if line.startswith(prefix))
    return {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", line)}


def run_passes(opt, plugin, source, destination, passes):
    _, log = run(opt, f"-load-pass-plugin={plugin}", f"-passes={passes},verify", "-verify-each",
                 "-S", source, "-o", destination)
    return destination.read_text(), log


def check_rejections(opt, plugin, work):
    source = work / "rejected.ll"
    source.write_text("""
define i32 @method_poison_arm(i1 noundef %condition, i32 noundef %val) {
  %value = select i1 %condition, i32 %val, i32 poison
  ret i32 %value
}
define <4 x i32> @method_undef_lane(<4 x i1> noundef %condition, <4 x i32> noundef %val) {
  %value = select <4 x i1> %condition, <4 x i32> %val, <4 x i32> <i32 0, i32 undef, i32 5, i32 7>
  ret <4 x i32> %value
}
define i32 @method_unknown(i1 %condition, i32 noundef %val) {
  %value = select i1 %condition, i32 %val, i32 7
  ret i32 %value
}
define i32 @method_poison_from_flag(i1 noundef %condition, i32 noundef %val) {
  %checked = add nsw i32 %val, 1
  %value = select i1 %condition, i32 %checked, i32 %val
  ret i32 %value
}
define float @method_floating(i1 noundef %condition, float noundef %left, float noundef %right) {
  %value = select fast i1 %condition, float %left, float %right
  ret float %value
}
define float @method_float_poison(i1 noundef %condition, float noundef %left) {
  %value = select i1 %condition, float %left, float poison
  ret float %value
}
define ptr @method_pointer(i1 noundef %condition, ptr noundef %left, ptr noundef %right) {
  %value = select i1 %condition, ptr %left, ptr %right
  ret ptr %value
}
define <vscale x 4 x i32> @method_scalable(<vscale x 4 x i1> noundef %condition, <vscale x 4 x i32> noundef %a, <vscale x 4 x i32> noundef %b) {
  %value = select <vscale x 4 x i1> %condition, <vscale x 4 x i32> %a, <vscale x 4 x i32> %b
  ret <vscale x 4 x i32> %value
}
define <17 x i32> @method_excess_lanes(i1 noundef %condition, <17 x i32> noundef %a, <17 x i32> noundef %b) {
  %value = select i1 %condition, <17 x i32> %a, <17 x i32> %b
  ret <17 x i32> %value
}
define <4 x i32> @method_vector_flags(<4 x i32> %a, <4 x i32> %b) {
  %value = add nuw nsw <4 x i32> %a, %b
  ret <4 x i32> %value
}
define <17 x i32> @method_vector_large(<17 x i32> %a, <17 x i32> %b) {
  %value = mul <17 x i32> %a, %b
  ret <17 x i32> %value
}
define <vscale x 4 x i32> @method_vector_scalable(<vscale x 4 x i32> %a, <vscale x 4 x i32> %b) {
  %value = sub <vscale x 4 x i32> %a, %b
  ret <vscale x 4 x i32> %value
}
define <2 x i64> @method_vector_poison(<2 x i64> %unused) {
  %value = mul <2 x i64> <i64 poison, i64 3>, <i64 2, i64 5>
  ret <2 x i64> %value
}
define void @method_empty_switch(i32 %key) {
  switch i32 %key, label %done []
done:
  ret void
}
define void @method_codec_router(i32 %key) {
  switch i32 %key, label %done [i32 5, label %done], !nativeobfuscator.dispatch !0
done:
  ret void
}
define void @method_small_switch(i3 %key) {
  switch i3 %key, label %done [i3 1, label %done]
done:
  ret void
}
define void @method_large_switch(i8 %key) {
  switch i8 %key, label %done [
""" + "\n".join(f"    i8 {key}, label %done" for key in range(65)) + """
  ]
done:
  ret void
}
!0 = !{}
""")
    ir, log = run_passes(opt, plugin, source, work / "rejected-output.ll", "native-select,native-switch,native-encode")
    for name in ("poison_arm", "undef_lane", "unknown", "poison_from_flag", "float_poison"):
        info = counts(log, "native-select", f"method_{name}")
        assert info["skipped_undefined"] == 1 and info["transformed"] == 0, info
    for name in ("pointer", "scalable", "excess_lanes"):
        info = counts(log, "native-select", f"method_{name}")
        assert info["skipped_type"] == 1 and info["transformed"] == 0, info
    info = counts(log, "native-select", "method_floating")
    assert info["skipped_flags"] == 1 and info["transformed"] == 0, info
    for name, reason in (("empty_switch", "guard"), ("codec_router", "guard"),
                         ("small_switch", "type"), ("large_switch", "size")):
        info = counts(log, "native-switch", f"method_{name}")
        assert info[f"skipped_{reason}"] == 1 and info["transformed"] == 0, info
    for name, reason in (("vector_flags", "flags"), ("vector_large", "type"), ("vector_scalable", "type")):
        info = counts(log, "native-encode", f"method_{name}")
        assert info[f"skipped_{reason}"] == 1 and info["transformed"] == 0, info
    assert counts(log, "native-encode", "method_vector_poison")["transformed"] == 1
    assert "ret <2 x i64> <i64 poison, i64 15>" in body(ir, "method_vector_poison")


def verify(args, work):
    root = Path(__file__).parent.resolve()
    opt, llc = [args.llvm_bin / name for name in ("opt", "llc")]
    source = root / "selection.ll"
    original, _ = run(opt, "-passes=verify", "-S", source, "-o", "-")
    select = "native-select<seed=42;prefix=method_>"
    switch = "native-switch<seed=42;prefix=method_>"
    encode = "native-encode<seed=42;functions=method_vector_arith>"
    combined = f"{select},{switch},{encode}"
    result = work / "transformed.ll"
    ir, log = run_passes(opt, args.plugin, source, result, combined)
    assert (ir, log) == run_passes(opt, args.plugin, source, work / "repeat.ll", combined)
    other, _ = run_passes(opt, args.plugin, source, work / "reseeded.ll", combined.replace("42", "51"))
    selection_forms = set()
    for name in ("scalar", "vector", "splat", "chain", "float", "vector_double", "boolean"):
        function = f"method_{name}"
        rewritten = body(ir, function)
        assert " = select " not in rewritten and "native.select.value" in rewritten, rewritten
        if name != "boolean":
            assert rewritten != body(other, function)
        assert counts(log, "native-select", function)["transformed"] == (3 if name == "chain" else 1)
        if name not in ("chain", "boolean"):
            selection_forms.add("native.select.encoded.true" in rewritten)
    assert selection_forms == {False, True}
    float_offsets = work / "float-offsets.ll"
    with_float_offsets, _ = run_passes(opt, args.plugin, source, float_offsets,
                                       "native-select<seed=7;functions=method_float>")
    assert "native.select.encoded.true = add i32 " in body(with_float_offsets, "method_float")
    for name in ("switch", "switch_loop", "switch_narrow", "switch_wide"):
        function = f"method_{name}"
        previous = body(original, function)
        rewritten = body(ir, function)
        assert "native.switch.selector" in rewritten and rewritten != body(other, function), rewritten
        assert " = add " in rewritten and "native.switch.input = xor " in rewritten, rewritten
        assert "native.switch.scaled = mul " in rewritten, rewritten
        if name != "switch_loop":
            assert rewritten.count("%selector") == 2, rewritten
        assert re.findall(r"label %\w+", previous) == re.findall(r"label %\w+", rewritten), rewritten
        assert re.findall(r" = phi [^\n]+", previous) == re.findall(r" = phi [^\n]+", rewritten), rewritten
        assert counts(log, "native-switch", function)["transformed"] == 1
    assert "], !prof !0" in body(ir, "method_switch")
    renamed = body(ir, "method_vector_arith")
    assert "native.encode.left" in renamed and renamed != body(other, "method_vector_arith")
    assert counts(log, "native-encode", "method_vector_arith")["transformed"] == 3

    capped, caps = run_passes(opt, args.plugin, source, work / "capped.ll",
                             "native-select<max=1;functions=method_chain>,native-switch<max=0>")
    assert counts(caps, "native-select", "method_chain")["skipped_cap"] == 2, caps
    assert counts(caps, "native-select", "method_chain")["transformed"] == 1, caps
    assert counts(caps, "native-switch", "method_switch")["skipped_cap"] == 1, caps
    assert " = select " in body(capped, "method_scalar") and "native.switch.selector" not in capped
    switch_once = "native-switch<once=true;functions=method_switch>"
    _, once_log = run_passes(opt, args.plugin, source, work / "once.ll", f"{switch_once},{switch_once}")
    assert re.search(r"native-obfuscator-function: pass=native-switch function=method_switch .*skipped_previous=1", once_log)
    check_rejections(opt, args.plugin, work)

    composed = work / "composed.ll"
    run_passes(opt, args.plugin, source, composed, f"{combined},native-dispatch<max=16;functions=method_switch_loop>")
    optimized, optimized_other = work / "optimized.ll", work / "optimized-reseeded.ll"
    for fixture, output in ((result, optimized), (work / "reseeded.ll", optimized_other)):
        run(opt, "-passes=default<O2>,verify", "-S", fixture, "-o", output)
        optimized_ir = output.read_text()
        splat = body(optimized_ir, "method_splat")
        assert re.search(r" = add <4 x i32> %[ab], <i32", splat), splat
        assert " = select " not in splat, splat
        wide_switch = body(optimized_ir, "method_switch_wide")
        assert " = add i64 %selector, " in wide_switch, wide_switch
        assert " = xor i64 " in wide_switch and " = mul i64 " in wide_switch, wide_switch
        assert "switch i64 " in wide_switch, wide_switch
    for name in ("method_splat", "method_switch_wide"):
        assert body(optimized.read_text(), name) != body(optimized_other.read_text(), name), name

    harness = root / "selection.c"
    for name, fixture in (("baseline", source), ("capped", work / "capped.ll"), ("transformed", result),
                          ("reseeded", work / "reseeded.ll"), ("composed", composed),
                          ("float-offsets", float_offsets),
                          ("optimized", optimized), ("optimized-reseeded", optimized_other)):
        obj, binary = work / f"{name}.o", work / name
        run(llc, "-O=2", "-filetype=obj", "-relocation-model=pic", fixture, "-o", obj)
        run(args.cc, "-std=c17", "-O2", "-Wall", "-Wextra", "-Werror", harness, obj, "-o", binary)
        print(f"{name}: {run(binary)[0].strip()}")
    targets = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-windows-gnu",
               "aarch64-windows-gnu", "x86_64-apple-macos11.0", "aarch64-apple-macos11.0")
    for target in targets:
        obj = work / f"{target}.o"
        run(llc, "-O=2", "-filetype=obj", f"-mtriple={target}", result, "-o", obj)
        assert obj.stat().st_size > 0
    print("Select and switch forms, optimization, caps, PHIs, reproducibility, and six cross objects passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-llvm-selection-") as temporary:
        verify(args, Path(temporary))
