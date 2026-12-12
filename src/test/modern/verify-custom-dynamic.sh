#!/usr/bin/env bash
set -euo pipefail

tool=${1:?Pass the installed CLI path}
shift
jdk=${JAVA_HOME:?Set JAVA_HOME to the fixture JDK}/bin
source=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
distribution=$(cd -- "$(dirname -- "$tool")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

"$jdk/javac" --release 21 -Xlint:all -Werror -cp "$distribution/lib/*" -d "$work/generator" "$source/GenerateDynamic.java"
"$jdk/java" -cp "$work/generator:$distribution/lib/*" GenerateDynamic "$work/classes"
"$jdk/javac" --release 21 -Xlint:all -Werror -cp "$work/classes" -d "$work/classes" "$source/VerifyDynamic.java"
"$jdk/jar" --create --file "$work/input.jar" --main-class modern.VerifyDynamic -C "$work/classes" .
"$jdk/java" -Xverify:all -jar "$work/input.jar" original > "$work/expected"
selection=(--input "$work/input.jar" --include 'modern/DynamicSites#calc*' --padding off)
if "$tool" analyze "${selection[@]}" > "$work/default.jsonl" 2> "$work/default.err"; then
    echo 'Custom bootstrap unexpectedly accepted without opt-in' >&2
    exit 1
fi
grep -q 'dynamic call-site linkage is not verified' "$work/default.jsonl" "$work/default.err"
grep -q 'constant requires JVM linkage' "$work/default.jsonl" "$work/default.err"
if "$tool" analyze --input "$work/input.jar" --include 'modern/DynamicSites#unsupportedConstantDepth*' \
        --allow-custom-invokedynamic > "$work/deep.jsonl" 2> "$work/deep.err"; then
    echo 'Overly deep dynamic constant unexpectedly accepted' >&2
    exit 1
fi
grep -q 'constant requires JVM linkage' "$work/deep.jsonl" "$work/deep.err"
"$tool" harden "${selection[@]}" --allow-custom-invokedynamic --output "$work/native.jar" "$@" > "$work/build.jsonl"
"$tool" verify "${selection[@]}" --allow-custom-invokedynamic --staged "$work/native.jar" > "$work/verify.jsonl"
"$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED -jar "$work/native.jar" native > "$work/native"
cmp "$work/expected" "$work/native"
for mode in stack register dual; do
    vm=("${selection[@]}" --native-vm-seed 42 --native-vm-mode "$mode")
    if "$tool" analyze "${vm[@]}" > "$work/vm-default.jsonl" 2> "$work/vm-default.err"; then
        echo 'Custom bootstrap unexpectedly accepted by the VM without opt-in' >&2
        exit 1
    fi
    grep -q 'dynamic call-site linkage is not verified' "$work/vm-default.jsonl"
    vm+=(--allow-custom-invokedynamic)
    "$tool" harden "${vm[@]}" --output "$work/$mode.jar" "$@" > "$work/$mode.jsonl"
    test "$(grep -c '"result":"native-vm-selected"' "$work/$mode.jsonl")" = 8
    "$tool" verify "${vm[@]}" --staged "$work/$mode.jar" > "$work/vm-verify.jsonl"
    "$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
        -jar "$work/$mode.jar" native > "$work/native"
    cmp "$work/expected" "$work/native"
done
if "$tool" verify "${selection[@]}" --allow-custom-invokedynamic --native-vm-seed 42 --native-vm-mode dual \
        --staged "$work/register.jar" > "$work/wrong-mode.jsonl"; then
    echo 'Staged verification unexpectedly accepted different VM options' >&2
    exit 1
fi
grep -q 'mismatched staged VM options' "$work/wrong-mode.jsonl"
scoped=("${selection[@]}" --include 'modern/DynamicSites#numericKernel*' --allow-custom-invokedynamic
    --native-vm-seed 42 --native-vm-mode dual --native-vm-include 'modern/DynamicSites#numericKernel*' --native-string-seed 77)
"$tool" harden "${scoped[@]}" --native-flow-seed 9 --output "$work/scoped.jar" "$@" > "$work/scoped.jsonl"
test "$(grep -c '"result":"native-vm-selected"' "$work/scoped.jsonl")" = 1
grep '"result":"native-vm-selected"' "$work/scoped.jsonl" | grep -q 'numericKernel'
"$tool" split-native --input "$work/scoped.jar" --output-directory "$work/scoped-targets" > "$work/split.json"
for variant in "$work/scoped-targets/"*.jar; do
    "$tool" verify "${scoped[@]}" --target "$(basename "$variant" .jar)" --staged "$variant" > "$work/split-verify.jsonl"
done
"$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED -jar "$work/scoped.jar" native > "$work/native"
cmp "$work/expected" "$work/native"
cat "$work/native"
