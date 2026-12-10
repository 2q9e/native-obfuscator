#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 )); then
    echo "Usage: JAVA_HOME=/jdk GRADLE_HOME=/gradle-9.3.1 bash src/test/kotlin/verify.sh /path/to/native-obfuscator [protect compiler arguments]" >&2
    exit 2
fi

tool=$1
shift
java_home=${JAVA_HOME:?Set JAVA_HOME to JDK 21 or newer}
gradle_home=${GRADLE_HOME:?Set GRADLE_HOME to the Gradle 9.3.1 binary distribution}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
kotlin_version=2.2.21
compiler="$gradle_home/lib/kotlin-compiler-embeddable-$kotlin_version.jar"
stdlib="$gradle_home/lib/kotlin-stdlib-$kotlin_version.jar"
reflect="$gradle_home/lib/kotlin-reflect-$kotlin_version.jar"
for required in "$compiler" "$stdlib" "$reflect"; do
    if [[ ! -f "$required" ]]; then
        echo "Missing Kotlin $kotlin_version prerequisite: $required" >&2
        exit 2
    fi
done

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
"$java_home/bin/java" -cp "$gradle_home/lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler \
    -jvm-target 21 -Xlambdas=indy -no-stdlib -no-reflect -classpath "$stdlib:$reflect" \
    -module-name native_obfuscator_fixture -Werror -d "$work/classes" "$script_dir/KotlinFixture.kt"
"$java_home/bin/jar" --create --file "$work/original.jar" -C "$work/classes" .

main=fixture.kotlin.KotlinFixtureKt
"$java_home/bin/java" -Xverify:all -cp "$work/original.jar:$stdlib:$reflect" "$main" original > "$work/original.txt"
selection=(
    --include 'fixture/kotlin/KotlinFixture#calc*'
    --include 'fixture/kotlin/KotlinFixtureKt#calcStatic*'
)
"$tool" analyze --input "$work/original.jar" "${selection[@]}" --unsupported retain > "$work/analysis.jsonl"
"$tool" protect --input "$work/original.jar" --output "$work/protected.jar" \
    "${selection[@]}" --unsupported retain --jvm-string-seed 42 "$@" > "$work/protection.jsonl"
"$java_home/bin/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
    -cp "$work/protected.jar:$stdlib:$reflect" "$main" protected > "$work/protected.txt"
cmp "$work/original.txt" "$work/protected.txt"
"$java_home/bin/javap" -p -c -classpath "$work/protected.jar" fixture.kotlin.KotlinFixture > "$work/bytecode.txt"
"$java_home/bin/javap" -p -c -classpath "$work/protected.jar" fixture.kotlin.KotlinTextFixture > "$work/interface.txt"

python3 - "$work" <<'PY'
import json
import pathlib
import re
import sys
import zipfile

work = pathlib.Path(sys.argv[1])
instance = "fixture/kotlin/KotlinFixture#"
lambda_method = instance + "calcLambda(I)I"
reference = instance + "calcCallableReference(I)I"
lambda_body = instance + "calcLambda$lambda$0(Lfixture/kotlin/KotlinFixture;II)I"
for report, supported in (("analysis", "eligible"), ("protection", "selected")):
    records = [
        json.loads(line)
        for line in (work / f"{report}.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    decisions = [record for record in records if "method" in record]
    if report == "protection":
        assert any(record["result"] == "jvm-strings" for record in records), records
    expected = {
        instance + "calcPrimitive(II)I": supported,
        "fixture/kotlin/KotlinFixtureKt#calcStatic(JJI)J": supported,
        lambda_method: supported,
        reference: supported,
        lambda_body: supported,
    }
    assert len(decisions) == len(expected), decisions
    assert {decision["method"]: decision["result"] for decision in decisions} == expected, decisions
    reasons = {decision["method"]: decision["reason"] for decision in decisions}
    assert reasons[lambda_method] == "", decisions
    assert reasons[reference] == "", decisions
    assert reasons[lambda_body] == "", decisions
metadata = "META-INF/native_obfuscator_fixture.kotlin_module"
bytecode = (work / "bytecode.txt").read_text(encoding="utf-8")
assert re.search(
    r"invokestatic[^\n]*java/lang/Integer\.valueOf[^\n]*\n"
    r"\s*\d+: invokeinterface[^\n]*kotlin/jvm/functions/Function1\.invoke[^\n]*\n"
    r"\s*\d+: checkcast[^\n]*java/lang/Number[^\n]*\n"
    r"\s*\d+: invokevirtual[^\n]*java/lang/Number\.intValue", bytecode
), bytecode
interface_bytecode = (work / "interface.txt").read_text(encoding="utf-8")
decoder = re.search(
    r"private static java\.lang\.String (\$[0-9a-f]{16})\(java\.lang\.String, int\);", interface_bytecode
)
assert decoder, interface_bytecode
decoder_calls = re.findall(r"invokestatic[^\n]*// InterfaceMethod (\$[0-9a-f]{16}):", interface_bytecode)
assert decoder_calls == [decoder[1], decoder[1]], interface_bytecode
with zipfile.ZipFile(work / "original.jar") as original, zipfile.ZipFile(work / "protected.jar") as protected:
    assert original.read(metadata) == protected.read(metadata)
    owner = "fixture/kotlin/KotlinFixtureKt.class"
    assert b"kotlin/jvm/internal/SourceDebugExtension" in original.read(owner)
    for label in (b"KotlinFixture.kt", b"SourceDebugExtension", b"LineNumberTable"):
        assert label not in protected.read(owner), label
    kotlin_interface = "fixture/kotlin/KotlinTextFixture.class"
    original_interface = original.read(kotlin_interface)
    protected_interface = protected.read(kotlin_interface)
    for text in (b"kotlin-interface-default-body", b"kotlin-interface-private-body"):
        assert text in original_interface, text
        assert text not in protected_interface, text
    assert b"kotlin-interface-synthetic-default" in original_interface
    assert b"kotlin-interface-synthetic-default" in protected_interface
PY

if [[ -n ${KOTLIN_FIXTURE_DIR:-} ]]; then
    mkdir -p -- "$KOTLIN_FIXTURE_DIR"
    cp -- "$work/original.jar" "$work/protected.jar" "$KOTLIN_FIXTURE_DIR/"
    cp -- "$stdlib" "$KOTLIN_FIXTURE_DIR/kotlin-stdlib.jar"
    cp -- "$reflect" "$KOTLIN_FIXTURE_DIR/kotlin-reflect.jar"
fi

printf 'Kotlin %s native and JVM differential test passed\n' "$kotlin_version"
cat "$work/protected.txt"
