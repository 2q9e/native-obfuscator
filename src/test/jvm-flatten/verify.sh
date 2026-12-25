#!/usr/bin/env bash
# Verifies the --jvm-flatten-seed control-flow-flattening pass: eligible methods are flattened into
# a dispatch loop, the output verifies under -Xverify:all, and runtime behaviour is unchanged.
set -euo pipefail

if (( $# < 1 )); then
    echo "Usage: JAVA_HOME=/jdk bash src/test/jvm-flatten/verify.sh /path/to/native-obfuscator" >&2
    exit 2
fi

tool=$1
java_home=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"

"$java_home/bin/javac" -d "$work/classes" "$script_dir/FlowFixture.java" "$script_dir/FlowRun.java"
(cd "$work/classes" && "$java_home/bin/jar" --create --file "$work/flow.jar" --main-class FlowRun .)

"$java_home/bin/java" -Xverify:all -jar "$work/flow.jar" > "$work/expected.txt"

"$tool" protect-jvm --input "$work/flow.jar" --output "$work/flow-flat.jar" \
    --jvm-flatten-seed 42 > "$work/report.jsonl"

"$java_home/bin/java" -Xverify:all -jar "$work/flow-flat.jar" > "$work/got.txt"

if ! diff -q "$work/expected.txt" "$work/got.txt" >/dev/null; then
    echo "Flattened output differs from the original" >&2
    diff "$work/expected.txt" "$work/got.txt" >&2 || true
    exit 1
fi

flattened=$(grep -oE '"flattenClasses":[0-9]+' "$work/report.jsonl" | head -1 | grep -oE '[0-9]+' || echo 0)
if (( flattened < 1 )); then
    echo "Expected at least one flattened class, report said flattenClasses=$flattened" >&2
    cat "$work/report.jsonl" >&2
    exit 1
fi

mkdir "$work/unpack" && (cd "$work/unpack" && "$java_home/bin/jar" --extract --file "$work/flow-flat.jar")
switches=$("$java_home/bin/javap" -c -p -classpath "$work/unpack" FlowFixture \
    | awk '/int loops\(/{f=1} f&&/^$/{f=0} f' | grep -c lookupswitch || true)
if (( switches < 1 )); then
    echo "Expected loops() to be flattened into a dispatch switch" >&2
    exit 1
fi

echo "JVM control-flow flattening verified (flattenClasses=$flattened, output identical under -Xverify:all)"
