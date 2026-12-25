#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 )); then
    echo "Usage: bash src/test/integration.sh /path/to/native-obfuscator [protect compiler arguments]" >&2
    exit 2
fi
tool=$1
shift
java_home=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}
release=${JAVA_RELEASE:-21}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/native-obfuscator.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
"$java_home/bin/javac" --release "$release" -Xlint:all -Werror -d "$work/classes" "$root/src/test/fixtures/Arithmetic.java"
"$java_home/bin/jar" --create --file "$work/original.jar" --main-class Arithmetic -C "$work/classes" .
"$java_home/bin/java" -Xverify:all -jar "$work/original.jar" > "$work/original.txt"

"$tool" analyze --input "$work/original.jar" --include 'Arithmetic#calc*' --unsupported retain > "$work/analysis.jsonl"
"$tool" harden --dry-run --input "$work/original.jar" --output "$work/dry-run.jar" \
    --include 'Arithmetic#calc*' --include 'Arithmetic#<init>*' --unsupported retain \
    --analysis-resistance balanced > "$work/dry-run.jsonl"
test ! -e "$work/dry-run.jar"
mkdir -p "$work/cache/build"
touch "$work/cache/build/Previous-Compilation-Data.BIN"
cp "$work/original.jar" "$work/dirty.jar"
"$java_home/bin/jar" --update --file "$work/dirty.jar" -C "$work/cache" .
"$tool" strip-metadata --input "$work/dirty.jar" --output "$work/clean.jar"
"$tool" protect --input "$work/original.jar" --output "$work/protected.jar" --include 'Arithmetic#calc*' --include 'Arithmetic#<init>*' \
    --unsupported retain "$@" > "$work/report.jsonl"
"$java_home/bin/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
    -jar "$work/protected.jar" > "$work/protected.txt"
cmp "$work/original.txt" "$work/protected.txt"
"$java_home/bin/javap" -p -classpath "$work/protected.jar" Arithmetic > "$work/methods.txt"
grep -q 'static native int calcOverload(int, int)' "$work/methods.txt"
grep -q 'static native long calcOverload(long, long)' "$work/methods.txt"
grep -q 'static native double calcDouble(double, double, int)' "$work/methods.txt"
grep -q 'static native int calcLambda(int)' "$work/methods.txt"
grep -q 'static native int calcArray(int\[\], int)' "$work/methods.txt"
grep -q 'static native int calcThrow()' "$work/methods.txt"

printf 'existing output' > "$work/rejected.jar"
if "$tool" protect --input "$work/original.jar" --output "$work/rejected.jar" --include 'Arithmetic#calc*' --include 'Arithmetic#<init>*' \
    > "$work/rejected.jsonl" 2> "$work/rejected.err"; then
    echo "Unsupported method unexpectedly succeeded under the fail policy" >&2
    exit 1
fi
[[ $(cat "$work/rejected.jar") == 'existing output' ]]
grep -q 'require JVM bytecode' "$work/rejected.err"

python3 - "$work" <<'PY'
import json, pathlib, struct, sys, warnings, zipfile

work = pathlib.Path(sys.argv[1])
dry_run = [json.loads(line) for line in (work / "dry-run.jsonl").read_text().splitlines()][-1]
selection = dry_run["methodSelection"]
assert selection["inputMethods"] == 21 and selection["generatedMethods"] > 0, dry_run
assert dry_run["eligibleMethods"] == selection["inputMethods"] + selection["generatedMethods"], dry_run
assert sum(selection["unsupportedReasons"].values()) == 1, dry_run
with zipfile.ZipFile(work / "clean.jar") as clean:
    assert "Arithmetic.class" in clean.namelist()
    assert not any(name.casefold().endswith("previous-compilation-data.bin") for name in clean.namelist())
decisions = [json.loads(line) for line in (work / "report.jsonl").read_text().splitlines()]
assert len([decision for decision in decisions if decision["result"] == "selected"]) == 21, decisions
assert {decision["method"].split("(")[0] for decision in decisions if decision["result"] == "retained"} == {
    "Arithmetic#<init>"
}, decisions
with zipfile.ZipFile(work / "original.jar") as original, zipfile.ZipFile(work / "protected.jar") as protected:
    assert b"Arithmetic.java" in original.read("Arithmetic$Digest.class")
    for name in protected.namelist():
        if name.endswith(".class"):
            data = protected.read(name)
            for label in (b"SourceFile", b"LineNumberTable", b"Arithmetic.java", b"NativeRuntime.java"):
                assert label not in data, (name, label)
    resources = [name for name in protected.namelist() if name.endswith((".so", ".dll", ".dylib"))]
    assert resources
    for name in resources:
        binary = protected.read(name)
        assert b"calcOverload\0" not in binary and b"calcDouble\0" not in binary, name
        if name.endswith(".so"):
            section_table, = struct.unpack_from("<Q", binary, 40)
            stride, sections = struct.unpack_from("<HH", binary, 58)
            types = {struct.unpack_from("<I", binary, section_table + i * stride + 4)[0]
                     for i in range(sections)}
            assert 2 not in types and 11 in types, name  # SHT_SYMTAB and SHT_DYNSYM
        elif name.endswith(".dll"):
            assert b"protected.pdb" not in binary, name
        else:
            magic, cpu, _, filetype = struct.unpack_from("<IIII", binary)
            target = name.split("/")[-2]
            assert magic == 0xfeedfacf and filetype == 6, name  # Mach-O 64-bit dylib
            assert cpu == {"x86_64-macos": 0x01000007, "aarch64-macos": 0x0100000c}[target], name
    with zipfile.ZipFile(work / "tampered.jar", "w") as tampered:
        for name in protected.namelist():
            data = protected.read(name)
            tampered.writestr(name, data[:-1] + bytes([data[-1] ^ 1]) if name in resources else data)
    registration, = [name for name in protected.namelist() if "/registration/" in name and name.endswith(".bin")]
    with zipfile.ZipFile(work / "registration-tampered.jar", "w") as tampered:
        for name in protected.namelist():
            data = protected.read(name)
            tampered.writestr(name, data[:2] + bytes([data[2] ^ 1]) + data[3:] if name == registration else data)
for filename, entries in {
    "duplicate": [("same", b"first"), ("same", b"second")],
    "traversal": [("../outside", b"bad")],
    "signed": [("META-INF/SIGNER.SF", b"signature")],
    "malformed": [("Arithmetic.class", b"invalid class")],
}.items():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(work / (filename + ".jar"), "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)
PY
if "$java_home/bin/java" --enable-native-access=ALL-UNNAMED -jar "$work/tampered.jar" 2> "$work/tampered.err"; then
    echo "Tampered native library unexpectedly loaded" >&2
    exit 1
fi
grep -q 'Native library checksum mismatch' "$work/tampered.err"
if "$java_home/bin/java" -Xcheck:jni --enable-native-access=ALL-UNNAMED \
    -jar "$work/registration-tampered.jar" 2> "$work/registration-tampered.err"; then
    echo "Tampered registration metadata unexpectedly loaded" >&2
    exit 1
fi
grep -q 'Native method registration failed' "$work/registration-tampered.err"

for invalid in duplicate traversal signed malformed; do
    if "$tool" analyze --input "$work/$invalid.jar" --include 'Arithmetic#calc*' > /dev/null 2> "$work/$invalid.err"; then
        echo "Invalid input unexpectedly accepted: $invalid" >&2
        exit 1
    fi
done
grep -q 'Duplicate JAR entry' "$work/duplicate.err"
grep -q 'Unsafe JAR entry name' "$work/traversal.err"
grep -q 'Signed input JAR' "$work/signed.err"
grep -q 'classfile' "$work/malformed.err"
if (( $# == 0 )); then
    filter_flags=(--min-instructions 8)
    if [[ $(uname -s) == Linux ]]; then
        filter_flags+=(--report-native-sizes)
    fi
    "$tool" protect --input "$work/original.jar" --output "$work/filtered.jar" \
        --include 'Arithmetic#calcInt(III)I' --include 'Arithmetic#calcFloatToInt(F)I' \
        "${filter_flags[@]}" > "$work/filtered.jsonl"
    "$java_home/bin/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
        -jar "$work/filtered.jar" > "$work/filtered.txt"
    cmp "$work/original.txt" "$work/filtered.txt"
    "$tool" protect --input "$work/original.jar" --output "$work/translated.c" --include 'Arithmetic#calc*' \
        --unsupported retain --emit-c > "$work/emit-c.jsonl"
    "$tool" protect --input "$work/original.jar" --output "$work/padded.jar" --include 'Arithmetic#calc*' \
        --unsupported retain --padding on > "$work/padded.jsonl"
    "$java_home/bin/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
        -jar "$work/padded.jar" > "$work/padded.txt"
    cmp "$work/protected.txt" "$work/padded.txt"
    python3 - "$work" <<'PYTHON'
import json, pathlib, re, sys, zipfile

work = pathlib.Path(sys.argv[1])
filtered = [json.loads(line) for line in (work / "filtered.jsonl").read_text().splitlines()]
selected, skipped = (next(row for row in filtered if row["result"] == result)
                     for result in ("selected", "excluded"))
assert selected["method"] == "Arithmetic#calcInt(III)I", selected
assert selected["instructions"] >= 8 and "branches" in selected, selected
assert skipped["method"] == "Arithmetic#calcFloatToInt(F)I" and skipped["instructions"] < 8, skipped
if sys.platform.startswith("linux"):
    size, = [row for row in filtered if row["result"] == "native-size"]
    assert len(filtered) == 3 and size["method"] == selected["method"], filtered
    assert size["target"].endswith("-linux") and size["nativeBytes"] > 0, size
else:
    assert len(filtered) == 2, filtered
native_names = re.findall(r"^static \w+ JNICALL (method_[0-9a-f]{293})\(", (work / "translated.c").read_text(), re.M)
assert len(set(native_names)) == len(native_names) == 21, native_names
with zipfile.ZipFile(work / "original.jar") as original, zipfile.ZipFile(work / "padded.jar") as padded:
    original_classes = {name for name in original.namelist() if name.endswith(".class")}
    added_classes = {name for name in padded.namelist() if name.endswith(".class")} - original_classes
    runtime = {name for name in added_classes if re.fullmatch(r"dev/nativeobfuscator/runtime/Runtime[0-9a-f]{32}\.class", name)}
    generated = added_classes - runtime
    assert len(runtime) == 1 and len(generated) == 12, added_classes
    assert not any("/padding/" in name for name in padded.namelist())
    for entry in generated:
        assert not entry.startswith("META-INF/") and all(len(part) <= 255 for part in entry.split("/")), entry
        assert padded.read(entry).startswith(bytes.fromhex("cafebabe")), entry
    report = [json.loads(line) for line in (work / "padded.jsonl").read_text().splitlines()]
    converted = {row["method"].split("#")[0] + ".class" for row in report if row["result"] == "selected"}
    assert generated <= converted, (generated, converted)
PYTHON
fi
mkdir -p "$work/strings/classes"
cat > "$work/strings/StringsFixture.java" <<'JAVA'
public final class StringsFixture {
    public static String alpha() { return "alpha"; }
    public static String unicode() { return "unicode-\u00e9\u4e16\ud83d\ude00"; }
    public static boolean interned() { return alpha() == "alpha"; }
    public static int length() { return unicode().length(); }
    public static int only() { return "masked-only-literal".length(); }
    public static int multi() { return "multi-only-mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm".length(); }
    public static int max() { return "max-only-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".length(); }
    public static int over() { return "over-only-yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy".length(); }

    public static void main(String[] arguments) {
        System.out.println(alpha() + "|" + unicode().equals("unicode-\u00e9\u4e16\ud83d\ude00") + "|"
            + interned() + "|" + length() + "|" + only() + "|" + multi() + "|" + max() + "|" + over());
    }
}
JAVA
"$java_home/bin/javac" --release "$release" -d "$work/strings/classes" "$work/strings/StringsFixture.java"
"$java_home/bin/jar" --create --file "$work/strings.jar" --main-class StringsFixture -C "$work/strings/classes" .
"$java_home/bin/java" -Xverify:all -jar "$work/strings.jar" > "$work/strings.expected"
"$tool" protect --input "$work/strings.jar" --output "$work/strings-protected.jar" \
    --include 'StringsFixture#alpha*' --include 'StringsFixture#unicode*' --include 'StringsFixture#interned*' \
    --include 'StringsFixture#length*' --include 'StringsFixture#only*' --include 'StringsFixture#multi*' --include 'StringsFixture#max*' --include 'StringsFixture#over*' --native-string-seed 7 --padding off "$@" \
    > "$work/strings.jsonl"
"$java_home/bin/java" -Xverify:all --enable-native-access=ALL-UNNAMED -jar "$work/strings-protected.jar" \
    > "$work/strings.actual"
cmp "$work/strings.expected" "$work/strings.actual"
python3 - "$work" <<'PYTHON'
import sys
from pathlib import Path
from zipfile import ZipFile

work = Path(sys.argv[1])
with ZipFile(work / 'strings-protected.jar') as jar:
    data = jar.read('StringsFixture.class')
    natives = [jar.read(name) for name in jar.namelist() if name.endswith(('.so', '.dylib', '.dll'))]
assert natives, 'no native library in the protected JAR'
for marker in (b'masked-only-literal', b'multi-only-', b'max-only-'):
    assert marker not in data, f'masked literal survived in the class file: {marker!r}'
    for payload in natives:
        assert marker not in payload, f'masked literal survived in the native library: {marker!r}'
PYTHON
mkdir -p "$work/equals/classes"
cat > "$work/equals/EqualsFixture.java" <<'JAVA'
public final class EqualsFixture {
    public static boolean same(String a, String b) { return a.equals(b); }
    public static boolean any(String a, Object b) { return a.equals(b); }
    public static boolean viaObject(Object a, Object b) { return a.equals(b); }

    static String repeat(int count) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < count; i++) text.append('x');
        return text.toString();
    }

    public static void main(String[] arguments) {
        String s = "hello";
        String t = new String("hello");
        System.out.println(same(s, t) + " " + same(s, "hellp") + " " + any(s, 5) + " " + any(s, null));
        System.out.println(same("a\ud83d\ude00b", new String("a\ud83d\ude00b")) + " " + same("\ud83d\ude00", "\ud83d\ude01"));
        String big = repeat(300);
        System.out.println(same(big, new String(big)) + " " + same(big, big.substring(1)) + " " + big.length());
        System.out.println(same(repeat(127), repeat(127)) + " " + same(repeat(128), repeat(128)) + " " + same(repeat(129), repeat(129)));
        try {
            same(null, "x");
            System.out.println("missing-npe");
        } catch (NullPointerException expected) {
            System.out.println("npe");
        }
        Object boxed = s;
        System.out.println(viaObject(boxed, t) + " " + viaObject(boxed, 5));
        System.out.println(same("", new String("")) + " " + same("", " "));
    }
}
JAVA
"$java_home/bin/javac" --release "$release" -d "$work/equals/classes" "$work/equals/EqualsFixture.java"
"$java_home/bin/jar" --create --file "$work/equals.jar" --main-class EqualsFixture -C "$work/equals/classes" .
"$java_home/bin/java" -Xverify:all -jar "$work/equals.jar" > "$work/equals.expected"
"$tool" protect --input "$work/equals.jar" --output "$work/equals-protected.jar" \
    --include 'EqualsFixture#same*' --include 'EqualsFixture#any*' --include 'EqualsFixture#viaObject*' \
    --padding off "$@" > "$work/equals.jsonl"
"$java_home/bin/java" -Xverify:all --enable-native-access=ALL-UNNAMED -jar "$work/equals-protected.jar" \
    > "$work/equals.actual"
cmp "$work/equals.expected" "$work/equals.actual"
"$tool" protect --input "$work/equals.jar" --output "$work/equals.c" --include 'EqualsFixture#same*' \
    --emit-c "$@" > /dev/null
grep -q 'string_equals(env' "$work/equals.c"
mkdir -p "$work/flow/classes"
cat > "$work/flow/FlowFixture.java" <<'JAVA'
public final class FlowFixture {
    public static int run(int seed) {
        int total = 0;
        for (int i = 0; i < 64; i++) {
            switch ((i + seed) & 3) {
                case 0 -> total += i;
                case 1 -> total -= 2 * i;
                case 2 -> total ^= i;
                default -> total += 7;
            }
            try {
                if ((i & 7) == 3) throw new IllegalStateException();
                total += 1;
            } catch (IllegalStateException expected) {
                total -= 3;
            }
        }
        return total;
    }

    public static void main(String[] arguments) {
        System.out.println(run(5) + " " + run(11) + " " + run(-2));
    }
}
JAVA
"$java_home/bin/javac" --release "$release" -d "$work/flow/classes" "$work/flow/FlowFixture.java"
"$java_home/bin/jar" --create --file "$work/flow.jar" --main-class FlowFixture -C "$work/flow/classes" .
"$java_home/bin/java" -Xverify:all -jar "$work/flow.jar" > "$work/flow.expected"
"$tool" protect --input "$work/flow.jar" --output "$work/flow-protected.jar" --include 'FlowFixture#run*' \
    --native-flow-seed 3 --padding off "$@" > "$work/flow.jsonl"
"$java_home/bin/java" -Xverify:all --enable-native-access=ALL-UNNAMED -jar "$work/flow-protected.jar" \
    > "$work/flow.actual"
cmp "$work/flow.expected" "$work/flow.actual"
"$tool" protect --input "$work/flow.jar" --output "$work/flow.c" --include 'FlowFixture#run*' \
    --native-flow-seed 3 --emit-c "$@" > /dev/null
grep -q 'dispatch_jump' "$work/flow.c"

mkdir "$work/integer-intrinsics"
"$java_home/bin/javac" --release "$release" -Xlint:all -Werror -d "$work/integer-intrinsics" \
    "$root/src/test/fixtures/IntegerIntrinsics.java"
"$java_home/bin/jar" --create --file "$work/integer-intrinsics.jar" --main-class IntegerIntrinsics \
    -C "$work/integer-intrinsics" .
integer_intrinsics=(--input "$work/integer-intrinsics.jar"
    --include 'IntegerIntrinsics#probeInt([I[I[J)V' --include 'IntegerIntrinsics#probeLong([J[I[J)V')
"$tool" protect "${integer_intrinsics[@]}" --padding off --output "$work/integer-intrinsics-protected.jar" "$@" > /dev/null
"$tool" protect "${integer_intrinsics[@]}" --output "$work/integer-intrinsics.c" --emit-c "$@" > /dev/null
test "$(grep -c 'jboolean intrinsic_ready_' "$work/integer-intrinsics.c")" -eq 13
"$java_home/bin/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED \
    -jar "$work/integer-intrinsics-protected.jar"

# The focused regression scripts run here so the workflow matrix covers them
# without a separate workflow edit.
bash "$root/src/test/native-strings/verify.sh" "$tool"
bash "$root/src/test/private-names/verify.sh" "$tool"
bash "$root/src/test/jvm-flatten/verify.sh" "$tool"
bash "$root/src/test/chacha/verify.sh" "$tool"
if (( $# == 0 )) && [[ $(uname -s) == Linux ]]; then
    python3 "$root/src/test/config/verify.py" "$tool"
    python3 "$root/src/test/vm/verify.py" "$tool"
    python3 "$root/src/test/vm/verify-arrays.py" "$tool"
    python3 "$root/src/test/vm/verify-exceptions.py" "$tool"
    python3 "$root/src/test/vm/verify-members.py" "$tool"
    python3 "$root/src/test/intrinsics/verify.py" "$tool"
    python3 "$root/src/test/target-archives/verify.py" "$tool"
    python3 "$root/src/test/module-archives/verify.py" "$tool"
    python3 "$root/src/test/application-archives/verify.py" "$tool"
    python3 "$root/src/test/application-profiles/verify.py" "$tool"
    python3 "$root/src/test/java8-runtime/verify.py" "$tool"
    python3 "$root/src/test/annotation-selection/verify.py" "$tool"
    bash "$root/src/test/modern/verify-custom-dynamic.sh" "$tool"
    bash "$root/src/test/initializers/verify.sh" "$tool"
    python3 "$root/src/test/native-strings/protection.py" "$tool"
    python3 "$root/src/test/anti-debug/verify.py" "$tool"
fi
printf 'Java %s differential test passed (%s)\n' "$release" "$(cat "$work/protected.txt")"


