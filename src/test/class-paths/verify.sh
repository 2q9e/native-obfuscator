#!/usr/bin/env bash
set -euo pipefail
tool=$1
shift
jdk=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}/bin
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
"$jdk/javac" --release 21 -g -parameters -d "$work/classes" "$here/Launcher.java" "$here/HiddenLogic.java"
printf 'Gradle compiler cache fixture' > "$work/classes/previous-compilation-data.bin"
"$jdk/jar" --create --file "$work/input.jar" --main-class fixture.Launcher -C "$work/classes" .
"$jdk/java" -Xverify:all -jar "$work/input.jar" > "$work/expected"

mkdir "$work/alias-classes"
cat > "$work/AliasCandidate.java" <<'JAVA'
package fixture.internal;

public class AliasCandidate {
    public static void main(String[] args) {
        System.out.println(42);
    }
}
JAVA
"$jdk/javac" --release 21 -d "$work/alias-classes" "$work/AliasCandidate.java"
"$jdk/jar" --create --file "$work/alias-input.jar" -C "$work/alias-classes" .
alias_args=(--input "$work/alias-input.jar" --include 'fixture/internal/AliasCandidate')
"$tool" generate-class-map "${alias_args[@]}" --seed 42 > "$work/default.map"
printf 'fixture/internal/AliasCandidate=fixture/internal/V4N7D4R8H4P8X9\n' > "$work/expected-default.map"
cmp "$work/expected-default.map" "$work/default.map"
"$tool" generate-class-map "${alias_args[@]}" --seed 42 --style absurd > "$work/absurd.map"
"$tool" generate-class-map "${alias_args[@]}" --seed 42 --style absurd > "$work/repeated.map"
"$tool" generate-class-map "${alias_args[@]}" --seed 43 --style absurd > "$work/another-seed.map"
cmp "$work/absurd.map" "$work/repeated.map"
if cmp -s "$work/absurd.map" "$work/another-seed.map"; then
    echo 'Different alias seeds produced the same map' >&2
    exit 1
fi
grep -Eq '^fixture/internal/AliasCandidate=fixture/internal/[A-Z][a-z]+[A-Z][a-z]+[0-9a-f]{8}$' "$work/absurd.map"
"$tool" strip-metadata --input "$work/alias-input.jar" --output "$work/aliased.jar" --class-map "$work/absurd.map"
alias_path=$(cut -d= -f2 "$work/absurd.map")
"$jdk/java" -Xverify:all -cp "$work/aliased.jar" "${alias_path//\//.}" > "$work/alias-output"
printf '42\n' | cmp - "$work/alias-output"
collision_path=$(printf '%s.class' "$alias_path" | tr '[:lower:]' '[:upper:]')
mkdir -p "$work/alias-collision/$collision_path"
"$jdk/jar" --update --file "$work/alias-input.jar" -C "$work/alias-collision" .
"$tool" generate-class-map "${alias_args[@]}" --seed 42 --style absurd > "$work/collision.map"
if cmp -s "$work/absurd.map" "$work/collision.map"; then
    echo 'Class alias collided with an existing directory' >&2
    exit 1
fi
if "$tool" generate-class-map "${alias_args[@]}" --seed 42 --style unknown > "$work/rejected.log" 2>&1; then
    echo 'Unknown class alias style unexpectedly succeeded' >&2
    exit 1
fi
grep -q -- '--style must be absurd' "$work/rejected.log"

mkdir "$work/relocation-classes"
cat > "$work/PackagePeer.java" <<'JAVA'
package sensitive.engine;

public class PackagePeer {
    static class Child {
        static class Grandchild {}
    }

    public static void main(String[] args) {
        if (!PackagePeer.class.getPackage().isAnnotationPresent(Deprecated.class)
            || Child.Grandchild.class.getDeclaringClass() != Child.class)
            throw new AssertionError("relocated package or nested metadata");
    }
}
JAVA
printf '@Deprecated\npackage sensitive.engine;\n' > "$work/package-info.java"
"$jdk/javac" --release 21 -d "$work/relocation-classes" "$work/PackagePeer.java" "$work/package-info.java"
cp "$work/input.jar" "$work/relocation-input.jar"
"$jdk/jar" --update --file "$work/relocation-input.jar" -C "$work/relocation-classes" .
relocate_args=(--relocate-packages --input "$work/relocation-input.jar" --seed 42)
"$tool" generate-class-map "${relocate_args[@]}" --include sensitive/engine/HiddenLogic > "$work/relocation.map"
"$tool" generate-class-map "${relocate_args[@]}" --include 'sensitive/engine/HiddenLogic$1Local' \
    --include sensitive/engine/PackagePeer > "$work/repeated-relocation.map"
cmp "$work/relocation.map" "$work/repeated-relocation.map"
"$tool" strip-metadata --input "$work/relocation-input.jar" --output "$work/relocated.jar" \
    --class-map "$work/relocation.map"
python3 - "$work" > "$work/relocated-names" <<'PY'
import re, sys
from pathlib import Path
from zipfile import ZipFile

work = Path(sys.argv[1])
prefix = 'sensitive/engine/'
aliases = {old.removeprefix(prefix): new for old, new in
           (line.split('=') for line in (work / 'relocation.map').read_text().splitlines())}
assert set(aliases) == {'HiddenLogic', 'HiddenLogic$1', 'HiddenLogic$1Local', 'HiddenLogic$Member',
                        'PackagePeer', 'PackagePeer$Child', 'PackagePeer$Child$Grandchild', 'package-info'}, aliases
package, = {alias.rsplit('/', 1)[0] for alias in aliases.values()}
assert re.fullmatch(r'p[0-9a-f]{16}', package), package
assert aliases['package-info'] == f'{package}/package-info'
hidden = aliases['HiddenLogic']
identifier = r'(?:[BDFGHJKLMNPQRSTVWXYZ][2-9]){7}'
assert re.fullmatch(re.escape(hidden) + r'\$[1-9][0-9]*', aliases['HiddenLogic$1'])
member, = re.fullmatch(re.escape(hidden) + rf'\$({identifier})', aliases['HiddenLogic$Member']).groups()
local, = re.fullmatch(re.escape(hidden) + rf'\$[1-9][0-9]*({identifier})', aliases['HiddenLogic$1Local']).groups()
assert aliases['PackagePeer$Child$Grandchild'].startswith(aliases['PackagePeer$Child'] + '$')
with ZipFile(work / 'relocated.jar') as jar:
    names = set(jar.namelist())
    assert {alias + '.class' for alias in aliases.values()} <= names, names
    assert not any(name.startswith('sensitive/') for name in names), names
    for name in names:
        if name.endswith('.class'):
            data = jar.read(name)
            for original in (b'HiddenLogic', b'PackagePeer', b'Member', b'Local', b'Child', b'Grandchild'):
                utf8_entry = b'\x01' + len(original).to_bytes(2, 'big') + original
                assert utf8_entry not in data, (name, original)
print(member, local, aliases['PackagePeer'].replace('/', '.'), package)
PY
read -r relocated_member relocated_local relocated_peer relocated_package < "$work/relocated-names"
"$jdk/java" -Xverify:all -jar "$work/relocated.jar" "$relocated_member" "$relocated_local" > "$work/relocated-output"
cmp "$work/expected" "$work/relocated-output"
"$jdk/java" -Xverify:all -cp "$work/relocated.jar" "$relocated_peer"

printf 'sensitive/engine/\n' > "$work/relocation.rules"
if "$tool" audit-release --input "$work/relocation-input.jar" --rules "$work/relocation.rules" --scan-paths \
    > "$work/original-audit.json"; then
    echo 'Original class paths unexpectedly passed the release audit' >&2
    exit 1
fi
grep -q '"status":"review-required"' "$work/original-audit.json"
grep -q 'fixture/Launcher.class' "$work/original-audit.json"
"$tool" audit-release --input "$work/relocated.jar" --rules "$work/relocation.rules" --scan-paths \
    > "$work/relocated-audit.json"
grep -q '"status":"clean"' "$work/relocated-audit.json"

mkdir -p "$work/package-collision/${relocated_package^^}"
printf 'occupied destination' > "$work/package-collision/${relocated_package^^}/resource.txt"
"$jdk/jar" --update --file "$work/relocation-input.jar" -C "$work/package-collision" .
"$tool" generate-class-map "${relocate_args[@]}" --include sensitive/engine/HiddenLogic > "$work/package-collision.map"
if grep -q "=${relocated_package}/" "$work/package-collision.map"; then
    echo 'Relocation reused a case-insensitive package path' >&2
    exit 1
fi
if "$tool" generate-class-map "${relocate_args[@]}" --include fixture/Launcher > "$work/rejected.map" 2> "$work/rejected.log"; then
    echo 'Relocation of an externally registered class unexpectedly succeeded' >&2
    exit 1
fi
[[ ! -s "$work/rejected.map" ]]
grep -q 'externally registered class: fixture/Launcher' "$work/rejected.log"

for package in q7 sensitive/engine; do
    cat > "$work/class.map" <<MAP
sensitive/engine/HiddenLogic=$package/A8
sensitive/engine/HiddenLogic\$Member=$package/A8\$C6
sensitive/engine/HiddenLogic\$1Local=$package/A8\$1D4
sensitive/engine/HiddenLogic\$1=$package/A8\$1
MAP
    common=(--input "$work/input.jar" --class-map "$work/class.map" --include "$package/A8#calculate*"
        --include "$package/A8#nativeLookup*" --padding off)
    "$tool" harden "${common[@]}" --output "$work/staged.jar" "$@" > "$work/harden.jsonl"
    "$tool" verify "${common[@]}" --staged "$work/staged.jar" "$@" > "$work/verify.jsonl"
    "$tool" apply "${common[@]}" --staged "$work/staged.jar" --output "$work/released.jar" \
        --state-dir "$work/state" --confirm-overwrite "$@" > "$work/apply.jsonl"
    cmp "$work/staged.jar" "$work/released.jar"
    if [[ "$package" == q7 ]]; then
        python3 - "$work" "$tool" "${common[@]}" "$@" <<'PY'
import fcntl, subprocess, sys
from pathlib import Path

work, tool, *common = sys.argv[1:]
state = Path(work) / 'state'
release = Path(work) / 'released.jar'
record, = state.glob('*.properties')
before = record.read_bytes(), release.read_bytes()
with record.with_suffix('.properties.lock').open('a') as lock:
    fcntl.lockf(lock, fcntl.LOCK_EX)
    output = ['--output', release, '--state-dir', state]
    for command in (['restore', *output], ['apply', *common, *output, '--confirm-overwrite',
                                           '--staged', Path(work) / 'staged.jar']):
        result = subprocess.run([tool, *command], capture_output=True, text=True)
        assert result.returncode == 1 and 'already running' in result.stderr, result
        assert (record.read_bytes(), release.read_bytes()) == before
PY
    fi
    "$tool" restore --output "$work/released.jar" --state-dir "$work/state" > "$work/restore.jsonl"
    [[ ! -e "$work/released.jar" ]]
    "$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED -jar "$work/staged.jar" C6 D4 > "$work/actual"
    cmp "$work/expected" "$work/actual"
    python3 - "$work" "$package" <<'PY'
import json, pathlib, sys, zipfile

work, package = pathlib.Path(sys.argv[1]), sys.argv[2]
detail = json.loads((work / 'verify.jsonl').read_text().splitlines()[-1])['verification']
assert detail['structurallyValid'], detail
assert {f'{package}/A8#calculate(II)I', f'{package}/A8#nativeLookup(I)I'} <= set(detail['verifiedMethods']), detail
with zipfile.ZipFile(work / 'staged.jar') as jar:
    paths = jar.namelist()
    assert 'previous-compilation-data.bin' not in paths
    assert all(f'{package}/A8{suffix}.class' in paths for suffix in ('', '$1', '$1D4', '$C6')), paths
    assert package != 'q7' or not any(path.startswith('sensitive/') for path in paths), paths
    for path in paths:
        if path.endswith(('.class', '.so', '.dll', '.bin')):
            data = jar.read(path)
            assert b'sensitive/engine/HiddenLogic' not in data, path
            assert b'HiddenLogic.java' not in data, path
            assert b'Launcher.java' not in data, path
PY
done

printf 'runtime resource' > "$work/classes/resource.txt"
"$jdk/jar" --update --file "$work/input.jar" -C "$work/classes" previous-compilation-data.bin -C "$work/classes" resource.txt
cat > "$work/cleanup.map" <<'MAP'
sensitive/engine/HiddenLogic=q7/A8
sensitive/engine/HiddenLogic$Member=q7/A8$C6
sensitive/engine/HiddenLogic$1Local=q7/A8$1D4
sensitive/engine/HiddenLogic$1=q7/A8$1
MAP
"$tool" strip-metadata --input "$work/input.jar" --output "$work/cleaned.jar" --class-map "$work/cleanup.map"
"$jdk/java" -Xverify:all -jar "$work/cleaned.jar" C6 D4 > "$work/cleaned-output"
cmp "$work/expected" "$work/cleaned-output"
python3 - "$work/cleaned.jar" <<'PYTHON'
import sys
from zipfile import ZipFile

with ZipFile(sys.argv[1]) as jar:
    names = jar.namelist()
    assert 'previous-compilation-data.bin' not in names
    assert jar.read('resource.txt') == b'runtime resource'
    assert 'fixture/Launcher.class' in names
    assert 'q7/A8.class' in names
    for name in names:
        if name.endswith('.class'):
            data = jar.read(name)
            for label in (b'LineNumberTable', b'LocalVariableTable', b'SourceFile', b'Launcher.java', b'HiddenLogic.java'):
                assert label not in data, (name, label)
PYTHON
# --jvm-keep must accept pre-remap class names, so keeping the original name
# still works next to a --class-map that renames the same class.
printf 'sensitive/engine/HiddenLogic\n' > "$work/keep.map"
"$tool" protect-jvm --input "$work/input.jar" --output "$work/kept.jar" --class-map "$work/cleanup.map" \
    --jvm-all-seed 9 --jvm-keep "$work/keep.map" > "$work/kept.jsonl"
"$tool" protect-jvm --input "$work/input.jar" --output "$work/unkept.jar" --class-map "$work/cleanup.map" \
    --jvm-all-seed 9 > "$work/unkept.jsonl"
python3 - "$work" <<'PYTHON'
import sys
from zipfile import ZipFile

work = sys.argv[1]
def entry(name, cls):
    with ZipFile(f'{work}/{name}') as jar:
        return jar.read(cls)
stripped = entry('cleaned.jar', 'q7/A8.class')
assert entry('kept.jar', 'q7/A8.class') == stripped, 'kept class must stay untransformed'
assert entry('unkept.jar', 'q7/A8.class') != stripped, 'unkept class must be transformed'
assert entry('kept.jar', 'q7/A8$C6.class') != entry('cleaned.jar', 'q7/A8$C6.class'), 'nested class must still be transformed'
PYTHON

printf 'Build-Path: /private/workspace/build\nBuilt-By: build-fixture\n' > "$work/build-manifest"
"$jdk/jar" --update --file "$work/input.jar" --manifest "$work/build-manifest"
printf 'sensitive/engine/\nHiddenLogic.java\nLauncher.java\n/private/workspace/\nbuild-fixture\n' > "$work/strict.rules"
"$tool" strip-metadata --strict-paths --path-rules "$work/strict.rules" --class-map "$work/cleanup.map" \
    --input "$work/input.jar" --output "$work/strict.jar"
"$jdk/java" -Xverify:all -jar "$work/strict.jar" C6 D4 > "$work/strict-output"
cmp "$work/expected" "$work/strict-output"
"$tool" audit-release --input "$work/strict.jar" --rules "$work/strict.rules" --scan-paths > "$work/strict-audit.json"
python3 - "$work" <<'PYTHON'
import sys
from pathlib import Path
from zipfile import ZipFile

work = Path(sys.argv[1])
with ZipFile(work / 'strict.jar') as jar:
    assert all(not entry.is_dir() for entry in jar.infolist())
    assert jar.read('resource.txt') == b'runtime resource'
    assert 'fixture/Launcher.class' in jar.namelist()
with ZipFile(work / 'nested-input.jar', 'w') as jar:
    jar.write(work / 'strict.jar', 'dependencies/embedded.JAR')
PYTHON
cp "$work/strict.jar" "$work/strict-existing.jar"
if "$tool" strip-metadata --strict-paths --path-rules "$work/strict.rules" \
    --input "$work/input.jar" --output "$work/strict-existing.jar" > "$work/strict-rejected.log" 2>&1; then
    echo 'Strict cleanup accepted an original path in a required class name' >&2
    exit 1
fi
grep -q 'Strict path cleanup matched rule line 1' "$work/strict-rejected.log"
cmp "$work/strict.jar" "$work/strict-existing.jar"
if "$tool" strip-metadata --strict-paths --input "$work/nested-input.jar" \
    --output "$work/strict-nested.jar" > "$work/strict-rejected.log" 2>&1; then
    echo 'Strict cleanup accepted an unaudited nested archive' >&2
    exit 1
fi
grep -q 'nested archives to be handled separately' "$work/strict-rejected.log"
[[ ! -e "$work/strict-nested.jar" ]]

"$tool" protect-jvm --input "$work/strict.jar" --output "$work/custom-attribute.jar" \
    --metadata-decoy-seed 42 --metadata-decoy-count 0 > "$work/custom-attribute.jsonl"
if "$tool" strip-metadata --strict-paths --input "$work/custom-attribute.jar" \
    --output "$work/strict-custom.jar" > "$work/strict-rejected.log" 2>&1; then
    echo 'Strict cleanup accepted a class with an opaque attribute' >&2
    exit 1
fi
grep -q 'because it contains a custom attribute' "$work/strict-rejected.log"
[[ ! -e "$work/strict-custom.jar" ]]

if "$tool" strip-metadata --input "$work/input.jar" --output "$work/input.jar" > "$work/rejected.log" 2>&1; then
    echo 'In-place cleanup unexpectedly succeeded' >&2
    exit 1
fi
grep -q 'Input and output must be different files' "$work/rejected.log"

# A malformed versioned class is outside method selection but its packaging
# metadata still has to be checked when verifying a staged artifact.
selection='sensitive/engine/HiddenLogic#calculate*'
"$tool" protect --input "$work/input.jar" --output "$work/plain.jar" --include "$selection" --padding off "$@" \
    > "$work/plain.jsonl"
python3 - "$work" <<'PYTHON'
import sys
from pathlib import Path
from zipfile import ZipFile

work = Path(sys.argv[1])
for name in ('input', 'plain'):
    with ZipFile(work / f'{name}.jar') as original, ZipFile(work / f'{name}-bad.jar', 'w') as bad:
        for entry in original.infolist():
            bad.writestr(entry, original.read(entry))
        bad.writestr('META-INF/versions/25/Corrupt.class', b'invalid class data')
PYTHON
if "$tool" verify --input "$work/input-bad.jar" --staged "$work/plain-bad.jar" --include "$selection" \
    --padding off "$@" > "$work/malformed.jsonl" 2> "$work/malformed.err"; then
    echo 'Malformed versioned class unexpectedly passed verification' >&2
    exit 1
fi
grep -q 'Invalid class metadata in META-INF/versions/25/Corrupt.class' "$work/malformed.jsonl"
! grep -q 'Exception in thread' "$work/malformed.err"

printf 'sensitive/engine/HiddenLogic=sensitive/engine/A8\n' > "$work/incomplete.map"
if "$tool" analyze --input "$work/input.jar" --class-map "$work/incomplete.map" --include '*' > "$work/rejected.log" 2>&1; then
    echo 'A partial nest rename unexpectedly succeeded' >&2
    exit 1
fi
grep -q 'Nested class .* must map under' "$work/rejected.log"
printf 'fixture/Launcher=fixture/F\n' > "$work/entrypoint.map"
if "$tool" analyze --input "$work/input.jar" --class-map "$work/entrypoint.map" --include '*' > "$work/rejected.log" 2>&1; then
    echo 'Renaming a manifest entrypoint unexpectedly succeeded' >&2
    exit 1
fi
grep -q 'externally registered class: fixture/Launcher' "$work/rejected.log"

mkdir "$work/fabric"
printf '{"accessWidener":"example.accesswidener"}\n' > "$work/fabric/fabric.mod.json"
printf 'accessWidener v2 named\naccessible method fixture/Launcher describe ()Lsensitive/engine/HiddenLogic;\n' \
    > "$work/fabric/example.accesswidener"
"$jdk/jar" --update --file "$work/input.jar" -C "$work/fabric" .
if "$tool" analyze --input "$work/input.jar" --application-profile minecraft --class-map "$work/class.map" --include '*' > "$work/rejected.log" 2>&1; then
    echo 'Renaming a class referenced by an access widener descriptor unexpectedly succeeded' >&2
    exit 1
fi
grep -q 'externally registered class: sensitive/engine/HiddenLogic' "$work/rejected.log"
printf 'Class path remapping and nested metadata passed (%s)\n' "$(cat "$work/actual")"
python3 -B "$here/../metadata-decoys/verify.py" "$tool"
