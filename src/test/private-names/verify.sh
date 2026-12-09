#!/usr/bin/env bash
set -euo pipefail
tool=$1
tool=$(realpath -- "$tool")
jdk=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}/bin
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
cat > "$work/Target.java" <<'JAVA'
package reflect;
public class Target {
    private static int hidden = 17;
    private static int ordinaryControl(int x) { return x + 1; }
    private static int secret(int x) { return ordinaryControl(x); }
}
JAVA
cat > "$work/Probe.java" <<'JAVA'
package reflect;
public class Probe {
    public static void main(String[] args) throws Exception {
        var method = Target.class.getDeclaredMethod("secret", int.class);
        var field = Target.class.getDeclaredField("hidden");
        method.setAccessible(true);
        field.setAccessible(true);
        System.out.println(method.invoke(null, field.getInt(null)));
    }
}
JAVA
"$jdk/javac" --release 21 -d "$work/classes" "$work/Target.java" "$work/Probe.java"
"$jdk/jar" --create --file "$work/input.jar" --main-class reflect.Probe -C "$work/classes" .
"$tool" protect-jvm --input "$work/input.jar" --output "$work/protected.jar" \
    --jvm-private-method-seed 9 --jvm-private-field-seed 9
"$jdk/java" -Xverify:all -jar "$work/protected.jar" > "$work/actual"
printf '18\n' | cmp - "$work/actual"
python3 - "$work/protected.jar" <<'PY'
import sys
from zipfile import ZipFile

with ZipFile(sys.argv[1]) as jar:
    assert b'ordinaryControl' not in jar.read('reflect/Target.class'), 'control method was not renamed'
PY
