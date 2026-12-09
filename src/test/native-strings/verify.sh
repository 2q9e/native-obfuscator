#!/usr/bin/env bash
set -euo pipefail
tool=$1
jdk=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}/bin
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
cat > "$work/Strings.java" <<'JAVA'
public class Strings {
    static char unit(String s, int index) { return s.charAt(index); }
    static int hash(String s) { return s.hashCode(); }
    static boolean equal(String a, Object b) { return a.equals(b); }
    static int viaObject(Object o) { return o.hashCode(); }

    static void checkFailure(String s, int index) {
        try {
            unit(s, index);
            throw new AssertionError("expected exception");
        } catch (StringIndexOutOfBoundsException | NullPointerException ex) {
            String expected = s == null ? "java.lang.NullPointerException" : "java.lang.StringIndexOutOfBoundsException";
            if (!ex.getClass().getName().equals(expected)) throw new AssertionError(ex);
            System.out.println(expected + (s == null ? "" : ": " + ex.getMessage()));
        }
    }

    public static void main(String[] args) {
        String pair = "a\ud83d\ude00z";
        for (int i = 0; i < pair.length(); i++) System.out.println((int)unit(pair, i));
        checkFailure(pair, -1);
        checkFailure(pair, pair.length());
        checkFailure("", 0);
        checkFailure(null, -1);
        checkFailure("ASCII", Integer.MIN_VALUE);
        checkFailure("ASCII", Integer.MAX_VALUE);
        checkFailure("\u0100", 1);
        for (int length : new int[]{0, 1, 127, 128, 129, 511}) {
            for (String unit : new String[]{"a", "\u0100"}) {
                String value = unit.repeat(length);
                System.out.println(equal(value, value) + "|" + equal(value, new String(value)) + "|"
                    + equal(value, null) + "|" + equal(value, new StringBuilder(value)) + "|"
                    + equal(value, value + "b") + "|"
                    + equal(value, length == 0 ? "" : value.substring(0, length - 1) + "b"));
            }
        }
        for (String s : new String[]{"ASCII", "\u4e2d", pair, "", "abc".repeat(100)}) System.out.println(hash(s));
        System.out.println(viaObject(new Object() { public int hashCode() { return -17; } }));
    }
}
JAVA
"$jdk/javac" --release 21 -d "$work/classes" "$work/Strings.java"
"$jdk/jar" --create --file "$work/input.jar" --main-class Strings -C "$work/classes" .
java=("$jdk/java" -Xverify:all -Xcheck:jni --enable-native-access=ALL-UNNAMED)
"${java[@]}" -jar "$work/input.jar" > "$work/expected"
selection=(--input "$work/input.jar" --include 'Strings#unit*' --include 'Strings#hash*' --include 'Strings#viaObject*' --include 'Strings#equal*')
"$tool" protect "${selection[@]}" --output "$work/protected.jar" --padding off > "$work/report.jsonl"
"${java[@]}" -jar "$work/protected.jar" > "$work/actual"
cmp "$work/expected" "$work/actual"
"$jdk/javap" -p -classpath "$work/protected.jar" Strings > "$work/methods"
for signature in 'char unit(java.lang.String, int)' 'int hash(java.lang.String)' 'int viaObject(java.lang.Object)' 'boolean equal(java.lang.String, java.lang.Object)'; do
    grep -Fq "static native $signature;" "$work/methods"
done
"$tool" protect "${selection[@]}" --output "$work/strings.c" --emit-c > /dev/null
grep -Fq '.i = string_equals(env' "$work/strings.c"
"$jdk/javap" -c -p -classpath "$work/protected.jar" Strings > "$work/bridges"
grep -Fq 'Method java/lang/String.charAt:(I)C' "$work/bridges"
grep -Fq 'Method java/lang/String.hashCode:()I' "$work/bridges"
printf 'Native String intrinsics matched JVM output.\n'
