#!/usr/bin/env bash
set -euo pipefail
tool=${1:?usage: verify.sh NATIVE_OBFUSCATOR}
jdk=${JAVA_HOME:?Set JAVA_HOME to the JDK under test}/bin
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
case "$tool" in
    /*) ;;
    *) tool=$PWD/$tool ;;
esac
libs=$(cd -- "$(dirname -- "$tool")/../lib" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$jdk/javac" --release 21 -Xlint:all -Werror -cp "$libs/*" -d "$work/classes" "$here/ChaChaVector.java"
"$jdk/java" -Xverify:all -cp "$work/classes:$libs/*" dev.nativeobfuscator.translate.ChaChaVector

"$jdk/java" -cp "$work/classes:$libs/*" dev.nativeobfuscator.translate.ChaChaVector emit > "$work/native-strings.inc"
case "$(uname -s)" in
    Darwin) platform=darwin ;;
    Linux) platform=linux ;;
    *) echo 'Native vector requires a Linux or macOS C compiler' >&2; exit 1 ;;
esac
for optimization in -O0 -O2 -Os; do
    "${CC:-cc}" -std=c11 "$optimization" -Wall -Wextra -Werror -I"$work" \
        -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$platform" "$here/native-vector.c" -o "$work/vector"
    "$work/vector"
done
