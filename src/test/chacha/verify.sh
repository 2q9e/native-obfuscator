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
