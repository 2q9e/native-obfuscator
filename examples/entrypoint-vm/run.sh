#!/usr/bin/env bash
# Entrypoint-body virtualization proof.
#
# Builds a minimal Fabric mod whose entrypoint (com.example.evm.ExampleEntrypoint#onInitialize) carries
# real integer logic, protects it with the minecraft profile (entrypoint virtualization is the default),
# then invokes the entrypoint through net.fabricmc.api.ModInitializer exactly the way Fabric's loader does.
# It asserts:
#   1. onInitialize() is a NATIVE method in the protected jar (its body was lowered into the VM), and
#   2. the protected entrypoint produces the SAME RESULT as the plain one when called via the interface.
# Together that proves the native entrypoint dispatches correctly, with its JNI registration bound in time
# by the static initializer the tool injects. (Full in-game validation on your target loader is still the
# final step before you post a mod; this proves the core mechanism on the build host.)
#
# Requires: JAVA_HOME (JDK 21+), and a Zig executable in NATIVE_OBFUSCATOR_ZIG (or on PATH as `zig`) for the
# host native build. Run from anywhere: it resolves the repo root from this script's location.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cd "$root"                       # all java-facing paths below are relative to the repo root

ex="examples/entrypoint-vm"
work="$ex/build"
rm -rf "$work"; mkdir -p "$work/api" "$work/mod" "$work/harness"

JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAR="${JAVA_HOME:+$JAVA_HOME/bin/}jar"
JAVAP="${JAVA_HOME:+$JAVA_HOME/bin/}javap"
ZIG="${NATIVE_OBFUSCATOR_ZIG:-zig}"
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=';';; *) SEP=':';; esac

libdir="build/install/native-obfuscator/lib"
if [ ! -d "$libdir" ]; then
  echo "Build the CLI first from the repo root:  ./gradlew installDist" >&2
  exit 1
fi
tool=("$JAVA" -cp "$libdir/*" dev.nativeobfuscator.Main)

echo "== compile =="
"$JAVAC" -d "$work/api" "$ex/api/net/fabricmc/api/ModInitializer.java"
"$JAVAC" -cp "$work/api" -d "$work/mod" $(find "$ex/mod" -name '*.java')
"$JAVAC" -cp "$work/api" -d "$work/harness" "$ex/harness/Harness.java"
cp "$ex/mod/fabric.mod.json" "$work/mod/fabric.mod.json"

echo "== package plain mod jar + loader-api hierarchy jar =="
( cd "$work/mod" && "$JAR" cf "../mod-plain.jar" . )
# The loader API (net.fabricmc.api.ModInitializer) is provided at runtime, not shipped in the mod. Give it
# to the tool as a hierarchy jar so it can resolve the entrypoint's interface and see the class is not
# serializable - exactly what a Fabric Loom build does with the Minecraft/loader intermediary jars.
( cd "$work/api" && "$JAR" cf "../api.jar" . )

echo "== protect (minecraft profile; entrypoint virtualization is the default) =="
"${tool[@]}" protect \
  --input "$work/mod-plain.jar" --output "$work/mod-protected.jar" \
  --application-profile minecraft \
  --hierarchy-jar "$work/api.jar" \
  --include-regex 'com/example/evm/.+' \
  --native-vm-seed 20260130 \
  --zig "$ZIG" > "$work/protect.log" 2>&1 || { cat "$work/protect.log"; exit 1; }

echo "== assert onInitialize() was selected for the native VM =="
if ! grep -q '"com/example/evm/ExampleEntrypoint#onInitialize()V","result":"native-vm-selected"' "$work/protect.log"; then
  echo "FAIL: onInitialize was not virtualized. Protection log decisions:" >&2
  grep -E 'ExampleEntrypoint#' "$work/protect.log" >&2 || true
  exit 1
fi

echo "== assert onInitialize() is a NATIVE method in the protected jar =="
rm -rf "$work/inspect"; mkdir -p "$work/inspect"
( cd "$work/inspect" && "$JAR" xf "../mod-protected.jar" com/example/evm/ExampleEntrypoint.class )
if ! "$JAVAP" -p -c "$work/inspect/com/example/evm/ExampleEntrypoint.class" | grep -qE 'native .*onInitialize'; then
  echo "FAIL: onInitialize is not native in the protected jar:" >&2
  "$JAVAP" -p "$work/inspect/com/example/evm/ExampleEntrypoint.class" >&2
  exit 1
fi

echo "== run the entrypoint via ModInitializer: plain vs protected =="
plain="$("$JAVA" -cp "$work/mod-plain.jar$SEP$work/api$SEP$work/harness" Harness | sed -n 's/^RESULT=//p')"
prot="$("$JAVA" -cp "$work/mod-protected.jar$SEP$work/api$SEP$work/harness" Harness | sed -n 's/^RESULT=//p')"
echo "   plain     RESULT=$plain"
echo "   protected RESULT=$prot   (native onInitialize, dispatched through net.fabricmc.api.ModInitializer)"

if [ -z "$plain" ] || [ "$plain" != "$prot" ]; then
  echo "FAIL: protected result ($prot) does not match plain result ($plain)" >&2
  exit 1
fi

echo
echo "PASS: the native-virtualized Fabric entrypoint ran correctly when invoked through ModInitializer."
echo "      Drop $work/mod-protected.jar into a real Minecraft instance to confirm it loads under"
echo "      your target loader before you distribute a mod."
