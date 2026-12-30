# Entrypoint-body virtualization

The `minecraft` profile virtualizes the method bodies of Fabric and Quilt entrypoint classes by default.
The entrypoint class keeps its name (the loader still finds it and it still implements its entrypoint
interface), but methods such as `onInitialize` are lowered into the native numeric VM, so your
initialization logic is protected instead of shipping as readable bytecode. Pass
`--minecraft-keep-entrypoints` to restore the old behavior and keep entrypoint classes fully as bytecode.

Mixins, mixin plugins, language adapters, access transformers, and Forge entrypoints are **not**
virtualized — they run in woven or early-loading contexts and stay as bytecode.

## Why it is safe

Every class the tool virtualizes gets a `register(ThisClass.class, id)` call inserted at the head of its
static initializer. The JVM runs a class's static initializer before it can be instantiated or any of its
methods invoked, so when the loader loads the entrypoint class its native methods are bound before
`onInitialize` can run. This is the same mechanism every other virtualized class relies on.

## Proving it

`run.sh` builds this minimal mod, protects it with the `minecraft` profile, and then invokes the
entrypoint through `net.fabricmc.api.ModInitializer` exactly the way Fabric's loader does. It asserts:

1. `onInitialize` was selected for the native VM,
2. `onInitialize` is a `native` method in the protected jar, and
3. the protected entrypoint returns the **same** result as the plain one.

```sh
# from the repository root, after ./gradlew installDist
JAVA_HOME=... NATIVE_OBFUSCATOR_ZIG=/path/to/zig bash examples/entrypoint-vm/run.sh
```

A pure-Java stand-in for `net.fabricmc.api.ModInitializer` lives under `api/`. It is supplied to the tool
as a `--hierarchy-jar` (so the entrypoint's interface resolves and the class is seen as non-serializable)
and is on the harness classpath, but it is **not** packaged into the mod — the real loader provides it at
runtime, just as a Fabric Loom build resolves it from the Minecraft/loader intermediary jars.

## Before you distribute

This harness validates the core mechanism on the build host. It does not launch Minecraft, so before you
post a mod, drop `build/mod-protected.jar` into a real instance on your target loader and confirm it loads
and initializes. If a loader ever rejects a native entrypoint, rebuild with `--minecraft-keep-entrypoints`.
