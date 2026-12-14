# Native Frame Meter for Fabric

Native Frame Meter is a client-side Minecraft 1.21.11 mod that displays average FPS and 1% low FPS in the top-left corner while you play. The HUD collects 120 frame intervals at a time and calls the native statistics method once per complete batch. The 1% low is the reciprocal of the mean of the two slowest intervals in that batch. Gaps longer than a second reset the sample window. The HUD uses a client Mixin and can run alongside the regular Sodium JAR.

## Build and protect the mod

Use JDK 21 and a C compiler. Run from the repository root.

```sh
./gradlew installDist
./gradlew -p examples/fabric-frame-meter remapJar

mod=examples/fabric-frame-meter/build/libs/native-frame-meter-1.0.0
build/install/native-obfuscator/bin/native-obfuscator protect \
  --input "$mod.jar" --output "$mod-protected.jar" \
  --application-profile minecraft \
  --include 'example/framemeter/FrameStats#summarize([J)J' \
  --analysis-resistance balanced --analysis-seed 42
```

The selection converts `FrameStats.summarize` after Loom remaps the mod. Fabric metadata and the HUD Mixin remain available to the loader. Change the seed to generate another layout. Add `--target all --zig /path/to/zig` to package the six supported native targets in one JAR. The command shown builds for the local Linux host by default.

The remapped ARM64 Linux test JAR was 3,790 bytes and the single-target protected JAR was 23,256 bytes. The protected JAR includes the native payload, registration data, and the Balanced profile resources. Two protection runs with seed 42 produced identical JARs.

## Run alongside Sodium

1. Create a Minecraft 1.21.11 client instance with Fabric Loader 0.18.4 and Java 21. [Fabric installer](https://fabricmc.net/use/installer/)
2. Put `native-frame-meter-1.0.0-protected.jar` and the official Sodium Fabric JAR in the instance's `mods/` directory. Use only the protected variant of the frame meter. [Sodium 0.8.14 for Fabric 1.21.11](https://modrinth.com/mod/sodium/version/rkdTcxoT)
3. Add `--enable-native-access=ALL-UNNAMED` to the launcher's JVM arguments. Open a world with the HUD visible and wait for the first batch of 120 frames.

The protected JAR was verified in a local Minecraft 1.21.11 world on Linux ARM64 with Fabric Loader 0.18.4, Java 21, and Sodium 0.8.14. The JVM registered the native statistics method during HUD rendering.

## Verify the native method

The smoke test checks the original and protected JARs against a sort-based reference using 253 frame-time inputs, including ties, extreme intervals, and randomized cases. It also requires the protected method to have the JVM native modifier.

```sh
smoke=examples/fabric-frame-meter/build/smoke
mkdir -p "$smoke"
javac --release 21 -cp "$mod.jar" -d "$smoke" \
  examples/fabric-frame-meter/smoke/FrameStatsSmoke.java
java -Xcheck:jni -cp "$smoke:$mod.jar" FrameStatsSmoke false
java -Xcheck:jni --enable-native-access=ALL-UNNAMED \
  -cp "$smoke:$mod-protected.jar" FrameStatsSmoke true
```
