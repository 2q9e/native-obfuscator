# Native Obfuscator Gradle plugin

Build the CLI distribution with `./gradlew installDist` from the Native Obfuscator repository. Use Gradle 9.3.1 with a JDK 21 or newer for the consumer build. The plugin runs the installed CLI's `harden` command using the Gradle JVM. The task publishes the protected JAR after structural verification succeeds.

The plugin JAR includes the [Apache License 2.0](../LICENSE) and [NOTICE](../NOTICE) at `META-INF/LICENSE` and `META-INF/NOTICE`.

Include this directory in the consumer project's `settings.gradle`.

```groovy
pluginManagement {
    includeBuild('/path/to/native-obfuscator/gradle-plugin')
}
```

Apply and configure the plugin in `build.gradle`.

```groovy
plugins {
    id 'java'
    id 'dev.nativeobfuscator'
}

tasks.named('protectJar') {
    installationDirectory.set(file('/path/to/native-obfuscator/build/install/native-obfuscator'))
    configFile.set(layout.projectDirectory.file('native-protect.json'))
    outputJar.set(layout.buildDirectory.file('libs/app-protected.jar'))
}
```

Put CLI settings such as selectors, native targets, and compiler paths in `native-protect.json`.

```json
{
  "selection": {
    "include": ["example/Kernel#mix(II)I"]
  },
  "padding": {
    "mode": "off"
  }
}
```

Run `./gradlew protectJar`. The task uses the Java plugin's `jar` output by default, and the default destination is `build/native-obfuscator/protected.jar`. The task supplies the CLI's input and output paths. Paths in the JSON settings are relative to the Gradle project directory. Use settings supported by `harden` and omit dry-run options. Staging requires plain native images and a self-contained loader. Omit native passphrase and payload encryption settings from the task configuration.

Use `configOverlays` to share one base file across builds. Files are applied
in the order listed, after `configFile`.

```groovy
tasks.named('protectJar') {
    configOverlays.add(layout.projectDirectory.file('native-release.json'))
}
```

For a Fabric build, enable the Minecraft profile and set the task's `inputJar`
to Loom's remapped archive. Using the archive provider adds the task dependency.

```groovy
tasks.named('protectJar') {
    applicationProfile.set('minecraft')
    inputJar.set(tasks.named('remapJar').flatMap { it.archiveFile })
}
```

The task runs when requested or when another task consumes its output provider. Native compilers, environment settings, and additional files referenced by JSON can affect the result, so the task runs on each invocation. Build and test the protected JAR against the target runtime before release.
