# Build dependency inventory

| Component | Version | Use | License |
| --- | --- | --- | --- |
| [ASM core, tree, analysis, commons](https://asm.ow2.io/license.html) | 9.9 | Read, verify and rewrite classfiles | BSD-3-Clause |
| [Gson](https://github.com/google/gson/blob/gson-parent-2.13.2/LICENSE) | 2.13.2 | JSON mod metadata and CLI reports | Apache-2.0 |
| [Error Prone Annotations](https://github.com/google/error-prone/blob/v2.41.0/COPYING) | 2.41.0 | Transitively used by Gson | Apache-2.0 |
| [Tomlj](https://github.com/tomlj/tomlj/blob/2.2.0/LICENSE) | 2.2.0 | Forge and NeoForge TOML mod metadata | Apache-2.0 |
| [ANTLR 4 Runtime](https://github.com/antlr/antlr4/blob/4.13.2/LICENSE.txt) | 4.13.2 | Bundled inside Tomlj | BSD-3-Clause |
| [JDK](https://openjdk.org/legal/gplv2+ce.html) | 21 or 25 | Java compiler, runtime, installed JNI header | OpenJDK GPL-2.0 with Classpath Exception |
| [Gradle](https://github.com/gradle/gradle/blob/v9.3.1/LICENSE) | 9.3.1 | Locally installed build tool | Apache-2.0 |
| [Zig](https://github.com/ziglang/zig/blob/0.15.2/LICENSE) | 0.15.2 tested | Optional toolchain for cross-compiling and linking | MIT plus bundled components |
| [LLVM and Clang](https://llvm.org/LICENSE.txt) | 23.1.4 tested | Optional build-time protection | Apache-2.0 with LLVM exception |

The original Native Obfuscator source, launchers, and tests are governed by the
project's [Apache License 2.0](../LICENSE) and [NOTICE](../NOTICE) and any applicable written agreement. The installed CLI ships the ASM, Gson, Error Prone
Annotations, and Tomlj libraries in separate JARs with their [license texts](../licenses).
Gradle, the JDK, and the native toolchains are installed separately.

The root Gradle build verifies resolved Maven dependencies and POMs against
the SHA-256 digests in [verification-metadata.xml](../gradle/verification-metadata.xml).
When updating dependencies, review the changed digests against the published
artifacts before committing regenerated metadata.

GitHub Actions uses Maven Central by default. On an HTTP 429 from Central,
it retries once through the [Google Cloud Maven Central mirror](https://docs.cloud.google.com/docs/buildpacks/java#google-cloud-hosted-maven-central-mirror)
with the same verification metadata. Other build failures propagate immediately.
