package dev.nativeobfuscator.runtime;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Copied into the protected JAR under an input-specific name. */
public final class NativeRuntime {
    private static final int MAX_LIBRARY_BYTES = 128 * 1024 * 1024;
    public static final int MAX_REGISTRATION_BYTES = 16 * 1024 * 1024;

    static {
        load();
        installStringShare();
    }

    private NativeRuntime() {}

    public static void register(Class<?> declaringClass, int index) {
        String path = new StringBuilder(resourceRoot()).append(resourceName("registration")).append("/").append(index).append(".bin").toString();
        try (InputStream input = resource(path)) {
            byte[] metadata = readUpTo(input, MAX_REGISTRATION_BYTES + 1);
            if (metadata.length == 0 || metadata.length > MAX_REGISTRATION_BYTES)
                throw new IOException("Invalid native registration metadata size");
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(metadata);
            register0(declaringClass, index, metadata, digest);
        } catch (IOException | NoSuchAlgorithmException failure) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError("Cannot load " + path + ": " + failure.getMessage());
            error.initCause(failure);
            throw error;
        }
    }

    private static native void register0(Class<?> declaringClass, int index, byte[] metadata, byte[] digest);

    private static native void installStringShare0(byte[] share, byte[] digest);

    // Implemented by the unencrypted bootstrap stub (loaded from the same target directory). It derives
    // the payload key, authenticates the ciphertext (encrypt-then-MAC) and decrypts it into the direct
    // output buffer, entirely in native code - so the key derivation has no readable-bytecode form here
    // to replay. Throws UnsatisfiedLinkError (failing closed) on bad material or a failed MAC.
    private static native void bootstrap0(byte[] ciphertext, byte[] maskedSeed, byte[] loaderHash,
        byte[] passphrase, byte[] macTag, String targetKey, java.nio.ByteBuffer out);

    // Also implemented by the stub: decrypt and map the payload entirely in memory, then RegisterNatives
    // its entry points on this loader class, so no decrypted library is ever written to disk. Returns
    // true when the payload is live in memory; false to tell the caller to fall back to the temp path
    // (platforms or inputs where in-memory mapping is unavailable).
    private static native boolean inmemory0(byte[] ciphertext, byte[] maskedSeed, byte[] loaderHash,
        byte[] passphrase, byte[] macTag, String targetKey, Class<?> loader, String prefix);

    private static void installStringShare() {
        String path = resourceRoot().concat(resourceName("share"));
        try (InputStream input = NativeRuntime.class.getResourceAsStream(path)) {
            if (input == null) return;
            byte[] share = readUpTo(input, 33);
            try {
                if (share.length != 32) throw new IOException("Invalid native string material size");
                installStringShare0(share, MessageDigest.getInstance("SHA-256").digest(share));
            } finally {
                Arrays.fill(share, (byte) 0);
            }
        } catch (IOException | NoSuchAlgorithmException failure) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError("Cannot load native string material: " + failure.getMessage());
            error.initCause(failure);
            throw error;
        }
    }

    private static void load() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        String platform;
        String binary;
        if (os.startsWith("windows")) {
            platform = "windows";
            binary = "protected.dll";
        } else if (os.equals("linux")) {
            platform = "linux";
            binary = "libprotected.so";
        } else if (os.equals("mac os x") || os.equals("macos") || os.equals("darwin")) {
            platform = "macos";
            binary = "libprotected.dylib";
        } else {
            throw new UnsatisfiedLinkError("Unsupported native target " + os + "/" + arch);
        }
        String machine;
        if (arch.equals("amd64") || arch.equals("x86_64")) machine = "x86_64";
        else if (arch.equals("aarch64") || arch.equals("arm64")) machine = "aarch64";
        else machine = "";
        if (machine.isEmpty())
            throw new UnsatisfiedLinkError("Unsupported native target " + os + "/" + arch);

        // This code runs on the first native call. Avoid linking dynamic
        // string concatenation call sites just to look up the two resources.
        String targetPath = new StringBuilder(machine).append('-').append(platform).append('/').append(binary).toString();
        String libraryPath = resourceRoot().concat(targetPath);
        try {
            byte[] expected;
            try (InputStream sha = resource(libraryPath.concat(".sha256"))) {
                byte[] hex = readUpTo(sha, 65);
                if (hex.length != 64) throw new IOException("Invalid native library checksum length");
                expected = decodeSha256(hex);
            }
            String kernelTool = System.getProperty("nativeobfuscator.integrity.tool");
            Path directory = extractionDirectory();
            directory.toFile().deleteOnExit();
            byte[] maskedSeed = payloadSeed();
            if (maskedSeed != null) {
                // Load the unencrypted stub once; both the in-memory and fallback paths use it.
                String stubResource = resourceRoot().concat(machine).concat("-").concat(platform)
                    .concat("/").concat(binary.replace("protected", "bootstrap"));
                loadBootstrapStub(directory, stubResource);
                // Preferred path: decrypt and map the payload entirely in memory - nothing on disk.
                if (loadInMemory(maskedSeed, libraryPath, targetPath, machine + "-" + platform)) {
                    try {
                        Files.deleteIfExists(directory);
                    } catch (IOException transientCleanup) {
                        // deleteOnExit remains registered as a fallback.
                    }
                    return;
                }
            }
            Path file = directory.resolve(binary);
            try {
                byte[] decrypted = maskedSeed != null
                    ? decryptToBuffer(maskedSeed, libraryPath, targetPath, machine + "-" + platform) : null;
                try (OutputStream output = Files.newOutputStream(file, java.nio.file.StandardOpenOption.CREATE_NEW,
                         java.nio.file.StandardOpenOption.WRITE)) {
                    if (decrypted != null) {
                        try {
                            if (decrypted.length > MAX_LIBRARY_BYTES) throw new IOException("Native resource exceeds size limit");
                            output.write(decrypted);
                        } finally {
                            // Zero the plaintext image the instant it is on disk: it must not survive on
                            // the heap, where a dump of the running JVM could otherwise recover it.
                            Arrays.fill(decrypted, (byte) 0);
                        }
                    } else {
                        try (InputStream input = library(libraryPath, targetPath)) {
                            byte[] buffer = new byte[16384];
                            long total = 0;
                            for (int read; (read = input.read(buffer)) != -1;) {
                                total += read;
                                if (total > MAX_LIBRARY_BYTES) throw new IOException("Native resource exceeds size limit");
                                output.write(buffer, 0, read);
                            }
                        }
                    }
                }
                file.toFile().deleteOnExit();
                if (kernelTool != null) enableKernelIntegrity(kernelTool, file);
                PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
                if (posix != null) posix.setPermissions(PosixFilePermissions.fromString("r--------"));
                verifyExtracted(file, expected);
                try {
                    System.load(file.toAbsolutePath().toString());
                } catch (UnsatisfiedLinkError mappingFailure) {
                    // A noexec or otherwise incompatible filesystem accepts the write but rejects the
                    // executable mapping. Name the incompatible directory so the operator can point the
                    // JVM temporary directory (or an explicit launcher directory) at an exec-capable path.
                    UnsatisfiedLinkError detailed = new UnsatisfiedLinkError("Cannot map native library from "
                        + file.getParent() + " (directory may be mounted noexec): " + mappingFailure.getMessage());
                    detailed.initCause(mappingFailure);
                    throw detailed;
                }
                if (posix != null && kernelTool == null) {
                    // On POSIX an unlinked library stays mapped for this process, so drop the
                    // decrypted image from the filesystem the instant it is loaded. (Windows keeps
                    // the loaded file locked, so it falls back to the delete-on-exit temp above.)
                    try {
                        Files.deleteIfExists(file);
                        Files.deleteIfExists(directory);
                    } catch (IOException transientCleanup) {
                        // deleteOnExit remains registered as a fallback.
                    }
                }
            } catch (IOException | NoSuchAlgorithmException | LinkageError | RuntimeException failure) {
                try {
                    Files.deleteIfExists(file);
                    Files.deleteIfExists(directory);
                } catch (IOException cleanupFailure) {
                    failure.addSuppressed(cleanupFailure);
                }
                throw failure;
            }
        } catch (IOException | NoSuchAlgorithmException | IllegalArgumentException failure) {
            UnsatisfiedLinkError error = new UnsatisfiedLinkError("Cannot load " + libraryPath + ": " + failure.getMessage());
            error.initCause(failure);
            throw error;
        }
    }

    private static Path extractionDirectory() throws IOException {
        String override = System.getProperty("nativeobfuscator.integrity.directory");
        boolean linux = System.getProperty("os.name", "").equalsIgnoreCase("Linux");
        Path parent = selectExtractionParent(override, linux, System.getProperty("java.io.tmpdir"),
            override == null && linux && shmUsableForExec());
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return Files.createTempDirectory(parent, "native-obfuscator-",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        Path directory = Files.createTempDirectory(parent, "native-obfuscator-");
        try {
            AclFileAttributeView acl = Files.getFileAttributeView(directory, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (acl == null) throw new IOException("Cannot restrict native extraction directory access");
            acl.setAcl(Collections.singletonList(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build()));
            return directory;
        } catch (IOException | RuntimeException failure) {
            try {
                Files.deleteIfExists(directory);
            } catch (IOException cleanup) {
                failure.addSuppressed(cleanup);
            }
            throw failure;
        }
    }

    // Choose the directory to extract the native image into. An explicit launcher directory always wins.
    // Otherwise the operator's java.io.tmpdir is honored; a RAM-backed /dev/shm is preferred only when it
    // is usable for an executable mapping. A noexec /dev/shm passes a write check yet rejects the mapping
    // System.load performs, so switching to it would break an ordinary JNI launch the operator configured
    // a working tmpdir for (#9).
    private static Path selectExtractionParent(String override, boolean linux, String tmpdir, boolean shmPreferred) {
        if (override != null) return Paths.get(override);
        if (linux && shmPreferred) return Paths.get("/dev/shm");
        return Paths.get(tmpdir);
    }

    private static boolean shmUsableForExec() {
        Path shm = Paths.get("/dev/shm");
        if (!Files.isDirectory(shm) || !Files.isWritable(shm)) return false;
        try {
            return mountAllowsExec(Files.readAllLines(Paths.get("/proc/self/mountinfo"), StandardCharsets.UTF_8),
                shm.toAbsolutePath().toString());
        } catch (IOException | RuntimeException unknown) {
            return false; // Without a readable mount table, do not override the operator's tmpdir.
        }
    }

    // Decide from /proc/self/mountinfo whether the filesystem backing a directory permits execution. The
    // mount governing the path is the one whose mount point is its longest prefix. An unknown mount is
    // treated as not provably executable, so the caller keeps the operator's directory.
    private static boolean mountAllowsExec(List<String> mountinfoLines, String directoryPath) {
        String best = null;
        boolean bestNoexec = false;
        for (String line : mountinfoLines) {
            int separator = line.indexOf(" - ");
            String head = separator >= 0 ? line.substring(0, separator) : line;
            String[] parts = head.split(" ");
            if (parts.length < 6) continue; // 0:id 1:parent 2:dev 3:root 4:mountPoint 5:options
            String mountPoint = unescapeMountField(parts[4]);
            String prefix = mountPoint.endsWith("/") ? mountPoint : mountPoint + "/";
            if (!directoryPath.equals(mountPoint) && !directoryPath.startsWith(prefix)) continue;
            if (best == null || mountPoint.length() > best.length()) {
                best = mountPoint;
                bestNoexec = hasMountOption(parts[5], "noexec");
            }
        }
        return best != null && !bestNoexec;
    }

    private static boolean hasMountOption(String options, String option) {
        for (String token : options.split(",")) if (token.equals(option)) return true;
        return false;
    }

    private static String unescapeMountField(String field) {
        if (field.indexOf('\\') < 0) return field;
        StringBuilder result = new StringBuilder(field.length());
        for (int i = 0; i < field.length(); i++) {
            char c = field.charAt(i);
            if (c == '\\' && i + 3 < field.length()) {
                try {
                    result.append((char) Integer.parseInt(field.substring(i + 1, i + 4), 8));
                    i += 3;
                    continue;
                } catch (NumberFormatException notOctal) {
                    // Fall through and keep the backslash literally.
                }
            }
            result.append(c);
        }
        return result.toString();
    }

    private static void enableKernelIntegrity(String tool, Path file) throws IOException {
        if (!System.getProperty("os.name").equalsIgnoreCase("Linux") || !Paths.get(tool).isAbsolute())
            throw new IOException("Native kernel integrity requires Linux and an absolute tool path");
        ProcessBuilder builder = new ProcessBuilder(tool, "enable", "--hash-alg=sha256", file.toString())
            .redirectErrorStream(true).redirectOutput(new File("/dev/null"));
        // The kernel-integrity helper is a child of the application and has no need for the application's
        // key; a new ProcessBuilder copies this process's environment, so remove it explicitly (P9).
        builder.environment().remove("NATIVE_OBFUSCATOR_KEY");
        Process process = builder.start();
        try {
            if (!process.waitFor(120, TimeUnit.SECONDS) || process.exitValue() != 0)
                throw new IOException("Could not enable kernel integrity on the extracted native library");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Native kernel integrity was interrupted", interrupted);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    private static void verifyExtracted(Path file, byte[] expected) throws IOException, NoSuchAlgorithmException {
        BasicFileAttributes before = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!before.isRegularFile() || before.size() > MAX_LIBRARY_BYTES)
            throw new IOException("Invalid extracted native library");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        long size = 0;
        try (InputStream input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] buffer = new byte[65536];
            for (int read; (read = input.read(buffer)) != -1;) {
                size += read;
                if (size > before.size()) throw new IOException("Extracted native library changed during verification");
                digest.update(buffer, 0, read);
            }
        }
        BasicFileAttributes after = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!after.isRegularFile() || size != before.size() || size != after.size()
                || !before.lastModifiedTime().equals(after.lastModifiedTime()) || !Objects.equals(before.fileKey(), after.fileKey()))
            throw new IOException("Extracted native library changed during verification");
        if (!MessageDigest.isEqual(expected, digest.digest())) throw new IOException("Native library checksum mismatch");
    }

    private static byte[] decodeSha256(byte[] hex) throws IOException {
        byte[] digest = new byte[32];
        for (int i = 0; i < digest.length; i++) {
            int high = Character.digit(hex[2 * i], 16);
            int low = Character.digit(hex[2 * i + 1], 16);
            if (high < 0 || low < 0) throw new IOException("Invalid native library checksum");
            digest[i] = (byte) (high << 4 | low);
        }
        return digest;
    }

    // When the archive carries an encrypted payload (an embedded seed resource), the stored library is an
    // opaque blob. The unencrypted stub derives the key, authenticates and decrypts it; the key never
    // crosses into the JVM. The seed is masked with this loader's own class hash and the key is bound to
    // that same hash, so tampering with the loader yields the wrong key and decryption fails. Absent the
    // seed resource the payload is the plain image and nothing is decrypted.
    //
    // In-memory path: the stub decrypts and maps the payload and registers its natives on this class,
    // so no decrypted library is written to disk. Returns false when the platform cannot map in memory,
    // so the caller falls back to the temp-file path. The stub must already be loaded.
    private static boolean loadInMemory(byte[] maskedSeed, String path, String target, String targetKey)
            throws IOException {
        byte[] loaderHash = loaderHash();
        byte[] passphrase = passphraseMaterial();
        byte[] macTag = payloadMac(path);
        byte[] data;
        try (InputStream stream = library(path, target)) {
            data = drain(stream);
        }
        try {
            // JNI export prefix of this (renamed) loader class, matching the payload's export names.
            String prefix = "Java_" + NativeRuntime.class.getName().replace("_", "_1").replace('.', '_') + "_";
            return inmemory0(data, maskedSeed, loaderHash, passphrase, macTag, targetKey, NativeRuntime.class, prefix);
        } finally {
            Arrays.fill(data, (byte) 0);
            if (passphrase != null) Arrays.fill(passphrase, (byte) 0);
        }
    }

    // Fallback path: the stub decrypts the payload into an off-heap buffer, which the caller writes to a
    // locked temp file and loads. Used only when in-memory mapping is unavailable. The stub must already
    // be loaded. The key never crosses back into the JVM.
    private static byte[] decryptToBuffer(byte[] maskedSeed, String path, String target, String targetKey)
            throws IOException {
        byte[] loaderHash = loaderHash();
        byte[] passphrase = passphraseMaterial();
        byte[] macTag = payloadMac(path);
        byte[] data;
        try (InputStream stream = library(path, target)) {
            data = drain(stream);
        }
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocateDirect(data.length);
        try {
            bootstrap0(data, maskedSeed, loaderHash, passphrase, macTag, targetKey, out);
            byte[] plaintext = new byte[data.length];
            out.get(plaintext);
            return plaintext;
        } finally {
            Arrays.fill(data, (byte) 0);
            if (passphrase != null) Arrays.fill(passphrase, (byte) 0);
            out.clear();                                 // wipe the off-heap plaintext copy
            while (out.hasRemaining()) out.put((byte) 0);
        }
    }

    // Extract the unencrypted bootstrap stub next to the payload and load it, so its native bootstrap0
    // resolves before the first call. The stub is not secret (it is the one thing that must ship in
    // clear), so it is not decrypted or checksummed here; its integrity is not a cryptographic boundary.
    private static void loadBootstrapStub(Path directory, String resourcePath) throws IOException {
        String name = resourcePath.substring(resourcePath.lastIndexOf('/') + 1);
        Path file = directory.resolve(name);
        try (InputStream input = resource(resourcePath)) {
            byte[] bytes = drain(input);
            try (OutputStream output = Files.newOutputStream(file, java.nio.file.StandardOpenOption.CREATE_NEW,
                    java.nio.file.StandardOpenOption.WRITE)) {
                output.write(bytes);
            }
        }
        file.toFile().deleteOnExit();
        System.load(file.toAbsolutePath().toString());
    }

    private static byte[] payloadMac(String path) throws IOException {
        try (InputStream input = resource(path.concat(".mac"))) {
            byte[] tag = readUpTo(input, 33);
            if (tag.length != 32) throw new IOException("Invalid native payload MAC length");
            return tag;
        }
    }

    // SHA-256 of this loader class's own bytes. The build folds the identical hash into the payload
    // key, so any edit to the loader (to dump the image or skip a check) changes it and decryption fails.
    private static byte[] loaderHash() throws IOException {
        String resource = "/" + NativeRuntime.class.getName().replace('.', '/') + ".class";
        try (InputStream input = NativeRuntime.class.getResourceAsStream(resource)) {
            if (input == null) throw new IOException("Missing loader class resource");
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] chunk = new byte[16384];
            for (int read; (read = input.read(chunk)) != -1;) sha.update(chunk, 0, read);
            return sha.digest();
        } catch (NoSuchAlgorithmException failure) {
            throw new IOException("SHA-256 unavailable for loader hash", failure);
        }
    }

    private static byte[] drain(InputStream input) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[16384];
        long total = 0;
        for (int read; (read = input.read(chunk)) != -1;) {
            total += read;
            if (total > MAX_LIBRARY_BYTES) throw new IOException("Native resource exceeds size limit");
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    // Build-time string hardening. dev.nativeobfuscator.LoaderObfuscation rewrites this loader's
    // revealing string constants (resource names, the payload key label, system-property names) into
    // hex-encoded ciphertext plus a call to decode here, so the bytecode no longer spells the resource
    // scheme out in clear for a decompiler or a grep. The key rides on this class's own per-build name
    // (the loader is renamed Runtime<hex> per build), so the ciphertext differs every build and there is
    // no separate constant to lift; the build folds the identical hash into the payload key, so the
    // obfuscated bytes still verify. It is not cryptographic - a loader must decrypt itself - but it
    // removes the static roadmap and breaks cross-release matching of the loader. decode is invoked only
    // from sites the build rewrites, so it is dormant in an un-obfuscated build.
    private static long stringKey() {
        String name = NativeRuntime.class.getName();
        long hash = 0xcbf29ce484222325L;                 // FNV-1a 64 over the runtime class name
        for (int i = 0; i < name.length(); i++) {
            hash ^= name.charAt(i);
            hash *= 0x100000001b3L;
        }
        return hash ^ passphraseFold();                  // external secret, when the build bound one
    }

    // Optional out-of-artifact secret (--native-key-password). Unlike the class name and the loader
    // bytes, this is never stored in the jar: it is supplied at run time through the environment, so a
    // reader who only has the artifact cannot reproduce the key. Absent (unset or empty), both the
    // string keystream and the payload key fall back byte-for-byte to the self-contained derivation, so
    // builds made without a passphrase are unchanged and nothing here runs for them. Supplied, it is
    // folded identically on the build side; a wrong or missing phrase simply derives the wrong key and
    // decryption fails closed. It raises the ceiling from "recoverable from the file" to "needs a secret
    // the file does not contain"; it is not stored, verified or transmitted anywhere.
    private static byte[] passphraseMaterial() {
        String phrase = System.getenv("NATIVE_OBFUSCATOR_KEY");
        if (phrase == null || phrase.isEmpty()) phrase = System.getProperty("nativeobfuscator.key", "");
        if (phrase.isEmpty()) return null;
        try {
            return MessageDigest.getInstance("SHA-256").digest(phrase.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException unavailable) {
            return null;
        }
    }

    // Folds the 32-byte passphrase digest into one 64-bit word for the string keystream seed. Must
    // match dev.nativeobfuscator.LoaderObfuscation#fold byte for byte.
    private static long passphraseFold() {
        byte[] material = passphraseMaterial();
        if (material == null) return 0L;
        long fold = 0L;
        for (int i = 0; i < material.length; i++) fold ^= (long) (material[i] & 0xff) << (8 * (i % 8));
        return fold;
    }

    private static String decode(String hex) {
        int length = hex.length() / 2;
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++)
            data[i] = (byte) (Character.digit(hex.charAt(2 * i), 16) << 4 | Character.digit(hex.charAt(2 * i + 1), 16));
        long key = stringKey();
        for (int i = 0; i < length; i++) {
            key ^= key << 13;                            // xorshift64 keystream, one step per byte
            key ^= key >>> 7;
            key ^= key << 17;
            data[i] ^= (byte) key;
        }
        return new String(data, StandardCharsets.UTF_8);
    }

    private static byte[] payloadSeed() throws IOException {
        try (InputStream input = NativeRuntime.class.getResourceAsStream(resourceRoot().concat(resourceName("layout")))) {
            if (input == null) return null;
            byte[] seed = readUpTo(input, 9);
            if (seed.length != 8) throw new IOException("Invalid native payload resource length");
            return seed;
        }
    }

    private static InputStream library(String path, String target) throws IOException {
        InputStream bundled = NativeRuntime.class.getResourceAsStream(resourceRoot().concat("libraries.zip"));
        if (bundled == null) return resource(path);
        ZipInputStream zip = new ZipInputStream(bundled);
        try {
            int remaining = MAX_LIBRARY_BYTES;
            for (int count = 0; count < 6; count++) {
                ZipEntry entry = zip.getNextEntry();
                if (entry == null) break;
                long size = entry.getSize();
                if (entry.getMethod() != ZipEntry.STORED || size <= 0 || size > remaining)
                    throw new IOException("Invalid native bundle entry");
                if (entry.getName().equals(target)) return zip;
                zip.closeEntry();
                remaining -= (int) size;
            }
            throw new IOException("Missing native bundle target " + target);
        } catch (IOException | RuntimeException exception) {
            try {
                zip.close();
            } catch (IOException cleanup) {
                exception.addSuppressed(cleanup);
            }
            throw exception;
        }
    }

    private static String resourceRoot() {
        String name = NativeRuntime.class.getName();
        return new StringBuilder("/META-INF/")
            .append(name, name.lastIndexOf('.') + 1, name.length()).append('/').toString();
    }

    // Per-build resource basename derived from this loader's own (per-build) simple class name, so a
    // fixed literal like "layout.bin" is not present in every jar the tool produces and a crack script
    // keyed on that name does not generalise across builds. FNV-1a over simpleName + "/" + label then
    // three xorshift64 rounds, lower-case hex. MUST match PayloadCipher.seedResource byte for byte.
    private static String resourceName(String label) {
        String name = NativeRuntime.class.getName();
        String simple = name.substring(name.lastIndexOf('.') + 1);
        String material = simple.concat("/").concat(label);
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < material.length(); i++) {
            h ^= material.charAt(i);
            h *= 0x100000001b3L;
        }
        h ^= h << 13; h ^= h >>> 7; h ^= h << 17;
        String hex = Long.toHexString(h);
        return "0000000000000000".substring(hex.length()).concat(hex);
    }

    private static InputStream resource(String path) throws IOException {
        InputStream input = NativeRuntime.class.getResourceAsStream(path);
        if (input == null) throw new IOException("Missing native resource " + path);
        return input;
    }

    private static byte[] readUpTo(InputStream input, int limit) throws IOException {
        byte[] bytes = new byte[Math.min(limit, 4096)];
        int length = 0;
        while (length < limit) {
            int count = input.read(bytes, length, bytes.length - length);
            if (count < 0) break;
            if (count == 0) {
                int value = input.read();
                if (value < 0) break;
                bytes[length++] = (byte) value;
            } else {
                length += count;
            }
            if (length == bytes.length && length < limit) bytes = Arrays.copyOf(bytes, Math.min(limit, length * 2));
        }
        return length == bytes.length ? bytes : Arrays.copyOf(bytes, length);
    }
}
