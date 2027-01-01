package dev.nativeobfuscator;

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.TimeUnit;

final class ZigToolchain {
    static final String VERSION = "0.15.2";
    private record Pin(long bytes, String sha256) {}
    private static final Map<NativeTarget, Pin> PINS = Map.of(
        NativeTarget.LINUX_X64, new Pin(53733924, "02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239"),
        NativeTarget.LINUX_ARM64, new Pin(49471996, "958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f"),
        NativeTarget.MACOS_X64, new Pin(55800460, "375b6909fc1495d16fc2c7db9538f707456bfc3373b14ee83fdd3e22b3d43f7f"),
        NativeTarget.MACOS_ARM64, new Pin(50635984, "3cc2bab367e185cdfb27501c4b30b1b0653c28d9f73df8dc91488e66ece5fa6b"),
        NativeTarget.WINDOWS_X64, new Pin(92614574, "3a0ed1e8799a2f8ce2a6e6290a9ff22e6906f8227865911fb7ddedc3cc14cb0c"),
        NativeTarget.WINDOWS_ARM64, new Pin(88464585, "b926465f8872bf983422257cd9ec248bb2b270996fbe8d57872cca13b56fc370"));

    private ZigToolchain() {}

    static Path install(Path cache, Path source) throws IOException {
        try {
            return installChecked(cache, source);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Zig installation interrupted", interrupted);
        }
    }

    private static Path installChecked(Path cache, Path source) throws IOException, InterruptedException {
        NativeTarget host = NativeTarget.host();
        Pin pin = PINS.get(host);
        boolean windows = host.key.endsWith("-windows");
        String distribution = "zig-" + host.key + "-" + VERSION;
        String archiveName = distribution + (windows ? ".zip" : ".tar.xz");
        String executable = windows ? "zig.exe" : "zig";
        if (!Files.exists(cache, LinkOption.NOFOLLOW_LINKS)) {
            if (cache.getFileSystem().supportedFileAttributeViews().contains("posix"))
                Files.createDirectories(cache, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
            else Files.createDirectories(cache);
        }
        if (!Files.isDirectory(cache, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Zig cache must be a directory");
        var permissions = Files.getFileAttributeView(cache, java.nio.file.attribute.PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (permissions != null && !permissions.readAttributes().permissions().equals(PosixFilePermissions.fromString("rwx------")))
            throw new IOException("Zig cache directory requires mode 0700");
        Path destination = cache.resolve(distribution);
        Path lock = cache.resolve(distribution + ".lock");
        try (var channel = FileChannel.open(lock, StandardOpenOption.WRITE, StandardOpenOption.CREATE, LinkOption.NOFOLLOW_LINKS);
             var held = channel.lock()) {
            if (!held.isValid()) throw new IOException("Could not lock the Zig cache");
            if (source == null && Files.exists(destination, LinkOption.NOFOLLOW_LINKS))
                return cached(destination, executable, pin);
            Path work = Files.createTempDirectory(cache, ".zig-install-");
            try {
                Path archive = work.resolve(archiveName);
                if (source == null) download(archiveName, archive, pin, windows);
                else {
                    if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Zig archive must be a regular file");
                    try (var input = Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS)) {
                        copyPinned(input, archive, pin);
                    }
                }
                if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) return cached(destination, executable, pin);
                extract(archive, work, windows);
                Path staged = work.resolve(distribution);
                Files.writeString(staged.resolve(".native-obfuscator-sha256"), pin.sha256(), StandardOpenOption.CREATE_NEW);
                cached(staged, executable, pin);
                Files.move(staged, destination, StandardCopyOption.ATOMIC_MOVE);
                return destination.resolve(executable);
            } finally {
                try (var entries = Files.walk(work)) {
                    for (Path entry : entries.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(entry);
                }
            }
        }
    }

    private static Path cached(Path directory, String executable, Pin pin) throws IOException {
        Path binary = directory.resolve(executable);
        Path receipt = directory.resolve(".native-obfuscator-sha256");
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
                || !Files.isDirectory(directory.resolve("lib"), LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(binary, LinkOption.NOFOLLOW_LINKS) || !Files.isExecutable(binary)
                || !Files.isRegularFile(receipt, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Zig cache installation is incomplete: " + directory);
        try (var input = Files.newInputStream(receipt, LinkOption.NOFOLLOW_LINKS)) {
            if (!new String(input.readNBytes(65), java.nio.charset.StandardCharsets.US_ASCII).equals(pin.sha256()))
                throw new IOException("Zig cache installation has an invalid archive receipt: " + directory);
        }
        return binary;
    }

    private static void download(String archiveName, Path destination, Pin pin, boolean windows)
            throws IOException, InterruptedException {
        Path downloaded = destination.resolveSibling("download.part");
        var builder = new ProcessBuilder(windows ? "curl.exe" : "curl", "-q", "--fail", "--silent", "--show-error",
            "--proto", "=https", "--connect-timeout", "10", "--max-time", "180", "--max-filesize",
            Long.toString(pin.bytes()), "--output", downloaded.toString(), "https://ziglang.org/download/" + VERSION + "/" + archiveName)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.INHERIT);
        run(builder, "Downloading the pinned Zig archive", 190);
        try (var input = Files.newInputStream(downloaded, LinkOption.NOFOLLOW_LINKS)) {
            copyPinned(input, destination, pin);
        }
        Files.delete(downloaded);
    }

    private static void copyPinned(InputStream input, Path destination, Pin pin) throws IOException {
        var digest = Archive.sha256();
        long deadline = System.nanoTime() + Duration.ofMinutes(3).toNanos();
        long size = 0;
        try (var output = Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            byte[] buffer = new byte[65536];
            for (int count; (count = input.read(buffer)) != -1;) {
                size += count;
                if (System.nanoTime() - deadline >= 0) throw new IOException("Zig archive transfer timed out");
                if (size > pin.bytes()) throw new IOException("Zig archive exceeds pinned size");
                digest.update(buffer, 0, count);
                output.write(buffer, 0, count);
            }
        }
        if (size != pin.bytes() || !HexFormat.of().formatHex(digest.digest()).equals(pin.sha256()))
            throw new IOException("Zig archive length or SHA-256 differs from the pinned release");
    }

    private static void extract(Path archive, Path work, boolean windows) throws IOException, InterruptedException {
        var builder = new ProcessBuilder(windows ? "tar.exe" : "tar", "-xf", archive.toString(), "-C", work.toString())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.INHERIT);
        builder.environment().remove("TAR_OPTIONS");
        run(builder, "Unpacking the pinned Zig archive", 120);
    }

    private static void run(ProcessBuilder builder, String stage, int timeout) throws IOException, InterruptedException {
        Subprocesses.withoutApplicationCredentials(builder);
        Process process = builder.start();
        try {
            if (!process.waitFor(timeout, TimeUnit.SECONDS)) throw new IOException(stage + " timed out");
            if (process.exitValue() != 0) throw new IOException(stage + " failed (exit " + process.exitValue() + ")");
        } finally {
            if (process.isAlive()) process.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
        }
    }
}
