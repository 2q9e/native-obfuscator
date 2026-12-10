package dev.nativeobfuscator;

import com.google.gson.Gson;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Launches the private snapshot actually covered by the publisher's signature. */
final class VerifiedLaunch {
    private static final Set<String> INJECTION_ENV = Set.of("CLASSPATH", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS", "JAVA_OPTS", "NATIVE_OBFUSCATOR_OPTS", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH");
    private static final Set<PosixFilePermission> WORKSPACE_PERMISSIONS = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> SNAPSHOT_PERMISSIONS = PosixFilePermissions.fromString("r--------");

    private VerifiedLaunch() {}

    record Policy(ArtifactAttestation.Trust trust, Path inventory, String pin, Long minimumSequence,
            String jarPublisher, Path snapshotDirectory, Path kernelTool, int interval, boolean json) {}

    static int run(Path source, Policy policy, List<String> arguments) throws IOException, InterruptedException {
        try {
            return runChecked(source, policy, arguments);
        } catch (IOException failure) {
            if (!policy.json()) throw failure;
            var detail = failure instanceof IntegrityFailure report ? report
                : new IntegrityFailure("launch", "workspace-or-process", source, failure);
            System.err.println(new Gson().toJson(new Report("integrity-failure", detail.phase, detail.check,
                String.valueOf(detail.subject.getFileName()), detail.getCause().getMessage())));
            return 1;
        }
    }

    private static int runChecked(Path source, Policy policy, List<String> arguments)
            throws IOException, InterruptedException {
        KernelSnapshot kernel = policy.kernelTool() == null ? null : KernelSnapshot.open(policy.kernelTool());
        try (var workspace = new Workspace(privateWorkspace(policy.snapshotDirectory()))) {
            LaunchSet prepared;
            try {
                prepared = policy.inventory() == null ? standalone(source, policy, workspace.path(), kernel)
                    : bundle(source, policy, workspace.path(), kernel);
                prepared.verifyDirectory(workspace, "startup");
            } catch (IntegrityFailure failure) {
                throw failure;
            } catch (IOException failure) {
                throw new IntegrityFailure("startup", "release-authentication", source, failure);
            }
            System.err.println(prepared.confirmation());
            return launch(prepared, workspace, kernel, policy.interval(), arguments);
        }
    }

    private static LaunchSet standalone(Path source, Policy policy, Path workspace, KernelSnapshot kernel)
            throws IOException, InterruptedException {
        String name = "application.jar";
        Path snapshot = workspace.resolve(name);
        var verified = ArtifactAttestation.verifyAndCopy(source, policy.trust(), policy.pin(), snapshot, Archive.FILE_SIZE_LIMIT);
        var staged = stage(snapshot, verified, policy.jarPublisher(), kernel);
        VerifiedClasspath.verify(workspace, name, Set.of(name), false);
        return new LaunchSet(snapshot, List.of(staged), "Verified launch SHA-256 " + verified.sha256());
    }

    private static LaunchSet bundle(Path source, Policy policy, Path workspace, KernelSnapshot kernel)
            throws IOException, InterruptedException {
        Path manifestSnapshot = workspace.resolve("release.json");
        var verified = ArtifactAttestation.verifyAndCopy(policy.inventory(), policy.trust(), policy.pin(), manifestSnapshot,
            ReleaseManifest.MAX_MANIFEST_BYTES);
        var inventorySnapshot = stage(manifestSnapshot, verified, null, kernel);
        var inventory = ReleaseManifest.read(manifestSnapshot);
        if (policy.minimumSequence() != null && (inventory.sequence() == null
                || inventory.sequence() < policy.minimumSequence())) {
            throw new IntegrityFailure("startup", "release-sequence", manifestSnapshot,
                new IOException("Signed release sequence is missing or below the trusted minimum " + policy.minimumSequence()));
        }
        var artifacts = inventory.artifacts();
        String main = source.getFileName() == null ? "" : source.getFileName().toString();
        if (!artifacts.containsKey(main))
            throw new IOException("Main JAR is absent from the signed release inventory: " + main);
        for (String name : artifacts.keySet()) VerifiedClasspath.requireName(name);
        var snapshots = new ArrayList<Snapshot>();
        snapshots.add(inventorySnapshot);
        for (var artifact : artifacts.values()) {
            Path path = source.resolveSibling(artifact.name());
            Path snapshot = workspace.resolve(artifact.name());
            ArtifactAttestation.Result identity;
            try {
                identity = ArtifactAttestation.copyVerified(path, artifact.identity(), snapshot);
            } catch (IOException failure) {
                throw new IntegrityFailure("startup", "release-member", path, failure);
            }
            snapshots.add(stage(snapshot, identity, policy.jarPublisher(), kernel));
        }
        VerifiedClasspath.verify(workspace, main, artifacts.keySet(), true);
        return new LaunchSet(workspace.resolve(main), List.copyOf(snapshots),
            "Verified launch inventory SHA-256 " + verified.sha256());
    }

    private static Snapshot stage(Path path, ArtifactAttestation.Result identity, String publisher, KernelSnapshot kernel)
            throws IOException, InterruptedException {
        String measurement = null;
        try {
            if (kernel != null) measurement = kernel.protect(path, identity);
            protectSnapshot(path);
        } catch (IOException failure) {
            throw new IntegrityFailure("startup", "snapshot-protection", path, failure);
        }
        if (publisher != null) {
            try {
                JarPublisher.verify(path, publisher);
            } catch (IOException failure) {
                throw new IntegrityFailure("startup", "jar-publisher", path, failure);
            }
        }
        return new Snapshot(path, identity, Metadata.read(path, false), measurement);
    }

    private record Report(String status, String phase, String check, String path, String reason) {}

    private static final class IntegrityFailure extends IOException {
        private final String phase;
        private final String check;
        private final Path subject;

        private IntegrityFailure(String phase, String check, Path subject, Throwable failure) {
            super((phase.equals("runtime") ? "Runtime integrity check failed for " : "Verified launch rejected ")
                + subject.getFileName() + ": " + failure.getMessage(), failure);
            this.phase = phase;
            this.check = check;
            this.subject = subject;
        }
    }

    private static void protectSnapshot(Path snapshot) throws IOException {
        if (Files.getFileAttributeView(snapshot, PosixFileAttributeView.class) != null)
            Files.setPosixFilePermissions(snapshot, SNAPSHOT_PERMISSIONS);
        else
            requireOwnerOnlyAcl(Files.getFileAttributeView(snapshot, AclFileAttributeView.class));
    }

    private record Metadata(UserPrincipal owner, GroupPrincipal group, Object fileKey, List<AclEntry> acl) {
        static Metadata read(Path path, boolean directory) throws IOException {
            var posix = Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (posix != null) {
                var attributes = posix.readAttributes();
                requireType(attributes, directory);
                var permissions = directory ? WORKSPACE_PERMISSIONS : SNAPSHOT_PERMISSIONS;
                if (!attributes.permissions().equals(permissions))
                    throw new IOException("Private snapshot permissions changed");
                return new Metadata(attributes.owner(), attributes.group(), attributes.fileKey(), List.of());
            }
            var acl = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            requireOwnerOnlyAcl(acl);
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            requireType(attributes, directory);
            return new Metadata(acl.getOwner(), null, attributes.fileKey(), List.copyOf(acl.getAcl()));
        }

        private static void requireType(BasicFileAttributes attributes, boolean directory) throws IOException {
            if (directory ? !attributes.isDirectory() : !attributes.isRegularFile())
                throw new IOException("Invalid private snapshot filesystem entry type");
        }
    }

    private record Snapshot(Path path, ArtifactAttestation.Result identity, Metadata metadata, String measurement) {
        void verify(KernelSnapshot kernel) throws IOException, InterruptedException {
            try {
                var before = Metadata.read(path, false);
                if (!Objects.equals(before.owner(), metadata.owner()) || !Objects.equals(before.group(), metadata.group())
                        || !before.acl().equals(metadata.acl()))
                    throw new IOException("Private snapshot owner, group or ACL changed");
                if (kernel == null) ArtifactAttestation.verifyContents(path, identity);
                else kernel.requireMeasurement(path, measurement);
                if (!before.equals(metadata) || !before.equals(Metadata.read(path, false)))
                    throw new IOException("Private snapshot identity changed");
            } catch (IOException | SecurityException failure) {
                throw new IntegrityFailure("runtime", "snapshot", path, failure);
            }
        }
    }

    private record LaunchSet(Path executable, List<Snapshot> snapshots, String confirmation) {
        void verifyDirectory(Workspace workspace, String phase) throws IOException {
            try {
                workspace.requireOriginalDirectory();
                if (!workspace.metadata().equals(Metadata.read(workspace.path(), true)))
                    throw new IOException("Private snapshot directory owner, group or ACL changed");
                var expected = new HashSet<Path>();
                for (Snapshot snapshot : snapshots) expected.add(snapshot.path());
                try (var entries = Files.newDirectoryStream(workspace.path())) {
                    for (Path entry : entries) {
                        if (!expected.remove(entry))
                            throw new IOException("Unexpected private snapshot entry: " + entry.getFileName());
                    }
                }
                if (!expected.isEmpty())
                    throw new IOException("Missing private snapshot entry: " + expected.iterator().next().getFileName());
            } catch (IOException | SecurityException failure) {
                throw new IntegrityFailure(phase, "directory", workspace.path(), failure);
            }
        }

        void verify(Workspace workspace, KernelSnapshot kernel) throws IOException, InterruptedException {
            verifyDirectory(workspace, "runtime");
            for (Snapshot snapshot : snapshots) snapshot.verify(kernel);
            verifyDirectory(workspace, "runtime");
        }
    }

    private record Workspace(Path path, Metadata metadata) implements AutoCloseable {
        Workspace(Path path) throws IOException {
            this(path, Metadata.read(path, true));
        }

        void requireOriginalDirectory() throws IOException {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isDirectory() || !Objects.equals(metadata.fileKey(), attributes.fileKey()))
                throw new IOException("Private snapshot directory was replaced");
        }

        @Override
        public synchronized void close() throws IOException {
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return;
            requireOriginalDirectory();
            try (var entries = Files.newDirectoryStream(path)) {
                for (Path entry : entries) Files.deleteIfExists(entry);
            }
            Files.deleteIfExists(path);
        }
    }

    private static Path privateWorkspace(Path parent) throws IOException {
        Path temporary = (parent == null ? Path.of(System.getProperty("java.io.tmpdir")) : parent).toRealPath();
        if (Files.getFileStore(temporary).supportsFileAttributeView("posix"))
            return Files.createTempDirectory(temporary, "native-obfuscator-launch-",
                PosixFilePermissions.asFileAttribute(WORKSPACE_PERMISSIONS));
        if (!Files.getFileStore(temporary).supportsFileAttributeView("acl"))
            throw new IOException("Verified launch requires a filesystem with POSIX permissions or ACLs");
        Path workspace = Files.createTempDirectory(temporary, "native-obfuscator-launch-");
        try {
            var acl = Files.getFileAttributeView(workspace, AclFileAttributeView.class);
            acl.setAcl(List.of(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                .setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT).build()));
            requireOwnerOnlyAcl(acl);
            return workspace;
        } catch (IOException | RuntimeException failure) {
            Files.deleteIfExists(workspace);
            throw failure;
        }
    }

    private static void requireOwnerOnlyAcl(AclFileAttributeView acl) throws IOException {
        if (acl == null) throw new IOException("Verified launch cannot enforce access to the snapshot");
        var owner = acl.getOwner();
        if (acl.getAcl().stream().anyMatch(entry -> entry.type() == AclEntryType.ALLOW
                && !entry.principal().equals(owner)))
            throw new IOException("Verified launch requires an owner-only snapshot ACL");
    }

    private static int launch(LaunchSet prepared, Workspace workspace, KernelSnapshot kernel, int integrityInterval,
            List<String> arguments)
            throws IOException, InterruptedException {
        boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
        Path java = Path.of(System.getProperty("java.home"), "bin", windows ? "java.exe" : "java");
        var command = new ArrayList<>(List.of(java.toString(), "-Xverify:all", "--enable-native-access=ALL-UNNAMED"));
        if (kernel != null) {
            command.add("-Dnativeobfuscator.integrity.tool=" + kernel.tool());
            command.add("-Dnativeobfuscator.integrity.directory=" + workspace.path().getParent());
        }
        command.addAll(List.of("-jar", prepared.executable().toString()));
        command.addAll(arguments);
        var builder = new ProcessBuilder(command).inheritIO();
        builder.environment().keySet().removeIf(name -> {
            String upper = name.toUpperCase(Locale.ROOT);
            return INJECTION_ENV.contains(upper) || upper.startsWith("DYLD_");
        });
        Process child = builder.start();
        Thread cleanup = new Thread(() -> {
            child.destroyForcibly();
            try {
                if (child.waitFor(5, TimeUnit.SECONDS)) workspace.close();
            } catch (IOException failure) {
                System.err.println("Could not remove verified launch snapshot: " + failure.getMessage());
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }, "verified-launch-cleanup");
        Runtime.getRuntime().addShutdownHook(cleanup);
        try {
            while (true) {
                boolean exited = child.waitFor(integrityInterval, TimeUnit.SECONDS);
                prepared.verify(workspace, kernel);
                if (exited) return child.exitValue();
            }
        } finally {
            try {
                if (child.isAlive()) {
                    child.destroyForcibly();
                    child.waitFor(5, TimeUnit.SECONDS);
                }
            } finally {
                Runtime.getRuntime().removeShutdownHook(cleanup);
            }
        }
    }
}
