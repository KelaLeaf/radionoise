package dev.radionoise;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** 按服务端下发的文件索引组装资源包目录。 */
final class ResourcePackIndex {
    /** `changed` 小于 0 表示失败，`error` 说明原因。 */
    record Result(int changed, String error) {}

    private ResourcePackIndex() {}

    static Result materialize(Path indexFile, Path cacheDir, Path packDirectory) {
        try {
            Path root = packDirectory.toAbsolutePath().normalize();
            JsonObject index = JsonParser.parseString(Files.readString(indexFile)).getAsJsonObject();
            if (index.get("format").getAsInt() != 1) {
                return new Result(-1, "format is not 1");
            }
            JsonArray files = index.getAsJsonArray("files");
            List<Path> targets = new ArrayList<>();
            List<Path> sources = new ArrayList<>();
            boolean hasMetadata = false;
            for (JsonElement element : files) {
                JsonObject file = element.getAsJsonObject();
                String text = file.get("path").getAsString();
                String blob = file.get("blob").getAsString();
                Path relative = safeRelative(text);
                if (relative == null || !isBlobHex(blob)) {
                    return new Result(-1, "bad entry: path=" + text + " blob=" + blob);
                }
                Path target = root.resolve(relative).normalize();
                if (!target.startsWith(root)) {
                    return new Result(-1, "entry escapes directory: " + text);
                }
                Path source = cacheDir.resolve(blob);
                if (!Files.isRegularFile(source)) {
                    return new Result(-1, "blob is missing from cache: " + blob);
                }
                if (relative.toString().equals("pack.mcmeta")) {
                    hasMetadata = true;
                }
                targets.add(target);
                sources.add(source);
            }
            if (!hasMetadata) {
                return new Result(-1, "index has no pack.mcmeta");
            }
            int changed = 0;
            for (int i = 0; i < targets.size(); i++) {
                Path target = targets.get(i);
                Path source = sources.get(i);
                if (Files.isRegularFile(target) && Files.size(target) == Files.size(source)) {
                    continue;
                }
                Files.createDirectories(target.getParent());
                Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING);
                changed++;
            }
            return new Result(changed, null);
        } catch (IOException | RuntimeException error) {
            return new Result(-1, "cannot read index: " + error.getMessage());
        }
    }

    static void deleteTree(Path entry) throws IOException {
        if (!Files.exists(entry)) {
            return;
        }
        if (Files.isDirectory(entry)) {
            try (var walk = Files.walk(entry)) {
                for (Path path : walk.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        } else {
            Files.deleteIfExists(entry);
        }
    }

    private static Path safeRelative(String text) {
        if (text.isEmpty() || text.startsWith("/") || text.contains("\\")
                || text.contains("..") || text.contains(":")) {
            return null;
        }
        Path relative = Path.of(text).normalize();
        if (relative.isAbsolute() || relative.startsWith("..") || relative.getNameCount() == 0) {
            return null;
        }
        return relative;
    }

    private static boolean isBlobHex(String blob) {
        if (blob.length() != 64) {
            return false;
        }
        for (int i = 0; i < blob.length(); i++) {
            char c = blob.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }
}
