package com.owasp.poc.service;

import org.springframework.stereotype.Service;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;


@Service
public class SecureFileService {

    private static final String BASE_DIRECTORY = "uploads";
    private static final Pattern SUSPICIOUS_PATTERNS = Pattern.compile(".*[.]{2}.*|.*[/\\\\].*");
    private static final Set<String> ALLOWED_FILES = Set.of(
        "sample.txt",
        "document.txt",
        "readme.md"
    );
    private static final Set<String> ALLOWED_EXTENSIONS = Set.of(".txt", ".md", ".json");


    public String readFileSecurely(String filename) throws IOException, SecurityException {
        // Step 1: Input validation - reject obviously malicious patterns
        if (filename == null || filename.trim().isEmpty()) {
            throw new SecurityException("Filename cannot be empty");
        }

        if (SUSPICIOUS_PATTERNS.matcher(filename).matches()) {
            throw new SecurityException("Invalid filename: contains suspicious characters");
        }

        // Step 2: Validate file extension
        if (!hasAllowedExtension(filename)) {
            throw new SecurityException("Invalid file type");
        }

        // Step 3: Build the complete path
        Path basePath = Paths.get(BASE_DIRECTORY).toAbsolutePath().normalize();
        Path requestedPath = basePath.resolve(filename).normalize();

        // Step 4: Critical security check - ensure the resolved path is within base directory
        if (!requestedPath.startsWith(basePath)) {
            throw new SecurityException("Path traversal attempt detected!");
        }

        // Step 5: Verify file exists and is a regular file (not a directory)
        File file = requestedPath.toFile();
        if (!file.exists() || !file.isFile()) {
            throw new IOException("File not found");
        }

        // Step 6: Additional check using canonical paths
        String canonicalBasePath = basePath.toFile().getCanonicalPath();
        String canonicalRequestedPath = file.getCanonicalPath();

        if (!canonicalRequestedPath.startsWith(canonicalBasePath)) {
            throw new SecurityException("Path traversal attempt detected via symbolic link!");
        }

        // Step 7: Read and return the file content
        return Files.readString(requestedPath);
    }

    public String readFileWithWhitelist(String filename) throws IOException, SecurityException {
        if (!ALLOWED_FILES.contains(filename)) {
            throw new SecurityException("File not allowed");
        }

        Path basePath = Paths.get(BASE_DIRECTORY).toAbsolutePath().normalize();
        Path filePath = basePath.resolve(filename).normalize();

        if (!filePath.startsWith(basePath)) {
            throw new SecurityException("Path traversal attempt detected!");
        }

        File file = filePath.toFile();
        if (!file.exists() || !file.isFile()) {
            throw new IOException("File not found");
        }

        return Files.readString(filePath);
    }

    private boolean hasAllowedExtension(String filename) {
        return ALLOWED_EXTENSIONS.stream()
            .anyMatch(ext -> filename.toLowerCase().endsWith(ext));
    }

    public List<String> getAllowedFiles() {
        return ALLOWED_FILES.stream().sorted().toList();
    }
}

