package com.owasp.poc.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;


@RestController
@RequestMapping("/api/vulnerable")
public class VulnerableFileController {

    private static final String BASE_DIRECTORY = "uploads";

    public VulnerableFileController() {
        new File(BASE_DIRECTORY).mkdirs();
        createSampleFiles();
    }

    @GetMapping("/file")
    public ResponseEntity<?> getFileVulnerable(@RequestParam String filename) {
        try {
            String filePath = BASE_DIRECTORY + File.separator + filename;

            File file = new File(filePath);

            if (!file.exists()) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(createErrorResponse("File not found: " + filename));
            }

            byte[] content = Files.readAllBytes(file.toPath());

            Map<String, Object> response = new HashMap<>();
            response.put("filename", filename);
            response.put("actualPath", file.getAbsolutePath());
            response.put("content", new String(content));
            response.put("warning", "⚠️ This endpoint is VULNERABLE to path traversal!");

            return ResponseEntity.ok(response);

        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(createErrorResponse("Error reading file: " + e.getMessage()));
        }
    }

    @GetMapping("/file-resolve")
    public ResponseEntity<?> getFileWithResolve(@RequestParam String filename) {
        try {
            // VULNERABILITY: Path.resolve() doesn't prevent traversal
            Path basePath = Paths.get(BASE_DIRECTORY);
            Path filePath = basePath.resolve(filename);

            File file = filePath.toFile();

            if (!file.exists()) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(createErrorResponse("File not found: " + filename));
            }

            byte[] content = Files.readAllBytes(filePath);

            Map<String, Object> response = new HashMap<>();
            response.put("filename", filename);
            response.put("actualPath", file.getAbsolutePath());
            response.put("content", new String(content));
            response.put("warning", "⚠️ This endpoint is VULNERABLE to path traversal!");

            return ResponseEntity.ok(response);

        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(createErrorResponse("Error reading file: " + e.getMessage()));
        }
    }

    private void createSampleFiles() {
        try {
            Path sampleFile = Paths.get(BASE_DIRECTORY, "sample.txt");
            Files.writeString(sampleFile, "This is a legitimate file in the uploads directory.\nSafe to access!");

            Path sensitiveFile = Paths.get("sensitive-data.txt");
            Files.writeString(sensitiveFile,
                "🔒 SENSITIVE DATA 🔒\n" +
                "User: admin\n" +
                "Password: SuperSecret123\n" +
                "API Key: sk-1234567890abcdef\n" +
                "This file should NOT be accessible via the web API!");

        } catch (IOException e) {
            System.err.println("Error creating sample files: " + e.getMessage());
        }
    }

    private Map<String, String> createErrorResponse(String message) {
        Map<String, String> error = new HashMap<>();
        error.put("error", message);
        return error;
    }
}

