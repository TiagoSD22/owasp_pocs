package com.owasp.poc.controller;

import com.owasp.poc.service.SecureFileService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;


@RestController
@RequestMapping("/api/secure")
@RequiredArgsConstructor
public class SecureFileController {

    private final SecureFileService secureFileService;

    @GetMapping("/file")
    public ResponseEntity<?> getFileSecure(@RequestParam String filename) {
        try {
            String content = secureFileService.readFileSecurely(filename);

            Map<String, Object> response = new HashMap<>();
            response.put("filename", filename);
            response.put("content", content);
            response.put("security", "✅ This endpoint is SECURE against path traversal!");

            return ResponseEntity.ok(response);

        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(createErrorResponse("Access denied: " + e.getMessage()));
        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(createErrorResponse("File not found"));
        }
    }


    @GetMapping("/file-whitelist")
    public ResponseEntity<?> getFileWithWhitelist(@RequestParam String filename) {
        try {
            String content = secureFileService.readFileWithWhitelist(filename);

            Map<String, Object> response = new HashMap<>();
            response.put("filename", filename);
            response.put("content", content);
            response.put("security", "✅ This endpoint uses WHITELIST validation!");

            return ResponseEntity.ok(response);

        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(createErrorResponse("Access denied: File not in whitelist"));
        } catch (IOException e) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(createErrorResponse("File not found"));
        }
    }


    @GetMapping("/allowed-files")
    public ResponseEntity<?> getAllowedFiles() {
        return ResponseEntity.ok(secureFileService.getAllowedFiles());
    }

    private Map<String, String> createErrorResponse(String message) {
        Map<String, String> error = new HashMap<>();
        error.put("error", message);
        return error;
    }
}

