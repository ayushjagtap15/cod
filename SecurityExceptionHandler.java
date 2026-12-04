package com.exception;
 
import java.io.IOException;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.Map;
 
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
 
import com.fasterxml.jackson.databind.ObjectMapper;
 
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
 
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityExceptionHandler implements AuthenticationEntryPoint, AccessDeniedHandler {
 
    private final ObjectMapper objectMapper = new ObjectMapper();
 
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<Object> handleAuthenticationException(AuthenticationException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(unauthorizedResponse(ex.getMessage()));
    }
 
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Object> handleAccessDeniedException(AccessDeniedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(forbiddenResponse());
    }
 
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException authException) throws IOException, ServletException {
 
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
 
        objectMapper.writeValue(response.getOutputStream(), unauthorizedResponse(authException.getMessage()));
 
    }
 
    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
            AccessDeniedException accessDeniedException) throws IOException, ServletException {
 
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
 
        objectMapper.writeValue(response.getOutputStream(), forbiddenResponse());
 
    }
 
    private Map<String, Object> unauthorizedResponse(String details) {
 
        Map<String, Object> response = new LinkedHashMap<>();
 
        response.put("timestamp", LocalDate.now().toString());
        response.put("message", "Unauthorized Access");
        response.put("details", details);
        response.put("httpCodeMessage", "Unauthorized");
        return response;
    }
 
    private Map<String, Object> forbiddenResponse() {
 
        Map<String, Object> response = new LinkedHashMap<>();
 
        response.put("timestamp", LocalDate.now().toString());
        response.put("message", "Access Denied");
        response.put("details", "You do not have permission to access this resource");
        response.put("httpCodeMessage", "Forbidden");
        return response;
    }
 
}