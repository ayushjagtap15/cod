package com.exception;

import java.io.IOException;
import java.time.LocalDate;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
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
public class SecurityExceptionHandler
        implements AuthenticationEntryPoint, AccessDeniedHandler {

    /*
     * Handles AuthenticationException raised through
     * normal Spring exception handling.
     */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ExceptionResponse> handleAuthenticationException(
            AuthenticationException exception) {

        ExceptionResponse response = new ExceptionResponse();

        response.setTimestamp(LocalDate.now());
        response.setMessage("Unauthorized Access");
        response.setDetails(exception.getMessage());
        response.setHttpCodeMessage("Unauthorized");

        return new ResponseEntity<>(
                response,
                HttpStatus.UNAUTHORIZED);
    }

    /*
     * Handles AccessDeniedException raised through
     * normal Spring exception handling.
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ExceptionResponse> handleAccessDeniedException(
            AccessDeniedException exception) {

        ExceptionResponse response = new ExceptionResponse();

        response.setTimestamp(LocalDate.now());
        response.setMessage("Access Denied");
        response.setDetails(
                "You do not have permission to access this resource");
        response.setHttpCodeMessage("Forbidden");

        return new ResponseEntity<>(
                response,
                HttpStatus.FORBIDDEN);
    }

    /*
     * Handles 401 errors raised from the Spring Security filter chain.
     */
    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException)
            throws IOException, ServletException {

        ExceptionResponse exceptionResponse =
                new ExceptionResponse();

        exceptionResponse.setTimestamp(LocalDate.now());
        exceptionResponse.setMessage("Unauthorized Access");
        exceptionResponse.setDetails(authException.getMessage());
        exceptionResponse.setHttpCodeMessage("Unauthorized");

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.findAndRegisterModules();

        objectMapper.writeValue(
                response.getOutputStream(),
                exceptionResponse);
    }

    /*
     * Handles 403 errors raised from the Spring Security filter chain.
     */
    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException)
            throws IOException, ServletException {

        ExceptionResponse exceptionResponse =
                new ExceptionResponse();

        exceptionResponse.setTimestamp(LocalDate.now());
        exceptionResponse.setMessage("Access Denied");
        exceptionResponse.setDetails(
                "You do not have permission to access this resource");
        exceptionResponse.setHttpCodeMessage("Forbidden");

        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);

        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.findAndRegisterModules();

        objectMapper.writeValue(
                response.getOutputStream(),
                exceptionResponse);
    }
}