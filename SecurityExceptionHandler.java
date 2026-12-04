package com.exception;

import java.time.LocalDate;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityExceptionHandler {

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ExceptionResponse> handleAuthenticationException(
            AuthenticationException ex) {

        ExceptionResponse response = new ExceptionResponse(
                LocalDate.now(),
                "Unauthorized Access",
                ex.getMessage(),
                "Unauthorized"
        );

        return new ResponseEntity<>(
                response,
                HttpStatus.UNAUTHORIZED
        );
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ExceptionResponse> handleAccessDeniedException(
            AccessDeniedException ex) {

        ExceptionResponse response = new ExceptionResponse(
                LocalDate.now(),
                "Access Denied",
                "You do not have permission to access this resource",
                "Forbidden"
        );

        return new ResponseEntity<>(
                response,
                HttpStatus.FORBIDDEN
        );
    }
}