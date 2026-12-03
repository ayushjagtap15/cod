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
}