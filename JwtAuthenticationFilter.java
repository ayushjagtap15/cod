package com.security;

import java.io.IOException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import com.service.CustomUserDetailsService;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private JwtUtil jwtUtil;

    @Autowired
    private CustomUserDetailsService userDetailsService;

    @Autowired
    @Qualifier("handlerExceptionResolver")
    private HandlerExceptionResolver handlerExceptionResolver;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {

        String path = request.getServletPath();

        return path.equals("/auth/register")
                || path.equals("/auth/login");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain)
            throws ServletException, IOException {

        String authorizationHeader =
                request.getHeader("Authorization");

        if (authorizationHeader == null) {
            filterChain.doFilter(request, response);
            return;
        }

        if (!authorizationHeader.startsWith("Bearer ")) {

            handleAuthenticationException(
                    request,
                    response,
                    "Invalid Authorization header");

            return;
        }

        String token = authorizationHeader.substring(7);

        if (token.isBlank()) {

            handleAuthenticationException(
                    request,
                    response,
                    "JWT token is missing");

            return;
        }

        try {

            String username = jwtUtil.extractUsername(token);

            if (username == null || username.isBlank()) {
                throw new BadCredentialsException(
                        "Invalid JWT token");
            }

            UserDetails userDetails =
                    userDetailsService.loadUserByUsername(username);

            if (!jwtUtil.validateToken(token, userDetails)) {

                throw new BadCredentialsException(
                        "Invalid JWT token");
            }

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            userDetails,
                            null,
                            userDetails.getAuthorities());

            SecurityContextHolder.getContext()
                    .setAuthentication(authentication);

        } catch (JwtException | IllegalArgumentException ex) {

            handleAuthenticationException(
                    request,
                    response,
                    "Invalid or expired JWT token");

            return;

        } catch (AuthenticationException ex) {

            handleAuthenticationException(
                    request,
                    response,
                    ex.getMessage());

            return;
        }

        filterChain.doFilter(request, response);
    }

    private void handleAuthenticationException(
            HttpServletRequest request,
            HttpServletResponse response,
            String message) {

        SecurityContextHolder.clearContext();

        handlerExceptionResolver.resolveException(
                request,
                response,
                null,
                new BadCredentialsException(message));
    }
}