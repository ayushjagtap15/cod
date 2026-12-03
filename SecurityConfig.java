package com.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.http.HttpMethod;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.service.CustomUserDetailsService;

@Configuration
public class SecurityConfig {

    @Autowired
    private CustomUserDetailsService userDetailsService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {

        DaoAuthenticationProvider authenticationProvider =
                new DaoAuthenticationProvider();

        authenticationProvider.setUserDetailsService(userDetailsService);
        authenticationProvider.setPasswordEncoder(passwordEncoder);

        return authenticationProvider;
    }

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration)
            throws Exception {

        return configuration.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http)
            throws Exception {

        http

            // REST API, so CSRF is disabled
            .csrf(csrf -> csrf.disable())

            // JWT is stateless
            .sessionManagement(session ->
                session.sessionCreationPolicy(
                    SessionCreationPolicy.STATELESS
                )
            )

            // Authorization rules
            .authorizeHttpRequests(auth -> auth

                // Register and login are public
                .requestMatchers(
                    "/auth/register",
                    "/auth/login"
                ).permitAll()

                // GET -> ADMIN or USER
                .requestMatchers(
                    HttpMethod.GET,
                    "/bands/**",
                    "/albums/**"
                ).hasAnyRole("ADMIN", "USER")

                // POST -> ADMIN only
                .requestMatchers(
                    HttpMethod.POST,
                    "/bands/**",
                    "/albums/**"
                ).hasRole("ADMIN")

                // PUT -> ADMIN only
                .requestMatchers(
                    HttpMethod.PUT,
                    "/bands/**",
                    "/albums/**"
                ).hasRole("ADMIN")

                // DELETE -> ADMIN only
                .requestMatchers(
                    HttpMethod.DELETE,
                    "/bands/**",
                    "/albums/**"
                ).hasRole("ADMIN")

                // Everything else requires authentication
                .anyRequest()
                .authenticated()
            )

            // Authentication provider
            .authenticationProvider(
                authenticationProvider()
            )

            // 401 and 403 handling
            .exceptionHandling(exception -> exception

                // Missing / invalid authentication -> 401
                .authenticationEntryPoint(
                    (request, response, authException) -> {

                        request.setAttribute(
                            "securityException",
                            authException
                        );

                        request.getRequestDispatcher("/error")
                                .forward(request, response);
                    }
                )

                // Authenticated but insufficient role -> 403
                .accessDeniedHandler(
                    (request, response, accessDeniedException) -> {

                        request.setAttribute(
                            "securityException",
                            accessDeniedException
                        );

                        request.getRequestDispatcher("/error")
                                .forward(request, response);
                    }
                )
            )

            // JWT filter must execute before authorization
            .addFilterBefore(
                jwtAuthenticationFilter,
                UsernamePasswordAuthenticationFilter.class
            );

        return http.build();
    }
}