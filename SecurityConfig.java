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
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.access.AccessDeniedException;

@Configuration
public class SecurityConfig {

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Autowired
    private UserDetailsService userDetailsService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private HandlerExceptionResolver handlerExceptionResolver;

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http) throws Exception {

        http
            .csrf(csrf -> csrf.disable())

            .sessionManagement(session ->
                    session.sessionCreationPolicy(
                            SessionCreationPolicy.STATELESS))

            .authorizeHttpRequests(auth -> auth

                    .requestMatchers(
                            "/auth/register",
                            "/auth/login")
                    .permitAll()

                    .requestMatchers(HttpMethod.GET, "/**")
                    .hasAnyRole("ADMIN", "USER")

                    .requestMatchers(
                            HttpMethod.POST,
                            "/**")
                    .hasRole("ADMIN")

                    .requestMatchers(
                            HttpMethod.PUT,
                            "/**")
                    .hasRole("ADMIN")

                    .requestMatchers(
                            HttpMethod.DELETE,
                            "/**")
                    .hasRole("ADMIN")

                    .anyRequest()
                    .authenticated()
            )

            .exceptionHandling(exception -> exception

                    .authenticationEntryPoint(
                            (request, response, authException) -> {

                                handlerExceptionResolver.resolveException(
                                        request,
                                        response,
                                        null,
                                        new InsufficientAuthenticationException(
                                                "Authentication required",
                                                authException));
                            })

                    .accessDeniedHandler(
                            (request, response, accessDeniedException) -> {

                                handlerExceptionResolver.resolveException(
                                        request,
                                        response,
                                        null,
                                        new AccessDeniedException(
                                                "You do not have permission to access this resource",
                                                accessDeniedException));
                            })
            )

            .authenticationProvider(authenticationProvider())

            .addFilterBefore(
                    jwtAuthenticationFilter,
                    UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {

        DaoAuthenticationProvider provider =
                new DaoAuthenticationProvider();

        provider.setUserDetailsService(userDetailsService);

        provider.setPasswordEncoder(passwordEncoder);

        return provider;
    }

    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration configuration)
            throws Exception {

        return configuration.getAuthenticationManager();
    }
}