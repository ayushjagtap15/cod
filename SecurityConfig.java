package com.security;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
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

import org.springframework.web.servlet.HandlerExceptionResolver;

import com.service.CustomUserDetailsService;

@Configuration
public class SecurityConfig {

    @Autowired
    private CustomUserDetailsService userDetailsService;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtAuthenticationFilter jwtAuthenticationFilter;

    @Autowired
    @Qualifier("handlerExceptionResolver")
    private HandlerExceptionResolver handlerExceptionResolver;

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {

        DaoAuthenticationProvider authenticationProvider =
                new DaoAuthenticationProvider();

        authenticationProvider.setUserDetailsService(userDetailsService);
        authenticationProvider.setPasswordEncoder(passwordEncoder);

        return authenticationProvider;
    }

    /*
     * Do not change this method's name, return type,
     * arguments or throws declaration.
     */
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

            // JWT REST APIs do not use CSRF tokens
            .csrf(csrf -> csrf.disable())

            // Do not create or use an HTTP session
            .sessionManagement(session ->
                    session.sessionCreationPolicy(
                            SessionCreationPolicy.STATELESS))

            // Register the DAO authentication provider
            .authenticationProvider(authenticationProvider())

            // Configure endpoint authorization
            .authorizeHttpRequests(auth -> auth

                    // Registration and login are public
                    .requestMatchers(
                            "/auth/register",
                            "/auth/login")
                    .permitAll()

                    // GET operations are allowed for ADMIN and USER
                    .requestMatchers(
                            HttpMethod.GET,
                            "/bands/**",
                            "/albums/**")
                    .hasAnyRole("ADMIN", "USER")

                    // POST operations are allowed only for ADMIN
                    .requestMatchers(
                            HttpMethod.POST,
                            "/bands/**",
                            "/albums/**")
                    .hasRole("ADMIN")

                    // PUT operations are allowed only for ADMIN
                    .requestMatchers(
                            HttpMethod.PUT,
                            "/bands/**",
                            "/albums/**")
                    .hasRole("ADMIN")

                    // DELETE operations are allowed only for ADMIN
                    .requestMatchers(
                            HttpMethod.DELETE,
                            "/bands/**",
                            "/albums/**")
                    .hasRole("ADMIN")

                    // Any other endpoint requires authentication
                    .anyRequest()
                    .authenticated()
            )

            // Handle security-filter-chain exceptions centrally
            .exceptionHandling(exception -> exception

                    // Missing authentication or missing JWT -> 401
                    .authenticationEntryPoint(
                            (request, response, authException) -> {

                                handlerExceptionResolver.resolveException(
                                        request,
                                        response,
                                        null,
                                        authException);
                            }
                    )

                    // Authenticated user with insufficient role -> 403
                    .accessDeniedHandler(
                            (request, response, accessDeniedException) -> {

                                handlerExceptionResolver.resolveException(
                                        request,
                                        response,
                                        null,
                                        accessDeniedException);
                            }
                    )
            )

            // Validate JWT before Spring performs authorization
            .addFilterBefore(
                    jwtAuthenticationFilter,
                    UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}