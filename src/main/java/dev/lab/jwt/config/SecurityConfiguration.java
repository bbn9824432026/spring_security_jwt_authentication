package dev.lab.jwt.config;

import jakarta.servlet.DispatcherType;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfiguration {

    @Bean
    SecurityFilterChain labSecurityFilterChain(
            HttpSecurity http,
            AuthenticationManager authenticationManager) throws Exception {
        return http
                .authorizeHttpRequests(authorize -> authorize
                        // Preserve the original status when the container dispatches an error.
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        // This specific rule is evaluated before the catch-all below.
                        .requestMatchers("/probe/public").permitAll()
                        // Login is public; AuthenticationManager performs its own credential check.
                        .requestMatchers("/auth/login", "/auth/csrf").permitAll()
                        // Keep every route not explicitly public behind authentication.
                        .anyRequest().authenticated())
                // HTTP Basic hands its credential token to this provider-backed manager.
                .authenticationManager(authenticationManager)
                // Explicitly choose the API-friendly Basic challenge for this lab.
                .httpBasic(Customizer.withDefaults())
                // Install BearerTokenAuthenticationFilter with the configured JwtDecoder.
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
                // Builds the configured filters into the SecurityFilterChain bean.
                .build();
    }
}
