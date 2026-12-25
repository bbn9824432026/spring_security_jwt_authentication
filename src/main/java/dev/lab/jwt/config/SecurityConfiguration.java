package dev.lab.jwt.config;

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
                        // This specific rule is evaluated before the catch-all below.
                        .requestMatchers("/probe/public").permitAll()
                        // Keep every route not explicitly public behind authentication.
                        .anyRequest().authenticated())
                // HTTP Basic hands its credential token to this provider-backed manager.
                .authenticationManager(authenticationManager)
                // Explicitly choose the API-friendly Basic challenge for this lab.
                .httpBasic(Customizer.withDefaults())
                // Builds the configured filters into the SecurityFilterChain bean.
                .build();
    }
}
