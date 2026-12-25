# Topic 3 — Authentication fundamentals with static users

## Part A — Conceptual explanation

### 1. Physical/mechanical reality

The HTTP Basic filter parses the request's `Authorization` header and creates an unauthenticated `UsernamePasswordAuthenticationToken`: its principal is the submitted username, its credentials contain the submitted password, and it has no trusted authorities yet. The filter passes that object to the configured `AuthenticationManager`.

This lab's manager is a `ProviderManager`. It looks for an `AuthenticationProvider` whose `supports` method accepts that token type. `DaoAuthenticationProvider` asks `UserDetailsService` for the stored user record, checks account status, and asks `PasswordEncoder.matches(rawPassword, storedEncodedPassword)` whether the presented credential corresponds to the stored verifier. If checks pass, the provider returns an authenticated `Authentication` with the user's authorities. The Basic filter then puts the result in Spring Security's `SecurityContext` for the request.

The configured `InMemoryUserDetailsManager` keeps the record in process memory. The lab encodes the supplied password with BCrypt when creating that record. BCrypt generates a salt and stores it with the result, so the stored string is a one-way verifier, not a password that can be decrypted.

### 2. What was difficult before

Checking a password by direct string comparison makes a credential-store disclosure immediately reveal every password. It also entangles credential parsing, user lookup, password checking, account state, and authorization in a route handler. Spring Security separates those responsibilities and gives the provider a consistent contract.

### 3. The mechanism underneath

`AuthenticationManager.authenticate` accepts an `Authentication` request object. `ProviderManager` dispatches among providers; `DaoAuthenticationProvider` composes `UserDetailsService` with `PasswordEncoder`. A `UserDetails` record supplies username, encoded password, authorities, and account-state flags such as enabled, locked, expired, and credentials-expired. `roles("USER")` creates the authority `ROLE_USER`.

`PasswordEncoder.encode` is intentionally one-way. At login, `matches` verifies the raw presented password against the stored encoding; the application must not encode the supplied password again and compare hash strings because salted encoders produce different encodings for the same password. After successful authentication, `ProviderManager` erases credentials from the returned authentication by default.

### 4. How that implements the concept

The filter can delegate credential verification without knowing where user data lives or how passwords are encoded. This lab uses an in-memory implementation to keep attention on the Spring Security interfaces; the same provider contract can use a different `UserDetailsService` later.

### 5. Production trap

Never store or compare raw passwords. Also don't use `NoOpPasswordEncoder` in a real app. Use a password encoder designed for password hashing; tune its work factor for your deployment and plan for upgrades. A second trap is thinking that a `UserDetailsService` authenticates by itself: it loads the account; the provider performs credential and account-state checks.

### 6. Observe it

Run the app with security debug logging and submit correct and incorrect Basic credentials. Successful logs identify `DaoAuthenticationProvider` and show credentials as `[PROTECTED]`; a wrong password receives the same 401 challenge. The encoded BCrypt string varies between runs because BCrypt salts are random, but both correct logins and the stored verifier correspond to the same configured raw password.

## Part B — Hands-on lab

### Project location

This topic adds `src/main/java/dev/lab/jwt/authentication/LabAuthenticationConfiguration.java`. It reuses Topic 2's `SecurityFilterChain` and the existing probe endpoints. Credentials are supplied through the `LAB_PASSWORD` environment variable rather than Spring Boot's generated demo-user properties.

### APIs and configuration in scope

| API / type | Purpose |
|---|---|
| `Authentication` | Carries principal, credentials, authorities, and authenticated state through the security flow. |
| `UsernamePasswordAuthenticationToken` | Carries submitted username/password before verification and the authenticated result after verification. |
| `AuthenticationManager` | Public authentication contract: `authenticate(Authentication)`. |
| `ProviderManager` | Dispatches an authentication request to supporting providers; erases credentials on success by default. |
| `AuthenticationProvider` | Verifies supported authentication types through `supports` and `authenticate`. |
| `DaoAuthenticationProvider` | Checks a `UserDetails` record and password using the configured services. |
| `UserDetailsService` | Loads a user by username; it does not itself verify the presented password. |
| `UserDetails` | Supplies the account's username, encoded password, authorities, and status flags. |
| `User` / `User.UserBuilder` | Builds a standard immutable `UserDetails`; `roles("USER")` adds `ROLE_USER`. |
| `InMemoryUserDetailsManager` | Stores lab user records in process memory and implements `UserDetailsService`/`UserDetailsManager`. |
| `PasswordEncoder` | Defines `encode`, `matches`, and `upgradeEncoding` for password storage and verification. |
| `BCryptPasswordEncoder` | One-way salted password encoder suitable for password verification; configure strength to deployment needs. |
| `DaoAuthenticationProvider.setPasswordEncoder` | Supplies the password verifier used by the DAO provider. |
| `HttpSecurity.authenticationManager` | Wires the chosen manager into filters configured by this chain. |
| `@Value("${lab.user.password}")` | Reads the raw lab password from externalized configuration. |

### Runnable code

`src/main/java/dev/lab/jwt/authentication/LabAuthenticationConfiguration.java`:

```java
package dev.lab.jwt.authentication;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

@Configuration
public class LabAuthenticationConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(
            PasswordEncoder passwordEncoder,
            @Value("${lab.user.password}") String rawPassword) {
        UserDetails labUser = User.withUsername("lab")
                // Store a BCrypt verifier, never the cleartext password.
                .password(passwordEncoder.encode(rawPassword))
                .roles("USER")
                .build();
        return new InMemoryUserDetailsManager(labUser);
    }

    @Bean
    AuthenticationManager authenticationManager(
            UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder) {
        // The provider loads the account and checks its encoded password.
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        // ProviderManager delegates the Basic filter's token to this provider.
        return new ProviderManager(provider);
    }
}
```

In the existing `SecurityConfiguration`, the manager is passed to the same chain built in Topic 2:

```java
@Bean
SecurityFilterChain labSecurityFilterChain(
        HttpSecurity http,
        AuthenticationManager authenticationManager) throws Exception {
    return http
            .authorizeHttpRequests(authorize -> authorize
                    .requestMatchers("/probe/public").permitAll()
                    .anyRequest().authenticated())
            .authenticationManager(authenticationManager)
            .httpBasic(Customizer.withDefaults())
            .build();
}
```

`src/main/resources/application.properties` keeps the password outside the repository:

```properties
lab.user.password=${LAB_PASSWORD}
```

### Run it and verify password matching

With Java 25 installed:

```bash
LAB_PASSWORD=topic-three-only mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=18080
```

Correct password:

```bash
curl -i -u 'lab:topic-three-only' http://localhost:18080/probe
```

Expected: `HTTP/1.1 200` and `Controller reached as: lab`.

Incorrect password:

```bash
curl -i -u 'lab:wrong-password' http://localhost:18080/probe
```

Expected: `HTTP/1.1 401` with `WWW-Authenticate: Basic ...`. The response intentionally does not disclose whether the username or password was wrong.

Anonymous public route still works:

```bash
curl -i http://localhost:18080/probe/public
```

Expected: `HTTP/1.1 200` and `Public controller reached`.

### Broken contrast: storing raw password text

In `LabAuthenticationConfiguration`, temporarily replace:

```java
.password(passwordEncoder.encode(rawPassword))
```

with:

```java
.password(rawPassword)
```

Restart with the same `LAB_PASSWORD`, then repeat the correct-password `curl`. Expected: **401**, usually with a warning that the stored encoding is not a BCrypt encoding. `DaoAuthenticationProvider` still calls BCrypt's `matches`; raw cleartext is not a valid BCrypt verifier. Restore the encoded form. This broken version fails closed but would also store the raw password in memory; never adapt it by switching to a no-op encoder.

### Try it yourself

1. Change the raw lab password in the environment and restart. The previous password should get 401; the new one should succeed.
2. Change `roles("USER")` to `roles("ADMIN")`; authentication still succeeds, but the resulting authority changes to `ROLE_ADMIN`. The current request rules require authentication only, so the route remains available.
3. Configure `new BCryptPasswordEncoder(4)` temporarily and measure repeated login response times; then restore the default. Password-hash strength affects login CPU cost, so choose it using real deployment capacity and security requirements, not this small lab server.

### Files added or modified

- Added `src/main/java/dev/lab/jwt/authentication/LabAuthenticationConfiguration.java`
- Modified `src/main/java/dev/lab/jwt/config/SecurityConfiguration.java` to use the explicit `AuthenticationManager`
- Modified `src/main/resources/application.properties` to read `LAB_PASSWORD`
- Added `docs/topics/03-authentication-fundamentals-and-static-users.md`

Suggested commit message:

```text
feat: wire Spring Security authentication providers
```

### Validation notes

Compilation was checked with `mvn -Djava.version=17 test` because Java 25 is not installed here; the project remains configured for Java 25. The correct password returned 200, incorrect password returned 401, and the public endpoint returned 200. The deliberately broken raw-password storage variant was also run; it returned 401 and logged that the stored value did not look like BCrypt. Keep the environment-only lab password out of committed files.
