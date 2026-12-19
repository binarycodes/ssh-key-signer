# Changelog

## [0.1.0] - 2026-12-19

## Release summary  The server drops its placeholder Vaadin web UI and now runs on Spring Boot 4 and Java 25, so the server image is much smaller and has no frontend to build. The CLI is built with Go 1.27.5 and prints the device-flow login QR code with qrterminal v4. Releases now go through a labelled, reviewed flow and ship GPG-signed packages and a cosign-signed multi-arch image. An end-to-end test stack runs signing against the local server image and CLI build.

### Fixes

- Fix tag and release workflow

### Refactoring

- Remove vaadin (#89)

### Dependencies

- Bump org.apache.maven.plugins:maven-resources-plugin from 3.4.0 to 3.5.0 in /server (#75)
- Bump org.springframework.boot:spring-boot-starter-parent from 3.5.6 to 4.0.6 in /server (#86)
- Bump org.springframework.boot:spring-boot-dependencies from 3.5.6 to 4.0.6 in /server (#85)
- Bump vaadin.version from 24.9.9 to 25.1.3 in /server (#84)
- *(deps)* Update sigstore/cosign-installer action to v3.10.1 (#95)
- *(deps)* Update docker-compose non-major (#94)
- *(deps)* Update module golang.org/x/crypto to v0.62.0 (#100)
- *(deps)* Update maven non-major (#99)
- *(deps)* Update sigstore/cosign-installer action to v4 (#102)
- *(deps)* Update module github.com/mdp/qrterminal/v3 to v4 (#101)
- *(deps)* Use qrterminal v4 in the device flow login (#105)
- *(deps)* Update postgres docker tag to v19 (#106)

### Build and CI

- Go 1.27 (#87)
- Dispatch release only for prepare PRs and on the tag ref (#88)
- Simplify workflows (#93)
- Pin the go toolchain to 1.27.5 so renovate can update it (#97)
- Update to java 25 (#103)

