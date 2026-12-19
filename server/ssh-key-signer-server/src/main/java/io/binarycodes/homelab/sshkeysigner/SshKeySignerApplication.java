package io.binarycodes.homelab.sshkeysigner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class SshKeySignerApplication {

    public static void main(final String[] args) {
        SpringApplication.run(SshKeySignerApplication.class, args);
    }

}
