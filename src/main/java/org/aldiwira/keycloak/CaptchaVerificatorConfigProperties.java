package org.aldiwira.keycloak;

import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.messages.Messages;

import java.util.List;

public class CaptchaVerificatorConfigProperties {
    public static final String ACCESS_PROVIDER_ID = "serverKey";

    public static final ProviderConfigProperty SERVER_KEY_PROPERTY = new ProviderConfigProperty(
            ACCESS_PROVIDER_ID,
            "Server key of Turnstile",
            "String of server key to be used",
            ProviderConfigProperty.PASSWORD,
            "",
            true
    );

    static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property(SERVER_KEY_PROPERTY)
            .build();
}
