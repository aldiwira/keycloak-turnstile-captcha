package org.aldiwira.keycloak;

import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.services.messages.Messages;

import java.util.Optional;

public class CaptchaVerifierConfig {
    static final String ERROR_MESSAGE = "CaptchaErrorMessage";
    private final AuthenticatorConfigModel authenticatorConfigModel;
    public CaptchaVerifierConfig(AuthenticatorConfigModel authenticatorConfigModel) {
        this.authenticatorConfigModel = authenticatorConfigModel;
    }

    String getErrorMessage() {
        return Optional.ofNullable(authenticatorConfigModel)
                .map(AuthenticatorConfigModel::getConfig)
                .map(config -> config.getOrDefault(ERROR_MESSAGE, Messages.EXPIRED_ACTION_TOKEN_SESSION_EXISTS))
                .orElse(Messages.EXPIRED_ACTION_TOKEN_SESSION_EXISTS);
    }
}
