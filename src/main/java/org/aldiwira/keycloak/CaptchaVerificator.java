package org.aldiwira.keycloak;

import jakarta.ws.rs.core.Response;
import org.aldiwira.keycloak.client.TurnstileVerificator;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.utils.MediaTypeMatcher;

import java.util.List;
import java.util.Map;

public class CaptchaVerificator implements Authenticator {
    private static final Logger LOG = Logger.getLogger(CaptchaVerificator.class);
    private static final String TURNSTILE_TOKEN_HEADER = "cf-turnstile-response";

    CaptchaVerificator() {
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        try {
            LOG.debug("Starting Check Captcha server key");
            final ClientModel client = context.getSession().getContext().getClient();
            final UserModel user = context.getUser();
            final Map<String, String> config = context.getAuthenticatorConfig().getConfig();
            final String serverKeyProps = config.getOrDefault("serverKey", null);
            if(serverKeyProps == null){
                LOG.debugf("Captcha verification check not have server key at realm '%s'", client.getRealm());
                context.success();
                return;
            }
            // Run turnstile token check
            List<String> turnstileToken = context.getHttpRequest().getDecodedFormParameters().get(TURNSTILE_TOKEN_HEADER);
            String cfToken = !turnstileToken.isEmpty() ? turnstileToken.get(0) : null;
            TurnstileVerificator verification = new TurnstileVerificator(context, serverKeyProps);
            boolean statusRequest = verification.verify(cfToken);
            LOG.debugf(
                    "Captcha verification for '%s' in '%s' is '%s' ",
                    user.getUsername(), client.getRealm(), statusRequest ? "Success" : "Failed"
            );
            if(!statusRequest){
                context.failure(AuthenticationFlowError.EXPIRED_CODE);
                return;
            }
            context.success();
        } catch (Exception e) {
            context.cancelLogin();
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        LOG.warn("Action called!");
        context.failure(AuthenticationFlowError.EXPIRED_CODE);
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {

    }

    @Override
    public void close() {

    }
}
