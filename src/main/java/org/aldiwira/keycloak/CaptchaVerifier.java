package org.aldiwira.keycloak;

import jakarta.ws.rs.core.Response;
import org.aldiwira.keycloak.client.TurnstileVerifier;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.events.Errors;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.List;
import java.util.Map;

final class CaptchaVerifier implements Authenticator {
    private static final Logger LOG = Logger.getLogger(CaptchaVerifier.class);
    private static final String TURNSTILE_TOKEN_HEADER = "cf-turnstile-response";

    CaptchaVerifier() {
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        verifyToken(context);
    }

    private Response htmlErrorResponse(AuthenticationFlowContext context, CaptchaVerifierConfig config) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        return context.form()
                .setError(config.getErrorMessage(), authSession.getAuthenticatedUser().getUsername())
                .createLoginUsernamePassword();
    }
    private void verifyToken(AuthenticationFlowContext context){
        final CaptchaVerifierConfig config = new CaptchaVerifierConfig(context.getAuthenticatorConfig());
        try {
            LOG.debug("Starting Check Captcha server key");
            final ClientModel client = context.getSession().getContext().getClient();
            final UserModel user = context.getUser();
            final Map<String, String> configSetting = context.getAuthenticatorConfig().getConfig();
            final String serverKeyProps = configSetting.getOrDefault("serverKey", null);
            if(serverKeyProps == null){
                LOG.debugf("Captcha verification check not have server key at realm '%s'", client.getRealm());
                context.success();
                return;
            }
            // Run turnstile token check
            List<String> turnstileToken = context.getHttpRequest().getDecodedFormParameters().get(TURNSTILE_TOKEN_HEADER);
            String cfToken = !turnstileToken.isEmpty() ? turnstileToken.get(0) : null;
            TurnstileVerifier verification = new TurnstileVerifier(context, serverKeyProps);
            boolean statusRequest = verification.verify(cfToken);
            LOG.debugf(
                    "Captcha verification for '%s' in '%s' is '%s' ",
                    user.getUsername(), client.getRealm(), statusRequest ? "Success" : "Failed"
            );
            if(!statusRequest){
                context.getEvent()
                        .realm(context.getRealm())
                        .client(client)
                        .user(context.getUser())
                        .error("Failed Resolve Captcha.");
                context.failure(AuthenticationFlowError.EXPIRED_CODE, htmlErrorResponse(context, config));
                return;
            }
            context.success();
        } catch (Exception e) {
            context.failure(AuthenticationFlowError.EXPIRED_CODE, htmlErrorResponse(context, config));
        }
    }
    @Override
    public void action(AuthenticationFlowContext context) {
        verifyToken(context);
    }

    @Override
    public boolean requiresUser() {
        return true;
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
