package org.aldiwira.keycloak.client;
import org.apache.http.HttpResponse;
import org.apache.http.NameValuePair;
import org.apache.http.client.entity.UrlEncodedFormEntity;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.message.BasicNameValuePair;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.connections.httpclient.HttpClientProvider;
import org.keycloak.util.JsonSerialization;

import java.io.InputStream;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

public class TurnstileVerificator {
    private static final Logger LOG = Logger.getLogger(TurnstileVerificator.class);
    private static final String VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

    private final String secretKey;
    private final AuthenticationFlowContext context;

    public TurnstileVerificator(AuthenticationFlowContext context,String secretKey) {
        this.secretKey = secretKey;
        this.context = context;
    }

    public boolean verify(String responseToken){
        try {
            CloseableHttpClient httpClient = context.getSession().getProvider(HttpClientProvider.class).getHttpClient();
            HttpPost post = new HttpPost(VERIFY_URL);
            List<NameValuePair> formparams = new LinkedList<>();
            formparams.add(new BasicNameValuePair("secret", secretKey));
            formparams.add(new BasicNameValuePair("response", responseToken));
            formparams.add(new BasicNameValuePair("remoteip", context.getConnection().getRemoteAddr()));

            UrlEncodedFormEntity form = new UrlEncodedFormEntity(formparams, "UTF-8");
            post.setEntity(form);
            HttpResponse response = httpClient.execute(post);
            try (InputStream content = response.getEntity().getContent()) {
                Map json = JsonSerialization.readValue(content, Map.class);
                Object val = json.get("success");
                System.out.println(val);
                System.out.println(Boolean.TRUE.equals(val) ? "Ok" : "No");
                return Boolean.TRUE.equals(val);
            }
        } catch (Exception e) {
            LOG.debug(e.getMessage());
            return false;
        }
    }
}
