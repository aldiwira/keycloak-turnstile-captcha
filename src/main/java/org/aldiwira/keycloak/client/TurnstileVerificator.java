package org.aldiwira.keycloak.client;
import io.quarkus.logging.Log;
import okhttp3.*;
import java.io.IOException;
import java.util.logging.Logger;

public class TurnstileVerificator {
    private static final String VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

    private final String secretKey;

    public TurnstileVerificator(String secretKey) {
        this.secretKey = secretKey;
    }

    public boolean verifyToken(String responseToken){
        OkHttpClient client = new OkHttpClient();
        FormBody.Builder formBuilder = new FormBody.Builder()
                .add("secret", secretKey)
                .add("response", responseToken);
        RequestBody formBody = formBuilder.build();
        Request request = new Request.Builder()
                .url(VERIFY_URL)
                .post(formBody)
                .build();
        try (Response response = client.newCall(request).execute()) {
            if (!response.isSuccessful()) throw new IOException("Unexpected code " + response);
            assert response.body() != null;
            String responseBody = response.body().string();
            return responseBody.contains("\"success\": true");
        } catch (IOException e) {
            Log.debug(e.getMessage());
            return false;
        }
    }
}
