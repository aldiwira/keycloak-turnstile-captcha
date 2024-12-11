package org.aldiwira.keycloak;

import org.aldiwira.keycloak.client.TurnstileVerificator;
import org.junit.jupiter.api.Test;

public class UnitTesting {
    @Test
    void main(){
        TurnstileVerificator verificator = new TurnstileVerificator("X");
        verificator.verifyToken("X");
    }
}
