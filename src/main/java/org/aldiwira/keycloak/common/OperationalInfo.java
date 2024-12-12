package org.aldiwira.keycloak.common;

import java.util.Map;

public class OperationalInfo {
    public static Map<String, String> get() {
        String version = OperationalInfo.class.getPackageName();
        if (version == null) {
            version = "unknown";
        }
        return Map.of("Version", version);
    }
}
