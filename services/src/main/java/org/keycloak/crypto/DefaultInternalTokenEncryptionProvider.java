/*
 * Copyright 2026 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.crypto;

import java.nio.charset.StandardCharsets;

import javax.crypto.SecretKey;

import org.keycloak.TokenCategory;
import org.keycloak.jose.jwe.JWE;
import org.keycloak.jose.jwe.JWEException;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.util.TokenUtil;

public class DefaultInternalTokenEncryptionProvider implements InternalTokenEncryptionProvider {

    private final KeycloakSession session;

    public DefaultInternalTokenEncryptionProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String encrypt(Purpose purpose, byte[] signedPayload) throws JWEException {
        return switch (purpose) {
            case RESTART_COOKIE -> {
                String algorithm = session.tokens().cekManagementAlgorithm(TokenCategory.INTERNAL);
                KeyWrapper key = session.keys().getActiveKey(session.getContext().getRealm(), KeyUse.ENC, algorithm);
                yield TokenUtil.jweDirectEncode(key.getKid(), key.getSecretKey(), null, signedPayload);
            }
            case CIBA_AUTHENTICATION_REQUEST -> TokenUtil.jweDirectEncode(
                    activeSecret(KeyUse.ENC, Algorithm.AES),
                    activeSecret(KeyUse.SIG, Constants.INTERNAL_SIGNATURE_ALGORITHM), signedPayload);
        };
    }

    @Override
    public byte[] decrypt(Purpose purpose, String encryptedToken) throws JWEException {
        return switch (purpose) {
            case RESTART_COOKIE -> decryptRestartCookie(encryptedToken);
            case CIBA_AUTHENTICATION_REQUEST -> TokenUtil.jweDirectVerifyAndDecode(
                    activeSecret(KeyUse.ENC, Algorithm.AES),
                    activeSecret(KeyUse.SIG, Constants.INTERNAL_SIGNATURE_ALGORITHM), encryptedToken);
        };
    }

    private byte[] decryptRestartCookie(String token) throws JWEException {
        // Older Keycloak releases issued signed-only restart cookies. The caller
        // verifies their signature just as it verifies a decrypted signed payload.
        // Never fall back to this format after an encrypted envelope fails validation.
        if (token.split("\\.", -1).length == 3) {
            return token.getBytes(StandardCharsets.UTF_8);
        }

        String kid = new JWE(token).getHeader().getKeyId();
        String algorithm = session.tokens().cekManagementAlgorithm(TokenCategory.INTERNAL);
        if (kid != null) {
            KeyWrapper key = session.keys().getKey(session.getContext().getRealm(), kid, KeyUse.ENC, algorithm);
            if (key == null) {
                throw new JWEException("Unknown restart cookie key");
            }
            return TokenUtil.jweDirectVerifyAndDecode(key.getSecretKey(), null, token);
        }

        String signatureAlgorithm = session.tokens().signatureAlgorithm(TokenCategory.INTERNAL);
        return TokenUtil.jweDirectVerifyAndDecode(activeSecret(KeyUse.ENC, algorithm),
                activeSecret(KeyUse.SIG, signatureAlgorithm), token);
    }

    private SecretKey activeSecret(KeyUse use, String algorithm) {
        return session.keys().getActiveKey(session.getContext().getRealm(), use, algorithm).getSecretKey();
    }

    @Override
    public void close() {
    }
}
