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

import org.keycloak.jose.jwe.JWEException;
import org.keycloak.provider.Provider;

/**
 * Protects signed, server-internal token payloads. Implementations own key selection,
 * envelope validation and authenticated encryption; they need not expose key material.
 * Callers remain responsible for verifying the signature of the returned token.
 */
public interface InternalTokenEncryptionProvider extends Provider {

    enum Purpose {
        RESTART_COOKIE,
        CIBA_AUTHENTICATION_REQUEST
    }

    String encrypt(Purpose purpose, byte[] signedPayload) throws JWEException;

    byte[] decrypt(Purpose purpose, String encryptedToken) throws JWEException;
}
