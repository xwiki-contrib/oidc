/*
 * See the NOTICE file distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this software; if not, write to the Free
 * Software Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 * 02110-1301 USA, or see the FSF site: http://www.fsf.org.
 */
package org.xwiki.contrib.oidc.provider.internal.store;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.xwiki.model.reference.DocumentReference;
import org.xwiki.observation.remote.RemoteObservationManagerConfiguration;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;

import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.openid.connect.sdk.Nonce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Validate {@link OIDCProviderStore}.
 * 
 * @version $Id$
 */
@ComponentTest
class OIDCProviderStoreTest
{
    private static final DocumentReference USER = new DocumentReference("wiki", "XWiki", "user");

    private static final AuthorizationCode CODE = new AuthorizationCode("code");

    @InjectMockComponents
    private OIDCProviderStore store;

    @MockComponent
    private RemoteObservationManagerConfiguration remoteObservationConfiguration;

    @Test
    void getUserReferenceOfKnownCode()
    {
        Nonce nonce = new Nonce();
        this.store.addAuthorizationSession(CODE.getValue(), new AuthorizationSession(USER, nonce));

        assertEquals(USER, this.store.getUserReference(CODE));
        assertEquals(nonce, this.store.getNonce(CODE));
    }

    @Test
    void getUserReferenceOfCodeReceivedLaterFromAnotherClusterMember() throws Exception
    {
        when(this.remoteObservationConfiguration.isEnabled()).thenReturn(true);

        CompletableFuture<DocumentReference> userReference =
            CompletableFuture.supplyAsync(() -> this.store.getUserReference(CODE));

        // Simulate the reception of the event sent by the cluster member which generated the authorization code
        Thread.sleep(100);
        this.store.addAuthorizationSession(CODE.getValue(), new AuthorizationSession(USER, null));

        assertEquals(USER, userReference.get(5, TimeUnit.SECONDS));
    }

    @Test
    void getUserReferenceOfUnknownCodeInCluster()
    {
        when(this.remoteObservationConfiguration.isEnabled()).thenReturn(true);

        long start = System.currentTimeMillis();

        assertNull(this.store.getUserReference(CODE));

        // Gave up only after waiting for the other cluster members
        assertTrue(System.currentTimeMillis() - start >= 1000);
    }

    @Test
    void getUserReferenceWithTooManyWaitingRequests() throws Exception
    {
        when(this.remoteObservationConfiguration.isEnabled()).thenReturn(true);

        ExecutorService executor = Executors.newFixedThreadPool(10);

        // Fill the waiting requests
        List<CompletableFuture<DocumentReference>> waitingRequests = new ArrayList<>();
        for (int i = 0; i < 10; ++i) {
            AuthorizationCode code = new AuthorizationCode("code" + i);
            waitingRequests.add(CompletableFuture.supplyAsync(() -> this.store.getUserReference(code), executor));
        }
        Thread.sleep(500);

        // No more waiting (a waiting request would take 1 second)
        long start = System.currentTimeMillis();
        assertNull(this.store.getUserReference(CODE));
        assertTrue(System.currentTimeMillis() - start < 900);

        // The waiting requests still get their authorization code
        for (int i = 0; i < 10; ++i) {
            this.store.addAuthorizationSession("code" + i, new AuthorizationSession(USER, null));
        }
        for (CompletableFuture<DocumentReference> waitingRequest : waitingRequests) {
            assertEquals(USER, waitingRequest.get(5, TimeUnit.SECONDS));
        }

        executor.shutdown();
    }

    @Test
    void getUserReferenceOfUnknownCodeWithoutCluster()
    {
        assertNull(this.store.getUserReference(CODE));
        assertNull(this.store.getNonce(CODE));
    }
}
