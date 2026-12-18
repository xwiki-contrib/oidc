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
package org.xwiki.contrib.oidc.auth.internal.session;

import java.util.HashMap;
import java.util.Map;

import javax.servlet.http.HttpSession;

import org.apache.commons.lang3.SerializationUtils;
import org.junit.jupiter.api.Test;
import org.xwiki.container.servlet.events.SessionDestroyedEvent;
import org.xwiki.environment.Environment;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.junit5.mockito.InjectMockComponents;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.mockito.MockitoComponentManager;

import com.nimbusds.oauth2.sdk.id.Subject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validate {@link ClientHttpSessionListener}.
 * 
 * @version $Id$
 */
@ComponentTest
@ComponentList(ClientHttpSessions.class)
class ClientHttpSessionListenerTest
{
    private static final String SUBJECT = "subject";

    @InjectMockComponents
    private ClientHttpSessionListener listener;

    @MockComponent
    private Environment environment;

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    /**
     * @return a session which actually stores its attributes
     */
    private static HttpSession mockSession()
    {
        Map<String, Object> attributes = new HashMap<>();
        HttpSession session = mock(HttpSession.class);
        when(session.getAttribute(anyString())).then(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1))).when(session)
            .setAttribute(anyString(), any());

        return session;
    }

    @Test
    void backChannelLogoutReceivedFromAnotherClusterMember() throws Exception
    {
        ClientHttpSessions sessions = this.componentManager.getInstance(ClientHttpSessions.class);

        HttpSession userSession = mockSession();
        HttpSession otherUserSession = mockSession();
        sessions.onLogin(userSession, new Subject(SUBJECT));
        sessions.onLogin(otherUserSession, new Subject("otheruser"));

        // Simulate the event sent by the cluster member which received the back-channel logout request
        BackChannelLogoutEvent remoteEvent = SerializationUtils.roundtrip(new BackChannelLogoutEvent(SUBJECT));

        this.listener.onEvent(remoteEvent, null, null);

        verify(userSession).invalidate();
        verify(otherUserSession, never()).invalidate();
    }

    @Test
    void sessionDestroyed() throws Exception
    {
        ClientHttpSessions sessions = this.componentManager.getInstance(ClientHttpSessions.class);

        HttpSession session = mockSession();
        sessions.onLogin(session, new Subject(SUBJECT));

        this.listener.onEvent(new SessionDestroyedEvent(), session, null);

        // The destroyed session is forgotten, so it's not invalidated again
        this.listener.onEvent(new BackChannelLogoutEvent(SUBJECT), null, null);

        verify(session, never()).invalidate();
    }

    @Test
    void eventMatching()
    {
        assertTrue(new BackChannelLogoutEvent().matches(new BackChannelLogoutEvent(SUBJECT)));
        assertFalse(new BackChannelLogoutEvent().matches(new SessionDestroyedEvent()));
        assertEquals(SUBJECT, new BackChannelLogoutEvent(SUBJECT).getSubject());
        assertNull(new BackChannelLogoutEvent().getSubject());
    }
}
