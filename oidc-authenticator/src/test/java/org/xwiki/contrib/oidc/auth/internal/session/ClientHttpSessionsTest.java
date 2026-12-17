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

import javax.servlet.ServletContext;
import javax.servlet.http.HttpSession;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.xwiki.environment.Environment;
import org.xwiki.environment.internal.ServletEnvironment;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.mockito.MockitoComponentManager;

import com.nimbusds.oauth2.sdk.id.Subject;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validate {@link ClientHttpSessions}.
 * 
 * @version $Id$
 */
@ComponentTest
class ClientHttpSessionsTest
{
    private static final Subject SUBJECT = new Subject("subject");

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    @BeforeEach
    void beforeEach() throws Exception
    {
        ServletContext servletContext = mock(ServletContext.class);
        storeAttributes(servletContext, new HashMap<>());

        ServletEnvironment environment = mock(ServletEnvironment.class);
        when(environment.getServletContext()).thenReturn(servletContext);
        this.componentManager.registerComponent(Environment.class, environment);
    }

    private static void storeAttributes(ServletContext servletContext, Map<String, Object> attributes)
    {
        when(servletContext.getAttribute(anyString())).then(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(servletContext).setAttribute(anyString(), any());
    }

    /**
     * @param attributes the attributes of the session
     * @return a new instance of {@link HttpSession} (as created each time the same session is converted from jakarta
     *         to javax since XWiki 17.0.0)
     */
    private static HttpSession mockSession(Map<String, Object> attributes)
    {
        HttpSession session = mock(HttpSession.class);
        when(session.getAttribute(anyString())).then(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1))).when(session)
            .setAttribute(anyString(), any());

        return session;
    }

    /**
     * Simulate a new instance of the component, as created after a reload of the extension.
     */
    private ClientHttpSessions newInstance() throws Exception
    {
        this.componentManager.registerComponent(ClientHttpSessions.class);

        return this.componentManager.getInstance(ClientHttpSessions.class);
    }

    @Test
    void logoutSubjectAfterReload() throws Exception
    {
        HttpSession userSession = mockSession(new HashMap<>());
        HttpSession otherUserSession = mockSession(new HashMap<>());

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(userSession, SUBJECT);
        sessions.onLogin(otherUserSession, new Subject("otheruser"));

        newInstance().logout(SUBJECT.getValue());

        verify(userSession).invalidate();
        verify(otherUserSession, never()).invalidate();
    }

    @Test
    void sessionDestroyedAfterReload() throws Exception
    {
        HttpSession session = mockSession(new HashMap<>());

        newInstance().onLogin(session, SUBJECT);

        ClientHttpSessions sessions = newInstance();
        sessions.onSessionDestroyed(session);
        sessions.logout(SUBJECT.getValue());

        verify(session, never()).invalidate();
    }

    @Test
    void sessionDestroyedDuringReload() throws Exception
    {
        HttpSession session = mockSession(new HashMap<>());

        newInstance().onLogin(session, SUBJECT);

        // The session is destroyed while the extension is being reloaded, so nobody is notified
        when(session.getAttribute(anyString())).thenThrow(IllegalStateException.class);

        // The new instance forgets the destroyed session
        newInstance().logout(SUBJECT.getValue());

        verify(session, never()).invalidate();
    }

    @Test
    void staleEntryForgottenWhenLoggingOut() throws Exception
    {
        Map<String, Object> attributes = new HashMap<>();
        HttpSession session = mockSession(attributes);

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(session, SUBJECT);

        // The session is associated with another key (for example by an older version of the extension)
        attributes.put(ClientHttpSessions.SESSION_KEY_ATTRIBUTE, "otherkey");

        sessions.logout(SUBJECT.getValue());

        verify(session, never()).invalidate();
    }

    @Test
    void sessionDestroyedWithAnotherInstanceOfTheSession() throws Exception
    {
        Map<String, Object> attributes = new HashMap<>();
        HttpSession loginSession = mockSession(attributes);
        HttpSession destroyedSession = mockSession(attributes);

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(loginSession, SUBJECT);
        sessions.onSessionDestroyed(destroyedSession);
        sessions.logout(SUBJECT.getValue());

        verify(loginSession, never()).invalidate();
    }

    @Test
    void loginTwiceWithTheSameSession() throws Exception
    {
        Map<String, Object> attributes = new HashMap<>();
        HttpSession session = mockSession(attributes);

        ClientHttpSessions sessions = newInstance();
        HttpSession sameSession = mockSession(attributes);
        sessions.onLogin(session, SUBJECT);
        sessions.onLogin(sameSession, new Subject("otheruser"));

        // The session is now associated with the second user only
        sessions.logout(SUBJECT.getValue());
        verify(session, never()).invalidate();
        verify(sameSession, never()).invalidate();

        sessions.logout("otheruser");
        verify(sameSession).invalidate();
    }

    @Test
    void logoutSession() throws Exception
    {
        HttpSession session = mockSession(new HashMap<>());

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(session, SUBJECT);
        sessions.logout(session);

        verify(session).invalidate();

        // The session is forgotten
        sessions.logout(SUBJECT.getValue());

        verify(session).invalidate();
    }

    @Test
    void logoutAlreadyInvalidatedSession() throws Exception
    {
        HttpSession session = mockSession(new HashMap<>());
        doThrow(IllegalStateException.class).when(session).invalidate();

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(session, SUBJECT);
        sessions.logout(SUBJECT.getValue());

        // The session is forgotten
        sessions.logout(SUBJECT.getValue());

        verify(session).invalidate();
    }
}
