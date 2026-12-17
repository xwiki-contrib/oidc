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

    private ServletContext servletContext;

    @BeforeEach
    void beforeEach() throws Exception
    {
        // A servlet context which actually stores its attributes
        Map<String, Object> attributes = new HashMap<>();
        this.servletContext = mock(ServletContext.class);
        when(this.servletContext.getAttribute(anyString())).then(invocation -> attributes.get(invocation.getArgument(0)));
        doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(this.servletContext).setAttribute(anyString(), any());

        ServletEnvironment environment = mock(ServletEnvironment.class);
        when(environment.getServletContext()).thenReturn(this.servletContext);
        this.componentManager.registerComponent(Environment.class, environment);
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
        HttpSession userSession = mock(HttpSession.class);
        HttpSession otherUserSession = mock(HttpSession.class);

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
        HttpSession session = mock(HttpSession.class);

        newInstance().onLogin(session, SUBJECT);

        ClientHttpSessions sessions = newInstance();
        sessions.onSessionDestroyed(session);
        sessions.logout(SUBJECT.getValue());

        verify(session, never()).invalidate();
    }

    @Test
    void logoutAlreadyInvalidatedSession() throws Exception
    {
        HttpSession session = mock(HttpSession.class);
        doThrow(IllegalStateException.class).when(session).invalidate();

        ClientHttpSessions sessions = newInstance();
        sessions.onLogin(session, SUBJECT);
        sessions.logout(SUBJECT.getValue());

        // The session is forgotten
        sessions.logout(SUBJECT.getValue());

        verify(session).invalidate();
    }
}
