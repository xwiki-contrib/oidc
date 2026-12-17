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

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import javax.inject.Inject;
import javax.inject.Singleton;
import javax.servlet.ServletContext;
import javax.servlet.http.HttpSession;

import org.xwiki.component.annotation.Component;
import org.xwiki.component.phase.Initializable;
import org.xwiki.environment.Environment;
import org.xwiki.environment.internal.ServletEnvironment;

import com.nimbusds.oauth2.sdk.id.Subject;

/**
 * A helper to access all sessions.
 * <p>
 * The sessions are remembered in an attribute of the servlet context, and only with types coming from the JVM or the
 * servlet API, so that they survive a reload of the extension (which happens when any JAR extension installed at root
 * level is upgraded or uninstalled).
 * </p>
 *
 * @version $Id: c60ed9b2455052c9b46af99f25f8ca47120c6e9e $
 * @since 2.4.0
 */
// TODO: rely on the HTTP sessions tracked by XWiki (with the subject stored in a session attribute) instead of
// maintaining a separate list, once XWIKI-26387 (Provide a public API to access the current HTTP sessions) is
// available in the minimum supported version of XWiki
@Component(roles = ClientHttpSessions.class)
@Singleton
public class ClientHttpSessions implements Initializable
{
    /**
     * The name of the servlet context attribute containing the subject associated with each authenticated session.
     * <p>
     * The structure of the stored value must never change in a way incompatible with older versions of this extension,
     * since it can be shared by several versions during an upgrade.
     * </p>
     */
    static final String SESSIONS_ATTRIBUTE =
        "org.xwiki.contrib.oidc.auth.internal.session.ClientHttpSessions.sessions";

    @Inject
    private Environment environment;

    /**
     * The subject associated with each authenticated session (with identity based keys since the same session object
     * is shared between requests). Also used as lock for its own access, since it's the only lock shared with the
     * instances created before a reload of the extension.
     */
    private Map<HttpSession, String> sessions;

    @Override
    @SuppressWarnings("unchecked")
    public void initialize()
    {
        if (this.environment instanceof ServletEnvironment) {
            ServletContext servletContext = ((ServletEnvironment) this.environment).getServletContext();

            synchronized (servletContext) {
                Object storedSessions = servletContext.getAttribute(SESSIONS_ATTRIBUTE);
                if (storedSessions instanceof Map) {
                    this.sessions = (Map<HttpSession, String>) storedSessions;
                } else {
                    this.sessions = new IdentityHashMap<>();
                    servletContext.setAttribute(SESSIONS_ATTRIBUTE, this.sessions);
                }
            }
        } else {
            // Not running in a servlet container (for example in tests), there is no HTTP session to remember anyway
            this.sessions = new IdentityHashMap<>();
        }
    }

    /**
     * @param session the session that just been authenticated
     * @param subject the authenticated subject
     */
    public void onLogin(HttpSession session, Subject subject)
    {
        synchronized (this.sessions) {
            this.sessions.put(session, subject.getValue());
        }
    }

    /**
     * @param session the session that just been destroyed
     */
    public void onSessionDestroyed(HttpSession session)
    {
        synchronized (this.sessions) {
            this.sessions.remove(session);
        }
    }

    /**
     * @param subject the subject of the sessions to logout (for example {@code 248289761001})
     */
    public void logout(String subject)
    {
        List<HttpSession> sessionToLogout = new ArrayList<>();

        synchronized (this.sessions) {
            for (Map.Entry<HttpSession, String> entry : this.sessions.entrySet()) {
                if (subject.equals(entry.getValue())) {
                    sessionToLogout.add(entry.getKey());
                }
            }
        }

        sessionToLogout.forEach(this::logout);
    }

    /**
     * @param session the session to logout
     */
    public void logout(HttpSession session)
    {
        try {
            // Destroy the whole session, if any, so that any private data stored in the session won't be accessible
            // by the next user on the same computer
            session.invalidate();
        } catch (IllegalStateException e) {
            // The session is already invalidated, nothing to do
        }

        // Forget the session
        onSessionDestroyed(session);
    }
}
