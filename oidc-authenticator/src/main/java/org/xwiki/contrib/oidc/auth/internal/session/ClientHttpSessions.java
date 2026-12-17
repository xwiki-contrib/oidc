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

import java.util.AbstractMap.SimpleImmutableEntry;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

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
 * <p>
 * Each session is identified by a random key stored in one of its attributes, since the servlet specification gives no
 * guarantee about the equality of the {@link HttpSession} instances (since XWiki 17.0.0, a new {@code javax} wrapper
 * of the {@code jakarta} session is created each time it's converted) and the session id can change during the
 * session (it's changed when the user authenticates, to prevent session fixation).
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
     * The name of the servlet context attribute containing the authenticated sessions.
     * <p>
     * The structure of the stored value must never change in a way incompatible with older versions of this extension,
     * since it can be shared by several versions during an upgrade.
     * </p>
     */
    static final String SESSIONS_ATTRIBUTE =
        "org.xwiki.contrib.oidc.auth.internal.session.ClientHttpSessions.sessions";

    /**
     * The name of the session attribute containing the key of the session in {@link #sessions}.
     */
    static final String SESSION_KEY_ATTRIBUTE = "org.xwiki.contrib.oidc.auth.internal.session.ClientHttpSessions.key";

    @Inject
    private Environment environment;

    /**
     * The authenticated sessions and their subject, indexed by the key stored in each session.
     */
    private ConcurrentMap<String, Map.Entry<HttpSession, String>> sessions;

    @Override
    @SuppressWarnings("unchecked")
    public void initialize()
    {
        if (this.environment instanceof ServletEnvironment) {
            ServletContext servletContext = ((ServletEnvironment) this.environment).getServletContext();

            synchronized (servletContext) {
                Object storedSessions = servletContext.getAttribute(SESSIONS_ATTRIBUTE);
                if (storedSessions instanceof ConcurrentMap) {
                    this.sessions = (ConcurrentMap<String, Map.Entry<HttpSession, String>>) storedSessions;
                } else {
                    this.sessions = new ConcurrentHashMap<>();
                    servletContext.setAttribute(SESSIONS_ATTRIBUTE, this.sessions);
                }
            }
        } else {
            // Not running in a servlet container (for example in tests), there is no HTTP session to remember anyway
            this.sessions = new ConcurrentHashMap<>();
        }

        // Forget the sessions destroyed while the extension was being reloaded (no listener was registered then)
        this.sessions.forEach(this::removeIfStale);
    }

    /**
     * Forget the entry if its session does not hold its key anymore: the session was destroyed without this component
     * being notified, or it was associated with another key.
     * 
     * @return true if the entry was removed
     */
    private boolean removeIfStale(String key, Map.Entry<HttpSession, String> entry)
    {
        return !key.equals(getKey(entry.getKey())) && this.sessions.remove(key, entry);
    }

    private String getKey(HttpSession session)
    {
        try {
            return (String) session.getAttribute(SESSION_KEY_ATTRIBUTE);
        } catch (IllegalStateException e) {
            // The session is already invalidated
            return null;
        }
    }

    /**
     * @param session the session that just been authenticated
     * @param subject the authenticated subject
     */
    public void onLogin(HttpSession session, Subject subject)
    {
        String key;
        // Make sure two concurrent logins with the same session don't associate it with two different keys (the session
        // object itself cannot be used as lock since it's not always the same instance)
        synchronized (this) {
            key = getKey(session);
            if (key == null) {
                key = UUID.randomUUID().toString();
                session.setAttribute(SESSION_KEY_ATTRIBUTE, key);
            }
        }

        this.sessions.put(key, new SimpleImmutableEntry<>(session, subject.getValue()));
    }

    /**
     * @param session the session that just been destroyed
     */
    public void onSessionDestroyed(HttpSession session)
    {
        String key = getKey(session);
        if (key != null) {
            this.sessions.remove(key);
        }
    }

    /**
     * @param subject the subject of the sessions to logout (for example {@code 248289761001})
     */
    public void logout(String subject)
    {
        // Removing entries while iterating is supported by ConcurrentHashMap (its iterators are weakly consistent)
        for (Map.Entry<String, Map.Entry<HttpSession, String>> entry : this.sessions.entrySet()) {
            // Take the opportunity to clean the sessions we failed to forget
            if (removeIfStale(entry.getKey(), entry.getValue())) {
                continue;
            }

            // Forget the session, only if it was not associated with another subject in the meantime (and only once
            // when the same subject is logged out concurrently)
            if (subject.equals(entry.getValue().getValue()) && this.sessions.remove(entry.getKey(), entry.getValue())) {
                invalidate(entry.getValue().getKey());
            }
        }
    }

    /**
     * @param session the session to logout
     */
    public void logout(HttpSession session)
    {
        // Forget the session (before invalidating it, since its attributes are not accessible anymore after that)
        onSessionDestroyed(session);

        invalidate(session);
    }

    private void invalidate(HttpSession session)
    {
        try {
            // Destroy the whole session, if any, so that any private data stored in the session won't be accessible
            // by the next user on the same computer
            session.invalidate();
        } catch (IllegalStateException e) {
            // The session is already invalidated, nothing to do
        }
    }
}
