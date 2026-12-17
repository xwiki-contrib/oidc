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

import java.io.Serializable;

import org.xwiki.observation.event.Event;

/**
 * Event sent when the provider asked to log out a user through a back-channel logout request.
 * <p>
 * The event is serializable so that it's dispatched to the other cluster members: the back-channel logout request is
 * received by only one of them, while the sessions of the user can be on any of them.
 * </p>
 * 
 * @version $Id$
 * @since 2.33.0
 */
public class BackChannelLogoutEvent implements Event, Serializable
{
    private static final long serialVersionUID = 1L;

    private final String subject;

    /**
     * Match any {@link BackChannelLogoutEvent}.
     */
    public BackChannelLogoutEvent()
    {
        this.subject = null;
    }

    /**
     * @param subject the subject of the user to log out, as indicated in the logout token (for example
     *            {@code 248289761001})
     */
    public BackChannelLogoutEvent(String subject)
    {
        this.subject = subject;
    }

    /**
     * @return the subject of the user to log out, {@code null} for the event matching any back-channel logout
     */
    public String getSubject()
    {
        return this.subject;
    }

    @Override
    public boolean matches(Object otherEvent)
    {
        return otherEvent instanceof BackChannelLogoutEvent;
    }
}
