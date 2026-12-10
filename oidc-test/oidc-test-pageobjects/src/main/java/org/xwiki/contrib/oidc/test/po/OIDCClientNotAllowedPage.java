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
package org.xwiki.contrib.oidc.test.po;

import org.openqa.selenium.WebElement;
import org.openqa.selenium.support.FindBy;
import org.xwiki.test.ui.po.BaseElement;

/**
 * The page you get when the authenticated user is not allowed to log in (corresponding to oidc/client/notallowed.vm
 * template).
 * 
 * @version $Id$
 * @since 2.32.0
 */
public class OIDCClientNotAllowedPage extends BaseElement
{
    @FindBy(id = "oidc-notallowed-title")
    private WebElement title;

    @FindBy(id = "oidc-notallowed-message")
    private WebElement message;

    /**
     * @return the title of the page
     */
    public String getTitle()
    {
        return this.title.getText();
    }

    /**
     * @return the message explaining why the user is not allowed to log in
     */
    public String getMessage()
    {
        return this.message.getText();
    }
}
