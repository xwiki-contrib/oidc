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
package org.xwiki.contrib.oidc.internal;

import org.junit.jupiter.api.Test;
import org.xwiki.context.Execution;
import org.xwiki.context.ExecutionContextManager;
import org.xwiki.context.concurrent.ContextStoreManager;
import org.xwiki.contrib.oidc.OAuth2TokenStore;
import org.xwiki.contrib.oidc.auth.internal.OIDCClientConfiguration;
import org.xwiki.job.DefaultRequest;
import org.xwiki.job.Job;
import org.xwiki.job.JobContext;
import org.xwiki.job.JobStatusStore;
import org.xwiki.job.event.status.JobProgressManager;
import org.xwiki.logging.LoggerManager;
import org.xwiki.observation.ObservationManager;
import org.xwiki.test.annotation.ComponentList;
import org.xwiki.test.junit5.mockito.ComponentTest;
import org.xwiki.test.junit5.mockito.InjectComponentManager;
import org.xwiki.test.junit5.mockito.MockComponent;
import org.xwiki.test.mockito.MockitoComponentManager;

import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;

/**
 * Validate {@link OAuth2TokenRenewalJob}.
 *
 * @version $Id$
 */
@ComponentTest
@ComponentList(OAuth2TokenRenewalJob.class)
class OAuth2TokenRenewalJobTest
{
    @MockComponent
    private ObservationManager observationManager;

    @MockComponent
    private LoggerManager loggerManager;

    @MockComponent
    private ContextStoreManager contextStoreManager;

    @MockComponent
    private JobStatusStore jobStatusStore;

    @MockComponent
    private JobContext jobContext;

    @MockComponent
    private JobProgressManager progressManager;

    @MockComponent
    private Execution execution;

    @MockComponent
    private ExecutionContextManager executionContextManager;

    @MockComponent
    private OIDCClientConfiguration authConfig;

    @MockComponent
    private OAuth2TokenStore tokenStore;

    @InjectComponentManager
    private MockitoComponentManager componentManager;

    @Test
    void concurrentRenewalsDoNotShareTheJob() throws Exception
    {
        Job job1 = this.componentManager.getInstance(Job.class, OAuth2TokenRenewalJob.JOB_TYPE);
        Job job2 = this.componentManager.getInstance(Job.class, OAuth2TokenRenewalJob.JOB_TYPE);

        assertNotSame(job1, job2);

        DefaultRequest request1 = new DefaultRequest();
        DefaultRequest request2 = new DefaultRequest();
        job1.initialize(request1);
        job2.initialize(request2);

        assertSame(request1, job1.getRequest());
        assertSame(request1, job1.getStatus().getRequest());
        assertSame(request2, job2.getRequest());
        assertSame(request2, job2.getStatus().getRequest());
    }
}
