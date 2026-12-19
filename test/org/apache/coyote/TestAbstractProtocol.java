/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.AbstractProtocol.ConnectionHandler;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for CVE-2021-43980 (a processor is recycled while it is still being
 * used). The connection handler has to take complete ownership of the
 * processor while it is processing so that a concurrent
 * {@link ConnectionHandler#release(SocketWrapperBase)} - the endpoint closing
 * the connection from another thread - cannot recycle it. If it could, the
 * processor would be returned to the pool of recycled processors and could be
 * handed to a second connection while the first is still using it, with
 * responses (or part responses) going to the wrong client.
 */
public class TestAbstractProtocol {

    /**
     * While the handler is processing an event the processor belongs to the
     * handler: releasing the connection from another thread must not reach it.
     * Afterwards it is either associated with the connection again (the
     * connection continues to need it) or it has been released exactly once.
     */
    @Test
    public void testProcessorOwnershipDuringAndAfterProcessing() throws Exception {
        // LONG: processor stays associated with the connection
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, false);
        TesterRecyclableProcessor longProcessor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(longProcessor);
        longProcessor.setWhileProcessing(new ConcurrentRelease(handler, wrapper, longProcessor));

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals("The processor was recycled while it was still in use",
                0, longProcessor.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(0, longProcessor.getRecycleCount());
        // Still associated with the connection: releasing it recycles it
        handler.release(wrapper);
        Assert.assertEquals(1, longProcessor.getRecycleCount());

        // OPEN: processor released and no longer associated with the connection
        protocol = new TesterProtocol();
        handler = new ConnectionHandler<>(protocol);
        wrapper = new TesterSocketWrapper(handler, false);
        TesterRecyclableProcessor openProcessor = new TesterRecyclableProcessor(SocketState.OPEN);
        protocol.addProcessor(openProcessor);
        openProcessor.setWhileProcessing(new ConcurrentRelease(handler, wrapper, openProcessor));

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(0, openProcessor.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(1, openProcessor.getRecycleCount());
        handler.release(wrapper);
        Assert.assertEquals(1, openProcessor.getRecycleCount());

        // CLOSED: processor released and no longer associated with the connection
        protocol = new TesterProtocol();
        handler = new ConnectionHandler<>(protocol);
        wrapper = new TesterSocketWrapper(handler, false);
        TesterRecyclableProcessor closedProcessor = new TesterRecyclableProcessor(SocketState.CLOSED);
        protocol.addProcessor(closedProcessor);
        closedProcessor.setWhileProcessing(new ConcurrentRelease(handler, wrapper, closedProcessor));

        Assert.assertEquals(SocketState.CLOSED, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(0, closedProcessor.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
        handler.release(wrapper);
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
    }


    /**
     * The endpoint releasing a connection (e.g. because it was closed by the
     * client) from another thread while the connection is being processed must
     * not recycle the processor that is in use. If it did, the processor could
     * be handed to a second connection while the first is still using it
     * (CVE-2021-43980).
     */
    @Test
    public void testConcurrentReleaseDoesNotRecycleProcessorInUse() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);

        TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, false);
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(handler, false);

        TesterRecyclableProcessor inUse = new TesterRecyclableProcessor(SocketState.LONG);
        TesterRecyclableProcessor spare = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(inUse);
        protocol.addProcessor(spare);

        // While 'inUse' is processing, another thread (e.g. the poller handling
        // a closed connection) releases the connection.
        inUse.setWhileProcessing(new ConcurrentRelease(handler, wrapper, inUse));

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals("The processor was recycled while it was still in use",
                0, inUse.recycleCountAfterConcurrentRelease);
        Assert.assertEquals(0, inUse.getRecycleCount());

        // A second connection must not be given the processor that is in use
        Assert.assertEquals(SocketState.LONG, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, inUse.getProcessCount());
        Assert.assertSame(wrapper, inUse.getLastWrapper());
        Assert.assertEquals(1, spare.getProcessCount());
        Assert.assertSame(otherWrapper, spare.getLastWrapper());

        // The next event for the first connection is processed by the
        // processor that is still associated with it
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(2, inUse.getProcessCount());
        Assert.assertEquals(1, spare.getProcessCount());
    }


    /**
     * The connection is closed (and the endpoint releases it) by another thread
     * while it is being processed. The processor must not be recycled while it
     * is in use and, once processing completes, it must be released exactly
     * once so that it is neither leaked nor shared between connections.
     */
    @Test
    public void testCloseWhileProcessingReleasesProcessorOnce() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);

        // Closing this wrapper releases it via the handler (as APR does)
        final TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, true);
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(handler, false);
        TesterSocketWrapper thirdWrapper = new TesterSocketWrapper(handler, false);

        final TesterRecyclableProcessor inUse = new TesterRecyclableProcessor(SocketState.LONG);
        TesterRecyclableProcessor spare = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(inUse);
        protocol.addProcessor(spare);

        inUse.setWhileProcessing(new Runnable() {
            @Override
            public void run() {
                Thread other = new Thread() {
                    @Override
                    public void run() {
                        try {
                            wrapper.close();
                        } catch (IOException e) {
                            // Ignore
                        }
                    }
                };
                other.start();
                try {
                    other.join(10000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                inUse.recycleCountAfterConcurrentRelease = inUse.getRecycleCount();
            }
        });

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertTrue(wrapper.isClosed());

        Assert.assertEquals("The processor was recycled while it was still in use",
                0, inUse.recycleCountAfterConcurrentRelease);
        Assert.assertEquals("The processor of the closed connection was not released",
                1, inUse.getRecycleCount());

        // Further releases of the closed connection do not release it again
        handler.release(wrapper);
        Assert.assertEquals(1, inUse.getRecycleCount());

        // Two further connections are each given their own processor
        Assert.assertEquals(SocketState.LONG, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(SocketState.LONG, handler.process(thirdWrapper, SocketEvent.OPEN_READ));
        Assert.assertSame(otherWrapper, inUse.getLastWrapper());
        Assert.assertSame(thirdWrapper, spare.getLastWrapper());
    }


    /**
     * Releasing a connection recycles the processor associated with it exactly
     * once however many times the endpoint calls release.
     */
    @Test
    public void testReleaseWrapperRecyclesProcessorOnce() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, false);

        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(processor);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        handler.release(wrapper);
        handler.release(wrapper);

        Assert.assertEquals(1, processor.getRecycleCount());
    }


    /**
     * A timeout event that turns out not to be required is a NO-OP. It must
     * leave the processor associated with the connection so that the next
     * event for the connection is processed by the same processor.
     */
    @Test
    public void testNoOpTimeoutKeepsProcessorAssociatedWithConnection() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, false);

        // Neither async nor an upgrade so a timeout is not required
        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.LONG);
        protocol.addProcessor(processor);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));
        Assert.assertEquals(1, processor.getProcessCount());
        Assert.assertEquals(0, processor.getRecycleCount());

        // Still associated: the next event is processed by the same processor
        // (no new processor is required)
        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(2, processor.getProcessCount());

        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());
    }


    /**
     * Direct HTTP/2 connection ({@code upgradeToken == null}) when no h2c
     * upgrade protocol is available: the connection is closed and the HTTP/1.1
     * processor, which the handler owns, must be released exactly once.
     */
    @Test
    public void testDirectHttp2WithoutH2cReleasesProcessor() throws Exception {
        TesterProtocol protocol = new TesterProtocol();
        ConnectionHandler<NioChannel> handler = new ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(handler, false);
        TesterSocketWrapper otherWrapper = new TesterSocketWrapper(handler, false);

        TesterRecyclableProcessor processor = new TesterRecyclableProcessor(SocketState.UPGRADING);
        processor.setResultForSubsequentCalls(SocketState.CLOSED);
        protocol.addProcessor(processor);

        Assert.assertEquals(SocketState.CLOSED, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals("The HTTP/1.1 processor was not released", 1, processor.getRecycleCount());

        handler.release(wrapper);
        Assert.assertEquals(1, processor.getRecycleCount());

        // The released processor is available to serve another connection (no
        // new processor is created: the factory is empty)
        Assert.assertEquals(SocketState.CLOSED, handler.process(otherWrapper, SocketEvent.OPEN_READ));
        Assert.assertSame(otherWrapper, processor.getLastWrapper());
        Assert.assertEquals(2, processor.getRecycleCount());
    }


    /**
     * Releases the connection from another thread (as the endpoint does when
     * the connection is closed) and records how often the processor in use
     * had been recycled once the release completed.
     */
    private static class ConcurrentRelease implements Runnable {

        private final ConnectionHandler<NioChannel> handler;
        private final SocketWrapperBase<NioChannel> wrapper;
        private final TesterRecyclableProcessor processor;

        ConcurrentRelease(ConnectionHandler<NioChannel> handler, SocketWrapperBase<NioChannel> wrapper,
                TesterRecyclableProcessor processor) {
            this.handler = handler;
            this.wrapper = wrapper;
            this.processor = processor;
        }

        @Override
        public void run() {
            Thread other = new Thread() {
                @Override
                public void run() {
                    handler.release(wrapper);
                }
            };
            other.start();
            try {
                other.join(10000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            processor.recycleCountAfterConcurrentRelease = processor.getRecycleCount();
        }
    }


    /**
     * An HTTP/1.1 like processor that counts how often it is used and
     * recycled.
     */
    private static class TesterRecyclableProcessor implements Processor {

        private final SocketState result;
        private SocketState resultForSubsequentCalls;
        private Runnable whileProcessing = null;
        private volatile int processCount = 0;
        private volatile int recycleCount = 0;
        private volatile SocketWrapperBase<?> lastWrapper = null;
        volatile int recycleCountAfterConcurrentRelease = -1;

        TesterRecyclableProcessor(SocketState result) {
            this.result = result;
            this.resultForSubsequentCalls = result;
        }

        void setResultForSubsequentCalls(SocketState resultForSubsequentCalls) {
            this.resultForSubsequentCalls = resultForSubsequentCalls;
        }

        void setWhileProcessing(Runnable whileProcessing) {
            this.whileProcessing = whileProcessing;
        }

        int getProcessCount() {
            return processCount;
        }

        int getRecycleCount() {
            return recycleCount;
        }

        SocketWrapperBase<?> getLastWrapper() {
            return lastWrapper;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            processCount++;
            lastWrapper = socketWrapper;
            if (whileProcessing != null) {
                Runnable r = whileProcessing;
                // Only once
                whileProcessing = null;
                r.run();
            }
            return processCount == 1 ? result : resultForSubsequentCalls;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            // Direct HTTP/2 connection
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public void recycle() {
            recycleCount++;
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        private final Deque<Processor> processors = new ArrayDeque<>();

        TesterProtocol() {
            super(new NioEndpoint());
        }

        void addProcessor(Processor processor) {
            processors.add(processor);
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            // No h2c
            return null;
        }

        @Override
        protected Processor createProcessor() {
            Processor processor = processors.poll();
            if (processor == null) {
                throw new IllegalStateException("A new processor should not be required");
            }
            return processor;
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            throw new IllegalStateException();
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final ConnectionHandler<NioChannel> handler;
        private final boolean releaseOnClose;

        TesterSocketWrapper(ConnectionHandler<NioChannel> handler, boolean releaseOnClose) {
            super(null, new NioEndpoint());
            this.handler = handler;
            this.releaseOnClose = releaseOnClose;
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return -1;
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return -1;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            if (releaseOnClose) {
                // As the endpoint does when a connection is closed
                handler.release(this);
            }
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // NO-OP
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return null;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }
    }
}
