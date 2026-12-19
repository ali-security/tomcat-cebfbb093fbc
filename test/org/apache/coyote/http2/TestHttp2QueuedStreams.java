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
package org.apache.coyote.http2;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import javax.servlet.AsyncContext;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.http.MimeHeaders;

/*
 * The number of streams that can be executing at the same time is limited for
 * each connection. If a stream has to wait for an execution slot and the client
 * then resets it, the reset must not leave the stream (and the memory it uses)
 * waiting in the queue.
 */
public class TestHttp2QueuedStreams extends Http2TestBase {

    private static final int EXECUTION_LIMIT = 20;

    /*
     * The request body is sent as several DATA frames. The overhead added by
     * the RST_STREAM frames is disabled (see setOverheadResetFactor below) so
     * the connection is not closed due to excessive overhead while the queue
     * is being tested.
     */
    private static final int BODY_FRAME_COUNT = 8;
    private static final int BODY_FRAME_SIZE = 256;

    private static final AtomicInteger blocked = new AtomicInteger();
    private static final AtomicInteger counted = new AtomicInteger();
    private static final AtomicInteger asyncStarted = new AtomicInteger();
    private static volatile AsyncContext asyncContext;

    private volatile Http2UpgradeHandler handler;


    @Test
    public void testResetStreamsAreRemovedFromQueue() throws Exception {
        connectAndFillExecutionSlots();

        int streamId = 3 + 2 * EXECUTION_LIMIT;
        int streams = 50;
        for (int i = 0; i < streams; i++) {
            sendPostRequestWithBody(streamId);
            sendRst(streamId, Http2Error.CANCEL.getCode());
            streamId += 2;
        }

        // The slots are still blocked so these streams could not have been processed
        waitForQueuedStreams(0);
        // Discarded streams must not continue to count towards the limit on concurrent streams
        waitForRetainedStreams(0);

        // Let the blocked requests complete
        sendSettings(0, false, new SettingValue(4, 65535));
        long end = System.nanoTime() + 10_000_000_000L;
        while (blocked.get() > 0 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(0, blocked.get());
        // The streams were reset before processing started so the application should not have been called
        Thread.sleep(500);
        Assert.assertEquals(0, counted.get());
    }


    /*
     * Streams that are waiting for an execution slot and that are not reset
     * must still be processed once a slot is available.
     */
    @Test
    public void testQueuedStreamsAreProcessed() throws Exception {
        connectAndFillExecutionSlots();

        int streamId = 3 + 2 * EXECUTION_LIMIT;
        int streams = 10;
        for (int i = 0; i < streams; i++) {
            sendPostRequestWithBody(streamId);
            streamId += 2;
        }
        waitForQueuedStreams(streams);

        sendSettings(0, false, new SettingValue(4, 65535));
        long end = System.nanoTime() + 10_000_000_000L;
        while (counted.get() < streams && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(streams, counted.get());
        waitForQueuedStreams(0);
    }


    /*
     * A stream that has started processing and is then reset may have work
     * waiting in the queue. The reset frees the stream's slot in the limit on
     * the number of active streams but the stream must still count towards the
     * limit on concurrent streams until that work has been processed.
     */
    @Test
    public void testResetStreamWithQueuedWorkIsRetained() throws Exception {
        connectAndStartAsync();

        fillExecutionSlots(5);

        // Complete the asynchronous request from a non-container thread. The
        // resulting dispatch has to wait for an execution slot.
        asyncContext.complete();
        waitForQueuedStreams(1);
        waitForRetainedStreams(0);

        // Reset the asynchronous stream. The queued work is retained.
        sendRst(3, Http2Error.CANCEL.getCode());
        waitForQueuedStreams(1);
        waitForRetainedStreams(1);

        // Once the slots are available the queued work is processed and the
        // stream is no longer retained
        sendSettings(0, false, new SettingValue(4, 65535));
        long end = System.nanoTime() + 10_000_000_000L;
        while (blocked.get() > 0 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(0, blocked.get());
        waitForQueuedStreams(0);
        waitForRetainedStreams(0);
    }


    /*
     * Any close of a stream that is waiting for an execution slot must remove
     * it from the queue, not just the paths that are currently used for resets
     * and stream errors.
     */
    @Test
    public void testCloseRemovesQueuedStream() throws Exception {
        connectAndFillExecutionSlots();

        int firstStreamId = 3 + 2 * EXECUTION_LIMIT;
        int streams = 5;
        for (int i = 0; i < streams; i++) {
            sendPostRequestWithBody(firstStreamId + 2 * i);
        }
        waitForQueuedStreams(streams);

        int streamId = firstStreamId + 2;
        getStream(streamId).close(new StreamException("Test", Http2Error.CANCEL, streamId));

        waitForQueuedStreams(streams - 1);
        waitForRetainedStreams(0);

        // The remaining streams are still processed once slots are available
        sendSettings(0, false, new SettingValue(4, 65535));
        long end = System.nanoTime() + 10_000_000_000L;
        while (counted.get() < streams - 1 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(streams - 1, counted.get());
        waitForQueuedStreams(0);
    }


    /*
     * Closing a stream that has started processing must not discard the work it
     * still has queued. That work is what cleans up the processor.
     */
    @Test
    public void testCloseKeepsQueuedWorkOfStartedStream() throws Exception {
        connectAndStartAsync();

        fillExecutionSlots(5);

        asyncContext.complete();
        waitForQueuedStreams(1);

        sendRst(3, Http2Error.CANCEL.getCode());
        waitForQueuedStreams(1);
        waitForRetainedStreams(1);

        getStream(3).close(null);

        // Nothing is discarded
        waitForQueuedStreams(1);
        waitForRetainedStreams(1);

        sendSettings(0, false, new SettingValue(4, 65535));
        long end = System.nanoTime() + 10_000_000_000L;
        while (blocked.get() > 0 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(0, blocked.get());
        waitForQueuedStreams(0);
        waitForRetainedStreams(0);
    }


    /*
     * Closing the connection must not discard the work that started streams are
     * waiting for since processing it is what cleans up the processor.
     */
    @Test
    public void testCloseProcessesQueuedWorkOfStartedStream() throws Exception {
        connectAndStartAsync();

        fillExecutionSlots(5);

        asyncContext.complete();
        waitForQueuedStreams(1);

        closeConnection();

        // Closing releases the blocked requests which frees the execution slots
        long end = System.nanoTime() + 10_000_000_000L;
        while (blocked.get() > 0 && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(0, blocked.get());
        /*
         * Whether the work queued for the started streams is processed depends
         * on writes to the closed socket completing so is not asserted here.
         */
    }


    /*
     * Streams that are waiting to start processing never will once the
     * connection has closed so they must be released.
     */
    @Test
    public void testQueueIsClearedOnClose() throws Exception {
        connectAndFillExecutionSlots();

        int streamId = 3 + 2 * EXECUTION_LIMIT;
        int streams = 10;
        for (int i = 0; i < streams; i++) {
            sendPostRequestWithBody(streamId);
            streamId += 2;
        }
        waitForQueuedStreams(streams);

        closeConnection();

        /*
         * Streams that have not started processing are released. Work queued
         * for streams that have started stays in the queue. It is processed as
         * execution slots become available which, as the socket is closed,
         * depends on writes completing so it is not asserted here.
         */
        waitForNoQueuedStreamStarts();
    }


    // Http2UpgradeHandler.close() is private
    private void closeConnection() throws Exception {
        Method close = Http2UpgradeHandler.class.getDeclaredMethod("close");
        close.setAccessible(true);
        close.invoke(handler);
    }


    private Stream getStream(int streamId) throws Exception {
        Stream stream = handler.getStream(streamId, false);
        Assert.assertNotNull(stream);
        return stream;
    }


    private void connectAndFillExecutionSlots() throws Exception {
        connect();
        fillExecutionSlots(3);
    }


    /*
     * Start an asynchronous request. Processing of the stream starts but the
     * request does not complete until the test completes the AsyncContext from
     * a non-container thread. That completion queues work for the started
     * stream if no execution slot is available.
     */
    private void connectAndStartAsync() throws Exception {
        connect();

        sendGetRequest(3, "/async");
        long end = System.nanoTime() + 10_000_000_000L;
        while ((asyncStarted.get() < 1 || asyncContext == null) && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(1, asyncStarted.get());
        Assert.assertNotNull(asyncContext);
    }


    private void connect() throws Exception {
        blocked.set(0);
        counted.set(0);
        asyncStarted.set(0);
        asyncContext = null;

        enableHttp2WithHandlerCapture();
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
        Assert.assertNotNull("Failed to obtain the connection's upgrade handler", handler);
    }


    private void fillExecutionSlots(int firstStreamId) throws Exception {
        // A client window size of zero blocks the responses
        sendSettings(0, false, new SettingValue(4, 0));
        int streamId = firstStreamId;
        for (int i = 0; i < EXECUTION_LIMIT; i++) {
            sendGetRequest(streamId, "/block");
            streamId += 2;
        }
        long end = System.nanoTime() + 10_000_000_000L;
        while (blocked.get() < EXECUTION_LIMIT && System.nanoTime() < end) {
            Thread.sleep(50);
        }
        Assert.assertEquals(EXECUTION_LIMIT, blocked.get());
    }


    private void sendGetRequest(int streamId, String path) throws IOException {
        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, streamId, path);
        writeFrame(frameHeader, headersPayload);
    }


    /*
     * Send the headers and body (as several DATA frames, see BODY_FRAME_COUNT)
     * of a request to a servlet that counts the number of requests it
     * processes.
     */
    private void sendPostRequestWithBody(int streamId) throws IOException {
        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        MimeHeaders headers = new MimeHeaders();
        headers.addValue(":method").setString("POST");
        headers.addValue(":scheme").setString("http");
        headers.addValue(":path").setString("/count");
        headers.addValue(":authority").setString("localhost:" + getPort());
        hpackEncoder.encode(headers, headersPayload);
        headersPayload.flip();
        ByteUtil.setThreeBytes(headersFrameHeader, 0, headersPayload.limit());
        headersFrameHeader[3] = FrameType.HEADERS.getIdByte();
        // Flags. end of headers (0x04)
        headersFrameHeader[4] = 0x04;
        ByteUtil.set31Bits(headersFrameHeader, 5, streamId);
        writeFrame(headersFrameHeader, headersPayload);
        for (int i = 0; i < BODY_FRAME_COUNT; i++) {
            sendData(streamId, new byte[BODY_FRAME_SIZE]);
        }
    }


    private void waitForNoQueuedStreamStarts() throws Exception {
        Field queueField = Http2UpgradeHandler.class.getDeclaredField("queuedRunnable");
        queueField.setAccessible(true);

        int waiting = -1;
        long end = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < end) {
            waiting = 0;
            for (Object streamRunnable : (Queue<?>) queueField.get(handler)) {
                if (((StreamRunnable) streamRunnable).isInitial()) {
                    waiting++;
                }
            }
            if (waiting == 0) {
                return;
            }
            Thread.sleep(50);
        }
        Assert.assertEquals("queued stream starts", 0, waiting);
    }


    private void waitForRetainedStreams(int expected) throws Exception {
        Field retainedField = Http2UpgradeHandler.class.getDeclaredField("retainedQueuedStreams");
        retainedField.setAccessible(true);

        int retained = -1;
        long end = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < end) {
            retained = ((Set<?>) retainedField.get(handler)).size();
            if (retained == expected) {
                return;
            }
            Thread.sleep(50);
        }
        Assert.assertEquals("retained streams", expected, retained);
    }


    private void waitForQueuedStreams(int expected) throws Exception {
        Field queueField = Http2UpgradeHandler.class.getDeclaredField("queuedRunnable");
        queueField.setAccessible(true);
        Field indexField = Http2UpgradeHandler.class.getDeclaredField("queuedRunnableByStream");
        indexField.setAccessible(true);

        int queued = -1;
        int count = -1;
        long end = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < end) {
            queued = ((Queue<?>) queueField.get(handler)).size();
            count = ((Map<?,?>) indexField.get(handler)).size();
            if (queued == expected && count == expected) {
                return;
            }
            Thread.sleep(50);
        }
        Assert.assertEquals("queued runnables", expected, queued);
        Assert.assertEquals("queued streams", expected, count);
    }


    private void enableHttp2WithHandlerCapture() {
        handler = null;
        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();
        Http2Protocol http2Protocol = new Http2Protocol() {
            @Override
            public InternalHttpUpgradeHandler getInternalUpgradeHandler(Adapter adapter,
                    Request coyoteRequest) {
                InternalHttpUpgradeHandler result =
                        super.getInternalUpgradeHandler(adapter, coyoteRequest);
                handler = (Http2UpgradeHandler) result;
                return result;
            }
        };
        // Long timeouts so the blocked streams are not timed out
        http2Protocol.setReadTimeout(120000);
        http2Protocol.setWriteTimeout(120000);
        http2Protocol.setKeepAliveTimeout(300000);
        http2Protocol.setMaxConcurrentStreams(200);
        http2Protocol.setMaxConcurrentStreamExecution(EXECUTION_LIMIT);
        /*
         * In this version DATA frames do not reduce the overhead count so the
         * resets would trigger the excessive overhead protection. Disable the
         * reset overhead so the queue can be tested.
         */
        http2Protocol.setOverheadResetFactor(0);
        connector.addUpgradeProtocol(http2Protocol);
    }


    @Override
    protected void configureAndStartWebApplication() throws LifecycleException {
        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "block", new BlockServlet());
        ctxt.addServletMappingDecoded("/block", "block");
        Tomcat.addServlet(ctxt, "async", new AsyncServlet()).setAsyncSupported(true);
        ctxt.addServletMappingDecoded("/async", "async");
        Tomcat.addServlet(ctxt, "count", new CountServlet());
        ctxt.addServletMappingDecoded("/count", "count");

        tomcat.start();
    }


    private static class BlockServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            blocked.incrementAndGet();
            try {
                resp.setContentType("application/octet-stream");
                resp.getOutputStream().write(new byte[100]);
                // Blocks until the client provides a flow control window
                resp.flushBuffer();
            } finally {
                blocked.decrementAndGet();
            }
        }
    }


    private static class AsyncServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            // Never completed on a container thread. Only the test (from a
            // non-container thread) or the container (after the client reset)
            // ends it.
            AsyncContext ac = req.startAsync();
            ac.setTimeout(120000);
            resp.setContentType("text/plain");
            asyncContext = ac;
            asyncStarted.incrementAndGet();
        }
    }


    private static class CountServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
            counted.incrementAndGet();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }
}
