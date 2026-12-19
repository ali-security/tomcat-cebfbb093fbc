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
package org.apache.tomcat.util.net;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AprEndpoint.AprSocketWrapper;

/**
 * Regression tests for CVE-2025-52434. Closing an APR socket wrapper must not
 * be able to run concurrently with the native calls made by the populate*
 * methods (getRemoteAddr(), getLocalName(), etc.) as that can crash the JVM.
 * Both are now serialised on the socket wrapper lock.
 * <p>
 * These tests do not require the native library. The wrapper is never given a
 * real socket and the tests are arranged so that, with the fix in place, the
 * native methods are never reached.
 */
@SuppressWarnings("deprecation")
public class TestAprSocketWrapperLock {

    private static final long BLOCKED_WAIT_MILLIS = 500;
    private static final long COMPLETE_WAIT_SECONDS = 10;


    @Test
    public void testCloseWaitsForSocketLock() throws Exception {
        final AprSocketWrapper wrapper = createWrapper();

        Lock lock = wrapper.getLock();
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();

        // Simulate a processing thread that holds the socket lock while it is
        // using the native socket (e.g. inside one of the populate* methods).
        lock.lock();
        Thread closer;
        try {
            closer = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        wrapper.close();
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-closer");
            closer.setDaemon(true);
            closer.start();

            // close() must block until the lock is released
            assertBlockedOnLock("close()", lock, closer, done);
            Assert.assertNull(failure.get());
            // SocketWrapperBase.close() marks the wrapper closed before
            // doClose() waits for the socket lock
            Assert.assertTrue(wrapper.isClosed());
        } finally {
            lock.unlock();
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        closer.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        Assert.assertNull(failure.get());
        Assert.assertTrue(wrapper.isClosed());
    }


    @Test
    public void testPopulateRemoteAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteAddr();
            }
        });
    }


    @Test
    public void testPopulateRemoteHostWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getRemoteHost();
            }
        });
    }


    @Test
    public void testPopulateRemotePortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getRemotePort());
            }
        });
    }


    @Test
    public void testPopulateLocalNameWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalName();
            }
        });
    }


    @Test
    public void testPopulateLocalAddrWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return wrapper.getLocalAddr();
            }
        });
    }


    @Test
    public void testPopulateLocalPortWaitsForClose() throws Exception {
        doTestPopulateWaitsForClose(new Populate() {
            @Override
            public Object populate(AprSocketWrapper wrapper) {
                return Integer.valueOf(wrapper.getLocalPort());
            }
        });
    }


    /*
     * A connection is being closed (the closing thread holds the socket lock)
     * while another thread asks for one of the remote/local address values.
     * The other thread must wait for the close to complete and must then see
     * the socket as closed rather than passing the (now freed) native socket
     * to the native library.
     */
    private void doTestPopulateWaitsForClose(final Populate populate) throws Exception {
        final AprSocketWrapper wrapper = createWrapper();

        Lock lock = wrapper.getLock();
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();
        final AtomicReference<Object> result = new AtomicReference<>();

        lock.lock();
        Thread reader;
        try {
            reader = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        result.set(populate.populate(wrapper));
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-reader");
            reader.setDaemon(true);
            reader.start();

            // The populate* method must block while the socket lock is held
            // and must not have reached the native socket.
            assertBlockedOnLock("populate method", lock, reader, done);
            Assert.assertNull(failure.get());

            // Close the socket while still holding the lock
            wrapper.close();
            Assert.assertTrue(wrapper.isClosed());
        } finally {
            lock.unlock();
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        reader.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        // The socket was closed before the populate* method could use it so
        // the native socket must not have been used.
        Throwable t = failure.get();
        if (t != null) {
            Assert.fail("populate method used a closed socket: " + t);
        }
        Object value = result.get();
        if (value instanceof Integer) {
            Assert.assertEquals(-1, ((Integer) value).intValue());
        } else {
            Assert.assertNull(value);
        }
    }


    /*
     * close() releases the wrapper from the endpoint's handler and hands the
     * socket to the endpoint's poller. A new endpoint has neither, so install
     * a no-op handler and a poller that is never started (its close() only
     * queues the socket and never reaches the native library).
     */
    private static AprSocketWrapper createWrapper() throws Exception {
        AprEndpoint endpoint = new AprEndpoint();
        endpoint.setHandler(createNoOpHandler());
        AprEndpoint.Poller poller = endpoint.new Poller();
        Field closeList = AprEndpoint.Poller.class.getDeclaredField("closeList");
        closeList.setAccessible(true);
        closeList.set(poller, new AprEndpoint.SocketList(16));
        endpoint.poller = poller;
        return new AprSocketWrapper(Long.valueOf(1), endpoint);
    }


    @SuppressWarnings("unchecked")
    private static AbstractEndpoint.Handler<Long> createNoOpHandler() {
        return (AbstractEndpoint.Handler<Long>) Proxy.newProxyInstance(
                TestAprSocketWrapperLock.class.getClassLoader(),
                new Class<?>[] { AbstractEndpoint.Handler.class },
                new InvocationHandler() {
                    @Override
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        return null;
                    }
                });
    }


    private static void assertBlockedOnLock(String operation, Lock lock, Thread thread,
            CountDownLatch done) throws InterruptedException {
        ReentrantLock reentrantLock = (ReentrantLock) lock;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(COMPLETE_WAIT_SECONDS);
        while (!reentrantLock.hasQueuedThread(thread) && done.getCount() > 0 &&
                System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        Assert.assertTrue(operation + " did not wait for the socket lock",
                reentrantLock.hasQueuedThread(thread));
        // ... and remains blocked until the lock is released
        Assert.assertFalse(operation + " did not wait for the socket lock",
                done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        Assert.assertTrue(reentrantLock.hasQueuedThread(thread));
    }


    private interface Populate {
        Object populate(AprSocketWrapper wrapper);
    }
}
