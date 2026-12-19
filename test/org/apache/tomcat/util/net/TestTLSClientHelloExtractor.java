/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

/**
 * The SNI host name extracted from the TLS client hello is compared with the
 * HTTP protocol host name by the strict SNI check so it has to be normalised
 * (lower case) and absolute host names (trailing period) that are not valid as
 * per RFC 6066 have to be rejected.
 */
public class TestTLSClientHelloExtractor {

    @Test
    public void testSniHostName() {
        ByteBuffer bb = createClientHello("localhost");
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(bb);
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    @Test
    public void testSniHostNameIsLowerCase() {
        ByteBuffer bb = createClientHello("FooBar.Example.COM");
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(bb);
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("foobar.example.com", extractor.getSNIValue());
    }


    @Test
    public void testSniHostNameTrailingPeriodRejected() {
        ByteBuffer bb = createClientHello("foobar.");
        int position = bb.position();
        int limit = bb.limit();
        try {
            new TLSClientHelloExtractor(bb);
            Assert.fail("The SNI host name [foobar.] must not be accepted");
        } catch (IllegalArgumentException expected) {
            // Expected
        }
        // The buffer must be returned to its original state
        Assert.assertEquals(position, bb.position());
        Assert.assertEquals(limit, bb.limit());
    }


    @Test
    public void testNoSni() {
        ByteBuffer bb = createClientHello(null);
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(bb);
        Assert.assertEquals(ExtractorResult.NOT_PRESENT, extractor.getResult());
    }


    /*
     * Creates a minimal TLS 1.2 client hello with an optional SNI extension.
     * The returned buffer is in write mode as it would be after reading from
     * the network.
     */
    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] extensions;
        if (sniHostName == null) {
            extensions = new byte[0];
        } else {
            byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);
            ByteBuffer ext = ByteBuffer.allocate(9 + name.length);
            // Extension type: server_name (0)
            ext.putShort((short) 0);
            // Extension data length
            ext.putShort((short) (5 + name.length));
            // Server name list length
            ext.putShort((short) (3 + name.length));
            // Name type: host_name (0)
            ext.put((byte) 0);
            // Host name length and host name
            ext.putShort((short) name.length);
            ext.put(name);
            extensions = ext.array();
        }

        ByteBuffer body = ByteBuffer.allocate(512);
        // Protocol version TLS 1.2
        body.put((byte) 3);
        body.put((byte) 3);
        // Random
        body.put(new byte[32]);
        // Session ID
        body.put((byte) 0);
        // Cipher suites: TLS_RSA_WITH_AES_128_CBC_SHA
        body.putShort((short) 2);
        body.putShort((short) 0x002F);
        // Compression methods: null
        body.put((byte) 1);
        body.put((byte) 0);
        if (extensions.length > 0) {
            body.putShort((short) extensions.length);
            body.put(extensions);
        }
        body.flip();
        int bodyLength = body.remaining();

        ByteBuffer bb = ByteBuffer.allocate(1024);
        // TLS record header: handshake, TLS 1.0 record version, length
        bb.put((byte) 22);
        bb.put((byte) 3);
        bb.put((byte) 1);
        bb.putShort((short) (bodyLength + 4));
        // Handshake header: client hello, 3 byte length
        bb.put((byte) 1);
        bb.put((byte) ((bodyLength >> 16) & 0xFF));
        bb.put((byte) ((bodyLength >> 8) & 0xFF));
        bb.put((byte) (bodyLength & 0xFF));
        bb.put(body);
        return bb;
    }
}
