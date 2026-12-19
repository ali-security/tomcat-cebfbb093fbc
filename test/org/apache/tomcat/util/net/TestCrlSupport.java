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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.jni.SSL;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.openssl.OpenSSLContext;

/**
 * Tests that a CRL configured on a connector is applied consistently by every
 * TLS implementation, regardless of whether the server certificate is provided
 * via a key store or via PEM files.
 * <p>
 * The OpenSSL implementation used to configure the CRL only when the server
 * certificate and key were supplied as PEM files, so with a key store the CRL
 * was silently dropped and revoked client certificates were accepted.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see
 * keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String CRL_CA_CERT_PEM = "test/org/apache/tomcat/util/net/crl-ca-cert.pem";
    private static final String CRL_PEM = "test/org/apache/tomcat/util/net/crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = "test/org/apache/tomcat/util/net/user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = "test/org/apache/tomcat/util/net/user-crl-revoked.pem";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    public enum StoreType {
        KEYSTORE,
        PEM
    }

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (StoreType storeType : StoreType.values()) {
            parameterSets.add(new Object[] {
                    "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, storeType });
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, storeType });
        }
        // With PEM files the OpenSSL implementation of this version does not
        // use a trust store, so a trust store is only tested with a key store
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION, StoreType.KEYSTORE });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public StoreType serverCertificateStoreType;

    private CrlTrackingSSLHostConfig sslHostConfig;

    private static Boolean nativeSslAvailable = null;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        if (isAprConnector()) {
            // The APR connector always uses OpenSSL with PEM files
            Assume.assumeTrue("The APR connector only supports the OpenSSL implementation",
                    useOpenSSL);
            Assume.assumeTrue("The APR connector only supports PEM server certificates",
                    serverCertificateStoreType == StoreType.PEM);
        } else {
            if (useOpenSSL) {
                Assume.assumeTrue("The native library is not available", isNativeSslAvailable());
            }
            Assert.assertTrue(connector.setProperty("sslImplementationName", sslImplementationName));
        }

        connector.setSecure(true);
        connector.setProperty("SSLEnabled", "true");

        sslHostConfig = new CrlTrackingSSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (serverCertificateStoreType == StoreType.KEYSTORE) {
            certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_JKS).getAbsolutePath());
            certificate.setCertificateKeystorePassword(TesterSupport.JKS_PASS);
        } else {
            certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance("JKS");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", readCertificate(readPem(CRL_CA_CERT_PEM, "CERTIFICATE")));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        assumeClientCertificateCanBeVerified();
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        assumeClientCertificateCanBeVerified();
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        if (useOpenSSLTrust) {
            /*
             * tcnative before 1.2.17 loads the CRL but does not use it
             * when OpenSSL verifies the client certificate (fixed in tcnative
             * 1.2.17: "Certificate verification using CRL with Tomcat APR
             * connector does not work"). That native library behaviour is
             * outside of Tomcat's control. That the CRL is passed to OpenSSL
             * is covered by testCrlIsPassedToOpenSSL().
             */
            Assume.assumeTrue("tcnative " + getTcnativeVersion() +
                    " does not use the CRL when OpenSSL verifies the client certificate",
                    isNativeCrlCheckSupported());
        }

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has
            // been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    /*
     * The configured CRL has to be passed to OpenSSL whether the server
     * certificate is provided via a key store or via PEM files. With a key
     * store, the OpenSSL implementation used to skip the CRL configuration
     * entirely so the CRL was never applied when OpenSSL verified the client
     * certificate.
     */
    @Test
    public void testCrlIsPassedToOpenSSL() throws Exception {
        Assume.assumeTrue("Only applies to the OpenSSL implementation", useOpenSSL);
        // The APR connector always uses PEM files and is not affected
        Assume.assumeFalse("Only applies to the OpenSSL implementation of the NIO and NIO2 connectors",
                isAprConnector());

        startAndCheckConnector();

        Assert.assertTrue("The configured CRL was not passed to OpenSSL",
                sslHostConfig.crlReadByOpenSSL);
    }


    private boolean isAprConnector() {
        return getTomcatInstance().getConnector().getProtocolHandlerClassName().contains("Apr");
    }


    private void assumeClientCertificateCanBeVerified() {
        /*
         * With a server certificate from a key store, the OpenSSL
         * implementation of this version does not configure caCertificateFile
         * (it is only applied with PEM server certificates) so OpenSSL cannot
         * verify any client certificate and the valid certificate is rejected
         * as issued by an unknown CA. That behaviour predates and is unrelated
         * to the CRL handling. The CRL handling for this configuration is
         * covered by testCrlIsPassedToOpenSSL().
         */
        Assume.assumeFalse("OpenSSL trust is not configured with a server certificate from a key store",
                useOpenSSLTrust && serverCertificateStoreType == StoreType.KEYSTORE);
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Assert.assertNotNull(tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext());
        }
    }


    /*
     * For the NIO and NIO2 connectors the native library is initialised once
     * for all the tests of this class and is not terminated, rather than via an
     * AprLifecycleListener that terminates it when the server is destroyed.
     * Native OpenSSL objects of a rejected connection (e.g. its SSLEngine that
     * is only freed by a finalizer) may still be released after the test that
     * created them has completed, and doing so once the native library has been
     * terminated crashes the JVM.
     */
    private static synchronized boolean isNativeSslAvailable() {
        if (nativeSslAvailable == null) {
            boolean available = false;
            try {
                if (Library.initialize(null)) {
                    SSL.randSet("builtin");
                    SSL.initialize(null);
                    available = true;
                }
            } catch (Exception | UnsatisfiedLinkError e) {
                // The native library is not available
            }
            nativeSslAvailable = Boolean.valueOf(available);
        }
        return nativeSslAvailable.booleanValue();
    }


    private static boolean isNativeCrlCheckSupported() {
        // Populated once the native library has been initialised
        int major = Library.TCN_MAJOR_VERSION;
        int minor = Library.TCN_MINOR_VERSION;
        int patch = Library.TCN_PATCH_VERSION;
        if (major != 1) {
            return major > 1;
        }
        if (minor != 2) {
            return minor > 2;
        }
        return patch >= 17;
    }


    private static String getTcnativeVersion() {
        return Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION + "." +
                Library.TCN_PATCH_VERSION;
    }


    private static void configureClient(String clientPem) throws Exception {
        Certificate certificate = readCertificate(readPem(clientPem, "CERTIFICATE"));
        PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(readPem(clientPem, "PRIVATE KEY")));

        KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", privateKey, TesterSupport.JKS_PASS.toCharArray(),
                new Certificate[] { certificate });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, TesterSupport.JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    private static Certificate readCertificate(byte[] der) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return cf.generateCertificate(new ByteArrayInputStream(der));
    }


    /*
     * Returns the decoded content of the first PEM block of the given type.
     */
    private static byte[] readPem(String path, String type) throws IOException {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        StringBuilder content = null;
        for (String line : Files.readAllLines(new File(path).toPath(), StandardCharsets.US_ASCII)) {
            line = line.trim();
            if (line.equals(begin)) {
                content = new StringBuilder();
            } else if (content != null && line.equals(end)) {
                return Base64.decodeBase64(content.toString());
            } else if (content != null) {
                content.append(line);
            }
        }
        throw new IOException("No " + type + " found in " + path);
    }


    /*
     * Records whether the OpenSSL implementation obtained the CRL configuration
     * while setting up its SSL context.
     */
    private static class CrlTrackingSSLHostConfig extends SSLHostConfig {

        private static final long serialVersionUID = 1L;

        private volatile boolean crlReadByOpenSSL = false;

        @Override
        public String getCertificateRevocationListFile() {
            for (StackTraceElement element : new Throwable().getStackTrace()) {
                if (OpenSSLContext.class.getName().equals(element.getClassName())) {
                    crlReadByOpenSSL = true;
                }
            }
            return super.getCertificateRevocationListFile();
        }
    }
}
