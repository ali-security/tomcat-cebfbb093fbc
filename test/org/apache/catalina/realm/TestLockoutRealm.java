/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.security.Principal;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.tomcat.unittest.TesterContext;

public class TestLockoutRealm {

    private static final String USER_NAME = "user";
    private static final String PASSWORD = "password";

    private LockOutRealm realm;


    @Before
    public void init() throws Exception {
        Context context = new TesterContext();
        TesterMapRealm tmr = new TesterMapRealm();
        tmr.setContainer(context);
        MessageDigestCredentialHandler ch = new MessageDigestCredentialHandler();
        tmr.setCredentialHandler(ch);
        tmr.addUser(USER_NAME, PASSWORD);
        tmr.start();

        realm = new LockOutRealm();
        realm.setContainer(context);
        realm.addRealm(tmr);
        realm.setFailureCount(2);
        realm.start();
    }


    @Test
    public void testLockoutAfterFailure() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveDefault() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveFalse() {
        realm.setCaseSensitive(false);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveTrue() {
        realm.setCaseSensitive(true);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should not be locked yet
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");

        // Both should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockedUserCaseVariantWithCaseInsensitiveRealm() throws Exception {
        Context context = new TesterContext();
        TesterCaseInsensitiveRealm cir = new TesterCaseInsensitiveRealm();
        cir.setContainer(context);
        MessageDigestCredentialHandler ch = new MessageDigestCredentialHandler();
        cir.setCredentialHandler(ch);
        cir.addUser(USER_NAME, PASSWORD);
        cir.start();

        LockOutRealm lockOutRealm = new LockOutRealm();
        lockOutRealm.setContainer(context);
        lockOutRealm.addRealm(cir);
        lockOutRealm.setFailureCount(2);
        lockOutRealm.start();

        // The wrapped Realm accepts any case variant of the user name
        Principal p = lockOutRealm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), PASSWORD);
        Assert.assertNotNull(p);

        p = lockOutRealm.authenticate(USER_NAME, "wrong");
        p = lockOutRealm.authenticate(USER_NAME, "wrong");
        // Should be locked now, whatever the case used for the user name
        p = lockOutRealm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
        p = lockOutRealm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testUnlockCaseSensitiveDefault() {
        Principal p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);

        realm.unlock(USER_NAME.toUpperCase(Locale.ENGLISH));
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);
    }


    @Test
    public void testNullUserName() {
        Principal p = realm.authenticate((String) null, PASSWORD);
        Assert.assertNull(p);
        p = realm.authenticate((String) null, PASSWORD);
        Assert.assertNull(p);
    }


    /*
     * Simple Realm that treats user names in a case insensitive manner.
     */
    private static final class TesterCaseInsensitiveRealm extends RealmBase {
        private final Map<String,String> users = new HashMap<>();

        public void addUser(String username, String password) {
            users.put(username.toLowerCase(Locale.ENGLISH), password);
        }

        @Override
        protected String getName() {
            return "CaseInsensitiveRealm";
        }

        @Override
        protected String getPassword(String username) {
            return users.get(username.toLowerCase(Locale.ENGLISH));
        }

        @Override
        protected Principal getPrincipal(String username) {
            return new GenericPrincipal(username, getPassword(username), null);
        }
    }
}
