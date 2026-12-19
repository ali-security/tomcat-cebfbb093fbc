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
package org.apache.catalina.realm;

import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.LogFactory;
import org.easymock.Capture;
import org.easymock.EasyMock;

/**
 * Tests for CVE-2021-30640. User provided values must be escaped before they
 * are used to construct LDAP search filters so that a user name containing
 * characters with special meaning in a filter (e.g. a wildcard) can not be
 * used to match a different user.
 */
public class TestJNDIRealmFilterEscape {

    @Test
    public void testUserSearchWildcard() throws Exception {
        Assert.assertEquals("(uid=\\2a)", doUserSearch("*"));
    }


    @Test
    public void testUserSearchPartialWildcard() throws Exception {
        Assert.assertEquals("(uid=adm\\2a)", doUserSearch("adm*"));
    }


    @Test
    public void testUserSearchFilterInjection() throws Exception {
        Assert.assertEquals("(uid=admin\\29\\28|\\28uid=\\2a)", doUserSearch("admin)(|(uid=*"));
    }


    @Test
    public void testUserSearchBackslashAndNul() throws Exception {
        Assert.assertEquals("(uid=a\\5cb\\00c)", doUserSearch("a\\b\0c"));
    }


    @Test
    public void testUserSearchNoEscapingRequired() throws Exception {
        Assert.assertEquals("(uid=bob)", doUserSearch("bob"));
    }


    @Test
    public void testDoFilterEscapingNull() {
        Assert.assertNull(new JNDIRealm().doFilterEscaping(null));
    }


    @Test
    public void testDoRFC2254EncodingSameAsFilterEscaping() {
        JNDIRealm realm = new JNDIRealm();
        String input = "a*b(c)d\\e\0f";
        Assert.assertEquals(realm.doFilterEscaping(input), realm.doRFC2254Encoding(input));
    }


    /*
     * A user name used with a userPattern must be attribute value escaped so
     * that it can not be used to construct the DN of a different entry.
     */
    @Test
    public void testUserPatternAttributeValueInjection() throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setUserPattern("uid={0},ou=people");

        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.replay(dirContext);

        JNDIRealm.User user = realm.getUserByPattern(dirContext, "bob,ou=admins", null, null, 0);
        Assert.assertNotNull(user);
        Assert.assertEquals("uid=bob\\2Cou=admins,ou=people", user.getDN());
    }


    @Test
    public void testRoleSearchUserNameFilterInjection() throws Exception {
        Assert.assertEquals("(memberUid=admin\\29\\28|\\28memberUid=\\2a)",
                doRoleSearch("(memberUid={1})", "admin)(|(memberUid=*", "uid=admin,ou=people", null));
    }


    @Test
    public void testRoleSearchUserRoleIdWildcard() throws Exception {
        Assert.assertEquals("(memberUid=\\2a)",
                doRoleSearch("(memberUid={2})", "bob", "uid=bob,ou=people", "*"));
    }


    @Test
    public void testRoleSearchDnFilterEscaped() throws Exception {
        Assert.assertEquals("(member=uid=a\\2ab,ou=people)",
                doRoleSearch("(member={0})", "a*b", "uid=a*b,ou=people", null));
    }


    /*
     * The roleBase is constructed from the components of the user's DN. Any
     * escaping in those components must be in the \<hex><hex> form.
     */
    @Test
    public void testConvertToHexEscape() {
        Assert.assertEquals("none", JNDIRealm.convertToHexEscape("none"));
        Assert.assertEquals("uid=a\\2Cb", JNDIRealm.convertToHexEscape("uid=a\\,b"));
        Assert.assertEquals("uid=a\\2Bb\\3Dc", JNDIRealm.convertToHexEscape("uid=a\\+b\\=c"));
        Assert.assertEquals("uid=a\\5Cb", JNDIRealm.convertToHexEscape("uid=a\\\\b"));
        Assert.assertEquals("uid=a\\2Cb", JNDIRealm.convertToHexEscape("uid=a\\2Cb"));
    }


    private String doRoleSearch(String roleSearch, String username, String dn, String userRoleId)
            throws Exception {
        JNDIRealm realm = new JNDIRealm();
        // Normally set when the Realm is initialised
        realm.containerLog = LogFactory.getLog(TestJNDIRealmFilterEscape.class);
        realm.setRoleSearch(roleSearch);
        realm.setRoleName("cn");

        @SuppressWarnings("unchecked")
        NamingEnumeration<SearchResult> results = EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(results.hasMore())).andReturn(Boolean.FALSE).anyTimes();
        EasyMock.replay(results);

        Capture<String> filter = new Capture<>();
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.eq(""), EasyMock.capture(filter),
                EasyMock.anyObject(SearchControls.class))).andReturn(results);
        EasyMock.replay(dirContext);

        JNDIRealm.User user = new JNDIRealm.User(username, dn, null, null, userRoleId);
        Assert.assertNotNull(realm.getRoles(dirContext, user));
        Assert.assertTrue(filter.hasCaptured());
        return filter.getValue();
    }


    private String doUserSearch(String username) throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setUserBase("ou=people");
        realm.setUserSearch("(uid={0})");

        @SuppressWarnings("unchecked")
        NamingEnumeration<SearchResult> results = EasyMock.createNiceMock(NamingEnumeration.class);
        EasyMock.expect(Boolean.valueOf(results.hasMore())).andReturn(Boolean.FALSE).anyTimes();
        EasyMock.replay(results);

        Capture<String> filter = new Capture<>();
        DirContext dirContext = EasyMock.createNiceMock(InitialDirContext.class);
        EasyMock.expect(dirContext.search(EasyMock.eq("ou=people"), EasyMock.capture(filter),
                EasyMock.anyObject(SearchControls.class))).andReturn(results);
        EasyMock.replay(dirContext);

        Assert.assertNull(realm.getUserBySearch(dirContext, username, null));
        Assert.assertTrue(filter.hasCaptured());
        return filter.getValue();
    }
}
