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
package org.apache.catalina.session;

import java.io.File;
import java.util.Arrays;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

/**
 * Tests that {@link FileStore} only reads, writes and deletes session
 * persistence files located inside its configured storage directory
 * (CVE-2020-9484).
 */
public class TestFileStore extends LoggingBaseTest {

    private PersistentManager manager;
    private File baseDir;
    private File storageDir;
    private FileStore store;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        manager = new PersistentManager();
        Context context = new TesterContext();
        context.setParent(new TesterHost());
        manager.setContext(context);

        baseDir = getTemporaryDirectory();
        storageDir = new File(baseDir, "store");
        store = createStore(storageDir);
    }


    @Test
    public void testSaveLoadRemoveInsideStorageDirectory() throws Exception {
        store.save(createSession("valid"));

        File sessionFile = new File(storageDir, "valid.session");
        Assert.assertTrue(sessionFile.isFile());
        Assert.assertTrue(Arrays.asList(store.keys()).contains("valid"));

        Session loaded = store.load("valid");
        Assert.assertNotNull(loaded);
        Assert.assertEquals("valid", loaded.getIdInternal());

        store.remove("valid");
        Assert.assertFalse(sessionFile.exists());
    }


    @Test
    public void testLoadPathTraversal() throws Exception {
        // Persist a valid session one level above the storage directory
        createStore(baseDir).save(createSession("evil"));
        File outside = new File(baseDir, "evil.session");
        Assert.assertTrue(outside.isFile());

        Assert.assertNull(store.load("../evil"));
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testLoadSiblingDirectoryWithSamePrefix() throws Exception {
        // "store-evil" shares the "store" prefix, so a String based prefix
        // check of the canonical paths would accept it
        File sibling = new File(baseDir, "store-evil");
        createStore(sibling).save(createSession("evil"));
        Assert.assertTrue(new File(sibling, "evil.session").isFile());

        Assert.assertNull(store.load("../store-evil/evil"));
    }


    @Test
    public void testSavePathTraversal() throws Exception {
        // Make sure the storage directory exists before attempting traversal
        Assert.assertEquals(0, store.getSize());

        store.save(createSession("../written"));

        Assert.assertFalse(new File(baseDir, "written.session").exists());
    }


    @Test
    public void testRemovePathTraversal() throws Exception {
        createStore(baseDir).save(createSession("victim"));
        File outside = new File(baseDir, "victim.session");
        Assert.assertTrue(outside.isFile());

        store.remove("../victim");

        Assert.assertTrue(outside.isFile());
    }


    private FileStore createStore(File directory) {
        FileStore fileStore = new FileStore();
        fileStore.setDirectory(directory.getAbsolutePath());
        fileStore.setManager(manager);
        return fileStore;
    }


    private StandardSession createSession(String id) {
        StandardSession session = (StandardSession) manager.createEmptySession();
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setId(id, false);
        return session;
    }
}
