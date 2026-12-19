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
package org.apache.catalina.webresources;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileAttribute;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.WebResourceRoot;
import org.apache.catalina.WebResourceSet;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.TomcatBaseTest;

public class TestDirResourceSet extends AbstractTestResourceSet {

    private static Path tempDir;
    private static File dir1;

    @BeforeClass
    public static void before() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]);
        dir1 = new File(tempDir.toFile(), "dir1");
        TomcatBaseTest.recursiveCopy(new File("test/webresources/dir1").toPath(), dir1.toPath());
    }

    @AfterClass
    public static void after() {
        ExpandWar.delete(tempDir.toFile());
    }


    @Override
    public WebResourceRoot getWebResourceRoot() {
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        WebResourceSet webResourceSet =
                new DirResourceSet(root, "/", getBaseDir().getAbsolutePath(), "/");
        webResourceSet.setReadOnly(false);
        root.setMainResources(webResourceSet);
        return root;
    }

    @Override
    protected boolean isWriteable() {
        return true;
    }

    @Override
    public File getBaseDir() {
        return dir1;
    }

    @Test
    public void testLockKeyIsCaseInsensitiveAndNormalized() {
        DirResourceSet set = new DirResourceSet(new TesterWebResourceRoot(), "/",
                getBaseDir().getAbsolutePath(), "/");
        ResourceLock write = set.lockForWrite("/Foo/Bar.TXT");
        try {
            Assert.assertTrue(write.reentrantLock.isWriteLocked());
            ResourceLock other = set.lockForWrite("/foo/x/../bar.txt");
            try {
                // Same lock object for paths differing only by case / normalization
                Assert.assertSame(write, other);
                Assert.assertEquals(2, write.reentrantLock.getWriteHoldCount());
            } finally {
                set.unlockForWrite(other);
            }
        } finally {
            set.unlockForWrite(write);
        }
        Assert.assertFalse(write.reentrantLock.isWriteLocked());
        Assert.assertEquals(0, write.count.get());
    }

    @Test
    public void testWriteBlocksReadOfCaseVariant() throws Exception {
        final DirResourceSet set = new DirResourceSet(new TesterWebResourceRoot(), "/",
                getBaseDir().getAbsolutePath(), "/");
        ResourceLock write = set.lockForWrite("/index.JSP");
        final boolean[] acquired = new boolean[1];
        Thread t = new Thread() {
            @Override
            public void run() {
                ResourceLock read = set.lockForRead("/INDEX.jsp");
                acquired[0] = true;
                set.unlockForRead(read);
            }
        };
        try {
            t.start();
            t.join(500);
            Assert.assertTrue(t.isAlive());
        } finally {
            set.unlockForWrite(write);
        }
        t.join(5000);
        Assert.assertFalse(t.isAlive());
        Assert.assertTrue(acquired[0]);
    }

    @Override
    @Test
    public void testNoArgConstructor() {
        @SuppressWarnings("unused")
        Object obj = new DirResourceSet();
    }

    @Override
    protected String getNewDirName() {
        return "test-dir-01";
    }

    @Override
    protected String getNewFileNameNull() {
        return "test-null-01";
    }

    @Override
    protected String getNewFileName() {
        return "test-file-01";
    }
}
