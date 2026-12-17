package com.yopu.helper.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** P0-2：版本化提交的失败复现与故障注入测试。全部使用临时目录，不碰真实签名配置。 */
class MaterialVersionsTest {
    @get:Rule
    val temp = TemporaryFolder()

    private val now = 1_700_000_000L
    private val future = now + 30L * 86400L

    private fun store(ops: FileOps = RealFileOps): MaterialVersions =
        MaterialVersions(File(temp.root, "signing"), ops) { now }

    private fun stagedWith(store: MaterialVersions, key: String = "KEY", cert: String = "CERT", profile: String = "PROFILE"): File {
        val staging = store.prepareStaging()
        File(staging, "key.pem").writeText(key)
        File(staging, "cert.cer").writeText(cert)
        File(staging, "profile.p7b").writeText(profile)
        return staging
    }

    private fun onlineMeta(expiresAt: Long = future, certId: String = "CERT-1"): VersionMeta =
        VersionMeta(
            source = "online",
            certId = certId,
            bundle = "com.example.demo",
            udid = "UDID-1",
            expiresAt = expiresAt,
            verified = false,
            principal = "sa:KEY-1",
            appId = "1001",
        )

    @Test
    fun `commit publishes full set and switches pointer`() {
        val store = store()
        val ref = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)

        val current = store.current()
        assertNotNull(current)
        assertEquals(ref.versionId, current!!.versionId)
        assertEquals("KEY", current.files.keyFile.readText())
        assertEquals("CERT", current.files.certFile.readText())
        assertEquals("PROFILE", current.files.profileFile.readText())
        assertEquals("CERT-1", current.meta.certId)
        assertEquals(future, current.meta.expiresAt)
        assertEquals(1, store.versionCount())
    }

    @Test
    fun `commit rejects expired profile and keeps old`() {
        val store = store()
        val first = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)

        assertThrows(IllegalStateException::class.java) {
            store.commit(stagedWith(store, profile = "STALE"), onlineMeta(expiresAt = now), strictBinding = true)
        }
        assertThrows(IllegalStateException::class.java) {
            store.commit(stagedWith(store, profile = "STALE"), onlineMeta(expiresAt = now - 1), strictBinding = true)
        }

        val current = store.current()
        assertNotNull(current)
        assertEquals(first.versionId, current!!.versionId)
        assertEquals("PROFILE", current.files.profileFile.readText())
        assertEquals(future, current.meta.expiresAt)
    }

    @Test
    fun `commit rejects incomplete set`() {
        val store = store()
        val staging = store.prepareStaging()
        File(staging, "key.pem").writeText("KEY")
        File(staging, "profile.p7b").writeText("PROFILE")

        assertThrows(IllegalStateException::class.java) {
            store.commit(staging, onlineMeta(), strictBinding = true)
        }
        assertNull(store.current())
    }

    @Test
    fun `commit strict binding requires cert bundle udid`() {
        val store = store()
        assertThrows(IllegalStateException::class.java) {
            store.commit(stagedWith(store), onlineMeta().copy(certId = ""), strictBinding = true)
        }
        assertThrows(IllegalStateException::class.java) {
            store.commit(stagedWith(store), onlineMeta().copy(bundle = ""), strictBinding = true)
        }
        // 非严格模式（离线导入）允许空绑定，但仍要求有效期在未来。
        val ref = store.commit(stagedWith(store), onlineMeta().copy(certId = "", bundle = "", udid = ""), strictBinding = false)
        assertNotNull(store.current())
        assertEquals(ref.versionId, store.current()!!.versionId)
    }

    @Test
    fun `copy failure mid commit keeps old version`() {
        val store = store()
        val first = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)

        var moves = 0
        val failing = object : FileOps by RealFileOps {
            override fun moveFile(src: File, dst: File) {
                moves++
                if (dst.name == "profile.p7b") throw IOException("injected copy failure")
                RealFileOps.moveFile(src, dst)
            }
        }
        val store2 = MaterialVersions(File(temp.root, "signing"), failing) { now }
        assertThrows(IOException::class.java) {
            val staging = store2.prepareStaging()
            File(staging, "key.pem").writeText("K2")
            File(staging, "cert.cer").writeText("C2")
            File(staging, "profile.p7b").writeText("P2")
            store2.commit(staging, onlineMeta(certId = "CERT-2"), strictBinding = true)
        }
        assertTrue(moves > 0)

        val current = store.current()
        assertNotNull(current)
        assertEquals(first.versionId, current!!.versionId)
        assertEquals("KEY", current.files.keyFile.readText())
        assertEquals("CERT", current.files.certFile.readText())
        assertEquals("PROFILE", current.files.profileFile.readText())
    }

    @Test
    fun `meta persistence failure keeps old pointer`() {
        val store = store()
        val first = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)

        val failing = object : FileOps by RealFileOps {
            override fun writeText(file: File, text: String) {
                if (file.name == "meta.json") throw IOException("injected persistence failure")
                RealFileOps.writeText(file, text)
            }
        }
        val store2 = MaterialVersions(File(temp.root, "signing"), failing) { now }
        assertThrows(IOException::class.java) {
            store2.commit(stagedWith(store2), onlineMeta(certId = "CERT-2"), strictBinding = true)
        }

        val current = store.current()
        assertNotNull(current)
        assertEquals(first.versionId, current!!.versionId)
        assertEquals("CERT-1", current.meta.certId)
    }

    @Test
    fun `restart recovery reads pointer`() {
        val store = store()
        val ref = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)

        val reopened = store()
        val current = reopened.current()
        assertNotNull(current)
        assertEquals(ref.versionId, current!!.versionId)
        assertEquals("CERT-1", current.meta.certId)
    }

    @Test
    fun `retry after failure is idempotent`() {
        val store = store()
        assertThrows(IllegalStateException::class.java) {
            store.commit(stagedWith(store), onlineMeta(expiresAt = now - 10), strictBinding = true)
        }
        assertNull(store.current())
        val ref = store.commit(stagedWith(store), onlineMeta(), strictBinding = true)
        assertEquals(ref.versionId, store.current()!!.versionId)
        assertEquals(1, store.versionCount())
    }

    @Test
    fun `stale staging swept on prepare`() {
        val store = store()
        val stale = File(File(temp.root, "signing/staging"), "stg-old").apply { mkdirs() }
        File(stale, "key.pem").writeText("OLD")
        assertTrue(stale.setLastModified(System.currentTimeMillis() - 2 * 3600_000L))

        val fresh = store.prepareStaging()
        assertTrue(!stale.exists())
        assertTrue(fresh.isDirectory)
    }

    @Test
    fun `concurrent commits stay consistent`() {
        val store = store()
        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val errors = AtomicInteger(0)
        repeat(threads) { index ->
            pool.submit {
                try {
                    start.await()
                    val staging = store.prepareStaging()
                    File(staging, "key.pem").writeText("K$index")
                    File(staging, "cert.cer").writeText("C$index")
                    File(staging, "profile.p7b").writeText("P$index")
                    store.commit(staging, onlineMeta(certId = "CERT-$index"), strictBinding = true)
                } catch (e: Exception) {
                    errors.incrementAndGet()
                }
            }
        }
        start.countDown()
        pool.shutdown()
        assertTrue(pool.awaitTermination(60, TimeUnit.SECONDS))
        assertEquals(0, errors.get())

        val current = store.current()
        assertNotNull(current)
        assertTrue(current!!.files.keyFile.isFile && current.files.keyFile.length() > 0)
        assertTrue(current.files.certFile.isFile && current.files.certFile.length() > 0)
        assertTrue(current.files.profileFile.isFile && current.files.profileFile.length() > 0)
    }

    @Test
    fun `clear removes versions and pointer`() {
        val store = store()
        store.commit(stagedWith(store), onlineMeta(), strictBinding = true)
        assertNotNull(store.current())
        store.clear()
        assertNull(store.current())
        assertEquals(0, store.versionCount())
    }
}
