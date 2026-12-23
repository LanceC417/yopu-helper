package com.yopu.helper.service

import com.yopu.helper.hdc.HdcException
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

private class FakeGateway(
    var sendHandler: (method: String, path: String, body: String?) -> String = { _, _, _ -> "{}" },
    var downloadHandler: (url: String, label: String) -> ByteArray = { _, _ -> ByteArray(0) },
) : AgcGateway {
    val sendCalls = mutableListOf<Triple<String, String, String?>>()
    val downloadCalls = mutableListOf<Pair<String, String>>()
    override suspend fun send(method: String, path: String, body: String?): String {
        sendCalls.add(Triple(method, path, body))
        val response=sendHandler(method,path,body)
        // Default synthetic official read endpoint; tests with explicit malformed
        // responses use other JSON so they still fail closed.
        return if(path=="/publish/v3/cert/list" && response=="{}") "{\"ret\":{\"code\":0},\"certList\":[]}" else response
    }
    override suspend fun download(url: String, label: String): ByteArray {
        downloadCalls.add(url to label)
        return downloadHandler(url, label)
    }
}

private class FakeCrypto(
    var keypairHandler: (keyPath: String, csrPath: String) -> String = { keyPath, csrPath ->
        File(keyPath).writeText("KEY")
        File(csrPath).writeText("CSR")
        "CSR"
    },
    var importHandler: (p12Path: String, password: String, keyOut: String, certOut: String) -> Unit = { _, _, keyOut, certOut ->
        File(keyOut).writeText("KEY")
        File(certOut).writeText("CERT")
    },
    var expiryValue: Long = 0L,
    var verifyHandler: (String, String) -> Unit = { _, _ -> },
) : MaterialCrypto {
    val keypairCalls = mutableListOf<Pair<String, String>>()
    val importCalls = mutableListOf<String>()
    val expiryCalls = mutableListOf<String>()
    val verifyCalls = mutableListOf<Pair<String, String>>()
    val candidateCalls = mutableListOf<Triple<String, String, List<String>>>()
    var candidateFailure: Exception? = null
    override suspend fun verifyCandidate(keyPath: String, certPath: String, profilePath: String,
        bundleName: String, udid: String, approvedAcls: List<String>): CandidateProfileProof {
        candidateCalls.add(Triple(bundleName, udid, approvedAcls.toList()))
        candidateFailure?.let { throw it }
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(File(profilePath).readBytes())
            .joinToString("") { "%02x".format(it) }
        return CandidateProfileProof(expiryValue, expiryValue + 1000, hash, "1".repeat(64))
    }

    override suspend fun verifyProfile(keyPath: String, certPath: String, profilePath: String) {
        check(File(profilePath).isFile)
    }
    override suspend fun verifyMaterial(keyPath: String, certPath: String) {
        verifyCalls.add(keyPath to certPath)
        verifyHandler(keyPath, certPath)
    }
    override suspend fun generateKeypair(keyPath: String, csrPath: String): String {
        keypairCalls.add(keyPath to csrPath)
        return keypairHandler(keyPath, csrPath)
    }
    override suspend fun importP12(p12Path: String, password: String, keyOut: String, certOut: String) {
        importCalls.add(p12Path)
        importHandler(p12Path, password, keyOut, certOut)
    }
    override suspend fun profileExpiry(profilePath: String): Long {
        expiryCalls.add(profilePath)
        return expiryValue
    }
}

private class FakeMeta : MetaStore {
    val map = mutableMapOf<String, String>()
    val setCalls = mutableListOf<Pair<String, String>>()
    override fun get(key: String, fallback: String): String = map[key] ?: fallback
    override fun set(key: String, value: String) {
        map[key] = value
        setCalls.add(key to value)
    }
}

/** P0-2/P0-3：在线申请与离线导入编排的行为测试。合成材料 + 本地 mock，不碰真实 AGC。 */
class MaterialProvisionerTest {
    @get:Rule
    val temp = TemporaryFolder()

    private val now = 1_700_000_000L
    private val future = now + 30L * 86400L

    private fun deviceList(udid: String, id: String = "D-1"): String =
        JSONObject().put("deviceList", JSONArray().put(JSONObject().put("udid", udid).put("id", id))).toString()

    private fun certOk(certId: String = "CERT-1") = JSONObject()
        .put("certInfo", JSONObject().put("id", certId).put("certDownloadUrl", "https://x/cert")).toString()

    private fun profileOk(expires: Long = future) = JSONObject()
        .put("provisionInfo", JSONObject().put("provisionId", "P-1").put("provisionDownloadUrl", "https://x/p").put("expireTime", expires)).toString()

    private fun harness(
        gateway: FakeGateway = FakeGateway(),
        crypto: FakeCrypto = FakeCrypto(expiryValue = future),
        meta: FakeMeta = FakeMeta(),
        auth: Pair<String, String> = "sa:KEY-1" to "1001",
        events: MutableList<String> = mutableListOf(),
    ): MaterialProvisioner {
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        return MaterialProvisioner(
            versions = versions,
            source = "online",
            gateway = gateway,
            crypto = crypto,
            meta = meta,
            now = { now },
            observeAuth = { auth },
            onEvent = { event, _ -> events.add(event) },
        )
    }

    private fun onlineHandler(udid: String, certId: String = "CERT-1", expires: Long = future): (String, String, String?) -> String =
        { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList(udid)
                path == "/publish/v3/cert" -> certOk(certId)
                path == "/publish/v3/provision" -> profileOk(expires)
                else -> "{}"
            }
        }

    private fun inputs(principal: String = "sa:KEY-1", appId: String = "1001", udid: String = "UDID-1", bundle: String = "com.example.demo") =
        ProvisionInputs(principal, appId, udid, bundle, "Pixel", forceRefresh = false)

    @Test
    fun `full official debug certificate quota stops before key claim or issuance and known device is not registered twice`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        gateway.sendHandler={_,path,_->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert/list" -> JSONObject().put("ret",JSONObject().put("code",0)).put("certList",JSONArray().apply {
                repeat(3) {put(JSONObject().put("id","DEBUG-$it").put("certName","existing-$it").put("certType",1))}
            }).toString()
            else -> error("unexpected mutation")
        }}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        assertEquals(0,crypto.keypairCalls.size)
        assertEquals(0,gateway.sendCalls.count{it.second=="/publish/v3/cert" || it.second=="/publish/v2/device"})
        assertTrue(!File(temp.root,"signing/online/pending-certificates/active.json").exists())
    }

    @Test
    fun `malformed certificate quota records stop rather than treating quota as empty`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        gateway.sendHandler={_,path,_->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert/list" -> "{\"ret\":{\"code\":0},\"certList\":[{\"id\":\"ambiguous\",\"certName\":\"existing\",\"certType\":2}]}"
            else -> error("unexpected mutation")
        }}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        assertEquals(0,crypto.keypairCalls.size)
        assertEquals(0,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
    }

    @Test
    fun `profile failure retains certificate and key and resumes after process restart without another issuance`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        var fail=true
        gateway.sendHandler={ _,path,_ -> when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert" -> certOk()
            path=="/publish/v3/provision" -> if(fail) error("synthetic profile timeout") else profileOk()
            else -> "{}"
        } }
        gateway.downloadHandler={_,_->"BYTES".toByteArray()}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        val pending=File(temp.root,"signing/online/pending-certificates")
        assertTrue(File(pending,"active.json").isFile)
        val before=pending.walkTopDown().filter{it.isFile && it.name==VERSION_KEY_NAME}.map{it.readText()}.toList()
        assertEquals(listOf("KEY"),before)
        // Ordinary clearing/staging cleanup must never discard issuance evidence.
        MaterialVersions(File(temp.root,"signing/online")).clear()
        fail=false
        val ref=harness(gateway,crypto).provisionOnline(inputs())
        assertEquals("CERT-1",ref.meta.certId)
        assertEquals(1,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
        assertEquals(1,crypto.keypairCalls.size)
        assertTrue(!File(pending,"active.json").exists())
    }

    @Test
    fun `ambiguous certificate POST reconciles unique exact official name and key without reissuing`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        var name=""
        gateway.sendHandler={_,path,body->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert" -> {name=JSONObject(body!!).getString("certName");error("synthetic lost response")}
            path=="/publish/v3/cert/list" -> {
                assertEquals(1,JSONObject(body!!).getInt("certType"))
                if(name.isEmpty()) "{\"ret\":{\"code\":0},\"certList\":[]}" else JSONObject().put("ret",JSONObject().put("code",0)).put("certList",JSONArray().put(JSONObject().put("id","CERT-RECOVERED").put("certName",name).put("certType",1).put("certDownloadUrl","https://x/cert"))).toString()
            }
            path=="/publish/v3/provision" -> profileOk()
            else -> "{}"
        }}
        gateway.downloadHandler={_,_->"BYTES".toByteArray()}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        val ref=harness(gateway,crypto).provisionOnline(inputs())
        assertEquals("CERT-RECOVERED",ref.meta.certId)
        assertEquals(1,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
        assertEquals(2,gateway.sendCalls.count{it.second=="/publish/v3/cert/list"})
        assertEquals(1,crypto.keypairCalls.size)
    }

    @Test
    fun `ambiguous issuance missing or duplicate official match never creates another certificate`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        var name="";var duplicate=false
        gateway.sendHandler={_,path,body->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert" -> {name=JSONObject(body!!).getString("certName");error("lost response")}
            path=="/publish/v3/cert/list" -> JSONObject().put("ret",JSONObject().put("code",0)).put("certList",JSONArray().apply {
                if(duplicate) repeat(2){put(JSONObject().put("id","C$it").put("certName",name).put("certType",1))}
            }).toString()
            else -> "{}"
        }}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        repeat(2) {duplicate=it==1;assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)}
        assertEquals(1,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
        assertEquals(0,gateway.sendCalls.count{it.second=="/publish/v3/provision"})
        assertEquals(1,crypto.keypairCalls.size)
    }

    @Test
    fun `pending mismatch or tampered key stops before network and preserves existing evidence`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future)
        gateway.sendHandler={_,path,_->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert" -> error("lost response")
            else -> "{}"
        }}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        var calls=gateway.sendCalls.size
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs(bundle="com.other.app"))}.isFailure)
        assertEquals(calls,gateway.sendCalls.size)
        val key=File(temp.root,"signing/online/pending-certificates").walkTopDown().first{it.name==VERSION_KEY_NAME}
        key.writeText("ALTERED")
        calls=gateway.sendCalls.count{it.second=="/publish/v3/cert"}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        assertEquals(calls,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
    }

    @Test
    fun `reconciled same name but wrong certificate key never requests Profile`() = runBlocking {
        val gateway=FakeGateway();val crypto=FakeCrypto(expiryValue=future);var name=""
        gateway.sendHandler={_,path,body->when {
            path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
            path=="/publish/v3/cert" -> {name=JSONObject(body!!).getString("certName");error("lost response")}
            path=="/publish/v3/cert/list" -> if(name.isEmpty()) "{\"ret\":{\"code\":0},\"certList\":[]}" else JSONObject().put("ret",JSONObject().put("code",0)).put("certList",JSONArray().put(JSONObject().put("id","WRONG-KEY").put("certName",name).put("certType",1).put("certDownloadUrl","https://x/cert"))).toString()
            else -> "{}"
        }}
        gateway.downloadHandler={_,_->"WRONG-CERT".toByteArray()}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        crypto.verifyHandler={_,_->error("synthetic native key mismatch")}
        assertTrue(runCatching{harness(gateway,crypto).provisionOnline(inputs())}.isFailure)
        assertEquals(1,gateway.sendCalls.count{it.second=="/publish/v3/cert"})
        assertEquals(0,gateway.sendCalls.count{it.second=="/publish/v3/provision"})
    }

    @Test
    fun `missing appId performs zero remote writes and zero keygens`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val engine = harness(gateway, crypto)
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs(appId = "  ")) }
        }
        assertEquals(0, gateway.sendCalls.size)
        assertEquals(0, gateway.downloadCalls.size)
        assertEquals(0, crypto.keypairCalls.size)
    }

    @Test
    fun `missing principal performs zero calls`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val engine = harness(gateway, crypto)
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs(principal = "")) }
        }
        assertEquals(0, gateway.sendCalls.size)
        assertEquals(0, crypto.keypairCalls.size)
    }

    @Test
    fun `empty udid or bundle rejected before network`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val engine = harness(gateway, crypto)
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs(udid = "")) }
        }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs(bundle = "")) }
        }
        assertEquals(0, gateway.sendCalls.size)
    }

    @Test
    fun `cache hit performs zero calls`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val engine = harness(gateway, crypto)
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        engine.provisionOnline(inputs())
        val sends = gateway.sendCalls.size
        val keys = crypto.keypairCalls.size

        engine.provisionOnline(inputs())
        assertEquals(sends, gateway.sendCalls.size)
        assertEquals(keys, crypto.keypairCalls.size)
    }

    @Test
    fun `force refresh skips cache but failure keeps old`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = harness(gateway, crypto, meta)
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        runBlocking { engine.provisionOnline(inputs()) }
        val expiryBefore = meta.map[META_PROFILE_EXPIRES_AT]

        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
                else -> throw IllegalStateException("request timeout")
            }
        }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) }
        }
        // 旧版文件、来源与到期时间保持可用。
        assertEquals(expiryBefore, meta.map[META_PROFILE_EXPIRES_AT])
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
        val provisionsBefore = gateway.sendCalls.count { it.second == "/publish/v3/provision" }
        runBlocking { engine.provisionOnline(inputs()) }
        // 缓存命中：不再新增 provision 请求。
        assertEquals(provisionsBefore, gateway.sendCalls.count { it.second == "/publish/v3/provision" })
    }

    @Test
    fun `a to b failure keeps a and a reuses cache`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        var currentAuth = "sa:KEY-1" to "1001"
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, meta, { now }, { currentAuth }, { _, _ -> })
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        engine.provisionOnline(inputs())
        val sendsAfterA = gateway.sendCalls.size

        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-2")
                path == "/publish/v3/provision" -> throw AgcException("204144765", "quota")
                path == "/publish/v3/cert" -> certOk("CERT-B")
                else -> "{}"
            }
        }
        currentAuth = "sa:KEY-B" to "1001"
        assertThrows(AgcException::class.java) {
            runBlocking { engine.provisionOnline(inputs(principal = "sa:KEY-B", udid = "UDID-2", bundle = "com.example.b")) }
        }
        // A 的版本与元数据保持可用。
        assertEquals("CERT-1", meta.map[META_CERT_ID])
        assertEquals("UDID-1", meta.map[META_PROFILE_UDID])
        // 回到 A：缓存命中，不再联网。
        currentAuth = "sa:KEY-1" to "1001"
        engine.provisionOnline(inputs())
        val provisionPosts = gateway.sendCalls.drop(sendsAfterA).count { it.second == "/publish/v3/provision" }
        assertEquals(1, provisionPosts)
    }

    @Test
    fun `a to b success then back to a reprovisions`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        var currentAuth = "sa:KEY-1" to "1001"
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, meta, { now }, { currentAuth }, { _, _ -> })
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        engine.provisionOnline(inputs())

        currentAuth = "sa:KEY-B" to "1001"
        gateway.sendHandler = onlineHandler("UDID-2", certId = "CERT-B")
        engine.provisionOnline(inputs(principal = "sa:KEY-B", udid = "UDID-2", bundle = "com.example.b"))
        assertEquals("CERT-B", meta.map[META_CERT_ID])

        currentAuth = "sa:KEY-1" to "1001"
        gateway.sendHandler = onlineHandler("UDID-1")
        engine.provisionOnline(inputs())
        assertEquals("CERT-1", meta.map[META_CERT_ID])
        assertEquals("UDID-1", meta.map[META_PROFILE_UDID])
    }

    @Test
    fun `appId change reuses key and requests profile only`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        var currentAuth = "sa:KEY-1" to "1001"
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, FakeMeta(), { now }, { currentAuth }, { _, _ -> })
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        engine.provisionOnline(inputs())
        val keys = crypto.keypairCalls.size
        val certPosts = gateway.sendCalls.count { it.second == "/publish/v3/cert" }
        val profilePosts = gateway.sendCalls.count { it.second == "/publish/v3/provision" }

        currentAuth = "sa:KEY-1" to "1002"
        engine.provisionOnline(inputs(appId = "1002"))
        assertEquals(keys, crypto.keypairCalls.size)
        assertEquals(certPosts, gateway.sendCalls.count { it.second == "/publish/v3/cert" })
        assertEquals(profilePosts + 1, gateway.sendCalls.count { it.second == "/publish/v3/provision" })
    }

    @Test
    fun `cert invalid retries once with fresh key`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = harness(gateway, crypto, meta)
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        engine.provisionOnline(inputs())
        val keysAfterFirst = crypto.keypairCalls.size

        var profileCalls = 0
        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
                path == "/publish/v3/cert" -> certOk("CERT-2")
                path == "/publish/v3/provision" -> run {
                    profileCalls++
                    if (profileCalls == 1) throw AgcException("SYNTHETIC_CERT_REVOKED", "certificate revoked")
                    profileOk()
                }
                else -> "{}"
            }
        }
        engine.provisionOnline(inputs().copy(forceRefresh = true))
        assertEquals(keysAfterFirst + 1, crypto.keypairCalls.size)
        assertEquals(2, profileCalls)
        assertEquals("CERT-2", meta.map[META_CERT_ID])
    }

    @Test
    fun `quota error does not retry and keeps old`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = harness(gateway, crypto, meta)
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        runBlocking { engine.provisionOnline(inputs()) }
        val keys = crypto.keypairCalls.size
        val certPosts = gateway.sendCalls.count { it.second == "/publish/v3/cert" }

        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
                path == "/publish/v3/provision" -> throw AgcException("204144765", "quota")
                else -> "{}"
            }
        }
        assertThrows(AgcException::class.java) {
            runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) }
        }
        assertEquals(keys, crypto.keypairCalls.size)
        assertEquals(certPosts, gateway.sendCalls.count { it.second == "/publish/v3/cert" })
        assertEquals("CERT-1", meta.map[META_CERT_ID])
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun `unauthorized propagates without commit`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = harness(gateway, crypto, meta)
        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
                path == "/publish/v3/cert" -> throw AgcException("401", "unauthorized")
                else -> "{}"
            }
        }
        assertThrows(AgcException::class.java) {
            runBlocking { engine.provisionOnline(inputs()) }
        }
        assertTrue(meta.map[META_CERT_ID].isNullOrEmpty())
        assertEquals(0, crypto.keypairCalls.size - 1)
    }

    @Test
    fun `snapshot change mid flight aborts commit`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        var auth: Pair<String, String> = "sa:KEY-1" to "1001"
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, meta, { now }, { auth }, { _, _ -> })
        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> deviceList("UDID-1")
                path == "/publish/v3/cert" -> certOk("CERT-9")
                path == "/publish/v3/provision" -> {
                    auth = "sa:KEY-2" to "1001"
                    profileOk()
                }
                else -> "{}"
            }
        }
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs()) }
        }
        assertTrue(meta.setCalls.isEmpty())
    }

    @Test
    fun `import wrong password keeps old`() {
        val versions = MaterialVersions(File(temp.root, "signing/imported")) { now }
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = MaterialProvisioner(versions, "imported", gateway, crypto, meta, { now }, { "sa:KEY-1" to "1001" }, { _, _ -> })
        val p12 = temp.newFile("a.p12").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val profile = temp.newFile("a.p7b").apply { writeBytes(byteArrayOf(4, 5, 6)) }
        runBlocking { engine.importOffline(p12.absolutePath, "right", profile.absolutePath, "sa:KEY-1") }

        crypto.importHandler = { _, _, _, _ -> throw IllegalStateException("密码错误") }
        val p12b = temp.newFile("b.p12").apply { writeBytes(byteArrayOf(7)) }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.importOffline(p12b.absolutePath, "wrong", profile.absolutePath, "sa:KEY-1") }
        }
        val current = versions.current()!!
        assertEquals("KEY", current.files.keyFile.readText())
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun `import expired profile rejected`() {
        val versions = MaterialVersions(File(temp.root, "signing/imported")) { now }
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = now - 100)
        val meta = FakeMeta()
        val engine = MaterialProvisioner(versions, "imported", gateway, crypto, meta, { now }, { "sa:KEY-1" to "1001" }, { _, _ -> })
        val p12 = temp.newFile("a.p12").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val profile = temp.newFile("a.p7b").apply { writeBytes(byteArrayOf(4, 5, 6)) }
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.importOffline(p12.absolutePath, "pw", profile.absolutePath, "sa:KEY-1") }
        }
        crypto.expiryValue = 0L
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.importOffline(p12.absolutePath, "pw", profile.absolutePath, "sa:KEY-1") }
        }
    }

    @Test
    fun `download malformed or expired profile aborts and keeps previous valid version`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, meta, { now }, { "sa:KEY-1" to "1001" }, { _, _ -> })
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        val original = engine.provisionOnline(inputs())
        val certPosts = gateway.sendCalls.count { it.second == "/publish/v3/cert" }
        // AGC 回包仍声称未来到期，但实际下载内容不可解析：不得提交非空垃圾字节。
        crypto.expiryValue = 0L
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) }
        }
        // 解析出的 Profile 已过期，即使接口 expireTime 在未来也必须拒绝并保留旧版。
        crypto.expiryValue = now - 5
        assertThrows(IllegalStateException::class.java) {
            runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) }
        }
        val current = versions.current()!!
        assertEquals(original.meta, current.meta)
        assertEquals(original.files.profileFile.readText(), current.files.profileFile.readText())
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
        assertEquals(certPosts, gateway.sendCalls.count { it.second == "/publish/v3/cert" })
    }

    @Test
    fun `concurrent provisions both succeed and pointer valid`() {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = harness(gateway, crypto, meta)
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        gateway.sendHandler = { _, path, _ ->
            when {
                path.startsWith("/publish/v2/device/list") -> JSONObject()
                    .put("deviceList", JSONArray()
                        .put(JSONObject().put("udid", "UDID-1").put("id", "D-1"))
                        .put(JSONObject().put("udid", "UDID-2").put("id", "D-2")))
                    .toString()
                path == "/publish/v3/cert" -> certOk()
                path == "/publish/v3/provision" -> profileOk()
                else -> "{}"
            }
        }
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        runBlocking {
            val first = launch { engine.provisionOnline(inputs(udid = "UDID-1", bundle = "com.example.a")) }
            val second = launch { engine.provisionOnline(inputs(udid = "UDID-2", bundle = "com.example.b")) }
            first.join()
            second.join()
        }
        val current = versions.current()!!
        assertTrue(current.files.keyFile.length() > 0)
        assertTrue(current.files.profileFile.length() > 0)
        assertTrue(meta.setCalls.isNotEmpty())
    }

    @Test
    fun `online certificate key mismatch aborts before profile and keeps old version`() = runBlocking {
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, meta, { now }, { "sa:KEY-1" to "1001" }, { _, _ -> })
        gateway.sendHandler = onlineHandler("UDID-1")
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }
        val original = engine.provisionOnline(inputs())
        assertTrue(crypto.verifyCalls.isNotEmpty())
        val profilePosts = gateway.sendCalls.count { it.second == "/publish/v3/provision" }
        crypto.verifyHandler = { _, _ -> throw HdcException("私钥与签名证书公钥不匹配") }
        assertThrows(HdcException::class.java) {
            runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) }
        }
        assertEquals(profilePosts, gateway.sendCalls.count { it.second == "/publish/v3/provision" })
        val current = versions.current()!!
        assertEquals(original.meta, current.meta)
        assertEquals(original.files.keyFile.readText(), current.files.keyFile.readText())
        assertEquals(original.files.certFile.readText(), current.files.certFile.readText())
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun `imported p12 certificate key mismatch aborts before commit and keeps old version`() = runBlocking {
        val versions = MaterialVersions(File(temp.root, "signing/imported")) { now }
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val engine = MaterialProvisioner(versions, "imported", FakeGateway(), crypto, meta, { now }, { "sa:KEY-1" to "1001" }, { _, _ -> })
        val p12 = temp.newFile("a.p12").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        val profile = temp.newFile("a.p7b").apply { writeBytes(byteArrayOf(4, 5, 6)) }
        val original = engine.importOffline(p12.absolutePath, "right", profile.absolutePath, "sa:KEY-1")
        crypto.verifyHandler = { _, _ -> throw HdcException("私钥与签名证书公钥不匹配") }
        assertThrows(HdcException::class.java) {
            runBlocking { engine.importOffline(p12.absolutePath, "right", profile.absolutePath, "sa:KEY-1") }
        }
        val current = versions.current()!!
        assertEquals(original.meta, current.meta)
        assertEquals(original.files.keyFile.readText(), current.files.keyFile.readText())
        assertEquals(original.files.certFile.readText(), current.files.certFile.readText())
        assertEquals(original.files.profileFile.readText(), current.files.profileFile.readText())
        assertEquals(future.toString(), meta.map[META_PROFILE_EXPIRES_AT])
    }

    @Test
    fun `oauth token refresh during provisioning keeps same principal and reuses committed material`() = runBlocking {
        val firstSession = OAuthSessionPolicy.sessionAfterRefresh("")
        fun sessionPrincipal(session: String): String = ProvisionPolicy.principalKeyOf(
            AUTH_MODE_OAUTH, "cid-1", "", OAuthSessionPolicy.fingerprint(session),
        )
        var currentPrincipal = sessionPrincipal(firstSession)
        val gateway = FakeGateway()
        val crypto = FakeCrypto(expiryValue = future)
        val meta = FakeMeta()
        val versions = MaterialVersions(File(temp.root, "signing/online")) { now }
        val engine = MaterialProvisioner(
            versions, "online", gateway, crypto, meta, { now },
            observeAuth = { currentPrincipal to "1001" },
        )
        val normal = onlineHandler("UDID-1")
        gateway.sendHandler = { method, path, body ->
            if (path.startsWith("/publish/v2/device/list")) {
                // 模拟首个 AGC 请求触发 refresh：新 token 到期时间/值不同，同一会话标识保留。
                currentPrincipal = sessionPrincipal(OAuthSessionPolicy.sessionAfterRefresh(firstSession))
            }
            normal(method, path, body)
        }
        gateway.downloadHandler = { _, _ -> "BYTES".toByteArray() }

        val committed = engine.provisionOnline(inputs(principal = currentPrincipal))
        assertEquals("oauth:cid-1:" + OAuthSessionPolicy.fingerprint(firstSession), committed.meta.principal)
        val sendsAfterFirst = gateway.sendCalls.size
        val keygensAfterFirst = crypto.keypairCalls.size

        // 续期后的下一次签名申请（即使 refresh token 已轮换）命中同一版本，零网络、零新密钥。
        engine.provisionOnline(inputs(principal = currentPrincipal))
        assertEquals(sendsAfterFirst, gateway.sendCalls.size)
        assertEquals(keygensAfterFirst, crypto.keypairCalls.size)
        assertEquals(1, crypto.keypairCalls.size)
    }
    @Test
    fun `native candidate rejection keeps last published materials and does not retry certificate`() = runBlocking {
        val gateway = FakeGateway(sendHandler = onlineHandler("UDID-1"), downloadHandler = { _, _ -> "PROFILE".toByteArray() })
        val crypto = FakeCrypto(expiryValue = future)
        val versions = MaterialVersions(File(temp.root, "candidate-online")) { now }
        val engine = MaterialProvisioner(versions, "online", gateway, crypto, FakeMeta(), { now }, { "sa:KEY-1" to "1001" })
        val first = engine.provisionOnline(inputs())
        assertEquals(1, first.meta.candidatePolicy)
        val certificatePosts = gateway.sendCalls.count { it.second == "/publish/v3/cert" }
        crypto.candidateFailure = HdcException("Profile verification: CMS signature invalid")
        assertThrows(HdcException::class.java) { runBlocking { engine.provisionOnline(inputs().copy(forceRefresh = true)) } }
        assertEquals(first.versionId, versions.current()!!.versionId)
        assertEquals(certificatePosts, gateway.sendCalls.count { it.second == "/publish/v3/cert" })
        assertEquals(first.meta.profileSha256, versions.current()!!.meta.profileSha256)
    }

    @Test
    fun `approved ACL request is frozen before network and native proof binds exact bundle device`() = runBlocking {
        val acls = mutableListOf("ohos.permission.TEST")
        val gateway = FakeGateway(downloadHandler = { _, _ -> "PROFILE".toByteArray() })
        val base = onlineHandler("UDID-1")
        gateway.sendHandler = { method, path, body ->
            if (path.startsWith("/publish/v2/device/list")) acls.add("ohos.permission.UNAPPROVED")
            base(method, path, body)
        }
        val crypto = FakeCrypto(expiryValue = future)
        val ref = harness(gateway, crypto).provisionOnline(inputs().copy(approvedAcls = acls))
        assertEquals(listOf("ohos.permission.TEST"), ref.meta.approvedAcls)
        assertEquals(Triple("com.example.demo", "UDID-1", listOf("ohos.permission.TEST")), crypto.candidateCalls.single())
        val body = JSONObject(gateway.sendCalls.first { it.second == "/publish/v3/provision" }.third!!)
        assertEquals(1, body.getJSONArray("deviceIdList").length())
        assertEquals("ohos.permission.TEST", body.getJSONArray("aclPermissionList").getString(0))
        assertEquals(1, body.getJSONArray("aclPermissionList").length())
    }

    @Test
    fun `offline import remains legacy and never uses strict single device candidate verifier`() = runBlocking {
        val crypto = FakeCrypto(expiryValue = future)
        crypto.candidateFailure = HdcException("must not run for legacy import")
        val p12 = temp.newFile("legacy.p12").apply { writeText("P12") }
        val profile = temp.newFile("legacy-multi-device.p7b").apply { writeText("legacy multi device profile") }
        val ref = harness(crypto = crypto).importOffline(p12.path,"pw",profile.path,"owner")
        assertEquals(0,ref.meta.candidatePolicy)
        assertTrue(crypto.candidateCalls.isEmpty())
    }

}
