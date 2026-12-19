package com.yopu.helper.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.MessageDigest

class CandidateProfilePolicyTest {
    @get:Rule val temp = TemporaryFolder()
    private val now = 1_800_000_000L
    private fun hash(f: File) = MessageDigest.getInstance("SHA-256").digest(f.readBytes()).joinToString("") { "%02x".format(it) }
    private fun fixture(policy: Int = 1): Pair<VersionRef,CandidateProfileProof> {
        val dir = temp.newFolder()
        val key = File(dir,"key.pem").apply { writeText("synthetic key") }
        val cert = File(dir,"cert.pem").apply { writeText("synthetic cert") }
        val profile = File(dir,"profile.p7b").apply { writeText("synthetic profile") }
        val proof = CandidateProfileProof(now+100,now+200,hash(profile),"a".repeat(64))
        val meta = VersionMeta("online","CERT","com.example.app","DEVICE",now+100,false,"owner","1001",policy,listOf("ohos.permission.TEST"),proof.profileSha256)
        return VersionRef("fixture",VersionFiles(dir,key,File(dir,"csr.pem"),cert,profile),meta) to proof
    }
    @Test fun `candidate contract roundtrips while old meta defaults to legacy`() {
        val (ref,_) = fixture()
        assertEquals(ref.meta,VersionMeta.fromJson(ref.meta.toJson()))
        val old = org.json.JSONObject(ref.meta.toJson()).apply { remove("candidatePolicy");remove("approvedAcls");remove("profileSha256") }
        assertEquals(0,VersionMeta.fromJson(old.toString()).candidatePolicy)
    }
    @Test fun `before use rebinds current device bundle and immutable ACL before verifier`() = runBlocking<Unit> {
        val (ref,proof) = fixture()
        var calls = 0
        CandidateProfilePolicy.verifyBeforeUse(ref,"com.example.app","DEVICE",now) { _,_,_,bundle,device,acls ->
            calls++;assertEquals(ref.meta.bundle,bundle);assertEquals(ref.meta.udid,device);assertEquals(ref.meta.approvedAcls,acls);proof
        }
        assertEquals(1,calls)
        for ((bundle,device) in listOf("wrong" to "DEVICE","com.example.app" to "other")) {
            assertThrows(IllegalStateException::class.java) { runBlocking {
                CandidateProfilePolicy.verifyBeforeUse(ref,bundle,device,now) { _,_,_,_,_,_ -> fail("must reject before verification");proof }
            } }
        }
    }
    @Test fun `candidate failure and changed bytes reject before signing`() = runBlocking<Unit> {
        val (ref,proof) = fixture()
        assertThrows(IllegalStateException::class.java) { runBlocking {
            CandidateProfilePolicy.verifyBeforeUse(ref,ref.meta.bundle,ref.meta.udid,now) { _,_,_,_,_,_ -> throw IllegalStateException("bad CMS") }
        } }
        ref.files.profileFile.writeText("replaced profile")
        assertThrows(IllegalStateException::class.java) { CandidateProfilePolicy.validateProof(proof,ref.files.profileFile,now) }
        val modified = proof.copy(profileSha256=hash(ref.files.profileFile))
        assertThrows(IllegalStateException::class.java) { runBlocking {
            CandidateProfilePolicy.verifyBeforeUse(ref,ref.meta.bundle,ref.meta.udid,now) { _,_,_,_,_,_ -> modified }
        } }
    }
    @Test fun `legacy import is not forced through single device gate and unknown contract is denied`() = runBlocking<Unit> {
        val (legacy,proof) = fixture(0)
        CandidateProfilePolicy.verifyBeforeUse(legacy,"other","multi-device",now) { _,_,_,_,_,_ -> fail("legacy contract changed");proof }
        val newer=legacy.copy(meta=legacy.meta.copy(candidatePolicy=999))
        assertThrows(IllegalStateException::class.java) { runBlocking {
            CandidateProfilePolicy.verifyBeforeUse(newer,newer.meta.bundle,newer.meta.udid,now) { _,_,_,_,_,_ -> proof }
        } }
    }
    @Test fun `native receipt expiry bounds hashes and ACL duplicates are strict`() {
        val (ref,proof) = fixture()
        for (bad in listOf(proof.copy(expiresAt=now),proof.copy(certificateNotAfter=now+1),proof.copy(profileSha256="server-verified"),proof.copy(certificateSha256=""))) {
            assertThrows(IllegalStateException::class.java) { CandidateProfilePolicy.validateProof(bad,ref.files.profileFile,now) }
        }
        assertThrows(IllegalArgumentException::class.java) { CandidateProfilePolicy.approvedAclSnapshot(listOf("a","a")) }
    }
}
