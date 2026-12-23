package com.yopu.helper.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

/** Calls the same controller delegated by AuthService.beginLogin/pollLogin/submitCode. */
class OfficialOAuthLoginTest {
    private class Backend : OfficialOAuthBackend {
        var state = ""
        var opened = 0
        var starts = 0
        var stops = 0
        var commits = 0
        var exchanges = 0
        var raw = "pending"
        var failOpen = false
        var failCommit = false
        var delay: CompletableDeferred<Unit>? = null
        var entered = CompletableDeferred<Unit>()
        override fun startCallback(port: Int, path: String, state: String) { starts++; assertEquals(17840,port);assertEquals("/callback",path); this.state = state }
        override fun pollCallback() = raw
        override fun stopCallback() { stops++ }
        override fun openAuthorization(config: OAuthClientConfig, state: String) { if (failOpen) error("private-synthetic-url"); opened++; this.state=state }
        override suspend fun exchange(code: String, config: OAuthClientConfig): TokenData {
            exchanges++; entered.complete(Unit);delay?.await()
            return TokenData("synthetic-access", "synthetic-refresh", 1000, "synthetic-session")
        }
        override fun commit(token: TokenData, config: OAuthClientConfig) { if(failCommit) error("changed config"); commits++ }
    }
    private fun config(redirect: String = DEFAULT_REDIRECT_URI) = OAuthClientConfig("synthetic-approved-client",redirect,"synthetic-secret")
    private fun rejected(block: () -> Unit) { try { block(); fail("must reject") } catch (_: IllegalStateException) {} }

    @Test fun unavailableIdentityOrInsecureCallbackFailsBeforeAnySideEffect() {
        val b=Backend(); val flow=OfficialOAuthLogin(b)
        rejected{flow.begin(OAuthClientConfig("",DEFAULT_REDIRECT_URI,""))}
        for (url in listOf("http://evil.invalid/cb","http://127.0.0.1:17840/callback?fixed=1","https://u:p@callback.invalid/cb","https://callback.invalid/cb#fragment","http://127.0.0.1:80/callback")) rejected{flow.begin(config(url))}
        assertEquals(0,b.starts);assertEquals(0,b.opened)
    }
    @Test fun ideModeRequiresAnExplicitIdentifierAndLocalCallback() {
        val client = "deveco.99999999"
        val link = OAuthClientConfig("deveco.987654", DEFAULT_REDIRECT_URI, "").ideLoginUrl("nonce")
        assertEquals("port=17840&appid=987654&code=nonce", java.net.URI(link).query)
        assertEquals(17840, OAuthClientConfig(client, DEFAULT_REDIRECT_URI, "").callback().port)
        rejected { OAuthClientConfig(client, "https://callback.invalid/cb", "").callback() }
        rejected { OAuthClientConfig(client, DEFAULT_REDIRECT_URI, "unexpected").callback() }
        rejected { OAuthClientConfig("deveco.bad", DEFAULT_REDIRECT_URI, "").callback() }
    }

    @Test fun automaticEntryHasFreshStateAndCommitsOnce() = runBlocking<Unit> {
        val b=Backend(); val flow=OfficialOAuthLogin(b)
        assertEquals("auto",flow.begin(config()));assertEquals(64,b.state.length)
        assertEquals("pending",flow.poll().kind)
        b.raw="ok:synthetic-code";assertEquals("success",flow.poll().kind)
        assertEquals("error",flow.poll().kind);assertEquals(1,b.exchanges);assertEquals(1,b.commits)
        flow.begin(config());val newer=b.state;flow.cancel();flow.begin(config());assertNotEquals(newer,b.state)
    }
    @Test fun registeredHttpsCallbackRetainedWithFullUrlAndExactState() = runBlocking<Unit> {
        val b=Backend();val flow=OfficialOAuthLogin(b);assertEquals("manual",flow.begin(config("https://callback.invalid/registered")))
        assertEquals(0,b.starts)
        assertEquals("success",flow.submitRedirect("https://callback.invalid/registered?code=synthetic-code&state=${b.state}").kind)
        assertEquals(1,b.commits)
    }
    @Test fun rawCodeWrongOriginPathDuplicateOrWrongStateNeverExchanges() = runBlocking<Unit> {
        val b=Backend();val flow=OfficialOAuthLogin(b);flow.begin(config("https://callback.invalid/registered"))
        val good="https://callback.invalid/registered?code=synthetic-code&state=${b.state}"
        for (bad in listOf("raw-code",good.replace("callback.invalid","other.invalid"),good.replace("/registered?","/other?"),good+"&code=other",good+"&%73tate=other",good.replace(b.state,"other"),good+"#fragment",good+"&other=1")) {
            try { flow.submitRedirect(bad);fail("must reject") } catch(_:IllegalStateException) {}
        }
        assertEquals(0,b.exchanges);assertEquals(0,b.commits)
    }
    @Test fun localTimeoutClosesListenerAndPermitsFreshAttempt() = runBlocking<Unit> {
        var now=0L;val b=Backend();val flow=OfficialOAuthLogin(b,{now},100)
        flow.begin(config());now=100;assertEquals("error",flow.poll().kind);assertEquals(1,b.stops);assertEquals(0,b.commits)
        flow.begin(config());assertEquals(2,b.opened)
    }
    @Test fun manualTimeoutAlsoAllowsFreshLogin() = runBlocking<Unit> {
        var now=0L;val b=Backend();val flow=OfficialOAuthLogin(b,{now},100)
        flow.begin(config("https://callback.invalid/registered"));now=100
        assertEquals("error",flow.poll().kind);flow.begin(config("https://callback.invalid/registered"));assertEquals(2,b.opened)
    }
    @Test fun cancellationDuringExchangeCannotSaveTokenOrStopNewSession() = runBlocking<Unit> {
        val b=Backend();b.delay=CompletableDeferred();val flow=OfficialOAuthLogin(b)
        flow.begin(config());b.raw="ok:synthetic-code";val result=async { flow.poll() };b.entered.await()
        flow.cancel();flow.begin(config());val stops=b.stops;b.delay!!.complete(Unit)
        assertEquals("error",result.await().kind);assertEquals(0,b.commits);assertEquals(stops,b.stops)
    }
    @Test fun elapsedTimeoutDuringExchangeCannotSaveToken() = runBlocking<Unit> {
        var now=0L;val b=Backend();b.delay=CompletableDeferred();val flow=OfficialOAuthLogin(b,{now},100)
        flow.begin(config());b.raw="ok:synthetic-code";val result=async{flow.poll()};b.entered.await();now=101;b.delay!!.complete(Unit)
        assertEquals("error",result.await().kind);assertEquals(0,b.commits)
    }
    @Test fun coroutineCancellationClosesSessionAndPreventsCommit() = runBlocking<Unit> {
        val b=Backend();b.delay=CompletableDeferred();val flow=OfficialOAuthLogin(b)
        flow.begin(config());b.raw="ok:synthetic-code";val job=async{flow.poll()};b.entered.await();job.cancel()
        try{job.await();fail()}catch(_:CancellationException){}
        assertEquals(0,b.commits);flow.begin(config())
    }
    @Test fun unavailableBrowserAndNativeErrorExposeNoSecret() = runBlocking<Unit> {
        val b=Backend();val flow=OfficialOAuthLogin(b);b.failOpen=true
        try{flow.begin(config());fail()}catch(e:IllegalStateException){assertFalse(e.toString().contains("private-synthetic"))}
        assertEquals(1,b.stops);b.failOpen=false;flow.begin(config());b.raw="err:private-synthetic-token"
        val result=flow.poll();assertFalse(result.message.contains("private-synthetic"));assertEquals(0,b.exchanges)
    }
    @Test fun duplicateLoginAndConcurrentPollingCannotDuplicateExchange() = runBlocking<Unit> {
        val b=Backend();b.delay=CompletableDeferred();val flow=OfficialOAuthLogin(b);flow.begin(config());rejected{flow.begin(config())}
        b.raw="ok:synthetic-code";val result=async{flow.poll()};b.entered.await();assertEquals("pending",flow.poll().kind)
        b.delay!!.complete(Unit);assertEquals("success",result.await().kind);assertEquals(1,b.commits)
    }
    @Test fun commitIdentityGuardFailureIsTerminalAndSecretTypesAreRedacted() = runBlocking<Unit> {
        val b=Backend();b.failCommit=true;val flow=OfficialOAuthLogin(b);flow.begin(config());b.raw="ok:synthetic-code"
        assertEquals("error",flow.poll().kind);assertEquals(0,b.commits)
        assertFalse(config().toString().contains("synthetic-secret"));assertFalse(TokenData("secret-access","secret-refresh",123).toString().contains("secret-access"))
    }
}
