package com.yopu.helper.service

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.yopu.helper.hdc.HdcClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

const val DEFAULT_REDIRECT_URI = "http://127.0.0.1:17840/callback"
const val AUTH_MODE_OAUTH = "oauth"
const val AUTH_MODE_SERVICE_ACCOUNT = "service_account"
private const val TEAM_PATH = "/ups/user-permission-service/v1/user-team-list"

internal fun agcStatus(value: JSONObject): JSONObject? {
    if (!value.has("ret")) return null
    val raw = value.opt("ret")
    val status = when (raw) {
        is JSONObject -> raw
        is String -> runCatching { JSONObject(raw) }.getOrNull()
        else -> null
    }
    val code = status?.opt("code")
    check(status != null && (code is Number || (code is String && code.isNotBlank()))) {
        "华为授权服务返回的状态无效，请稍后再试。"
    }
    return status
}

internal fun resolveTeam(data: JSONObject): String {
    val rows = data.optJSONArray("teams")
    val id = rows?.takeIf { it.length() == 1 }?.optJSONObject(0)?.opt("id") as? String
    return id?.takeIf { it.matches(Regex("[0-9]{1,64}")) }
        ?: error("无法确定唯一的华为开发者团队，请检查账号授权或使用指定团队的服务账号。")
}

internal fun resolveApp(data: JSONObject, bundle: String): String {
    val row = data.optJSONArray("appids")?.takeIf { it.length() == 1 }?.optJSONObject(0)
    val id = row?.opt("value") as? String
    return id?.takeIf { it.matches(Regex("[0-9]{1,20}")) }
        ?: error("当前账号无法唯一匹配应用 $bundle。请确认此应用已在华为登记，并使用有管理权限的账号。")
}

internal fun verifyBrief(data: JSONObject, team: String, id: String, bundle: String) {
    val row = data.optJSONArray("appInfos")?.takeIf { it.length() == 1 }?.optJSONObject(0)
    check(row != null && row.opt("appID") == id && row.opt("teamId") == team && row.opt("packageName") == bundle) {
        "华为返回的应用与所选安装包不匹配，请检查账号与应用登记信息。"
    }
}

private const val OAUTH_AUTHORIZE_URL = "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize"
private const val OAUTH_TOKEN_URL = "https://oauth-login.cloud.huawei.com/oauth2/v3/token"
private const val AGC_BASE_URL = "https://connect-api.cloud.huawei.com/api"
private const val STORE_NAME = "yopu_settings"
private const val TOKEN_KEY = "oauth_token_cipher"
private const val KEY_CLIENT_ID = "oauth_client_id"
private const val KEY_REDIRECT_URI = "oauth_redirect_uri"
private const val KEY_CLIENT_SECRET_CIPHER = "oauth_client_secret_cipher"
private const val KEY_AUTH_MODE = "auth_mode"
private const val KEY_APP_ID = "agc_app_id"
private const val KEY_SA_CIPHER = "service_account_cipher"
private const val KEY_SA_KEY_ID = "service_account_key_id"
private const val KEY_SA_SUB_ACCOUNT = "service_account_sub_account"
private const val KEYSTORE_ALIAS = "yopu_oauth_token_key"

data class TokenData(
    val accessToken: String,
    val refreshToken: String,
    val expiresAt: Long,
    /** 加密保存在 token 记录内，仅作为 OAuth 登录会话的本地版本标识。 */
    val sessionId: String = "",
) { override fun toString() = "TokenData([redacted])" }

data class PollOutcome(
    val kind: String,
    val message: String,
)

class AgcException(
    val code: String,
    message: String,
) : Exception(message)

private data class HttpResult(
    val status: Int,
    val text: String,
)

private fun nowUnix(): Long = System.currentTimeMillis() / 1000L

private fun encodeForm(value: String): String = URLEncoder.encode(value, "UTF-8")

private fun truncate(text: String, max: Int): String =
    if (text.length <= max) text else "${text.substring(0, max)}…"

private fun mapAgcError(code: String, message: String): String = when (code) {
    "401", "403" -> "华为账号无权限执行此操作（$code）：$message"
    "204144765" -> "调试证书配额已满（$code）：请在 AGC 控制台删除不再使用的调试证书后重试。"
    "204144764" -> "调试设备配额已满（$code）：请在 AGC 控制台移除不再使用的调试设备后重试。"
    "204144776" -> "未在 AGC 找到已注册的调试设备（$code）：请先将设备 UDID 添加到 AGC 调试设备。"
    "204144772" -> "该设备 UDID 已注册（$code）：$message"
    else -> "AGC 返回错误（$code）：$message"
}

private fun agcErrorMessage(status: Int, text: String): String = when (status) {
    401 -> "登录已失效，请重新登录华为账号。"
    403 -> "请求被拒绝：账号未授权、权限不足或当前网络区域受限。"
    429 -> "请求过于频繁或配额不足，请稍后再试。"
    else -> if (text.length > 200) "服务返回 $status：${text.substring(0, 200)}…" else "服务返回 $status：$text"
}

private fun requestText(url: String, method: String, headers: Map<String, String>, body: String?): HttpResult {
    val conn = URL(url).openConnection() as HttpURLConnection
    try {
        conn.requestMethod = method
        conn.connectTimeout = 30000
        conn.readTimeout = 30000
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        headers.forEach { (key, value) -> conn.setRequestProperty(key, value) }
        if (body != null) {
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
        return HttpResult(status, text)
    } finally {
        conn.disconnect()
    }
}

class AuthService(
    context: Context,
    private val transport: HdcClient,
) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(STORE_NAME, Context.MODE_PRIVATE)
    private var token: TokenData? = null
    private var clientId: String = ""
    private var redirectUri: String = DEFAULT_REDIRECT_URI
    private var clientSecret: String = ""
    private var authMode: String = AUTH_MODE_OAUTH
    private var saKeyId: String = ""
    private var saSubAccount: String = ""
    /** Service Account JSON 明文内存缓存：优先读内存，避免每次请求都走 Keystore 解密。 */
    private var saJson: String? = null
    private var appId: String = ""
    private val metaCache = mutableMapOf<String, String>()

    private val login = OfficialOAuthLogin(object : OfficialOAuthBackend {
        override fun startCallback(port: Int, path: String, state: String) = transport.oauthStart(port, path, state)
        override fun pollCallback(): String = transport.oauthPoll()
        override fun stopCallback() = transport.oauthStop()
        override fun openAuthorization(config: OAuthClientConfig, state: String) = openBrowser(authorizeUrl(config, state))
        override suspend fun exchange(code: String, config: OAuthClientConfig): TokenData = exchangeCode(code, config)
        override fun commit(value: TokenData, config: OAuthClientConfig) {
            check(clientId == config.clientId && redirectUri == config.redirectUri && clientSecret == config.clientSecret) { "登录配置已变化。" }
            storeToken(value)
            token = value
            authMode = AUTH_MODE_OAUTH
            prefs.edit().putString(KEY_AUTH_MODE, AUTH_MODE_OAUTH).apply()
        }
    })

    fun init() {
        clientId = prefs.getString(KEY_CLIENT_ID, null)?.trim().orEmpty()
            .ifBlank { com.yopu.helper.BuildConfig.OAUTH_CLIENT_ID }
        val saved = prefs.getString(KEY_REDIRECT_URI, DEFAULT_REDIRECT_URI)?.trim().orEmpty()
        redirectUri = saved.ifEmpty { DEFAULT_REDIRECT_URI }
        clientSecret = openSealed(KEY_CLIENT_SECRET_CIPHER).orEmpty()
        val savedMode = prefs.getString(KEY_AUTH_MODE, AUTH_MODE_OAUTH)?.trim().orEmpty()
        authMode = if (savedMode == AUTH_MODE_SERVICE_ACCOUNT) AUTH_MODE_SERVICE_ACCOUNT else AUTH_MODE_OAUTH
        saKeyId = prefs.getString(KEY_SA_KEY_ID, "")?.trim().orEmpty()
        saSubAccount = prefs.getString(KEY_SA_SUB_ACCOUNT, "")?.trim().orEmpty()
        // 内存优先：启动时预解密一次常驻内存，后续请求不再反复走 Keystore。
        saJson = openSealed(KEY_SA_CIPHER)
        appId = prefs.getString(KEY_APP_ID, "")?.trim().orEmpty()
        metaCache.clear()
        token = loadStoredToken()
    }

    fun getClientId(): String = clientId

    fun getRedirectUri(): String = redirectUri

    fun hasClientSecret(): Boolean = clientSecret.isNotEmpty()

    fun getAuthMode(): String = authMode

    fun getAppId(): String = appId

    private var teamOwner = ""
    private var teamId = ""
    private var resolvedApp = ""

    private fun owner(): String {
        val session = authTokenFingerprint()
        check(authMode == AUTH_MODE_OAUTH && clientId.isNotEmpty() && session.isNotEmpty()) { "请重新登录华为账号。" }
        return "$clientId:$session"
    }

    fun signingAppId(): String =
        if (authMode == AUTH_MODE_OAUTH && teamOwner.isNotEmpty() && teamOwner == "$clientId:${authTokenFingerprint()}") resolvedApp else appId

    suspend fun resolveSigningApp(bundle: String) {
        if (authMode == AUTH_MODE_SERVICE_ACCOUNT) return
        require(bundle.matches(Regex("[A-Za-z0-9_.]{1,128}"))) { "安装包中的应用包名无效。" }
        ensureToken()
        val current = owner()
        val team = resolveTeam(JSONObject(agcSend("GET", TEAM_PATH)))
        check(owner() == current) { "查询期间账号已变化，请重新确认安装。" }
        teamOwner = current
        teamId = team
        resolvedApp = ""
        if (clientId.startsWith("deveco.")) {
            resolvedApp = "ide:$team:$bundle"
            return
        }
        val path = "/publish/v2/appid-list?packageName=${encodeForm(bundle)}&packageTypes=7"
        val apps = JSONObject(agcSend("GET", path))
        val id = resolveApp(apps, bundle)
        check(owner() == current && teamOwner == current) { "查询期间账号已变化，请重新确认安装。" }
        if (apps.getJSONArray("appids").getJSONObject(0).opt("key") != bundle) {
            val brief = JSONObject(agcSend("GET", "/cds/app-distirbution/v1/all/app-brief-info/list?appId=$id"))
            verifyBrief(brief, team, id, bundle)
        }
        check(owner() == current && teamOwner == current) { "查询期间账号已变化，请重新确认安装。" }
        resolvedApp = id
    }

    fun getServiceAccountKeyId(): String = saKeyId

    fun getServiceAccountSubAccount(): String = saSubAccount

    /**
     * 当前 OAuth 登录会话标识的不可逆指纹（hex）。同一会话的 access/refresh token
     * 正常续期不改变主体；重新登录（即使同一 clientId、同一账号）创建新会话，
     * 保守地不复用旧缓存。未登录时返回空字符串。
     */
    fun authTokenFingerprint(): String {
        val current = token ?: return ""
        return OAuthSessionPolicy.fingerprint(current.sessionId)
    }

    fun signingFingerprint(): String {
        val current = token ?: return ""
        return OAuthSessionPolicy.signingFingerprint(clientId, current.refreshToken, current.sessionId)
    }

    fun isServiceAccountConfigured(): Boolean =
        !prefs.getString(KEY_SA_CIPHER, null).isNullOrEmpty() && saKeyId.isNotEmpty()

    fun isConfigured(): Boolean = clientId.trim().isNotEmpty() && redirectUri.trim().isNotEmpty()

    private fun sessionMatches(value: TokenData) =
        if (clientId.startsWith("deveco.")) OAuthSessionPolicy.signingFingerprint(clientId, value.refreshToken, value.sessionId).isNotEmpty()
        else !value.refreshToken.startsWith("ide:")

    fun hasHuaweiSession(): Boolean = authMode == AUTH_MODE_OAUTH && isConfigured() &&
        token?.let { sessionMatches(it) && it.accessToken.isNotBlank() && (it.expiresAt > nowUnix() || it.refreshToken.isNotEmpty()) } == true

    suspend fun requireHuaweiSession(): String {
        check(hasHuaweiSession()) { "请先登录华为账号。" }
        val active = ensureToken()
        val identity = authTokenFingerprint()
        check(hasHuaweiSession() && token === active && active.expiresAt > nowUnix() && identity.isNotBlank()) {
            "华为登录已变化，请重新登录。"
        }
        return identity
    }

    fun isLoggedIn(): Boolean {
        if (authMode == AUTH_MODE_SERVICE_ACCOUNT) return isServiceAccountConfigured()
        val current = token ?: return false
        return current.expiresAt > nowUnix() || current.refreshToken.isNotEmpty()
    }

    fun getTokenExpiresAt(): Long = token?.expiresAt ?: 0L

    fun saveConfig(
        clientIdInput: String,
        redirectInput: String,
        secretInput: String = "",
        clearSecret: Boolean = false,
    ) = synchronized(login) {
        val id = clientIdInput.trim()
        var redirect = redirectInput.trim()
        if (redirect.isEmpty()) redirect = DEFAULT_REDIRECT_URI
        if (id.isEmpty()) throw IllegalStateException("client_id 不能为空。")
        if (!redirect.startsWith("http://") && !redirect.startsWith("https://")) {
            throw IllegalStateException("回调地址必须以 http:// 或 https:// 开头。")
        }
        OAuthClientConfig(id, redirect, "").callback()
        cancelLogin()
        if (clientId != id || redirectUri != redirect) {
            token = null
            prefs.edit().remove(TOKEN_KEY).apply()
        }
        clientId = id
        redirectUri = redirect
        val editor = prefs.edit().putString(KEY_CLIENT_ID, id).putString(KEY_REDIRECT_URI, redirect)
        if (clearSecret) {
            clientSecret = ""
            editor.remove(KEY_CLIENT_SECRET_CIPHER)
        } else if (secretInput.isNotBlank()) {
            val secret = secretInput.trim()
            val sealed = seal(secret, KEY_CLIENT_SECRET_CIPHER)
            clientSecret = secret
            editor.putString(KEY_CLIENT_SECRET_CIPHER, sealed)
        }
        editor.apply()
    }

    fun saveAppId(input: String) {
        val value = input.trim()
        if (value.isEmpty()) throw IllegalStateException("AGC 应用 App ID（appId）不能为空。")
        appId = value
        prefs.edit().putString(KEY_APP_ID, value).apply()
    }

    fun setAuthMode(mode: String) = synchronized(login) {
        cancelLogin()
        val clean = if (mode == AUTH_MODE_SERVICE_ACCOUNT) AUTH_MODE_SERVICE_ACCOUNT else AUTH_MODE_OAUTH
        authMode = clean
        prefs.edit().putString(KEY_AUTH_MODE, clean).apply()
    }

    suspend fun importServiceAccount(jsonText: String, appIdInput: String) {
        cancelLogin()
        val app = appIdInput.trim()
        if (app.isEmpty()) throw IllegalStateException("请填写 AGC 应用 App ID（appId）。")
        val cleanJson = jsonText.trim()
        val parsed = try {
            JSONObject(cleanJson)
        } catch (e: Exception) {
            throw IllegalStateException("Service Account JSON 解析失败：${e.message ?: "格式不正确"}")
        }
        val keyId = parsed.optString("key_id", "").trim()
        val privateKey = parsed.optString("private_key", "").trim()
        val subAccount = parsed.optString("sub_account", "").trim()
        if (keyId.isEmpty() || privateKey.isEmpty() || subAccount.isEmpty()) {
            throw IllegalStateException("Service Account JSON 缺少 key_id、private_key 或 sub_account。")
        }
        transport.serviceAccountJwt(cleanJson)
        val sealed = seal(cleanJson, KEY_SA_CIPHER)
        // Keystore 保存核对：立即读回解密比对，不一致则拒绝提交，避免存坏后患。
        val roundTrip = openSealed(KEY_SA_CIPHER, sealed)
        if (roundTrip != cleanJson) throw IllegalStateException("Service Account 凭据保存校验失败，请重新导入。")
        saKeyId = keyId
        saSubAccount = subAccount
        saJson = cleanJson
        appId = app
        authMode = AUTH_MODE_SERVICE_ACCOUNT
        prefs.edit()
            .putString(KEY_SA_CIPHER, sealed)
            .putString(KEY_SA_KEY_ID, keyId)
            .putString(KEY_SA_SUB_ACCOUNT, subAccount)
            .putString(KEY_APP_ID, app)
            .putString(KEY_AUTH_MODE, AUTH_MODE_SERVICE_ACCOUNT)
            .apply()
    }

    /** 内存优先读取 SA JSON：内存命中直接用，未命中再走 Keystore 解密并回填内存。 */
    fun serviceAccountJson(): String {
        saJson?.takeIf { it.isNotEmpty() }?.let { return it }
        val decrypted = openSealed(KEY_SA_CIPHER)
            ?: throw IllegalStateException("Service Account 凭据无法读取，请重新导入。")
        saJson = decrypted
        return decrypted
    }

    fun clearServiceAccount() {
        saKeyId = ""
        saSubAccount = ""
        saJson = null
        val editor = prefs.edit().remove(KEY_SA_CIPHER).remove(KEY_SA_KEY_ID).remove(KEY_SA_SUB_ACCOUNT)
        if (authMode == AUTH_MODE_SERVICE_ACCOUNT) {
            authMode = AUTH_MODE_OAUTH
            editor.putString(KEY_AUTH_MODE, AUTH_MODE_OAUTH)
        }
        editor.apply()
    }

    fun getMeta(key: String, fallback: String): String {
        if (metaCache.containsKey(key)) return metaCache[key] ?: fallback
        val value = prefs.getString(key, fallback) ?: fallback
        metaCache[key] = value
        return value
    }

    fun setMeta(key: String, value: String) {
        metaCache[key] = value
        prefs.edit().putString(key, value).apply()
    }

    /**
     * 将一组展示/兼容元数据写入同一次 SharedPreferences 提交，避免逐字段 apply 产生撕裂读。
     * 版本目录和 current 指针仍是材料的权威来源；启动时可由版本元数据重新校准这些键。
     */
    fun setMetaBatch(values: Map<String, String>) {
        if (values.isEmpty()) return
        val editor = prefs.edit()
        for ((key, value) in values) {
            metaCache[key] = value
            editor.putString(key, value)
        }
        editor.apply()
    }

    private fun authorizeUrl(config: OAuthClientConfig, state: String): String =
        if (config.clientId.startsWith("deveco.")) {
            config.ideLoginUrl(state)
        } else
        "$OAUTH_AUTHORIZE_URL?response_type=code&client_id=${encodeForm(config.clientId)}" +
            "&redirect_uri=${encodeForm(config.redirectUri)}&scope=openid+profile+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fpublish+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fdevelop&access_type=offline&state=${encodeForm(state)}"

    private fun openBrowser(url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
        } catch (e: Exception) {
            throw IllegalStateException("无法在系统浏览器中打开登录页：${e.message ?: "未知错误"}")
        }
    }

    /** Uses only the registered client config; HTTPS manual return keeps full state binding. */
    fun beginLogin(): String = login.begin(OAuthClientConfig(clientId, redirectUri, clientSecret))

    fun cancelLogin() = login.cancel()

    suspend fun pollLogin(): PollOutcome = login.poll()

    /** HTTPS registered callbacks are supported by pasting the complete redirected URL. */
    suspend fun submitCode(code: String) {
        val result = login.submitRedirect(code)
        check(result.kind == "success") { result.message }
    }

    /** Only the shared adapter selects endpoints. Never propagate a URL or token from a network exception. */
    private suspend fun ideRequest(input: JSONObject): String = withContext(Dispatchers.IO) {
        repeat(4) {
            val plan = JSONObject(transport.ideStep(input.toString()))
            if (plan.has("value")) return@withContext plan.getString("value")
            val fields = plan.getJSONObject("headers")
            val headers = fields.keys().asSequence().associateWith { fields.getString(it) }
            val body = if (plan.has("body")) plan.getString("body") else null
            val response = try {
                requestText(plan.getString("url"), if (body == null) "GET" else "POST", headers, body)
            } catch (_: IOException) {
                error("无法连接华为开发工具服务，请检查网络。")
            }
            check(response.status != 401) { "请重新登录华为账号。" }
            check(response.status in 200..299) { "华为开发工具请求失败，请检查账号和接口授权。" }
            input.put("next", plan.getString("next")).put("reply", response.text)
        }
        error("开发工具请求未完成。")
    }

    private suspend fun ideSession(client: String, code: String, current: TokenData?): TokenData {
        val input = JSONObject().put("client", client).put("code", code)
            .put("path", if (current == null) "login" else "refresh")
            .put("ticket", current?.refreshToken.orEmpty())
        val data = JSONObject(ideRequest(input))
        return TokenData(data.getString("access_token"), data.getString("refresh_token"),
            nowUnix() + data.getLong("expires_in"), current?.sessionId ?: OAuthSessionPolicy.newSessionId())
    }

    private suspend fun exchangeCode(code: String, config: OAuthClientConfig): TokenData {
        if (config.clientId.startsWith("deveco.")) return ideSession(config.clientId, code, null)
        var body = "grant_type=authorization_code&code=${encodeForm(code)}" +
            "&client_id=${encodeForm(config.clientId)}&redirect_uri=${encodeForm(config.redirectUri)}"
        if (config.clientSecret.isNotEmpty()) body += "&client_secret=${encodeForm(config.clientSecret)}"
        val result = withContext(Dispatchers.IO) {
            requestText(OAUTH_TOKEN_URL, "POST", mapOf("Content-Type" to "application/x-www-form-urlencoded", "Accept" to "application/json"), body)
        }
        check(result.status in 200..299) { "华为授权交换失败。" }
        val parsed = JSONObject(result.text)
        val access = parsed.optString("access_token", "")
        val expiresIn = parsed.optLong("expires_in", 3600L)
        check(access.isNotBlank() && access.length <= 16_384 && expiresIn in 1..31_536_000) { "华为授权响应无效。" }
        return TokenData(access, parsed.optString("refresh_token", ""), nowUnix() + expiresIn, OAuthSessionPolicy.newSessionId())
    }

    /** 返回有效 access token；过期前 120 秒内自动使用 refresh_token 续期。 */
    suspend fun ensureToken(): TokenData {
        val current = token ?: throw IllegalStateException("尚未登录华为账号，请先在设置中登录或导入 Service Account。")
        check(sessionMatches(current)) { "登录配置已变化，请重新登录。" }
        val refreshClient = clientId
        val refreshRedirect = redirectUri
        if (current.accessToken.isNotEmpty() && current.expiresAt > nowUnix() + 120) {
            return current
        }
        if (current.refreshToken.isEmpty()) {
            if (current.accessToken.isNotEmpty() && current.expiresAt > nowUnix()) return current
            throw IllegalStateException("登录已过期，请重新登录华为账号。")
        }
        if (refreshClient.startsWith("deveco.")) {
            val updated = ideSession(refreshClient, "", current)
            synchronized(login) {
                check(token === current && clientId == refreshClient && redirectUri == refreshRedirect) { "续期期间账号已变化，请重新登录。" }
                storeToken(updated)
                token = updated
            }
            return updated
        }
        var body = "grant_type=refresh_token&client_id=${encodeForm(clientId)}" +
            "&refresh_token=${encodeForm(current.refreshToken)}"
        if (clientSecret.isNotEmpty()) body += "&client_secret=${encodeForm(clientSecret)}"
        val headers = mapOf(
            "Content-Type" to "application/x-www-form-urlencoded",
            "Accept" to "application/json",
        )
        val result = withContext(Dispatchers.IO) {
            try {
                requestText(OAUTH_TOKEN_URL, "POST", headers, body)
            } catch (e: IOException) {
                throw IllegalStateException("登录续期失败：无法连接华为登录服务（${e.message ?: "网络错误"}），请检查网络后重试。")
            }
        }
        if (result.status !in 200..299) {
            throw IllegalStateException("登录续期失败，请重新登录华为账号：${agcErrorMessage(result.status, result.text)}")
        }
        val parsed = try {
            JSONObject(result.text)
        } catch (e: Exception) {
            throw IllegalStateException("登录续期响应解析失败，请重新登录华为账号。")
        }
        val access = parsed.optString("access_token", "")
        if (access.isEmpty()) throw IllegalStateException("登录续期响应缺少 access_token，请重新登录华为账号。")
        val expiresIn = if (parsed.has("expires_in") && !parsed.isNull("expires_in")) {
            parsed.optLong("expires_in", 3600L)
        } else {
            3600L
        }
        val refreshed = parsed.optString("refresh_token", "").takeIf { it.isNotEmpty() } ?: current.refreshToken
        val updated = TokenData(
            accessToken = access,
            refreshToken = refreshed,
            expiresAt = nowUnix() + expiresIn,
            sessionId = OAuthSessionPolicy.sessionAfterRefresh(current.sessionId),
        )
        synchronized(login) {
            check(token === current && clientId == refreshClient && redirectUri == refreshRedirect) { "续期期间账号已变化，请重新登录。" }
            storeToken(updated)
            token = updated
        }
        return updated
    }

    fun requireToken(): TokenData {
        val current = token
        if (current == null || (current.expiresAt <= nowUnix() && current.refreshToken.isEmpty())) {
            throw IllegalStateException("尚未登录或登录已过期，请重新登录华为账号。")
        }
        return current
    }

    fun logout() = synchronized(login) {
        cancelLogin()
        token = null
        prefs.edit().remove(TOKEN_KEY).apply()
        if (authMode == AUTH_MODE_OAUTH) {
            prefs.edit().remove(KEY_AUTH_MODE).apply()
        }
    }

    private fun keystoreKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEYSTORE_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        return generator.generateKey()
    }

    private fun seal(plainText: String, storeKey: String): String {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, keystoreKey())
            val encrypted = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
            val iv = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
            val body = Base64.encodeToString(encrypted, Base64.NO_WRAP)
            return "$iv:$body"
        } catch (e: Exception) {
            throw IllegalStateException("保存敏感配置失败：${e.message ?: "未知错误"}")
        }
    }

    private fun openSealed(storeKey: String, rawValue: String? = null): String? {
        return runCatching {
            val raw = rawValue ?: prefs.getString(storeKey, null) ?: return null
            val parts = raw.split(":")
            if (parts.size != 2) return null
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val body = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, keystoreKey(), GCMParameterSpec(128, iv))
            String(cipher.doFinal(body), Charsets.UTF_8)
        }.getOrNull()
    }

    private fun storeToken(data: TokenData) {
        val payload = JSONObject()
            .put("accessToken", data.accessToken)
            .put("refreshToken", data.refreshToken)
            .put("expiresAt", data.expiresAt)
            .put("sessionId", data.sessionId)
            .toString()
        val raw = seal(payload, TOKEN_KEY)
        prefs.edit().putString(TOKEN_KEY, raw).apply()
    }

    private fun loadStoredToken(): TokenData? {
        val text = openSealed(TOKEN_KEY) ?: return null
        return runCatching {
            val parsed = JSONObject(text)
            val access = parsed.optString("accessToken", "")
            val refresh = parsed.optString("refreshToken", "")
            val expiresAt = parsed.optLong("expiresAt", 0L)
            if (access.isEmpty() && refresh.isEmpty()) return null
            val savedSession = parsed.optString("sessionId", "").trim()
            val data = TokenData(
                accessToken = access,
                refreshToken = refresh,
                expiresAt = expiresAt,
                sessionId = OAuthSessionPolicy.sessionAfterRefresh(savedSession),
            )
            // 旧版 token 记录没有本地会话标识：首次读取时升级保存；写失败时仅本次内存使用，
            // 后续重启会保守换新标识，不会跨登录错误复用旧材料。
            if (savedSession.isEmpty()) {
                try {
                    storeToken(data)
                } catch (_: Exception) {
                    // 保留当前会话，下次启动重新尝试迁移。
                }
            }
            data
        }.getOrNull()
    }

    private fun checkAgcEnvelope(value: JSONObject) {
        val ret = agcStatus(value)
        if (ret != null) {
            val code = ret.opt("code")?.toString()?.trim().orEmpty()
            if (code.isNotEmpty() && code != "0") {
                val msg = ret.optString("msg", ret.optString("message", "未知错误"))
                throw AgcException(code, mapAgcError(code, msg))
            }
            return
        }
        if (value.has("code") && !value.isNull("code")) {
            val code = value.opt("code")?.toString()?.trim().orEmpty()
            if (code.isNotEmpty() && code != "0" && code != "200") {
                val msg = value.optString("message", value.optString("msg", "未知错误"))
                throw AgcException(code, mapAgcError(code, msg))
            }
        }
    }

    private fun extractErrorDetail(value: JSONObject): String? {
        val ret = agcStatus(value)
        if (ret != null) {
            val msg = ret.optString("msg", ret.optString("message", ""))
            if (msg.isNotEmpty()) {
                val code = ret.opt("code")?.toString()?.trim().orEmpty()
                return if (code.isEmpty()) msg else "$msg（$code）"
            }
        }
        return value.optString("message", value.optString("msg", "")).takeIf { it.isNotEmpty() }
    }

    private suspend fun authHeaders(): Map<String, String> {
        if (authMode == AUTH_MODE_SERVICE_ACCOUNT) {
            if (!isServiceAccountConfigured()) {
                throw IllegalStateException("尚未导入 Service Account 凭据，请在设置中导入。")
            }
            val json = serviceAccountJson()
            val jwt = transport.serviceAccountJwt(json)
            return mapOf(
                "Authorization" to "Bearer $jwt",
                "Accept" to "application/json",
            )
        }
        val current = ensureToken()
        return mapOf(
            "oauth2Token" to current.accessToken,
            "Accept" to "application/json",
        )
    }

    /** 调用官方 AGC Connect API（统一支持 Service Account 与 OAuth），返回原始 JSON 文本。 */
    suspend fun agcSend(method: String, path: String, body: String? = null): String {
        val headers = authHeaders().toMutableMap()
        if (headers.containsKey("oauth2Token") && (path.startsWith("/publish/") || path.startsWith("/cds/") || path == "object")) {
            check(teamOwner == owner() && teamId.isNotBlank()) { "华为账号授权已变化，请重新确认安装。" }
            headers[if (path.startsWith("/cds/")) "userID" else "teamId"] = teamId
        }
        if (headers.containsKey("oauth2Token") && clientId.startsWith("deveco.")) {
            val active = requireToken()
            check(sessionMatches(active) && headers["oauth2Token"] == active.accessToken) { "请重新登录华为账号。" }
            return ideRequest(JSONObject().put("client", clientId).put("path", path).put("body", body)
                .put("team", teamId).put("ticket", active.refreshToken).put("access", active.accessToken))
        }
        if (body != null) headers["Content-Type"] = "application/json"
        val result = withContext(Dispatchers.IO) {
            try {
                requestText("$AGC_BASE_URL$path", method, headers, body)
            } catch (e: IOException) {
                throw IllegalStateException("无法连接华为 AGC 服务：${e.message ?: "网络错误"}")
            }
        }
        if (result.status == 401) {
            throw IllegalStateException("登录已失效，请重新登录华为账号或检查 Service Account 凭据。")
        }
        if (result.status == 403 && !result.text.contains("\"code\"") && !result.text.contains("\"ret\"")) {
            throw IllegalStateException("请求被拒绝：当前网络区域可能不受支持，或账号权限不足。")
        }
        val parsed = runCatching { JSONObject(result.text) }.getOrNull()
        if (parsed != null) checkAgcEnvelope(parsed)
        if (result.status !in 200..299) {
            val detail = parsed?.let { extractErrorDetail(it) } ?: truncate(result.text, 200)
            throw IllegalStateException("AGC 请求失败（HTTP ${result.status}）：$detail")
        }
        if (parsed == null) {
            throw IllegalStateException("AGC 响应解析失败：${truncate(result.text, 200)}")
        }
        return result.text
    }

    /** 下载 AGC 返回的证书 / Profile 临时下载地址。 */
    suspend fun agcDownload(url: String, label: String): ByteArray {
        val download = if (url.startsWith("ide-object:")) {
            check(clientId.startsWith("deveco.") && authMode == AUTH_MODE_OAUTH) { "登录配置已变化。" }
            JSONObject(agcSend("POST", "object", JSONObject().put("object", url.removePrefix("ide-object:")).toString())).getString("url")
        } else url
        if (url.trim().isEmpty()) throw IllegalStateException("AGC 未返回${label}下载地址。")
        return withContext(Dispatchers.IO) {
            val conn = URL(AgcDownloadPolicy.checkedUrl(download)).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "GET"
                conn.connectTimeout = 30000
                conn.readTimeout = 30000
                conn.instanceFollowRedirects = false
                conn.useCaches = false
                val status = conn.responseCode
                if (status !in 200..299) {
                    throw IllegalStateException("下载${label}失败（HTTP $status），未跟随重定向。")
                }
                check(conn.contentLengthLong <= 2 * 1024 * 1024) { "签名材料超过大小限制。" }
                val bytes = conn.inputStream.use { input ->
                    val out=java.io.ByteArrayOutputStream()
                    val buffer=ByteArray(8192)
                    while(true) { val n=input.read(buffer);if(n<0)break;check(out.size()+n<=2*1024*1024) { "签名材料超过大小限制。" };out.write(buffer,0,n) }
                    out.toByteArray()
                }
                if (bytes.isEmpty()) throw IllegalStateException("下载${label}内容为空。")
                bytes
            } catch (e: IOException) {
                throw IllegalStateException("下载${label}失败，请检查网络后重试；不会自动重新申请证书。")
            } finally {
                conn.disconnect()
            }
        }
    }
}
