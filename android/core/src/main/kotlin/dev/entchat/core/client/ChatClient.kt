package dev.entchat.core.client

import dev.entchat.core.crypto.B64
import dev.entchat.core.crypto.Bundle
import dev.entchat.core.crypto.Crypto
import dev.entchat.core.crypto.CryptoException
import dev.entchat.core.crypto.KeyPair
import dev.entchat.core.crypto.Keys
import dev.entchat.core.crypto.X3dh
import dev.entchat.core.crypto.X3dhHeader
import dev.entchat.core.crypto.utf8
import dev.entchat.core.store.EncryptedStore
import dev.entchat.core.store.StoredKey
import dev.entchat.core.store.StoredMessage
import dev.entchat.core.store.StoredSession
import dev.entchat.core.store.TrustedIdentity
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

@Serializable
data class UserInfo(val id: String, val username: String)

/**
 * Kotlin port of src/client/ChatClient.js. Wire-compatible with the Node server and the
 * JS client. All private keys and ratchet state stay in [EncryptedStore] on the device.
 *
 * Concurrency: every operation that touches key state runs under [lock]; inbound messages
 * are queued in a channel and processed strictly in arrival order (ratchets are ordered).
 */
class ChatClient(
    baseUrl: String,
    private val crypto: Crypto,
    private val store: EncryptedStore,
    private val scope: CoroutineScope,
    private val http: OkHttpClient = OkHttpClient(),
) {
    private val base = baseUrl.trimEnd('/')
    private val s = crypto.sodium
    private val lock = Mutex()
    private val _events = MutableSharedFlow<ClientEvent>(extraBufferCapacity = 512)
    val events: SharedFlow<ClientEvent> = _events.asSharedFlow()

    var userId: String? = null; private set
    var username: String? = null; private set
    private var accessToken: String? = null
    private var refreshToken: String? = null
    private var refreshJob: Job? = null
    private var ws: WebSocket? = null
    private var inboundJob: Job? = null
    private val pendingSends = ConcurrentHashMap<String, CompletableDeferred<String>>()
    private var escrowInfo: JsonObject? = null
    private val st get() = store.state

    // ------------------------------------------------------------------ HTTP
    private suspend fun api(method: String, path: String, body: JsonElement? = null, auth: Boolean = true, retry: Boolean = true): JsonElement? {
        val res: Pair<Int, String> = withContext(Dispatchers.IO) {
            val rb = (body?.toString() ?: if (method == "GET") null else "").let { it?.toRequestBody(JSON_MT) }
            val req = Request.Builder().url(base + path).method(method, rb)
                .apply { if (auth) header("Authorization", "Bearer $accessToken") }.build()
            http.newCall(req).execute().use { r: Response -> r.code to (r.body?.string() ?: "") }
        }
        val (code, text) = res
        if (code == 401 && auth && retry && refreshToken != null) {
            refresh()
            return api(method, path, body, auth, false)
        }
        if (code !in 200..299) {
            val err = runCatching { json.parseToJsonElement(text).jsonObject["error"]?.jsonPrimitive?.contentOrNull }.getOrNull()
            throw ApiException(code, "$method $path -> $code ${err ?: ""}".trim())
        }
        return if (text.isEmpty()) null else json.parseToJsonElement(text)
    }

    // ------------------------------------------------------------------ auth
    /** Throws [MfaRequiredException] when the account has 2FA; then call [loginTotp]. */
    suspend fun login(username: String, password: String) {
        val r = api("POST", "/auth/login", buildJsonObject { put("username", username); put("password", password) }, auth = false)!!.jsonObject
        if (r["mfaRequired"]?.jsonPrimitive?.booleanOrNull == true) throw MfaRequiredException(r["mfaToken"]!!.jsonPrimitive.content)
        applySession(r)
    }

    suspend fun loginTotp(mfaToken: String, code: String) {
        val r = api("POST", "/auth/login/totp", buildJsonObject { put("mfaToken", mfaToken); put("code", code) }, auth = false)!!.jsonObject
        applySession(r)
    }

    private fun applySession(r: JsonObject) {
        accessToken = r["accessToken"]!!.jsonPrimitive.content
        refreshToken = r["refreshToken"]!!.jsonPrimitive.content
        val user = r["user"]!!.jsonObject
        userId = user["id"]!!.jsonPrimitive.content
        username = user["username"]!!.jsonPrimitive.content
        scheduleRefresh(r["expiresIn"]!!.jsonPrimitive.long)
    }

    suspend fun refresh() {
        val r = api("POST", "/auth/refresh", buildJsonObject { put("refreshToken", refreshToken) }, auth = false, retry = false)!!.jsonObject
        accessToken = r["accessToken"]!!.jsonPrimitive.content
        refreshToken = r["refreshToken"]!!.jsonPrimitive.content
        ws?.send(buildJsonObject { put("type", "reauth"); put("token", accessToken) }.toString())
        scheduleRefresh(r["expiresIn"]!!.jsonPrimitive.long)
    }

    private fun scheduleRefresh(expiresInSec: Long) {
        refreshJob?.cancel()
        refreshJob = scope.launch {
            delay(expiresInSec * 800) // refresh at 80% of the access-token lifetime
            runCatching { refresh() }.onFailure { _events.emit(ClientEvent.Error("session refresh failed: ${it.message}")) }
        }
    }

    suspend fun logout() {
        try { api("POST", "/auth/logout", retry = false) } finally { close(); accessToken = null; refreshToken = null }
    }

    suspend fun directory(): List<UserInfo> = json.decodeFromJsonElement(api("GET", "/users")!!)

    // ------------------------------------------------------------------ keys
    fun identity(): KeyPair? = st.identity?.let { KeyPair(B64.dec(it.publicKey), B64.dec(it.privateKey)) }

    private suspend fun escrow(): JsonObject = escrowInfo ?: api("GET", "/config/escrow")!!.jsonObject.also { escrowInfo = it }
    private suspend fun escrowKey(): String? = escrow().let { if (it["mode"]?.jsonPrimitive?.content == "none") null else it["publicKey"]?.jsonPrimitive?.contentOrNull }
    private fun sealB64(data: ByteArray, pk: String) = B64.enc(s.seal(data, B64.dec(pk)))

    /**
     * Publish keys if the server has none for us (first run / new device), otherwise run
     * routine maintenance. `password` is required by the server when this device's identity
     * replaces an existing one (step-up auth against key-substitution).
     */
    suspend fun ensureKeys(password: String? = null) = lock.withLock {
        val status = api("GET", "/keys/status")!!.jsonObject
        if (st.identity == null || status["signedPreKey"] is JsonNull) uploadBundle(password) else maintainKeysLocked(status)
    }

    private suspend fun uploadBundle(password: String?) {
        val identity = identity() ?: crypto.keys.identity().also {
            st.identity = StoredKey(B64.enc(it.publicKey), B64.enc(it.privateKey))
        }
        val spk = newSignedPreKey(identity)
        val opks = newOneTimePreKeys(Keys.OPK_BATCH)
        store.save() // persist private halves BEFORE publishing public halves
        val ek = escrowKey()
        val body = buildJsonObject {
            put("identityKey", B64.enc(identity.publicKey))
            put("signedPreKey", buildJsonObject { put("keyId", spk.first); put("publicKey", spk.second.publicKey); put("signature", spk.second.signature) })
            put("oneTimePreKeys", buildJsonArray { opks.forEach { (id, k) -> add(buildJsonObject { put("keyId", id); put("publicKey", k.publicKey) }) } })
            if (ek != null) put("escrow", buildJsonArray {
                add(buildJsonObject { put("kind", "identity"); put("keyId", 0); put("sealed", sealB64(identity.privateKey, ek)) })
                add(buildJsonObject { put("kind", "signed_prekey"); put("keyId", spk.first); put("sealed", sealB64(B64.dec(spk.second.privateKey), ek)) })
            })
            if (password != null) put("password", password)
        }
        api("PUT", "/keys/bundle", body)
    }

    private fun newSignedPreKey(identity: KeyPair): Pair<Long, StoredKey> {
        val id = st.nextSpkId
        val spk = crypto.keys.signedPreKey(identity, id)
        val stored = StoredKey(B64.enc(spk.publicKey), B64.enc(spk.privateKey), B64.enc(spk.signature), spk.createdAt)
        st.spks[id] = stored
        st.nextSpkId = id + 1
        return id to stored
    }

    private fun newOneTimePreKeys(n: Int): List<Pair<Long, StoredKey>> {
        val list = crypto.keys.oneTimePreKeys(st.nextOpkId, n).map { it.keyId to StoredKey(B64.enc(it.publicKey), B64.enc(it.privateKey)) }
        list.forEach { (id, k) -> st.opks[id] = k }
        st.nextOpkId += n
        return list
    }

    suspend fun maintainKeys() = lock.withLock { maintainKeysLocked(api("GET", "/keys/status")!!.jsonObject) }

    /** SPK rotation every 7 days, OPK top-up below 10, deletion of expired SPK private keys. */
    private suspend fun maintainKeysLocked(status: JsonObject) {
        val now = System.currentTimeMillis()
        val identity = identity() ?: return
        val spkCreated = (status["signedPreKey"] as? JsonObject)?.get("createdAt")?.jsonPrimitive?.longOrNull
        if (spkCreated == null || now - spkCreated >= Keys.SPK_ROTATION_MS) {
            val (id, spk) = newSignedPreKey(identity)
            store.save()
            val ek = escrowKey()
            api("POST", "/keys/signed-prekey", buildJsonObject {
                put("keyId", id); put("publicKey", spk.publicKey); put("signature", spk.signature)
                if (ek != null) put("escrow", buildJsonArray { add(buildJsonObject { put("kind", "signed_prekey"); put("keyId", id); put("sealed", sealB64(B64.dec(spk.privateKey), ek)) }) })
            })
        }
        val ids = st.spks.keys.sortedDescending()
        ids.drop(1).forEach { id -> if (now - st.spks[id]!!.createdAt > Keys.SPK_RETENTION_MS + Keys.SPK_ROTATION_MS) st.spks.remove(id) }
        val count = status["oneTimePreKeys"]?.jsonPrimitive?.intOrNull ?: 0
        if (count < Keys.OPK_LOW_WATERMARK) {
            val list = newOneTimePreKeys(Keys.OPK_BATCH - count)
            store.save()
            api("POST", "/keys/one-time-prekeys", buildJsonObject {
                put("oneTimePreKeys", buildJsonArray { list.forEach { (id, k) -> add(buildJsonObject { put("keyId", id); put("publicKey", k.publicKey) }) } })
            })
        }
        store.save()
    }

    // ------------------------------------------------------------------ identity verification
    fun trustedIdentity(peerId: String): TrustedIdentity? = st.trusted[peerId]

    fun safetyNumber(peerId: String): String? {
        val t = st.trusted[peerId] ?: return null
        return crypto.keys.safetyNumber(userId!!, identity()!!.publicKey, peerId, B64.dec(t.key))
    }

    suspend fun markVerified(peerId: String) = lock.withLock { st.trusted[peerId]?.verified = true; store.save() }

    /** Accept a changed identity after out-of-band verification; old sessions are dropped. */
    suspend fun trustIdentity(peerId: String, identityKey: String) = lock.withLock {
        st.trusted[peerId] = TrustedIdentity(identityKey, false, System.currentTimeMillis())
        st.sessions.remove(peerId)
        store.save()
    }

    /** Throws on conflict with the pinned key; returns a function that pins (call after success). */
    private suspend fun checkTrust(peerId: String, ik: String): () -> Unit {
        val t = st.trusted[peerId]
        if (t != null && t.key != ik) {
            _events.emit(ClientEvent.IdentityChanged(peerId, ik))
            throw IdentityChangedException(peerId)
        }
        return { if (st.trusted[peerId] == null) st.trusted[peerId] = TrustedIdentity(ik, false, System.currentTimeMillis()) }
    }

    // ------------------------------------------------------------------ sessions
    private fun sessions(peerId: String) = st.sessions.getOrPut(peerId) { mutableListOf() }

    private fun promote(peerId: String, sess: StoredSession) {
        val list = sessions(peerId)
        list.remove(sess); list.add(0, sess)
        while (list.size > MAX_SESSIONS_PER_PEER) list.removeAt(list.size - 1)
    }

    private suspend fun ensureSession(peerId: String): StoredSession {
        sessions(peerId).firstOrNull()?.let { return it }
        val bundle = json.decodeFromJsonElement<Bundle>(api("GET", "/keys/bundle/$peerId")!!)
        val pin = checkTrust(peerId, bundle.identityKey)
        val r = crypto.x3dh.initiate(identity()!!, bundle) // verifies the SPK signature
        pin()
        val ratchet = crypto.initiator(r.sharedKey, r.responderRatchetKey, r.associatedData)
        val sess = StoredSession(ratchet.toState(), r.header.ephemeralKey, r.header, System.currentTimeMillis())
        promote(peerId, sess)
        return sess
    }

    /** Encrypt and send; returns the client message id once the server has stored the ciphertext. */
    suspend fun send(peerId: String, text: String): String {
        val id = UUID.randomUUID().toString()
        val deferred = CompletableDeferred<String>()
        lock.withLock {
            val sess = ensureSession(peerId)
            val ratchet = crypto.restore(sess.ratchet)
            val sentAt = System.currentTimeMillis()
            val payload = buildJsonObject { put("from", userId); put("to", peerId); put("body", text); put("sentAt", sentAt) }.toString()
            val enc = ratchet.encrypt(Padding.pad(utf8(payload)))
            sess.ratchet = ratchet.toState()
            addHistory(StoredMessage(id, peerId, true, text, sentAt, "sending"))
            store.save() // persist the advanced chain before ciphertext leaves the device
            val frame = buildJsonObject {
                put("type", "send"); put("id", id); put("to", peerId); put("ts", sentAt)
                put("envelope", buildJsonObject {
                    put("header", B64.enc(enc.header)); put("ciphertext", B64.enc(enc.ciphertext))
                    sess.pendingX3dh?.let { put("x3dh", json.encodeToJsonElement(it)) }
                })
                if (escrow()["mode"]?.jsonPrimitive?.content == "journal") put("journal", sealB64(utf8(payload), escrowKey()!!))
            }
            pendingSends[id] = deferred
            if (ws?.send(frame.toString()) != true) { pendingSends.remove(id); setStatus(peerId, id, "failed"); throw ApiException(0, "not connected") }
        }
        try {
            withTimeout(SEND_TIMEOUT_MS) { deferred.await() }
            lock.withLock { setStatus(peerId, id, "sent") }
        } catch (e: Exception) {
            pendingSends.remove(id)
            lock.withLock { setStatus(peerId, id, "failed") }
            throw e
        }
        return id
    }

    fun typing(peerId: String, state: Boolean) {
        ws?.send(buildJsonObject { put("type", "typing"); put("to", peerId); put("state", state) }.toString())
    }

    private fun decryptWith(sess: StoredSession, header: ByteArray, ct: ByteArray): ByteArray {
        val r = crypto.restore(sess.ratchet)
        val pt = r.decrypt(header, ct)
        sess.ratchet = r.toState()
        sess.pendingX3dh = null // the peer replied, so it has our session
        return pt
    }

    private suspend fun decrypt(from: String, envelope: JsonObject): ByteArray {
        val header = B64.dec(envelope["header"]!!.jsonPrimitive.content)
        val ct = B64.dec(envelope["ciphertext"]!!.jsonPrimitive.content)
        val list = sessions(from)
        val x = envelope["x3dh"]?.takeIf { it !is JsonNull }?.let { json.decodeFromJsonElement<X3dhHeader>(it) }
        if (x != null) {
            list.firstOrNull { it.ephemeral == x.ephemeralKey }?.let { m -> return decryptWith(m, header, ct).also { promote(from, m) } }
            val pin = checkTrust(from, x.identityKey)
            val kp = { k: StoredKey? -> k?.let { KeyPair(B64.dec(it.publicKey), B64.dec(it.privateKey)) } }
            val r = crypto.x3dh.respond(identity()!!, x, object : X3dh.PreKeyLookup {
                override fun signedPreKey(id: Long) = kp(st.spks[id])
                override fun oneTimePreKey(id: Long) = kp(st.opks[id])
            })
            val ratchet = crypto.responder(r.sharedKey, r.signedPreKey, r.associatedData)
            val pt = ratchet.decrypt(header, ct)
            pin() // TOFU: pin only after the message authenticated
            x.oneTimePreKeyId?.let { st.opks.remove(it) } // one-time: delete forever
            promote(from, StoredSession(ratchet.toState(), x.ephemeralKey, null, System.currentTimeMillis()))
            return pt
        }
        for (sess in list.toList()) {
            try { return decryptWith(sess, header, ct).also { promote(from, sess) } } catch (_: CryptoException) { /* try next */ }
        }
        throw CryptoException("no session could decrypt message")
    }

    private suspend fun handleIncoming(m: JsonObject) = lock.withLock {
        val id = m["id"]!!.jsonPrimitive.content
        val from = m["from"]!!.jsonPrimitive.content
        if (id in st.seen) { ack(id, "ok"); return@withLock } // redelivery after a lost ack
        var status = "ok"
        try {
            val pt = decrypt(from, m["envelope"]!!.jsonObject)
            val payload = json.parseToJsonElement(Padding.unpad(pt).toString(Charsets.UTF_8)).jsonObject
            s.wipe(pt)
            // The server must not be able to re-attribute a message to another sender.
            if (payload["from"]?.jsonPrimitive?.content != from || payload["to"]?.jsonPrimitive?.content != userId) throw CryptoException("sender/recipient binding mismatch")
            val body = payload["body"]!!.jsonPrimitive.content
            val sentAt = payload["sentAt"]!!.jsonPrimitive.long
            st.seen.add(id); while (st.seen.size > SEEN_IDS) st.seen.removeAt(0)
            addHistory(StoredMessage(id, from, false, body, sentAt, "received"))
            store.save() // commit ratchet state BEFORE ack (ack => server deletes ciphertext)
            _events.emit(ClientEvent.Message(id, from, body, sentAt))
        } catch (e: Exception) {
            status = "failed"
            _events.emit(ClientEvent.DecryptError(id, from, e.message ?: e.toString()))
        }
        ack(id, status)
    }

    private fun ack(id: String, status: String) {
        ws?.send(buildJsonObject { put("type", "ack"); put("id", id); put("status", status) }.toString())
    }

    // ------------------------------------------------------------------ history
    fun conversation(peerId: String): List<StoredMessage> = st.history[peerId]?.toList() ?: emptyList()

    private fun addHistory(m: StoredMessage) {
        val list = st.history.getOrPut(m.peerId) { mutableListOf() }
        list.add(m)
        while (list.size > MAX_HISTORY) list.removeAt(0)
    }

    private fun setStatus(peerId: String, id: String, status: String) {
        st.history[peerId]?.lastOrNull { it.id == id }?.let { if (it.status != "delivered") it.status = status }
        store.save()
    }

    // ------------------------------------------------------------------ websocket
    fun connect() {
        val url = base.replaceFirst(Regex("^http"), "ws") + "/ws"
        val inbound = Channel<JsonObject>(Channel.UNLIMITED)
        inboundJob?.cancel()
        inboundJob = scope.launch { for (m in inbound) runCatching { handleIncoming(m) } }
        ws = http.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                webSocket.send(buildJsonObject { put("type", "auth"); put("token", accessToken) }.toString())
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val m = runCatching { json.parseToJsonElement(text).jsonObject }.getOrNull() ?: return
                val str = { k: String -> m[k]?.jsonPrimitive?.contentOrNull }
                when (str("type")) {
                    "ready" -> _events.tryEmit(ClientEvent.Ready(m["online"]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList()))
                    "message" -> inbound.trySend(m)
                    "sent" -> pendingSends.remove(str("id"))?.complete(str("id")!!)
                    "error" -> {
                        val ref = str("ref")
                        val p = ref?.let { pendingSends.remove(it) }
                        if (p != null) p.completeExceptionally(ApiException(0, str("code") ?: "error"))
                        else _events.tryEmit(ClientEvent.ServerError(str("code") ?: "error", ref))
                    }
                    "receipt" -> scope.launch {
                        val to = str("to")!!; val id = str("id")!!; val status = str("status") ?: "delivered"
                        lock.withLock { st.history[to]?.lastOrNull { it.id == id }?.let { it.status = status }; store.save() }
                        _events.emit(ClientEvent.Receipt(id, to, status))
                    }
                    "presence" -> _events.tryEmit(ClientEvent.Presence(str("userId")!!, m["online"]?.jsonPrimitive?.booleanOrNull == true))
                    "typing" -> _events.tryEmit(ClientEvent.Typing(str("from")!!, m["state"]?.jsonPrimitive?.booleanOrNull == true))
                    "identity_changed" -> _events.tryEmit(ClientEvent.IdentityChanged(str("userId")!!, ""))
                    "prekeys_low" -> scope.launch { runCatching { maintainKeys() } }
                }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) { webSocket.close(code, null) }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { closed(code, reason, inbound) }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) { closed(1006, t.message ?: "connection failed", inbound) }
        })
    }

    private fun closed(code: Int, reason: String, inbound: Channel<JsonObject>) {
        inbound.close()
        pendingSends.values.forEach { it.completeExceptionally(ApiException(0, "connection closed")) }
        pendingSends.clear()
        _events.tryEmit(ClientEvent.Closed(code, reason))
    }

    fun close() {
        refreshJob?.cancel()
        ws?.close(1000, null)
        ws = null
    }

    companion object {
        val JSON_MT = "application/json".toMediaType()
        val json = Json { ignoreUnknownKeys = true; explicitNulls = true; encodeDefaults = true }
        const val MAX_SESSIONS_PER_PEER = 5
        const val SEEN_IDS = 2000
        const val MAX_HISTORY = 1000
        const val SEND_TIMEOUT_MS = 10_000L
    }
}
