package dev.entchat.core

import dev.entchat.core.client.ChatClient
import dev.entchat.core.client.ClientEvent
import dev.entchat.core.crypto.B64
import dev.entchat.core.crypto.KeyPair
import dev.entchat.core.crypto.X3dh
import dev.entchat.core.crypto.X3dhHeader
import dev.entchat.core.store.EncryptedStore
import dev.entchat.core.store.InMemoryBackend
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.AfterClass
import org.junit.Assume
import org.junit.BeforeClass
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Cross-implementation tests: the Kotlin protocol stack against the Node server and the
 * JavaScript client (scripts/interop-peer.js). Proves the two implementations are
 * wire- and byte-compatible. Skipped when `node` / node_modules are unavailable.
 */
class InteropTest {
    companion object {
        private var proc: Process? = null
        private lateinit var info: JsonObject

        @BeforeClass @JvmStatic fun startPeer() {
            val root = File(System.getProperty("entchat.repoRoot") ?: "../..")
            val nodeOk = runCatching { ProcessBuilder("node", "--version").start().waitFor() == 0 }.getOrDefault(false)
            Assume.assumeTrue("node not available", nodeOk && File(root, "node_modules").isDirectory)
            val p = ProcessBuilder("node", "scripts/interop-peer.js").directory(root).redirectError(ProcessBuilder.Redirect.INHERIT).start()
            proc = p
            val reader = p.inputStream.bufferedReader()
            var line: String
            do { line = reader.readLine() ?: error("interop peer exited without output") } while (!line.startsWith("{")) // skip server log lines
            info = Json.parseToJsonElement(line).jsonObject
        }

        @AfterClass @JvmStatic fun stopPeer() {
            proc?.let { it.outputStream.close(); it.waitFor(); }
        }
    }

    private val v get() = info["vectors"]!!.jsonObject
    private fun s(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content

    @Test fun `KDF chain and message-key HKDF match the JS implementation byte for byte`() {
        val step = crypto.kdf.chain(B64.dec(s(v, "chainKey")))
        assertEquals(s(v, "mk"), B64.enc(step.messageKey))
        assertEquals(s(v, "nextCk"), B64.enc(step.chainKey))
        assertEquals(s(v, "hkdfMsg"), B64.enc(crypto.kdf.hkdf(B64.dec(s(v, "chainKey")), null, "EntChat-MessageKey-v1", 44)))
    }

    @Test fun `safety number matches the JS implementation`() {
        val sn = v["safety"]!!.jsonObject
        assertEquals(s(sn, "number"), crypto.keys.safetyNumber(s(sn, "a"), B64.dec(s(sn, "ikA")), s(sn, "b"), B64.dec(s(sn, "ikB"))))
    }

    @Test fun `Kotlin responds to a JS X3DH initiation and decrypts the JS ratchet message`() {
        val r = v["responder"]!!.jsonObject
        val kp = { o: JsonObject -> KeyPair(B64.dec(s(o, "publicKey")), B64.dec(s(o, "privateKey"))) }
        val identity = kp(r["identity"]!!.jsonObject)
        val spk = kp(r["spk"]!!.jsonObject); val opk = kp(r["opk"]!!.jsonObject)
        val header = Json.decodeFromJsonElement<X3dhHeader>(r["x3dh"]!!)
        val resp = crypto.x3dh.respond(identity, header, object : X3dh.PreKeyLookup {
            override fun signedPreKey(id: Long) = if (id == 5L) spk else null
            override fun oneTimePreKey(id: Long) = if (id == 9L) opk else null
        })
        val ratchet = crypto.responder(resp.sharedKey, resp.signedPreKey, resp.associatedData)
        assertEquals(s(r, "plaintext"), String(ratchet.decrypt(B64.dec(s(r, "header")), B64.dec(s(r, "ciphertext")))))
    }

    @Test fun `live end-to-end chat between the Kotlin client and JS clients via the Node server`() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val store = EncryptedStore(crypto.sodium, InMemoryBackend()) { crypto.sodium.random(32) }
        val client = ChatClient(s(info, "baseUrl"), crypto, store, scope)
        val events = Channel<ClientEvent>(Channel.UNLIMITED)
        scope.launch { client.events.collect { events.send(it) } }
        val backlog = mutableListOf<ClientEvent>() // events can arrive in any order (e.g. receipt before echo)
        suspend fun <T : ClientEvent> expect(pred: (ClientEvent) -> Boolean): T {
            @Suppress("UNCHECKED_CAST")
            backlog.firstOrNull(pred)?.let { backlog.remove(it); return it as T }
            return withTimeout(15_000) {
                var found: ClientEvent? = null
                while (found == null) {
                    val e = events.receive()
                    if (e is ClientEvent.DecryptError) error("decrypt error: $e")
                    if (pred(e)) found = e else backlog.add(e)
                }
                @Suppress("UNCHECKED_CAST")
                found as T
            }
        }
        try {
            val u = info["kotlinUser"]!!.jsonObject
            client.login(s(u, "username"), s(u, "password"))
            client.ensureKeys()
            client.connect()
            expect<ClientEvent.Ready> { it is ClientEvent.Ready }
            val bob = s(info, "bob"); val carol = s(info, "carol")

            // Kotlin initiates X3DH -> JS responds, decrypts, echoes over the ratchet.
            val sentId = client.send(bob, "hi from kotlin")
            val echo = expect<ClientEvent.Message> { it is ClientEvent.Message && it.from == bob }
            assertEquals("echo: hi from kotlin", echo.body)
            expect<ClientEvent.Receipt> { it is ClientEvent.Receipt && it.id == sentId && it.status == "delivered" }

            // Several more round trips to exercise DH ratchet steps in both directions.
            repeat(3) { i ->
                client.send(bob, "round $i")
                assertEquals("echo: round $i", expect<ClientEvent.Message> { it is ClientEvent.Message && it.from == bob }.body)
            }

            // JS (carol) initiates a fresh X3DH session to Kotlin -> Kotlin responds.
            client.send(bob, "please-initiate")
            val fromCarol = expect<ClientEvent.Message> { it is ClientEvent.Message && it.from == carol }
            assertEquals("hello from carol", fromCarol.body)
            client.send(carol, "thanks carol")
            assertEquals("echo: thanks carol", expect<ClientEvent.Message> { it is ClientEvent.Message && it.from == carol && it.body.startsWith("echo: thanks") }.body)

            assertTrue(client.safetyNumber(bob)!!.length == 71)
            assertTrue(client.conversation(bob).any { !it.outgoing && it.body == "echo: hi from kotlin" })
        } finally {
            client.close(); scope.cancel()
        }
    }
}
