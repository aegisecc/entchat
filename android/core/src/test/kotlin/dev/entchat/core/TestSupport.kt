package dev.entchat.core

import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import dev.entchat.core.crypto.Crypto
import dev.entchat.core.crypto.Sodium

/** Real libsodium (desktop build) - the same C library the Android app and Node use. */
val crypto: Crypto by lazy { Crypto(Sodium(LazySodiumJava(SodiumJava()))) }

fun hex(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
fun String.bytes() = toByteArray(Charsets.UTF_8)
