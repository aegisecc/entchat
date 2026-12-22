package dev.entchat.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class KdfTest {
    private val kdf = crypto.kdf

    @Test fun `HKDF matches RFC 5869 test case 1`() {
        val okm = kdf.hkdf(hex("0b".repeat(22)), hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm.hex())
    }

    @Test fun `HKDF matches RFC 5869 test case 3`() {
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            kdf.hkdf(hex("0b".repeat(22)), null, ByteArray(0), 42).hex())
    }

    @Test fun `chain step gives distinct deterministic keys`() {
        val ck = ByteArray(32) { 7 }
        val a = kdf.chain(ck); val b = kdf.chain(ck)
        assertEquals(a.messageKey.hex(), b.messageKey.hex())
        assertFalse(a.messageKey.contentEquals(a.chainKey))
    }
}
