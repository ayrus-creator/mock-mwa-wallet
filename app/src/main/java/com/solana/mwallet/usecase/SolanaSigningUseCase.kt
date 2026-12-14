/*
 * Copyright (c) 2022 Solana Mobile Inc.
 */

package com.solana.mwallet.usecase

import com.solana.publickey.SolanaPublicKey
import com.solana.transaction.Transaction
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

object SolanaSigningUseCase {
    // throws IllegalArgumentException
    fun signTransaction(
        transactionBytes: ByteArray,
        keypair: AsymmetricCipherKeyPair
    ): SigningResult {
        val publicKeyBytes = (keypair.public as Ed25519PublicKeyParameters).encoded
        val publicKey = SolanaPublicKey(publicKeyBytes)

        val message = try {
            Transaction.from(transactionBytes).message
        } catch (e: Exception) {
            throw IllegalArgumentException("Provided bytes do not represent a valid Solana transaction")
        }

        require(message.accounts.contains(publicKey)) {
            "Transaction does not require a signature with the requested keypair"
        }

        // Partial signing (fork change): work on the wire bytes so that signatures already present
        // (e.g. a fee payer that co-signed before handing the transaction to the wallet) are kept, and
        // ours goes into OUR signer slot, which is not necessarily slot 0. Upstream rebuilt the
        // transaction as Transaction(listOf(ourSignature), message), dropping every other signature.
        try {
            val (sigCount, sigCountLen) = readCompactU16(transactionBytes, 0)
            val messageOffset = sigCountLen + sigCount * SIGNATURE_LEN
            val messageBytes = transactionBytes.copyOfRange(messageOffset, transactionBytes.size)
            var at = 0
            if ((messageBytes[0].toInt() and 0x80) != 0) at += 1 // versioned message prefix
            val numRequired = messageBytes[at].toInt() and 0xff
            at += 3 // message header
            val (keyCount, keyCountLen) = readCompactU16(messageBytes, at)
            at += keyCountLen
            var slot = -1
            for (i in 0 until minOf(numRequired, keyCount)) {
                val key = messageBytes.copyOfRange(at + PUBLIC_KEY_LEN * i, at + PUBLIC_KEY_LEN * (i + 1))
                if (key.contentEquals(publicKeyBytes)) {
                    slot = i
                    break
                }
            }
            require(slot >= 0) { "The requested keypair is not a required signer of this transaction" }

            val signature = signMessage(messageBytes, keypair).signature
            val signatures = Array(numRequired) { i ->
                if (i < sigCount) transactionBytes.copyOfRange(sigCountLen + SIGNATURE_LEN * i, sigCountLen + SIGNATURE_LEN * (i + 1))
                else ByteArray(SIGNATURE_LEN)
            }
            signatures[slot] = signature
            val out = java.io.ByteArrayOutputStream()
            out.write(encodeCompactU16(numRequired))
            signatures.forEach { out.write(it) }
            out.write(messageBytes)
            return SigningResult(out.toByteArray(), signature)
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("Provided bytes do not represent a valid Solana transaction")
        }
    }

    private fun readCompactU16(bytes: ByteArray, offset: Int): Pair<Int, Int> {
        var value = 0
        for (size in 0 until 3) {
            val b = bytes[offset + size].toInt() and 0xff
            value = value or ((b and 0x7f) shl (7 * size))
            if ((b and 0x80) == 0) return Pair(value, size + 1)
        }
        throw IllegalArgumentException("Bad compact-u16")
    }

    private fun encodeCompactU16(value: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var rem = value
        while (true) {
            val b = rem and 0x7f
            rem = rem shr 7
            if (rem == 0) {
                out.write(b)
                return out.toByteArray()
            }
            out.write(b or 0x80)
        }
    }

    fun signMessage(
        message: ByteArray,
        keypair: AsymmetricCipherKeyPair
    ): SigningResult {
        val privateKey = keypair.private as Ed25519PrivateKeyParameters

        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(message, 0, message.size)
        val sig = signer.generateSignature()
        assert(sig.size == SIGNATURE_LEN) { "Unexpected signature length" }

        val signedMessage = message.copyOf(message.size + SIGNATURE_LEN)
        sig.copyInto(signedMessage, message.size)

        return SigningResult(signedMessage, sig)
    }

    const val SIGNATURE_LEN = 64
    const val PUBLIC_KEY_LEN = 32

    data class SigningResult(
        val signedPayload: ByteArray,
        val signature: ByteArray
    )
}