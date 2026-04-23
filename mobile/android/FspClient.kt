package com.forgesentinel.mobile

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.math.min

data class EventPayload(
    val type: String,
    val from: String,
    val desc: String,
    val sensor_id: String,
)

data class AckPayload(
    val ok: Boolean,
    val block: Long?,
    val error: String?,
    val frozen: Boolean,
)

data class HandshakeIdentity(
    val role: String,
    val nodeId: String,
)

interface HandshakeCryptoProvider {
    val staticPublicKeyHex: String

    fun signEd25519(messageHash: ByteArray): ByteArray

    fun verifyEd25519(publicKeyHex: String, messageHash: ByteArray, signature: ByteArray): Boolean

    fun startX25519(): String

    fun deriveX25519SharedSecret(peerEphemeralPublicKeyHex: String): ByteArray
}

class FspClient(
    private val host: String,
    private val port: Int,
) {
    private lateinit var socket: Socket
    private lateinit var input: DataInputStream
    private lateinit var output: DataOutputStream

    private var sessionKey: ByteArray? = null
    private var maxFrameSize: Int = 1024 * 1024

    fun connect() {
        socket = Socket(host, port)
        input = DataInputStream(socket.getInputStream())
        output = DataOutputStream(socket.getOutputStream())
    }

    fun close() {
        socket.close()
    }

    fun performHandshake(
        identity: HandshakeIdentity,
        expectedServerPublicKeyHex: String,
        crypto: HandshakeCryptoProvider,
        maxFrameSize: Int = 1024 * 1024,
    ) {
        require(maxFrameSize > 1024) { "maxFrameSize too small" }
        this.maxFrameSize = maxFrameSize

        val role = identity.role.lowercase().trim()
        require(role.isNotBlank()) { "identity role is required" }
        require(identity.nodeId.isNotBlank()) { "identity node id is required" }

        val staticPubHex = normalizeHex(crypto.staticPublicKeyHex)
        val expectedServerPubHex = normalizeHex(expectedServerPublicKeyHex)

        val clientEphHex = normalizeHex(crypto.startX25519())
        val clientNonce = randomHex(16)

        val clientHello = JSONObject().apply {
            put("version", 1)
            put("role", role)
            put("node_id", identity.nodeId)
            put("static_pub", staticPubHex)
            put("eph_pub", clientEphHex)
            put("nonce", clientNonce)
        }
        val clientHelloSig = crypto.signEd25519(clientHelloMessage(clientHello))
        clientHello.put("signature", clientHelloSig.toHex())

        writePlainFrame(kind = 0, streamId = 0, payload = clientHello.toString().toByteArray(Charsets.UTF_8))

        val serverFrame = readPlainFrame()
        require(serverFrame.kind == 0.toByte()) { "expected handshake frame from server" }

        val serverHello = JSONObject(serverFrame.payload.toString(Charsets.UTF_8))
        require(serverHello.getInt("version") == 1) { "unsupported handshake version" }

        val serverPubHex = normalizeHex(serverHello.getString("server_pub"))
        require(serverPubHex == expectedServerPubHex) { "server public key mismatch" }

        val serverSig = hexToBytes(serverHello.getString("signature"))
        val serverSigValid = crypto.verifyEd25519(serverPubHex, serverHelloMessage(serverHello), serverSig)
        require(serverSigValid) { "invalid server handshake signature" }

        require(normalizeHex(serverHello.getString("client_eph")) == clientEphHex) { "server hello did not bind client eph" }
        require(normalizeHex(serverHello.getString("client_nonce")) == normalizeHex(clientNonce)) { "server hello did not bind client nonce" }

        val serverEphHex = normalizeHex(serverHello.getString("eph_pub"))
        val serverNonce = normalizeHex(serverHello.getString("nonce"))

        val sharedSecret = crypto.deriveX25519SharedSecret(serverEphHex)
        sessionKey = hkdfSha256(
            ikm = sharedSecret,
            salt = "$clientNonce:$serverNonce".toByteArray(Charsets.UTF_8),
            info = "ForgeSentinel-FSP-v1|$clientEphHex|$serverEphHex".toByteArray(Charsets.UTF_8),
            outputLen = 32,
        )
    }

    fun setDerivedSessionKey(key32: ByteArray) {
        require(key32.size == 32) { "session key must be 32 bytes" }
        sessionKey = key32.copyOf()
    }

    fun sendEvent(streamId: Int, eventJson: String): AckPayload {
        val key = requireNotNull(sessionKey) { "session key not initialized" }
        writeEncryptedFrame(kind = 2, streamId = streamId, payload = eventJson.toByteArray(Charsets.UTF_8), key = key)
        val frame = readEncryptedFrame(key)
        if (frame.kind != 1.toByte()) {
            throw IllegalStateException("expected control ack frame")
        }

        val ack = JSONObject(frame.payload.toString(Charsets.UTF_8))
        val block = if (ack.has("block") && !ack.isNull("block")) ack.getLong("block") else null
        val error = if (ack.has("error") && !ack.isNull("error")) ack.getString("error") else null
        return AckPayload(
            ok = ack.optBoolean("ok", false),
            block = block,
            error = error,
            frozen = ack.optBoolean("frozen", false),
        )
    }

    private fun writePlainFrame(kind: Int, streamId: Int, payload: ByteArray) {
        val body = ByteBuffer.allocate(5 + payload.size).order(ByteOrder.BIG_ENDIAN)
            .put(kind.toByte())
            .putInt(streamId)
            .put(payload)
            .array()

        output.writeInt(body.size)
        output.write(body)
        output.flush()
    }

    private fun readPlainFrame(): Frame {
        val length = input.readInt()
        require(length in 5..maxFrameSize) { "invalid plain frame length: $length" }

        val body = ByteArray(length)
        input.readFully(body)

        val bb = ByteBuffer.wrap(body).order(ByteOrder.BIG_ENDIAN)
        val kind = bb.get()
        val streamId = bb.int

        val payload = ByteArray(length - 5)
        bb.get(payload)

        return Frame(kind, streamId, payload)
    }

    private fun writeEncryptedFrame(kind: Int, streamId: Int, payload: ByteArray, key: ByteArray) {
        val nonce = ByteArray(12)
        SecureRandom().nextBytes(nonce)

        val aad = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(kind.toByte())
            .putInt(streamId)
            .array()

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val cipherText = cipher.doFinal(payload)

        val body = ByteBuffer.allocate(5 + 12 + cipherText.size).order(ByteOrder.BIG_ENDIAN)
            .put(kind.toByte())
            .putInt(streamId)
            .put(nonce)
            .put(cipherText)
            .array()

        output.writeInt(body.size)
        output.write(body)
        output.flush()
    }

    private fun readEncryptedFrame(key: ByteArray): Frame {
        val length = input.readInt()
        require(length in (5 + 12 + 16)..maxFrameSize) { "invalid encrypted frame length: $length" }

        val body = ByteArray(length)
        input.readFully(body)

        val bb = ByteBuffer.wrap(body).order(ByteOrder.BIG_ENDIAN)
        val kind = bb.get()
        val streamId = bb.int

        val nonce = ByteArray(12)
        bb.get(nonce)

        val cipherText = ByteArray(length - 5 - 12)
        bb.get(cipherText)

        val aad = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
            .put(kind)
            .putInt(streamId)
            .array()

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val plain = cipher.doFinal(cipherText)

        return Frame(kind, streamId, plain)
    }

    private fun clientHelloMessage(hello: JSONObject): ByteArray {
        val raw = "client_hello|${hello.getInt("version")}|${hello.getString("role")}|${hello.getString("node_id")}|${hello.getString("static_pub")}|${hello.getString("eph_pub")}|${hello.getString("nonce")}" 
        return sha256(raw.toByteArray(Charsets.UTF_8))
    }

    private fun serverHelloMessage(hello: JSONObject): ByteArray {
        val raw = "server_hello|${hello.getInt("version")}|${hello.getString("server_pub")}|${hello.getString("eph_pub")}|${hello.getString("nonce")}|${hello.getString("client_eph")}|${hello.getString("client_nonce")}" 
        return sha256(raw.toByteArray(Charsets.UTF_8))
    }

    private fun sha256(input: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(input)

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLen: Int): ByteArray {
        val normalizedSalt = if (salt.isNotEmpty()) salt else ByteArray(32)

        val extractMac = Mac.getInstance("HmacSHA256")
        extractMac.init(SecretKeySpec(normalizedSalt, "HmacSHA256"))
        val prk = extractMac.doFinal(ikm)

        val expandMac = Mac.getInstance("HmacSHA256")
        expandMac.init(SecretKeySpec(prk, "HmacSHA256"))

        val output = ByteArray(outputLen)
        var generated = 0
        var previous = ByteArray(0)
        var counter = 1
        while (generated < outputLen) {
            expandMac.reset()
            expandMac.update(previous)
            expandMac.update(info)
            expandMac.update(counter.toByte())
            previous = expandMac.doFinal()

            val chunk = min(previous.size, outputLen - generated)
            System.arraycopy(previous, 0, output, generated, chunk)
            generated += chunk
            counter++
        }

        return output
    }

    private fun normalizeHex(value: String): String = value.trim().lowercase()

    private fun randomHex(size: Int): String {
        val bytes = ByteArray(size)
        SecureRandom().nextBytes(bytes)
        return bytes.toHex()
    }

    private fun hexToBytes(value: String): ByteArray {
        val cleaned = normalizeHex(value)
        require(cleaned.length % 2 == 0) { "invalid hex length" }

        val out = ByteArray(cleaned.length / 2)
        for (i in out.indices) {
            val hi = cleaned[i * 2].digitToInt(16)
            val lo = cleaned[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun ByteArray.toHex(): String {
        val chars = CharArray(size * 2)
        val table = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = table[v ushr 4]
            chars[i * 2 + 1] = table[v and 0x0F]
        }
        return String(chars)
    }

    data class Frame(val kind: Byte, val streamId: Int, val payload: ByteArray)
}
