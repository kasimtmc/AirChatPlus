package com.plyg.airchatplus.account

import com.plyg.airchatplus.core.NetworkException
import com.plyg.airchatplus.core.Transport
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/** Carries account requests to the server's endpoint: one HTTPS POST each, no cookies, no cache. */
class HttpTransport(private val url: URL) : Transport {
    override fun post(request: ByteArray): ByteArray {
        val connection = try {
            url.openConnection() as HttpURLConnection
        } catch (_: IOException) {
            throw NetworkException.Unreachable()
        }
        try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.useCaches = false
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.setRequestProperty("Content-Type", "application/octet-stream")
            connection.setFixedLengthStreamingMode(request.size)
            connection.outputStream.use { it.write(request) }
            if (connection.responseCode != HttpURLConnection.HTTP_OK) throw NetworkException.Unreachable()
            return connection.inputStream.use { input ->
                val answer = ByteArrayOutputStream()
                val chunk = ByteArray(256)
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    answer.write(chunk, 0, read)
                    if (answer.size() > MAX_ANSWER) throw NetworkException.Unreachable()
                }
                answer.toByteArray()
            }
        } catch (_: IOException) {
            throw NetworkException.Unreachable()
        } finally {
            connection.disconnect()
        }
    }

    private companion object {
        const val TIMEOUT_MS = 20_000
        /** The longest answer is a lookup's, with a static key: 1318 bytes (protocol §14.1). */
        const val MAX_ANSWER = 4096
    }
}
