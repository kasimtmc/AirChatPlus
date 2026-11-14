package com.plyg.airchatplus.account

import com.plyg.airchatplus.core.NetworkException
import com.plyg.airchatplus.core.Transport
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Carries requests to the server: account requests to its account endpoint, file uploads and
 * downloads to its files endpoint (protocol §18). One HTTPS POST each, no cookies, no cache.
 */
class HttpTransport(private val url: URL) : Transport {
    private val files = URL(url.toString().replace("/v1/account", "/v1/files"))

    override fun post(request: ByteArray): ByteArray = exchange(url, request, MAX_ANSWER, TIMEOUT_MS)

    override fun postFiles(request: ByteArray): ByteArray = exchange(files, request, MAX_FILE_ANSWER, FILE_TIMEOUT_MS)

    private fun exchange(to: URL, request: ByteArray, maxAnswer: Int, timeout: Int): ByteArray {
        val connection = try {
            to.openConnection() as HttpURLConnection
        } catch (_: IOException) {
            throw NetworkException.Unreachable()
        }
        try {
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.useCaches = false
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = timeout
            connection.setRequestProperty("Content-Type", "application/octet-stream")
            connection.setFixedLengthStreamingMode(request.size)
            connection.outputStream.use { it.write(request) }
            if (connection.responseCode != HttpURLConnection.HTTP_OK) throw NetworkException.Unreachable()
            return connection.inputStream.use { input ->
                val answer = ByteArrayOutputStream()
                val chunk = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) break
                    answer.write(chunk, 0, read)
                    if (answer.size() > maxAnswer) throw NetworkException.Unreachable()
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
        /** A file of 64 MiB may take a while over a slow network. */
        const val FILE_TIMEOUT_MS = 300_000
        /** The longest answer is a lookup's, with a static key: 1318 bytes (protocol §14.1). */
        const val MAX_ANSWER = 4096
        /** A download: 1024 sealed chunks of 65 552 bytes and the frame's header (protocol §18.1). */
        const val MAX_FILE_ANSWER = 1024 * 65_552 + 64
    }
}
