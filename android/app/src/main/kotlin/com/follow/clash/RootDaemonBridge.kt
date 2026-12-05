package com.follow.clash

import com.follow.clash.common.GlobalState
import com.google.gson.Gson
import com.google.gson.JsonObject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL

internal data class RootIpcMeta(
    val controlPort: Int = 47891,
    val rpcPort: Int = 47892,
    val token: String = "",
)

internal data class RootStatusSnapshot(
    val coreRunning: Boolean = false,
    val tunActive: Boolean = false,
    val startedAtMillis: Long = 0L,
)

internal object RootDaemonBridge {
    private val gson = Gson()
    private const val IPC_FILE = ".flclash_root_ipc.json"

    private fun loadMeta(): RootIpcMeta? {
        val file = File(GlobalState.application.filesDir, IPC_FILE)
        if (!file.exists()) return null
        return runCatching {
            gson.fromJson(file.readText(), RootIpcMeta::class.java)
        }.getOrNull()?.takeIf { it.token.isNotEmpty() }
    }

    private fun request(method: String, path: String, body: String? = null): JsonObject? {
        val meta = loadMeta() ?: return null
        val url = URL("http://127.0.0.1:${meta.controlPort}$path")
        val conn = (url.openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 1500
            readTimeout = 8000
            setRequestProperty("X-FlClash-Token", meta.token)
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
        }
        return try {
            if (body != null) {
                conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            if (conn.responseCode in 200..299) {
                val text = conn.inputStream.bufferedReader().use { it.readText() }
                gson.fromJson(text, JsonObject::class.java)
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        } finally {
            conn.disconnect()
        }
    }

    suspend fun status(): RootStatusSnapshot = withContext(Dispatchers.IO) {
        val obj = request("GET", "/status") ?: return@withContext RootStatusSnapshot()
        RootStatusSnapshot(
            coreRunning = obj.get("coreRunning")?.asBoolean == true,
            tunActive = obj.get("tunActive")?.asBoolean == true,
            startedAtMillis = obj.get("startedAtMs")?.asLong ?: 0L,
        )
    }

    suspend fun startTun(): Boolean = withContext(Dispatchers.IO) {
        val homeDir = GlobalState.application.filesDir.path
        val payload = gson.toJson(mapOf("homeDir" to homeDir, "applyRoutes" to true))
        val res = request("POST", "/start", payload)
        res?.get("ok")?.asBoolean == true
    }

    suspend fun stopTun(): Boolean = withContext(Dispatchers.IO) {
        val res = request("POST", "/stop", """{"keepCore":false}""")
        res?.get("ok")?.asBoolean == true
    }
}
