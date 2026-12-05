package com.follow.clash

import com.follow.clash.models.VpnOptions
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

object ServiceController {
    private val lock = Mutex()

    @Volatile
    internal var runtime: ServiceRuntime? = null
        private set

    fun invokeMethod(data: String, callback: (ByteArray) -> Unit): Result<Unit> =
        Result.failure(UnsupportedOperationException("Use Dart RootCoreService RPC transport"))

    suspend fun quickSetup(
        initParams: String,
        setupParams: String,
    ): Result<String> = Result.success("")

    fun setEventListener(callback: ((ByteArray) -> Unit)?): Result<Unit> = Result.success(Unit)

    suspend fun start(options: VpnOptions): Boolean = lock.withLock {
        val started = RootDaemonBridge.startTun()
        if (started) {
            val status = RootDaemonBridge.status()
            runtime = ServiceRuntime(
                vpn = options.enable,
                startedAtMillis = if (status.startedAtMillis > 0L) status.startedAtMillis else System.currentTimeMillis(),
            )
        }
        started
    }

    suspend fun stop() = lock.withLock {
        RootDaemonBridge.stopTun()
        runtime = null
    }

    internal suspend fun refreshRuntime(): ServiceRuntime? {
        val status = RootDaemonBridge.status()
        val next = if (status.coreRunning && status.tunActive) {
            ServiceRuntime(
                vpn = true,
                startedAtMillis = if (status.startedAtMillis > 0L) status.startedAtMillis else System.currentTimeMillis(),
            )
        } else {
            null
        }
        runtime = next
        return next
    }
}
