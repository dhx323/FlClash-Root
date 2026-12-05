package com.follow.clash.models

import com.follow.clash.common.AccessControlMode
import com.google.gson.JsonObject

data class AccessControlProps(
    val enable: Boolean = false,
    val mode: AccessControlMode = AccessControlMode.REJECT_SELECTED,
    val acceptList: List<String> = emptyList(),
    val rejectList: List<String> = emptyList(),
)

data class VpnOptions(
    val enable: Boolean = true,
    val port: Int = 7890,
    val ipv6: Boolean = false,
    val dnsHijacking: Boolean = true,
    val accessControlProps: AccessControlProps = AccessControlProps(),
    val allowBypass: Boolean = true,
    val systemProxy: Boolean = false,
    val bypassDomain: List<String> = emptyList(),
    val stack: String = "gvisor",
    val routeAddress: List<String> = emptyList(),
    val mtu: Int = 0,
    val congestionController: String? = null,
)

data class NotificationParams(
    val title: String = "FlClash",
    val stopText: String = "STOP",
    val onlyStatisticsProxy: Boolean = false,
    val showStopAction: Boolean = true,
)

data class SharedState(
    val startTip: String = "Starting Root TUN...",
    val stopTip: String = "Stopping Root TUN...",
    val localNetworkTip: String = "",
    val currentProfileName: String = "FlClash",
    val stopText: String = "Stop",
    val onlyStatisticsProxy: Boolean = false,
    val showStopAction: Boolean = true,
    val mitm: Boolean = false,
    val vpnOptions: VpnOptions? = null,
    // The Core's own setup params, handed on as Flutter wrote them.
    val setupParams: JsonObject? = null,
)
