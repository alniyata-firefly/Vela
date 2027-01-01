package com.plugin.vpnservice

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.content.pm.ServiceInfo
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import android.system.OsConstants.AF_INET6
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap

import app.tauri.plugin.JSObject
import org.json.JSONArray

class TauriVpnService : VpnService() {
    companion object {
        @JvmField var triggerCallback: (String, JSObject) -> Unit = { _, _ -> }
        @JvmField @Volatile var self: TauriVpnService? = null
        @JvmField var ipv4Addr: String? = null
        @JvmField var ipv4Addrs: Array<String> = emptyArray()
        @JvmField var routes: Array<String> = emptyArray()
        @JvmField var excludedRoutes: Array<String> = emptyArray()
        @JvmField var dns: String? = null
        @JvmField var disallowedApplications: Array<String> = emptyArray()
        @JvmField var mtu: Int? = null
        @JvmField var httpProxyHost: String? = null
        @JvmField var httpProxyPort: Int? = null
        @JvmField var httpProxyBypassList: Array<String> = emptyArray()
        @JvmField @Volatile var physicalSubnets: Array<String> = emptyArray()

        @Volatile
        private var lastNetworkChangedPayload: String? = null

        @Volatile
        var nativeNetworkCallback: ((JSObject) -> Unit)? = null

        fun latestNetworkChangedSnapshot(): JSObject? {
            if (state == "stopped" || self == null) return null
            val raw = lastNetworkChangedPayload ?: return null
            return try {
                JSObject(raw)
            } catch (_: Exception) {
                null
            }
        }

        private fun updateStatusFromArgs(svc: TauriVpnService, args: Bundle?) {
            ipv4Addrs = svc.getIpv4Addrs(args)
            ipv4Addr = args?.getString(IPV4_ADDR) ?: ipv4Addrs.firstOrNull()
            routes = args?.getStringArray(ROUTES) ?: emptyArray()
            excludedRoutes = args?.getStringArray(EXCLUDED_ROUTES) ?: emptyArray()
            dns = args?.getString(DNS)
            disallowedApplications = args?.getStringArray(DISALLOWED_APPLICATIONS) ?: emptyArray()
            mtu = args?.getInt(MTU, 1500)?.takeIf { it > 0 } ?: 1500
            val proxyHost = args?.getString(HTTP_PROXY_HOST)?.trim()?.takeIf { it.isNotEmpty() }
            val proxyPort = args?.getInt(HTTP_PROXY_PORT, 0)?.takeIf { it in 1..65535 }
            if (proxyHost != null && proxyPort != null) {
                httpProxyHost = proxyHost
                httpProxyPort = proxyPort
                httpProxyBypassList = args?.getStringArray(HTTP_PROXY_BYPASS_LIST) ?: emptyArray()
            } else {
                httpProxyHost = null
                httpProxyPort = null
                httpProxyBypassList = emptyArray()
            }
        }

        const val ACTION_RECONFIGURE = "com.plugin.vpnservice.ACTION_RECONFIGURE"

        const val IPV4_ADDR = "IPV4_ADDR"
        const val IPV4_ADDRS = "IPV4_ADDRS"
        const val ROUTES = "ROUTES"
        const val EXCLUDED_ROUTES = "EXCLUDED_ROUTES"
        const val LEGACY_ROUTES = "LEGACY_ROUTES"
        const val DNS = "DNS"
        const val DISALLOWED_APPLICATIONS = "DISALLOWED_APPLICATIONS"
        const val MTU = "MTU"
        const val HTTP_PROXY_HOST = "HTTP_PROXY_HOST"
        const val HTTP_PROXY_PORT = "HTTP_PROXY_PORT"
        const val HTTP_PROXY_BYPASS_LIST = "HTTP_PROXY_BYPASS_LIST"
        const val REQUEST_ID = "REQUEST_ID"
        const val INSTANCE_ID = "INSTANCE_ID"

        // 所有状态切换与快照读取均在 Android 主线程执行；仅收到 start/stop 排队回执并不代表服务已真正建立或退出。
        @Volatile
        private var state = "stopped"
        private var requestId: String? = null
        private var instanceId: String? = null
        private var establishedFd: Int? = null
        private var errorMsg: String? = null
        private var stopReason: String? = null

        fun beginStart(request: String, instance: String): Boolean {
            if (state != "stopped" || self != null) return false
            requestId = request
            instanceId = instance
            errorMsg = null
            stopReason = null
            establishedFd = null
            state = "starting"
            return true
        }

        fun startRejected(request: String, error: String) {
            if (requestId != request) return
            errorMsg = error
            if (self == null) state = "stopped"
        }

        fun requestStop(context: Context) {
            if (state == "stopped" && self == null) return
            state = "stopping"
            establishedFd = null
            self?.closeTunnel()
            val stopping = context.stopService(Intent(context, TauriVpnService::class.java))
            // 返回 false 且 self 为空也覆盖已取消的待启动请求；真正运行过的服务仅以 onDestroy 确认停止。
            if (!stopping && self == null) state = "stopped"
        }

        fun statusSnapshot(): JSObject = JSObject().also {
            it.put("state", state)
            it.put("running", state != "stopped")
            it.put("requestId", requestId)
            it.put("instanceId", instanceId)
            it.put("established", state == "established" && establishedFd != null)
            it.put("fd", if (state == "established") establishedFd else null)
            it.put("pendingFd", self?.pendingNewInterface?.fd)
            it.put("pendingRequestId", self?.pendingReconfigureRequestId)
            it.put("errorMsg", errorMsg)
            it.put("stopReason", stopReason)
            it.put("ipv4Addr", ipv4Addr)
            it.put("ipv4Addrs", JSONArray(ipv4Addrs.toList()))
            it.put("routes", JSONArray(routes.toList()))
            it.put("excludedRoutes", JSONArray(excludedRoutes.toList()))
            it.put("dns", dns)
            it.put("disallowedApplications", JSONArray(disallowedApplications.toList()))
            it.put("mtu", mtu)
            it.put("httpProxyHost", httpProxyHost)
            it.put("httpProxyPort", httpProxyPort)
            it.put("httpProxyBypassList", JSONArray(httpProxyBypassList.toList()))
            it.put("physicalSubnets", JSONArray(physicalSubnets.toList()))
        }

        fun reconfigure(newArgs: Bundle): JSObject {
            val ret = JSObject()
            val svc = self
            if (svc == null || state != "established" || svc.vpnInterface == null) {
                ret.put("stage", "establish_failed")
                ret.put("errorMsg", "vpn_not_established")
                return ret
            }
            if (svc.pendingNewInterface != null) {
                ret.put("stage", "establish_failed")
                ret.put("errorMsg", "vpn_reconfigure_in_progress")
                return ret
            }
            val savedPrevious = svc.currentVpnArgs?.let { Bundle(it) }
            val copiedNewArgs = Bundle(newArgs)
            val newReqId = copiedNewArgs.getString(REQUEST_ID)?.takeIf { it.isNotBlank() }
                ?: java.util.UUID.randomUUID().toString()
            val newInstId = copiedNewArgs.getString(INSTANCE_ID)?.takeIf { it.isNotBlank() }
                ?: instanceId ?: svc.ownedInstanceId ?: "legacy"
            copiedNewArgs.putString(REQUEST_ID, newReqId)
            copiedNewArgs.putString(INSTANCE_ID, newInstId)

            val newDescriptor = try {
                svc.createVpnInterface(copiedNewArgs)
            } catch (e: Exception) {
                android.util.Log.e("VelaVpn", "Failed to reconfigure VPN interface", e)
                // builder.establish() failed before replacing the active OS interface:
                // keep existing vpnInterface and committed metadata completely untouched.
                ret.put("stage", "establish_failed")
                ret.put("errorMsg", e.message?.takeIf { it.isNotBlank() } ?: "vpn_reconfigure_establish_failed")
                return ret
            }

            svc.previousVpnArgs = savedPrevious
            svc.pendingNewInterface = newDescriptor
            svc.pendingNewArgs = copiedNewArgs
            svc.pendingReconfigureRequestId = newReqId
            svc.pendingReconfigureInstanceId = newInstId
            svc.pendingRestored = false

            ret.put("stage", "established")
            ret.put("fd", newDescriptor.fd)
            ret.put("requestId", newReqId)
            return ret
        }

        fun finalizeReconfigure(reqId: String): JSObject {
            val ret = JSObject()
            val svc = self
            val newDesc = svc?.pendingNewInterface
            val newArgs = svc?.pendingNewArgs
            if (svc == null || newDesc == null || svc.pendingReconfigureRequestId != reqId) {
                ret.put("errorMsg", "vpn_reconfigure_not_pending")
                return ret
            }

            val oldDesc = svc.vpnInterface
            val committedInstanceId = svc.pendingReconfigureInstanceId ?: instanceId
            val wasRestored = svc.pendingRestored

            svc.vpnInterface = newDesc
            svc.pendingNewInterface = null
            svc.currentVpnArgs = newArgs?.let { Bundle(it) }
            svc.pendingNewArgs = null
            svc.previousVpnArgs = null
            svc.pendingReconfigureRequestId = null
            svc.pendingReconfigureInstanceId = null
            svc.pendingRestored = false

            requestId = reqId
            instanceId = committedInstanceId
            svc.ownedRequestId = reqId
            svc.ownedInstanceId = committedInstanceId
            establishedFd = newDesc.fd
            updateStatusFromArgs(svc, svc.currentVpnArgs)
            errorMsg = null

            try {
                oldDesc?.close()
            } catch (_: Exception) {
                // Old descriptor may already be deactivated by Android OS after establish().
            }

            svc.refreshUnderlyingNetworkMonitor()
            EasyTierVpnTileService.requestStateUpdate(svc)

            ret.put("restoredPreviousInterface", wasRestored)
            return ret
        }

        fun rollbackReconfigure(reqId: String): JSObject {
            val ret = JSObject()
            val svc = self
            if (svc == null || svc.pendingNewInterface == null || svc.pendingReconfigureRequestId != reqId) {
                ret.put("stage", "rollback_failed")
                ret.put("errorMsg", "vpn_reconfigure_not_pending")
                return ret
            }

            val failedDesc = svc.pendingNewInterface
            svc.pendingNewInterface = null
            try {
                failedDesc?.close()
            } catch (_: Exception) {
                // Ignore close error on failed pending descriptor.
            }

            val prevArgs = svc.previousVpnArgs?.let { Bundle(it) }
            if (prevArgs == null) {
                svc.pendingNewArgs = null
                svc.pendingReconfigureRequestId = null
                svc.pendingReconfigureInstanceId = null
                svc.pendingRestored = false
                ret.put("stage", "rollback_failed")
                ret.put("errorMsg", "vpn_previous_args_unavailable")
                return ret
            }

            val restoredDescriptor = try {
                // Android deactivates the old interface as soon as the first establish() succeeds;
                // re-establishing with previousArgs creates a live replacement interface for Rust.
                svc.createVpnInterface(prevArgs)
            } catch (e: Exception) {
                android.util.Log.e("VelaVpn", "Failed to restore previous VPN interface during rollback", e)
                svc.pendingNewArgs = null
                svc.previousVpnArgs = null
                svc.pendingReconfigureRequestId = null
                svc.pendingReconfigureInstanceId = null
                svc.pendingRestored = false
                ret.put("stage", "rollback_failed")
                ret.put("errorMsg", e.message?.takeIf { it.isNotBlank() } ?: "vpn_rollback_establish_failed")
                return ret
            }

            svc.pendingNewInterface = restoredDescriptor
            svc.pendingNewArgs = prevArgs
            svc.pendingReconfigureRequestId = reqId
            svc.pendingReconfigureInstanceId = prevArgs.getString(INSTANCE_ID)?.takeIf { it.isNotBlank() }
                ?: svc.ownedInstanceId ?: instanceId
            svc.pendingRestored = true

            ret.put("stage", "restored")
            ret.put("fd", restoredDescriptor.fd)
            ret.put("requestId", reqId)
            return ret
        }

        private const val NOTIFICATION_CHANNEL_ID = "easytier_vpn_channel"
        private const val NOTIFICATION_ID = 1356

        // 该偏好仅控制管理端保活服务，VPN/TUN 开关由 Rust 侧持有。
        private const val CLIENT_PREFERENCES = "easytier_client_lifecycle"
        private const val CLIENT_ENABLED = "enabled"

        fun isClientEnabled(context: Context): Boolean =
            context.getSharedPreferences(CLIENT_PREFERENCES, Context.MODE_PRIVATE)
                .getBoolean(CLIENT_ENABLED, false)

        fun clientForegroundPolicy(context: Context): ClientForegroundPolicy =
            ClientForegroundPolicy(
                readEnabled = { isClientEnabled(context) },
                writeEnabled = { enabled ->
                    context.getSharedPreferences(CLIENT_PREFERENCES, Context.MODE_PRIVATE)
                        .edit().putBoolean(CLIENT_ENABLED, enabled).apply()
                },
                updateService = { enabled -> updateMainForegroundService(context, enabled) },
                readVpnRunning = { self?.foregroundActive == true },
            )

        private fun updateMainForegroundService(context: Context, enabled: Boolean) {
            val services = context.packageManager
                .getPackageInfo(context.packageName, PackageManager.GET_SERVICES)
                .services.orEmpty()
                .filter { it.name?.substringAfterLast('.') == "MainForegroundService" }
            check(services.size == 1) {
                "Expected exactly one MainForegroundService in the application manifest"
            }
            val intent = Intent().setClassName(context.packageName, services.single().name)
            if (!enabled) {
                context.stopService(intent)
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }

    private data class PhysicalNetworkInfo(
        @Volatile var losingMs: Long = 0L,
        @Volatile var mtu: Int = 0,
        @Volatile var dnsServers: List<String> = emptyList(),
        @Volatile var interfaceName: String = "",
        @Volatile var subnets: List<String> = emptyList(),
    ) {
        fun isAvailable(): Boolean = losingMs < System.currentTimeMillis()
    }

    private data class RankedPhysicalNetwork(
        val rank: Int,
        val network: Network,
        val interfaceName: String,
        val isWifi: Boolean,
        val isCellular: Boolean,
        val subnets: List<String>,
    )

    private var vpnInterface: ParcelFileDescriptor? = null
    private var currentVpnArgs: Bundle? = null
    private var previousVpnArgs: Bundle? = null
    private var pendingNewInterface: ParcelFileDescriptor? = null
    private var pendingNewArgs: Bundle? = null
    private var pendingReconfigureRequestId: String? = null
    private var pendingReconfigureInstanceId: String? = null
    private var pendingRestored: Boolean = false
    private var foregroundActive = false
    private var ownedRequestId: String? = null
    private var ownedInstanceId: String? = null
    private val networkMonitorLock = Any()
    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val physicalNetworks = ConcurrentHashMap<Network, PhysicalNetworkInfo>()
    private var lastUnderlyingNetworkHandle: Long? = null
    private var lastPhysicalMtu: Int? = null
    private var lastDnsServers: List<String> = emptyList()
    private var lastPhysicalNetworksSignature: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_RECONFIGURE) {
            // Reconfigure requires two-phase commit (reconfigureVpn -> reconfigure_tun_fd -> finalize/rollback);
            // never create an unfinalized pendingNewInterface from a fire-and-forget Intent.
            android.util.Log.w("VelaVpn", "Ignoring unsupported Intent ACTION_RECONFIGURE")
            if (state == "established" && vpnInterface != null) {
                return START_STICKY
            }
            return START_NOT_STICKY
        }
        val request = intent?.getStringExtra(REQUEST_ID)
        val instance = intent?.getStringExtra(INSTANCE_ID)
        if (request == null || instance == null || request != requestId || instance != instanceId
            || state != "starting") {
            // 拒绝已取消或过期的 intent，避免旧的排队 intent 晚到时误停新建立的会话。
            if (state == "stopped" || state == "stopping") {
                state = "stopping"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !foregroundActive) {
                    try {
                        startVpnForegroundService()
                    } catch (_: Exception) {
                        // Android O 及以上停止前尽力提升为前台服务，避免触发系统超时崩溃。
                    }
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    foregroundActive = false
                }
                stopSelf()
            }
            return START_NOT_STICKY
        }
        ownedRequestId = request
        ownedInstanceId = instance
        var failureStage = "vpn_foreground_start_failed"
        try {
            startVpnForegroundService()
            failureStage = "vpn_tun_start_failed"
            val args = intent?.extras?.let { Bundle(it) }
            val descriptor = createVpnInterface(args)
            vpnInterface = descriptor
            currentVpnArgs = args
            previousVpnArgs = null
            pendingNewInterface = null
            pendingNewArgs = null
            pendingReconfigureRequestId = null
            pendingReconfigureInstanceId = null
            pendingRestored = false
            establishedFd = descriptor.fd
            updateStatusFromArgs(this, args)
            state = "established"
            registerUnderlyingNetworkMonitor()
            triggerCallback("vpn_service_start", statusSnapshot())
            EasyTierVpnTileService.requestStateUpdate(this)
            return START_STICKY
        } catch (e: Exception) {
            android.util.Log.e("VelaVpn", "Failed to start VPN interface", e)
            errorMsg = failureStage
            state = "stopping"
            closeTunnel()
            stopForeground(STOP_FOREGROUND_REMOVE)
            foregroundActive = false
            stopSelf()
            return START_NOT_STICKY
        }
    }

    override fun onCreate() {
        super.onCreate()
        self = this
        println("vpn on create")
    }

    override fun onDestroy() {
        closeTunnel()
        val isCurrent = self === this
        if (isCurrent) {
            self = null
            establishedFd = null
            state = "stopped"
            clearStatus()
            try {
                // 在当前前台服务仍活跃时拉起 MainForegroundService，保留 Android 12+ 的前台服务启动资格。
                clientForegroundPolicy(this).onVpnChanged(false)
            } catch (_: Exception) {
                if (errorMsg == null) errorMsg = "client_foreground_start_failed"
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        foregroundActive = false
        if (isCurrent) {
            triggerCallback("vpn_service_stop", statusSnapshot())
        }
        EasyTierVpnTileService.requestStateUpdate(this)
        super.onDestroy()
    }

    override fun onRevoke() {
        // Android 可能在 Binder 线程回调权限吊销，需切回主线程与启停及快照操作串行化。
        if (Looper.myLooper() == Looper.getMainLooper()) {
            revokeOnMain()
        } else {
            Handler(Looper.getMainLooper()).post { revokeOnMain() }
        }
    }

    private fun revokeOnMain() {
        // 仅由系统吊销触发，保留 self 直至 onDestroy，防止 getVpnStatus 过早确认停止完成。
        val revokedCurrent = self === this
        val revokedPendingRequestId = pendingReconfigureRequestId
        if (revokedCurrent) {
            state = "stopping"
            stopReason = "system_revoked"
        }
        closeTunnel()
        if (revokedCurrent) {
            try {
                clientForegroundPolicy(this).onVpnChanged(false)
            } catch (_: Exception) {
                if (errorMsg == null) errorMsg = "client_foreground_start_failed"
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        foregroundActive = false
        try {
            // 在 onDestroy 前提前通知，防止在途路由更新重新拉起已被系统吊销权限的 VPN。
            if (revokedCurrent) {
                val snapshot = statusSnapshot()
                if (revokedPendingRequestId != null) {
                    snapshot.put("pendingRequestId", revokedPendingRequestId)
                }
                triggerCallback("vpn_service_stop", snapshot)
            }
        } finally {
            stopSelf()
            super.onRevoke()
        }
    }

    private fun registerUnderlyingNetworkMonitor() {
        unregisterUnderlyingNetworkMonitor()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder().apply {
            addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                addCapability(NetworkCapabilities.NET_CAPABILITY_FOREGROUND)
            }
        }.build()
        // Match ClashMetaForAndroid NetworkObserveModule: do NOT override onCapabilitiesChanged
        // (avoids 1-2s Wi-Fi RSSI callback storms); only track real link/DNS/handoff events.
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(networkMonitorLock) {
                    if (networkCallback !== this) return
                    physicalNetworks.putIfAbsent(network, PhysicalNetworkInfo())
                }
                refreshBestPhysicalNetwork(cm, this)
            }

            override fun onLosing(network: Network, maxMsToLive: Int) {
                synchronized(networkMonitorLock) {
                    if (networkCallback !== this) return
                    physicalNetworks[network]?.losingMs = System.currentTimeMillis() + maxMsToLive
                }
                refreshBestPhysicalNetwork(cm, this)
            }

            override fun onLost(network: Network) {
                synchronized(networkMonitorLock) {
                    if (networkCallback !== this) return
                    physicalNetworks.remove(network)
                }
                refreshBestPhysicalNetwork(cm, this)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                synchronized(networkMonitorLock) {
                    if (networkCallback !== this) return
                    val info = physicalNetworks.computeIfAbsent(network) { PhysicalNetworkInfo() }
                    info.mtu = resolvePhysicalMtu(linkProperties)
                    info.dnsServers = extractDnsServers(linkProperties)
                    info.interfaceName = linkProperties.interfaceName ?: ""
                    info.subnets = extractPhysicalSubnets(linkProperties)
                }
                refreshBestPhysicalNetwork(cm, this)
            }
        }
        try {
            synchronized(networkMonitorLock) {
                networkCallback = callback
            }
            cm.registerNetworkCallback(request, callback)
        } catch (_: Exception) {
            synchronized(networkMonitorLock) {
                if (networkCallback === callback) {
                    networkCallback = null
                }
            }
        }
    }

    private fun extractDnsServers(lp: LinkProperties?): List<String> {
        return lp?.dnsServers
            ?.mapNotNull { it.hostAddress?.substringBefore('%') }
            ?.filter { it.isNotBlank() && it != "0.0.0.0" && it != "::" && !it.startsWith("127.") && it != "::1" }
            ?.distinct()
            ?: emptyList()
    }

    private fun extractPhysicalSubnets(lp: LinkProperties?): List<String> {
        return lp?.linkAddresses
            ?.mapNotNull { linkAddr ->
                normalizeCidr(linkAddr.address, linkAddr.prefixLength)
            }
            ?.distinct()
            ?.sorted()
            ?: emptyList()
    }

    private fun normalizeCidr(address: InetAddress?, prefixLength: Int): String? {
        if (address == null ||
            address.isLoopbackAddress ||
            address.isLinkLocalAddress ||
            address.isAnyLocalAddress ||
            address.isMulticastAddress
        ) {
            return null
        }
        val bytes = address.address.clone()
        val maxBits = bytes.size * 8
        if (prefixLength <= 0 || prefixLength > maxBits) return null
        var remaining = prefixLength
        for (i in bytes.indices) {
            if (remaining >= 8) {
                remaining -= 8
            } else if (remaining > 0) {
                val mask = (0xFF shl (8 - remaining)) and 0xFF
                bytes[i] = (bytes[i].toInt() and mask).toByte()
                remaining = 0
            } else {
                bytes[i] = 0
            }
        }
        val hostStr = formatInetAddress(bytes) ?: return null
        return "$hostStr/$prefixLength"
    }

    private fun formatInetAddress(bytes: ByteArray): String? {
        if (bytes.size == 4) {
            return try {
                InetAddress.getByAddress(bytes).hostAddress?.substringBefore('%')
            } catch (_: Exception) {
                null
            }
        }
        if (bytes.size != 16) return null
        val hextets = IntArray(8) { i ->
            ((bytes[2 * i].toInt() and 0xFF) shl 8) or (bytes[2 * i + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (hextets[i] == 0) {
                if (curStart == -1) curStart = i
                curLen++
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        val sb = StringBuilder()
        if (bestLen >= 2) {
            for (i in 0 until bestStart) {
                if (i > 0) sb.append(':')
                sb.append(Integer.toHexString(hextets[i]))
            }
            sb.append("::")
            for (i in (bestStart + bestLen) until 8) {
                if (i > bestStart + bestLen) sb.append(':')
                sb.append(Integer.toHexString(hextets[i]))
            }
        } else {
            for (i in 0 until 8) {
                if (i > 0) sb.append(':')
                sb.append(Integer.toHexString(hextets[i]))
            }
        }
        return sb.toString()
    }

    private fun emitNetworkChanged(payload: JSObject, cacheForReplay: Boolean = true) {
        val serialized = payload.toString()
        lastNetworkChangedPayload = if (cacheForReplay) serialized else null
        var nativeDelivered = false
        nativeNetworkCallback?.let { callback ->
            try {
                callback(JSObject(serialized))
                nativeDelivered = true
            } catch (_: Exception) {
                // Never let a native callback error block JS event delivery.
            }
        }
        payload.put("nativeDelivered", nativeDelivered)
        triggerCallback("vpn_network_changed", payload)
    }

    private fun resolvePhysicalMtu(lp: LinkProperties?): Int {
        var mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) lp?.mtu ?: 0 else 0
        if (mtu <= 0) {
            val ifName = lp?.interfaceName
            if (!ifName.isNullOrBlank()) {
                mtu = try {
                    NetworkInterface.getByName(ifName)?.mtu ?: 0
                } catch (_: Exception) {
                    0
                }
            }
        }
        return mtu
    }

    private fun physicalNetworkRank(cm: ConnectivityManager, network: Network, info: PhysicalNetworkInfo): Int {
        val caps = try {
            cm.getNetworkCapabilities(network)
        } catch (_: Exception) {
            null
        }
        val base = when {
            caps == null -> 100
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> 90
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 1
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                caps.hasTransport(NetworkCapabilities.TRANSPORT_USB) -> 2
            caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> 3
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 4
            else -> 20
        }
        return base + if (info.isAvailable()) 0 else 10
    }

    private fun refreshBestPhysicalNetwork(
        cm: ConnectivityManager,
        expectedCallback: ConnectivityManager.NetworkCallback,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return
        synchronized(networkMonitorLock) {
            if (networkCallback !== expectedCallback) return
            val best = physicalNetworks.entries.minByOrNull { (net, info) ->
                physicalNetworkRank(cm, net, info)
            }
            val payloadToEmit: JSObject? = if (best == null) {
                if (lastPhysicalNetworksSignature.isNotEmpty()) {
                    lastPhysicalNetworksSignature = ""
                    TauriVpnService.physicalSubnets = emptyArray()
                    JSObject().apply {
                        put("networkChanged", true)
                        put("physicalNetworks", JSONArray())
                        put("physicalSubnets", JSONArray())
                    }
                } else {
                    null
                }
            } else {
                val network = best.key
                val info = best.value
                val caps = try {
                    cm.getNetworkCapabilities(network)
                } catch (_: Exception) {
                    null
                }
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return

                val handle = network.networkHandle
                val previousHandle = lastUnderlyingNetworkHandle
                val previousMtu = lastPhysicalMtu
                val previousDns = lastDnsServers
                val liveLp = if (info.mtu <= 0 || info.dnsServers.isEmpty() || info.interfaceName.isBlank() || info.subnets.isEmpty()) {
                    try { cm.getLinkProperties(network) } catch (_: Exception) { null }
                } else {
                    null
                }
                val physicalMtu = if (info.mtu > 0) info.mtu else resolvePhysicalMtu(liveLp)
                val dnsServers = if (info.dnsServers.isNotEmpty()) info.dnsServers else extractDnsServers(liveLp)
                if (info.mtu <= 0 && physicalMtu > 0) info.mtu = physicalMtu
                if (info.dnsServers.isEmpty() && dnsServers.isNotEmpty()) info.dnsServers = dnsServers
                if (info.interfaceName.isBlank()) {
                    val liveIfName = liveLp?.interfaceName
                    if (!liveIfName.isNullOrBlank()) {
                        info.interfaceName = liveIfName
                    }
                }
                if (info.subnets.isEmpty() && liveLp != null) {
                    val liveSubnets = extractPhysicalSubnets(liveLp)
                    if (liveSubnets.isNotEmpty()) {
                        info.subnets = liveSubnets
                    }
                }
                val isCellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true &&
                    !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)

                // Match ClashMetaForAndroid: on API 29+, Android ConnectivityService follows the system
                // default network automatically without manual setUnderlyingNetworks churn; on API 22..28,
                // update only when the winning network handle actually changes.
                if (Build.VERSION.SDK_INT in Build.VERSION_CODES.LOLLIPOP_MR1..Build.VERSION_CODES.P &&
                    previousHandle != handle
                ) {
                    try {
                        setUnderlyingNetworks(arrayOf(network))
                    } catch (_: Exception) {
                        // Ignore transient race while tunnel is closing.
                    }
                }

                val rankedPhysical = physicalNetworks.entries
                    .mapNotNull { (net, netInfo) ->
                        val netCaps = try {
                            cm.getNetworkCapabilities(net)
                        } catch (_: Exception) {
                            null
                        }
                        if (netCaps != null && netCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            return@mapNotNull null
                        }
                        if (netInfo.interfaceName.isBlank() || netInfo.subnets.isEmpty()) {
                            val lp = try { cm.getLinkProperties(net) } catch (_: Exception) { null }
                            val ifName = lp?.interfaceName
                            if (netInfo.interfaceName.isBlank() && !ifName.isNullOrBlank()) {
                                netInfo.interfaceName = ifName
                            }
                            if (netInfo.subnets.isEmpty() && lp != null) {
                                val lpSubnets = extractPhysicalSubnets(lp)
                                if (lpSubnets.isNotEmpty()) {
                                    netInfo.subnets = lpSubnets
                                }
                            }
                        }
                        val rank = physicalNetworkRank(cm, net, netInfo)
                        val netIsWifi = netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
                        val netIsCellular = netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true && !netIsWifi
                        RankedPhysicalNetwork(
                            rank = rank,
                            network = net,
                            interfaceName = netInfo.interfaceName,
                            isWifi = netIsWifi,
                            isCellular = netIsCellular,
                            subnets = netInfo.subnets,
                        )
                    }
                    .sortedBy { it.rank }

                val physicalSubnets = rankedPhysical
                    .flatMap { it.subnets }
                    .distinct()
                    .sorted()

                val physicalNetworksJson = JSONArray()
                val signatureBuilder = StringBuilder()
                for (item in rankedPhysical) {
                    val handleStr = item.network.networkHandle.toULong().toString()
                    val isPrimary = item.network == network
                    val entry = JSObject()
                    entry.put("networkHandle", handleStr)
                    entry.put("interfaceName", item.interfaceName)
                    entry.put("isWifi", item.isWifi)
                    entry.put("isCellular", item.isCellular)
                    entry.put("isPrimary", isPrimary)
                    physicalNetworksJson.put(entry)
                    if (signatureBuilder.isNotEmpty()) signatureBuilder.append('|')
                    signatureBuilder.append(handleStr)
                        .append(':').append(item.interfaceName)
                        .append(':').append(item.isWifi)
                        .append(':').append(item.isCellular)
                        .append(':').append(isPrimary)
                }
                if (physicalSubnets.isNotEmpty()) {
                    signatureBuilder.append("#subnets=").append(physicalSubnets.joinToString(","))
                }
                val physicalSignature = signatureBuilder.toString()

                lastUnderlyingNetworkHandle = handle
                if (physicalMtu > 0) {
                    lastPhysicalMtu = physicalMtu
                }
                if (dnsServers.isNotEmpty()) {
                    lastDnsServers = dnsServers
                }
                val networksChanged = physicalSignature != lastPhysicalNetworksSignature
                lastPhysicalNetworksSignature = physicalSignature
                TauriVpnService.physicalSubnets = physicalSubnets.toTypedArray()

                val networkChanged = previousHandle != null && previousHandle != handle
                val mtuChanged = physicalMtu > 0 && previousMtu != physicalMtu
                val dnsChanged = dnsServers.isNotEmpty() && previousDns != dnsServers
                if (networkChanged || mtuChanged || dnsChanged || networksChanged) {
                    JSObject().apply {
                        put("networkHandle", handle.toULong().toString())
                        put("networkChanged", networkChanged)
                        put("mtu", physicalMtu)
                        put("isCellular", isCellular)
                        put("dnsServers", JSONArray(dnsServers))
                        put("physicalNetworks", physicalNetworksJson)
                        put("physicalSubnets", JSONArray(physicalSubnets))
                    }
                } else {
                    null
                }
            }
            if (payloadToEmit != null) {
                emitNetworkChanged(payloadToEmit, cacheForReplay = true)
            }
        }
    }

    private fun unregisterUnderlyingNetworkMonitor() {
        val cb = synchronized(networkMonitorLock) {
            val current = networkCallback ?: return
            networkCallback = null
            current
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
                // Already unregistered or system service unavailable.
            }
        }
        synchronized(networkMonitorLock) {
            val had = lastPhysicalNetworksSignature.isNotEmpty()
            physicalNetworks.clear()
            lastUnderlyingNetworkHandle = null
            lastPhysicalMtu = null
            lastDnsServers = emptyList()
            lastPhysicalNetworksSignature = ""
            lastNetworkChangedPayload = null
            TauriVpnService.physicalSubnets = emptyArray()
            if (had) {
                val payload = JSObject()
                payload.put("networkChanged", false)
                payload.put("physicalNetworks", JSONArray())
                payload.put("physicalSubnets", JSONArray())
                emitNetworkChanged(payload, cacheForReplay = false)
            }
        }
    }

    private fun refreshUnderlyingNetworkMonitor() {
        val cb = synchronized(networkMonitorLock) {
            val current = networkCallback
            if (current != null && Build.VERSION.SDK_INT in Build.VERSION_CODES.LOLLIPOP_MR1..Build.VERSION_CODES.P) {
                lastUnderlyingNetworkHandle = null
            }
            current
        }
        if (cb == null) {
            registerUnderlyingNetworkMonitor()
            return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        refreshBestPhysicalNetwork(cm, cb)
    }

    private fun closeTunnel() {
        unregisterUnderlyingNetworkMonitor()
        val pending = pendingNewInterface
        pendingNewInterface = null
        pendingNewArgs = null
        previousVpnArgs = null
        currentVpnArgs = null
        pendingReconfigureRequestId = null
        pendingReconfigureInstanceId = null
        pendingRestored = false
        try {
            pending?.close()
        } catch (_: Exception) {
            // Best-effort cleanup of unfinalized reconfigure descriptor.
        }
        val descriptor = vpnInterface
        vpnInterface = null
        if (self === this && ownedRequestId == requestId && ownedInstanceId == instanceId) {
            establishedFd = null
        }
        try {
            descriptor?.close()
        } catch (_: Exception) {
            if (self === this) errorMsg = "vpn_stop_failed"
        }
    }

    private fun clearStatus() {
        ipv4Addr = null
        ipv4Addrs = emptyArray()
        routes = emptyArray()
        excludedRoutes = emptyArray()
        dns = null
        disallowedApplications = emptyArray()
        mtu = null
        httpProxyHost = null
        httpProxyPort = null
        httpProxyBypassList = emptyArray()
        physicalSubnets = emptyArray()
        lastNetworkChangedPayload = null
    }

    private fun startVpnForegroundService() {
        createNotificationChannel()

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val notification = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.vpn_tile_icon)
            .setContentTitle("Vela VPN is running")
            .setContentText("VPN connection is active")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .apply { contentIntent?.let(::setContentIntent) }
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        foregroundActive = true
        // 当前 VPN 前台服务已接管进程保活，关闭无 TUN 保活服务以避免重复通知。
        clientForegroundPolicy(this).onVpnChanged(true)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Vela VPN",
                NotificationManager.IMPORTANCE_LOW,
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun getIpv4Addrs(args: Bundle?): Array<String> {
        val ipv4Addrs = args
            ?.getStringArray(IPV4_ADDRS)
            ?.filter { it.isNotBlank() }
            ?.toTypedArray()
            ?: emptyArray()
        if (ipv4Addrs.isNotEmpty()) {
            return ipv4Addrs
        }

        return listOfNotNull(args?.getString(IPV4_ADDR)?.takeIf { it.isNotBlank() }).toTypedArray()
    }

    private fun createVpnInterface(args: Bundle?): ParcelFileDescriptor {
        val builder = Builder()
            .setSession("Vela")
            .setBlocking(false)

        val mtu = args?.getInt(MTU, 1500)?.takeIf { it > 0 } ?: 1500
        val ipv4Addrs = getIpv4Addrs(args)
        val dns: String? = args?.getString(DNS)
        val routes = args?.getStringArray(ROUTES) ?: emptyArray()
        val excludedRoutes = args?.getStringArray(EXCLUDED_ROUTES) ?: emptyArray()
        val legacyRoutes = args?.getStringArray(LEGACY_ROUTES) ?: emptyArray()
        val disallowedApplications = args?.getStringArray(DISALLOWED_APPLICATIONS) ?: emptyArray()

        println("vpn create vpn interface. mtu: $mtu, ipv4Addrs: ${java.util.Arrays.toString(ipv4Addrs)}, dns:" +
            "$dns, routes: ${java.util.Arrays.toString(routes)}," +
            "disallowedApplications:  ${java.util.Arrays.toString(disallowedApplications)}")

        for (ipv4Addr in ipv4Addrs) {
            val ipParts = ipv4Addr.split("/")
            if (ipParts.size != 2) throw IllegalArgumentException("Invalid IP addr string")
            builder.addAddress(ipParts[0], ipParts[1].toInt())
        }
        builder.allowFamily(AF_INET6)

        builder.setMtu(mtu)
        dns?.let { builder.addDnsServer(it) }

        val effectiveRoutes = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
            && excludedRoutes.isNotEmpty()
            && legacyRoutes.isNotEmpty()
        ) {
            legacyRoutes
        } else {
            routes
        }
        for (route in effectiveRoutes) {
            val ipParts = route.split("/")
            if (ipParts.size != 2) throw IllegalArgumentException("Invalid route cidr string")
            builder.addRoute(ipParts[0], ipParts[1].toInt())
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for (excluded in excludedRoutes) {
                val ipParts = excluded.split("/")
                if (ipParts.size != 2) continue
                try {
                    val addr = InetAddress.getByName(ipParts[0])
                    builder.excludeRoute(android.net.IpPrefix(addr, ipParts[1].toInt()))
                } catch (_: Exception) {
                    android.util.Log.w("VelaVpn", "Skipping invalid excluded route: $excluded")
                }
            }
        }
        
        // 实际安装的 applicationId 可能与 Kotlin 命名空间不同（如独立签名包），始终按运行时 packageName 绕过自身隧道流量。
        for (app in (disallowedApplications.toList() + packageName).distinct()) {
            try {
                builder.addDisallowedApplication(app)
            } catch (_: PackageManager.NameNotFoundException) {
                // 可选排除的应用可能已卸载，无法产生流量，不应阻塞 VPN 启动。
                android.util.Log.w("VelaVpn", "Skipping an unavailable excluded application")
            }
        }

        val httpProxyHost = args?.getString(HTTP_PROXY_HOST)?.trim().orEmpty()
        val httpProxyPort = args?.getInt(HTTP_PROXY_PORT, 0) ?: 0
        val httpProxyBypassList = args?.getStringArray(HTTP_PROXY_BYPASS_LIST)?.toList() ?: emptyList()

        return builder.also {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                it.setMetered(false)
                if (httpProxyHost.isNotEmpty() && httpProxyPort in 1..65535) {
                    it.setHttpProxy(
                        ProxyInfo.buildDirectProxy(
                            httpProxyHost,
                            httpProxyPort,
                            httpProxyBypassList,
                        )
                    )
                }
            }
        }
        .establish()
        ?: throw IllegalStateException("Failed to init VpnService")
    }
}
