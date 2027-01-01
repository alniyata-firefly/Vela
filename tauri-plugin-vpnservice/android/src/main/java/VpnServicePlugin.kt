package com.plugin.vpnservice

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.result.ActivityResult
import app.tauri.annotation.Command
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import android.webkit.WebView
import org.json.JSONArray

@InvokeArg
class PingArgs {
    var value: String? = null
}

@InvokeArg
class ManagementSnapshotArgs {
    var snapshot: String = ""
}

@InvokeArg
class StartVpnArgs {
    var requestId: String? = null
    var instanceId: String? = null
    var ipv4Addr: String? = null
    var ipv4Addrs: Array<String> = emptyArray()
    var routes: Array<String> = emptyArray()
    var excludedRoutes: Array<String> = emptyArray()
    var legacyRoutes: Array<String> = emptyArray()
    var dns: String? = null
    var disallowedApplications: Array<String> = emptyArray()
    var mtu: Int? = null
    var httpProxyHost: String? = null
    var httpProxyPort: Int? = null
    var httpProxyBypassList: Array<String> = emptyArray()
}

@InvokeArg
class SetClientEnabledArgs {
    var enabled: Boolean = false
}

@InvokeArg
class ReconfigureRequestIdArgs {
    var requestId: String = ""
}

@InvokeArg
class RegisterNetworkListenerArgs {
    lateinit var handler: Channel
}

@TauriPlugin
class VpnServicePlugin(private val activity: Activity) : Plugin(activity) {
    @Command
    @androidx.annotation.RequiresApi(23)
    fun readManagementSnapshot(invoke: Invoke) {
        try {
            val result = JSObject()
            result.put("snapshot", ManagementStorage.read(activity) ?: org.json.JSONObject.NULL)
            invoke.resolve(result)
        } catch (_: Exception) {
            invoke.reject("Unable to read management storage; existing data was not replaced")
        }
    }

    @Command
    @androidx.annotation.RequiresApi(23)
    fun writeManagementSnapshot(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ManagementSnapshotArgs::class.java)
            ManagementStorage.write(activity, args.snapshot)
            invoke.resolve()
        } catch (_: Exception) {
            invoke.reject("Unable to save management storage")
        }
    }

    companion object {
        @Volatile
        private var tileActionCallback: (String) -> Boolean = { false }

        fun dispatchTileAction(action: String): Boolean = tileActionCallback(action)
    }

    private val implementation = Example()
    private val tileActionHandler: (String) -> Boolean = { action ->
        val data = JSObject()
        data.put("action", action)
        trigger("vpn_tile_action", data)
        true
    }

    override fun load(webView: WebView) {
        println("load vpn service plugin")
        TauriVpnService.triggerCallback = { event, data ->
            println("vpn: triggerCallback $event $data")
            trigger(event, data)
        }
        tileActionCallback = tileActionHandler
    }

    override fun onDestroy() {
        if (tileActionCallback === tileActionHandler) {
            tileActionCallback = { false }
        }
        super.onDestroy()
    }

    @Command
    fun ping(invoke: Invoke) {
        val args = invoke.parseArgs(PingArgs::class.java)

        val ret = JSObject()
        ret.put("value", implementation.pong(args.value ?: "default value :("))
        invoke.resolve(ret)
    }

    @Command
    fun prepareVpn(invoke: Invoke) {
        activity.runOnUiThread {
            println("prepare vpn in plugin")
            val it = VpnService.prepare(activity)
            if (it != null) {
                startActivityForResult(invoke, it, "onPrepareVpnResult")
                return@runOnUiThread
            }
            val ret = JSObject()
            ret.put("granted", true)
            invoke.resolve(ret)
        }
    }

    @ActivityCallback
    fun onPrepareVpnResult(invoke: Invoke, result: ActivityResult) {
        val ret = JSObject()
        ret.put("granted", result.resultCode == Activity.RESULT_OK)
        invoke.resolve(ret)
    }

    private fun buildVpnArgsBundle(args: StartVpnArgs, requestId: String, instanceId: String): Bundle {
        return Bundle().apply {
            putString(TauriVpnService.REQUEST_ID, requestId)
            putString(TauriVpnService.INSTANCE_ID, instanceId)
            putString(TauriVpnService.IPV4_ADDR, args.ipv4Addr)
            putStringArray(TauriVpnService.IPV4_ADDRS, args.ipv4Addrs)
            putStringArray(TauriVpnService.ROUTES, args.routes)
            putStringArray(TauriVpnService.EXCLUDED_ROUTES, args.excludedRoutes)
            putStringArray(TauriVpnService.LEGACY_ROUTES, args.legacyRoutes)
            putString(TauriVpnService.DNS, args.dns)
            putStringArray(TauriVpnService.DISALLOWED_APPLICATIONS, args.disallowedApplications)
            args.mtu?.let { mtu ->
                putInt(TauriVpnService.MTU, mtu)
            }
            args.httpProxyHost?.let { host ->
                putString(TauriVpnService.HTTP_PROXY_HOST, host)
            }
            args.httpProxyPort?.let { port ->
                putInt(TauriVpnService.HTTP_PROXY_PORT, port)
            }
            if (args.httpProxyBypassList.isNotEmpty()) {
                putStringArray(TauriVpnService.HTTP_PROXY_BYPASS_LIST, args.httpProxyBypassList)
            }
        }
    }

    @Command
    fun startVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)
        activity.runOnUiThread {
            val it = VpnService.prepare(activity)
            val ret = JSObject()
            if (it != null) {
                ret.put("errorMsg", "need_prepare")
            } else {
                // Old callers may omit these fields. New clients always supply
                // both and match the authoritative snapshot before using a fd.
                val requestId = args.requestId ?: java.util.UUID.randomUUID().toString()
                val instanceId = args.instanceId ?: "legacy"
                if (!TauriVpnService.beginStart(requestId, instanceId)) {
                    ret.put("errorMsg", "vpn_service_busy")
                    invoke.resolve(ret)
                    return@runOnUiThread
                }
                val intent = Intent(activity, TauriVpnService::class.java)
                intent.putExtras(buildVpnArgsBundle(args, requestId, instanceId))

                try {
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                        activity.startForegroundService(intent)
                    } else {
                        activity.startService(intent)
                    }
                } catch (_: Exception) {
                    TauriVpnService.startRejected(requestId, "vpn_foreground_start_failed")
                    ret.put("errorMsg", "vpn_foreground_start_failed")
                }
            }
            invoke.resolve(ret)
        }
    }

    @Command
    fun reconfigureVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)
        activity.runOnUiThread {
            val prepareIntent = VpnService.prepare(activity)
            if (prepareIntent != null) {
                val ret = JSObject()
                ret.put("stage", "establish_failed")
                ret.put("errorMsg", "need_prepare")
                invoke.resolve(ret)
                return@runOnUiThread
            }
            val requestId = args.requestId ?: java.util.UUID.randomUUID().toString()
            val instanceId = args.instanceId ?: "legacy"
            val bundle = buildVpnArgsBundle(args, requestId, instanceId)
            invoke.resolve(TauriVpnService.reconfigure(bundle))
        }
    }

    @Command
    fun finalizeReconfigureVpn(invoke: Invoke) {
        val args = invoke.parseArgs(ReconfigureRequestIdArgs::class.java)
        activity.runOnUiThread {
            invoke.resolve(TauriVpnService.finalizeReconfigure(args.requestId))
        }
    }

    @Command
    fun rollbackReconfigureVpn(invoke: Invoke) {
        val args = invoke.parseArgs(ReconfigureRequestIdArgs::class.java)
        activity.runOnUiThread {
            invoke.resolve(TauriVpnService.rollbackReconfigure(args.requestId))
        }
    }

    @Command
    fun setClientEnabled(invoke: Invoke) {
        val args = invoke.parseArgs(SetClientEnabledArgs::class.java)
        activity.runOnUiThread {
            try {
                TauriVpnService.clientForegroundPolicy(activity).setEnabled(args.enabled)
                invoke.resolve(JSObject())
            } catch (_: Exception) {
                val ret = JSObject()
                ret.put("errorMsg", if (args.enabled) "client_foreground_start_failed" else "client_foreground_stop_failed")
                invoke.resolve(ret)
            }
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                TauriVpnService.requestStop(activity)
                invoke.resolve(JSObject())
            } catch (_: Exception) {
                val ret = JSObject()
                ret.put("errorMsg", "vpn_stop_failed")
                invoke.resolve(ret)
            }
        }
    }

    @Command
    fun getVpnStatus(invoke: Invoke) {
        activity.runOnUiThread { invoke.resolve(TauriVpnService.statusSnapshot()) }
    }

    @Command
    fun registerNetworkListener(invoke: Invoke) {
        val args = invoke.parseArgs(RegisterNetworkListenerArgs::class.java)
        val channel = args.handler
        TauriVpnService.nativeNetworkCallback = { payload ->
            channel.send(payload)
        }
        val cached = TauriVpnService.latestNetworkChangedSnapshot()
        invoke.resolve()
        if (cached != null) {
            try {
                channel.send(cached)
            } catch (_: Exception) {
                // Ignore replay failure if the channel is already closed.
            }
        }
    }

    @Command
    fun consumeVpnTileAction(invoke: Invoke) {
        val ret = JSObject()
        ret.put("action", EasyTierVpnTileService.consumePendingAction(activity))
        invoke.resolve(ret)
    }

    @Command
    fun listInstalledApps(invoke: Invoke) {
        Thread {
            try {
                val pm = activity.packageManager
                val selfPkg = activity.packageName
                val apps = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
                    pm.getInstalledApplications(android.content.pm.PackageManager.ApplicationInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstalledApplications(0)
                }
                data class Entry(
                    val packageName: String,
                    val label: String,
                    val isSystem: Boolean,
                    val hasLauncher: Boolean,
                )
                val entries = apps.mapNotNull { info ->
                    val pkg = info.packageName ?: return@mapNotNull null
                    if (pkg == selfPkg) return@mapNotNull null
                    val flags = info.flags
                    val isSystem = (flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 &&
                        (flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                    val hasLauncher = pm.getLaunchIntentForPackage(pkg) != null
                    val label = try {
                        pm.getApplicationLabel(info)?.toString()?.trim().takeUnless { it.isNullOrEmpty() } ?: pkg
                    } catch (_: Exception) {
                        pkg
                    }
                    Entry(pkg, label, isSystem, hasLauncher)
                }.sortedWith(
                    compareBy<Entry>({ !it.hasLauncher }, { it.isSystem }, { it.label.lowercase() }, { it.packageName })
                )

                val arr = JSONArray()
                for (entry in entries) {
                    val obj = JSObject()
                    obj.put("packageName", entry.packageName)
                    obj.put("label", entry.label)
                    obj.put("isSystem", entry.isSystem)
                    obj.put("hasLauncher", entry.hasLauncher)
                    arr.put(obj)
                }
                val ret = JSObject()
                ret.put("apps", arr)
                invoke.resolve(ret)
            } catch (e: Exception) {
                invoke.reject("Failed to list installed apps: ${e.message}")
            }
        }.start()
    }
}
