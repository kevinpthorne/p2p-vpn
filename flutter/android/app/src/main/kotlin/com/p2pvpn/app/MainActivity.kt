package com.p2pvpn.app

import android.app.Activity
import android.content.Intent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.p2pvpn.app/vpn")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "startEngine" -> {
                        val context = applicationContext
                        EngineHolder.operations.execute {
                            try {
                                EngineHolder.ensureStarted(context)
                                runOnUiThread { result.success(true) }
                            } catch (error: Exception) {
                                runOnUiThread { result.error("engine_start", error.message, null) }
                            }
                        }
                    }
                    "prepareVpnPermission" -> VpnPermissionRequest.prepare(this) { granted ->
                        if (!granted) result.success(false)
                        else NotificationPermissionRequest.prepare(this) { result.success(true) }
                    }
                    "startNativeVpn" -> {
                        val profileId = call.argument<String>("profile_id")
                        if (profileId.isNullOrBlank()) {
                            result.error("invalid_profile", "profile_id is required", null)
                        } else {
                            EngineHolder.startVpn(applicationContext, profileId) { success, error ->
                                if (error == null) result.success(success)
                                else result.error("vpn_start", error.message, null)
                            }
                        }
                    }
                    "stopNativeVpn" -> EngineHolder.stopVpn { success, error ->
                        if (error == null) result.success(success)
                        else result.error("vpn_stop", error.message, null)
                    }
                    else -> result.notImplemented()
                }
            }
    }

    @Deprecated("Android VPN consent uses the platform activity-result contract")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VpnPermissionRequest.REQUEST_CODE) {
            VpnPermissionRequest.finish(resultCode == Activity.RESULT_OK)
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NotificationPermissionRequest.REQUEST_CODE) {
            NotificationPermissionRequest.finish()
        }
    }
}
