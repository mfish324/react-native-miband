package expo.modules.bondmodule

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.Promise

class BondModule : Module() {
    override fun definition() = ModuleDefinition {
        Name("BondModule")

        AsyncFunction("createBond") { macAddress: String, promise: Promise ->
            try {
                if (!hasBluetoothPermission()) {
                    promise.reject("BLE_PERMISSION", "BLUETOOTH_CONNECT permission not granted. Please enable Bluetooth permission in app settings.", null)
                    return@AsyncFunction
                }

                val adapter = BluetoothAdapter.getDefaultAdapter()
                if (adapter == null) {
                    promise.reject("BLE_ERROR", "Bluetooth not available", null)
                    return@AsyncFunction
                }

                val device: BluetoothDevice = adapter.getRemoteDevice(macAddress)
                val bondState = device.bondState

                if (bondState == BluetoothDevice.BOND_BONDED) {
                    promise.resolve("already_bonded")
                    return@AsyncFunction
                }

                val context = appContext.reactContext ?: run {
                    promise.reject("BLE_ERROR", "No context available", null)
                    return@AsyncFunction
                }

                val receiver = object : BroadcastReceiver() {
                    override fun onReceive(ctx: Context, intent: Intent) {
                        if (intent.action != BluetoothDevice.ACTION_BOND_STATE_CHANGED) return
                        val dev = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
                        if (dev?.address != macAddress) return

                        val state = intent.getIntExtra(
                            BluetoothDevice.EXTRA_BOND_STATE,
                            BluetoothDevice.BOND_NONE
                        )
                        when (state) {
                            BluetoothDevice.BOND_BONDED -> {
                                context.unregisterReceiver(this)
                                promise.resolve("bonded")
                            }
                            BluetoothDevice.BOND_NONE -> {
                                context.unregisterReceiver(this)
                                promise.reject("BOND_FAILED", "Bonding failed or was rejected", null)
                            }
                        }
                    }
                }

                val filter = IntentFilter(BluetoothDevice.ACTION_BOND_STATE_CHANGED)
                context.registerReceiver(receiver, filter)

                val result = device.createBond()
                if (!result) {
                    context.unregisterReceiver(receiver)
                    promise.reject("BOND_ERROR", "createBond() returned false", null)
                }
            } catch (e: Exception) {
                promise.reject("BOND_ERROR", e.message, e)
            }
        }

        AsyncFunction("removeBond") { macAddress: String, promise: Promise ->
            try {
                if (!hasBluetoothPermission()) {
                    promise.reject("BLE_PERMISSION", "BLUETOOTH_CONNECT permission not granted", null)
                    return@AsyncFunction
                }
                val adapter = BluetoothAdapter.getDefaultAdapter()
                val device = adapter?.getRemoteDevice(macAddress)
                if (device == null) {
                    promise.reject("BLE_ERROR", "Device not found", null)
                    return@AsyncFunction
                }
                val method = device.javaClass.getMethod("removeBond")
                method.invoke(device)
                promise.resolve("removed")
            } catch (e: Exception) {
                promise.reject("BOND_ERROR", e.message, e)
            }
        }

        AsyncFunction("getBondState") { macAddress: String, promise: Promise ->
            try {
                if (!hasBluetoothPermission()) {
                    promise.reject("BLE_PERMISSION", "BLUETOOTH_CONNECT permission not granted", null)
                    return@AsyncFunction
                }
                val adapter = BluetoothAdapter.getDefaultAdapter()
                val device = adapter?.getRemoteDevice(macAddress)
                if (device == null) {
                    promise.reject("BLE_ERROR", "Device not found", null)
                    return@AsyncFunction
                }
                when (device.bondState) {
                    BluetoothDevice.BOND_BONDED -> promise.resolve("bonded")
                    BluetoothDevice.BOND_BONDING -> promise.resolve("bonding")
                    else -> promise.resolve("none")
                }
            } catch (e: Exception) {
                promise.reject("BOND_ERROR", e.message, e)
            }
        }
    }

    private fun hasBluetoothPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return true // BLUETOOTH_CONNECT not needed before Android 12
        }
        val context = appContext.reactContext ?: return false
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.BLUETOOTH_CONNECT
        ) == PackageManager.PERMISSION_GRANTED
    }
}
