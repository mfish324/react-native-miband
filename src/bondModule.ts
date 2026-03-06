/**
 * JS wrapper for the BondModule Expo native module.
 *
 * Exposes BluetoothDevice.createBond() / removeBond() / getBondState()
 * via the Expo Modules API (compatible with New Architecture).
 */

export { createBond, removeBond, getBondState } from '../modules/bond-module';
export type { BondState } from '../modules/bond-module';
