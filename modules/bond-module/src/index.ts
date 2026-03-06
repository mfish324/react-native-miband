import { requireNativeModule } from 'expo-modules-core';

const BondModule = requireNativeModule('BondModule');

export type BondState = 'bonded' | 'bonding' | 'none';

export async function createBond(macAddress: string): Promise<string> {
  return BondModule.createBond(macAddress);
}

export async function removeBond(macAddress: string): Promise<string> {
  return BondModule.removeBond(macAddress);
}

export async function getBondState(macAddress: string): Promise<BondState> {
  return BondModule.getBondState(macAddress);
}
