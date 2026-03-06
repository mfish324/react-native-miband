export { MiBandBleClient, MiBandVibrationPair, MiBandDiscoveredDevice, MiBandBleClientOptions } from './miBandBleClient';
export { MiBandAuth2021, Auth2021Options } from './miBandAuth2021';
export { Huami2021ChunkedEncoder, Huami2021ChunkedDecoder, aes128EncryptBlock, aes128DecryptBlock } from './huami2021Chunked';
export { ecdhGeneratePublic, ecdhGenerateShared, ECC_PRV_KEY_SIZE, ECC_PUB_KEY_SIZE } from './ecdhB163';
export { createBond, removeBond, getBondState } from './bondModule';
export type { BondState } from './bondModule';
export * from './miBandConstants';
