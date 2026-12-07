declare module 'tweetnacl' {
  export interface SignKeyPair {
    publicKey: Uint8Array
    secretKey: Uint8Array
  }
  export interface KeyPairFn {
    (): SignKeyPair
    fromSecretKey(secretKey: Uint8Array): SignKeyPair
    fromSeed(seed: Uint8Array): SignKeyPair
  }
  export interface DetachedFn {
    (message: Uint8Array, secretKey: Uint8Array): Uint8Array
    verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean
  }
  const nacl: {
    sign: {
      keyPair: KeyPairFn
      detached: DetachedFn
    }
  }
  export default nacl
}
