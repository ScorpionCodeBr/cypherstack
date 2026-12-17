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
  // XSalsa20-Poly1305 authenticated encryption (v0.4 encrypted posts).
  // This file shadows the types tweetnacl ships with, which the
  // bundler resolution ignores in favour of this declaration — so
  // every member the frontend uses must be declared here.
  export interface SecretboxFn {
    (message: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array
    open(box: Uint8Array, nonce: Uint8Array, key: Uint8Array): Uint8Array | null
    readonly keyLength: number
    readonly nonceLength: number
    readonly overheadLength: number
  }
  const nacl: {
    randomBytes(n: number): Uint8Array
    // SHA-512 (the recovery-key typo checker, lib/crypto.ts).
    hash(message: Uint8Array): Uint8Array
    secretbox: SecretboxFn
    sign: {
      keyPair: KeyPairFn
      detached: DetachedFn
    }
  }
  export default nacl
}
