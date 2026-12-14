import {randomBytes} from '@noble/hashes/utils.js'
import {ml_dsa87} from '@noble/post-quantum/ml-dsa.js'

import {Base58} from '../base58'
import {arrayEquals} from '../utils'

export const seedSize = 32
export const publicKeySize = 2592
export const signatureSize = 4627
export const signatureDataSize = publicKeySize + signatureSize

const context = new TextEncoder().encode('Antelope-MLDSA87-Digest-v1')

/**
 * Decode an ML-DSA-87 payload without accepting padding or text aliases.
 * @internal
 */
export function decode(encoded: string, size: number) {
    const maxLength = Math.floor(((size + 4) * 138) / 100) + 1
    if (encoded.length > maxLength || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(encoded)) {
        throw new Error('Invalid ML-DSA-87 encoding')
    }
    const data = Base58.decodeRipemd160Check(encoded, undefined, 'MLDSA87')
    if (data.length !== size || Base58.encodeRipemd160Check(data, 'MLDSA87') !== encoded) {
        throw new Error('Invalid ML-DSA-87 encoding')
    }
    return data
}

/**
 * Generate a seed, rather than retaining the expanded private key.
 * @internal
 */
export function generate() {
    return randomBytes(seedSize)
}

/**
 * Derive a public key from the private seed.
 * @internal
 */
export function getPublic(seed: Uint8Array) {
    const {publicKey, secretKey} = ml_dsa87.keygen(seed)
    try {
        return publicKey.slice()
    } finally {
        secretKey.fill(0)
    }
}

/**
 * Sign the existing digest with Pure ML-DSA and embed the public key.
 * @internal
 */
export function sign(seed: Uint8Array, digest: Uint8Array) {
    const {publicKey, secretKey} = ml_dsa87.keygen(seed)
    try {
        const signature = ml_dsa87.sign(digest, secretKey, {context})
        const data = new Uint8Array(signatureDataSize)
        data.set(publicKey)
        data.set(signature, publicKeySize)
        return data
    } finally {
        secretKey.fill(0)
    }
}

/**
 * Verify the signature and require its embedded key to match the supplied key.
 * @internal
 */
export function verify(data: Uint8Array, digest: Uint8Array, publicKey: Uint8Array) {
    if (data.length !== signatureDataSize || publicKey.length !== publicKeySize) {
        return false
    }
    if (!arrayEquals(data.subarray(0, publicKeySize), publicKey)) {
        return false
    }
    try {
        return ml_dsa87.verify(data.subarray(publicKeySize), digest, publicKey, {context})
    } catch {
        return false
    }
}

/**
 * Verify the signature before returning its embedded public key.
 * @internal
 */
export function recover(data: Uint8Array, digest: Uint8Array) {
    const publicKey = data.subarray(0, publicKeySize)
    if (!verify(data, digest, publicKey)) {
        throw new Error('Invalid ML-DSA-87 signature')
    }
    return publicKey.slice()
}
