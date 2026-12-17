import {falcon1024padded} from '@noble/post-quantum/falcon.js'

import {Base58} from '../base58'
import {Bytes} from '../chain/bytes'
import {arrayEquals} from '../utils'

export const privateKeySize = 2305
export const publicKeySize = 1793
export const signatureSize = 1280
export const signatureDataSize = publicKeySize + signatureSize

const suffix = 'FALCON1024'
const privatePrefix = 'PVT_FALCON1024_'
const publicPrefix = 'PUB_FALCON1024_'
const signaturePrefix = 'SIG_FALCON1024_'
const digestDomain = new TextEncoder().encode('Antelope-Falcon1024-Digest-v1')

function decode(text: string, prefix: string, size: number): Bytes {
    const maxLength = Math.floor(((size + 4) * 138) / 100) + 1
    if (!text.startsWith(prefix) || text.length > prefix.length + maxLength) {
        throw new Error('Invalid Falcon-1024 encoding')
    }
    const encoded = text.slice(prefix.length)
    if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(encoded)) {
        throw new Error('Invalid Falcon-1024 encoding')
    }
    const data = Base58.decodeRipemd160Check(encoded, undefined, suffix)
    if (data.length !== size) {
        data.array.fill(0)
        throw new Error('Invalid Falcon-1024 encoding')
    }
    return data
}

/** @internal */
export function decodePrivateKey(privateKey: string): Uint8Array {
    let data: Uint8Array | undefined
    try {
        data = decode(privateKey, privatePrefix, privateKeySize).array
        // Decode all three private polynomials and check that f is invertible.
        getPublic(data)
        return data
    } catch (error) {
        data?.fill(0)
        // Base58 checksum errors may contain the decoded private key.
        if (error instanceof Base58.DecodingError) {
            error.info.data?.fill(0)
        }
        throw new Error('Invalid Falcon-1024 private key')
    }
}

// Public keys contain 1024 big-endian 14-bit coefficients modulo 12289.
// Check these before accepting an authority, even when there is no signature yet.
export function validatePublicKey(data: Uint8Array) {
    if (data.length !== publicKeySize || data[0] !== 0x0a) {
        throw new Error('Invalid Falcon-1024 public key')
    }
    let bits = 0
    let value = 0
    for (let i = 1; i < data.length; i++) {
        value = (value << 8) | data[i]
        bits += 8
        if (bits >= 14) {
            bits -= 14
            if (((value >>> bits) & 0x3fff) >= 12289) {
                throw new Error('Invalid Falcon-1024 public key coefficient')
            }
        }
    }
}

/** @internal */
export function generate() {
    return falcon1024padded.keygen().secretKey
}

/** @internal */
export function getPublic(secretKey: Uint8Array) {
    return falcon1024padded.getPublicKey(secretKey)
}

/** @internal */
export function decodePublicBytes(text: string) {
    return decode(text, publicPrefix, publicKeySize)
}

/** @internal */
export function decodeSignature(text: string) {
    return decode(text, signaturePrefix, signatureDataSize)
}

function signingMessage(digest: Uint8Array) {
    return Bytes.from(digestDomain).appending(digest).array
}

/** Sign the domain-separated digest and embed the full public key. */
export function sign(secretKey: Uint8Array, digest: Uint8Array) {
    const data = new Uint8Array(signatureDataSize)
    data.set(getPublic(secretKey))
    data.set(falcon1024padded.sign(signingMessage(digest), secretKey), publicKeySize)
    return data
}

/** @internal */
export function verify(data: Uint8Array, digest: Uint8Array, publicKey: Uint8Array) {
    if (data.length !== signatureDataSize || publicKey.length !== publicKeySize) {
        return false
    }
    if (!arrayEquals(data.subarray(0, publicKeySize), publicKey)) {
        return false
    }
    return falcon1024padded.verify(data.subarray(publicKeySize), signingMessage(digest), publicKey)
}

/** Verify the padded signature before returning its embedded public key. */
export function recover(data: Uint8Array, digest: Uint8Array) {
    const publicKey = data.subarray(0, publicKeySize)
    if (!verify(data, digest, publicKey)) {
        throw new Error('Invalid Falcon-1024 signature')
    }
    return publicKey.slice()
}

/** Text helpers for Falcon-1024 keys. */
export namespace Falcon1024 {
    /** Encode the complete private key for native import. */
    export function generate() {
        const {secretKey, publicKey} = falcon1024padded.keygen()
        try {
            return {
                privateKey: privatePrefix + Base58.encodeRipemd160Check(secretKey, suffix),
                publicKey: publicPrefix + Base58.encodeRipemd160Check(publicKey, suffix),
            }
        } finally {
            secretKey.fill(0)
        }
    }

    /** Derive the public key from an encoded private key. */
    export function getPublicKey(privateKey: string): string {
        const secretKey = decodePrivateKey(privateKey)
        try {
            const publicKey = falcon1024padded.getPublicKey(secretKey)
            return publicPrefix + Base58.encodeRipemd160Check(publicKey, suffix)
        } finally {
            secretKey.fill(0)
        }
    }

    /** Decode the raw public key. */
    export function decodePublicKey(publicKey: string): Bytes {
        const data = decodePublicBytes(publicKey)
        validatePublicKey(data.array)
        return data
    }
}
