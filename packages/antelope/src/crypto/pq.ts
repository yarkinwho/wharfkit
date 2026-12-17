import {randomBytes} from '@noble/hashes/utils.js'
import {falcon1024padded, falcon512padded} from '@noble/post-quantum/falcon.js'
import {ml_dsa65, ml_dsa87} from '@noble/post-quantum/ml-dsa.js'

import {Base58} from '../base58'
import {Bytes} from '../chain/bytes'
import {KeyType} from '../chain/key-type'
import {arrayEquals} from '../utils'

/** Fixed wire sizes for one parameter set. ML-DSA private keys store only the seed. */
export interface Scheme {
    name: string
    keyIdType: KeyType
    algorithm: typeof ml_dsa87 | typeof falcon1024padded
    domain: Uint8Array
    privateKeySize: number
    publicKeySize: number
    signatureSize: number
    logN?: number
}

const encoder = new TextEncoder()
const schemes: Partial<Record<KeyType, Scheme>> = {
    [KeyType.MLDSA87]: {
        keyIdType: KeyType.MLDSA87ID,
        name: 'ML-DSA-87',
        algorithm: ml_dsa87,
        domain: encoder.encode('Antelope-MLDSA87-Digest-v1'),
        privateKeySize: 32,
        publicKeySize: 2592,
        signatureSize: 4627,
    },
    [KeyType.FALCON1024]: {
        keyIdType: KeyType.FALCON1024ID,
        name: 'Falcon-1024',
        algorithm: falcon1024padded,
        domain: encoder.encode('Antelope-Falcon1024-Digest-v1'),
        privateKeySize: 2305,
        publicKeySize: 1793,
        signatureSize: 1280,
        logN: 10,
    },
    [KeyType.MLDSA65]: {
        keyIdType: KeyType.MLDSA65ID,
        name: 'ML-DSA-65',
        algorithm: ml_dsa65,
        domain: encoder.encode('Antelope-MLDSA65-Digest-v1'),
        privateKeySize: 32,
        publicKeySize: 1952,
        signatureSize: 3309,
    },
    [KeyType.FALCON512]: {
        keyIdType: KeyType.FALCON512ID,
        name: 'Falcon-512',
        algorithm: falcon512padded,
        domain: encoder.encode('Antelope-Falcon512-Digest-v1'),
        privateKeySize: 1281,
        publicKeySize: 897,
        signatureSize: 666,
        logN: 9,
    },
}

export function schemeFor(type: KeyType) {
    return schemes[type]
}

/** Decode a fixed-width payload without accepting padding or text aliases. */
export function decode(type: KeyType, encoded: string, size: number) {
    const maxLength = Math.floor(((size + 4) * 138) / 100) + 1
    if (encoded.length > maxLength || !/^[1-9A-HJ-NP-Za-km-z]+$/.test(encoded)) {
        throw new Error(`Invalid ${type} encoding`)
    }
    const data = Base58.decodeRipemd160Check(encoded, undefined, type)
    if (data.length !== size || Base58.encodeRipemd160Check(data, type) !== encoded) {
        data.array.fill(0)
        throw new Error(`Invalid ${type} encoding`)
    }
    return data
}

export function validatePrivateKey(scheme: Scheme, data: Uint8Array) {
    if (data.length !== scheme.privateKeySize || (scheme.logN && data[0] !== 0x50 + scheme.logN)) {
        throw new Error(`Invalid ${scheme.name} private key`)
    }
}

export function decodePrivateKey(type: KeyType, scheme: Scheme, encoded: string) {
    let data: Bytes | undefined
    try {
        data = decode(type, encoded, scheme.privateKeySize)
        if (scheme.logN) {
            // Decode all three Falcon private polynomials and check that f is invertible.
            scheme.algorithm.getPublicKey(data.array)
        }
        return data
    } catch (error) {
        data?.array.fill(0)
        // Base58 checksum errors may contain the decoded private key.
        if (error instanceof Base58.DecodingError) {
            error.info.data?.fill(0)
        }
        throw new Error(`Invalid ${scheme.name} private key`)
    }
}

export function validatePublicKey(scheme: Scheme, data: Uint8Array) {
    if (data.length !== scheme.publicKeySize || (scheme.logN && data[0] !== scheme.logN)) {
        throw new Error(`Invalid ${scheme.name} public key`)
    }
    if (!scheme.logN) {
        return
    }
    // Falcon public keys contain big-endian 14-bit coefficients modulo 12289.
    let bits = 0
    let value = 0
    for (let i = 1; i < data.length; i++) {
        value = (value << 8) | data[i]
        bits += 8
        if (bits >= 14) {
            bits -= 14
            if (((value >>> bits) & 0x3fff) >= 12289) {
                throw new Error(`Invalid ${scheme.name} public key coefficient`)
            }
        }
    }
}

export function generate(scheme: Scheme) {
    return scheme.logN ? scheme.algorithm.keygen().secretKey : randomBytes(scheme.privateKeySize)
}

export function getPublic(scheme: Scheme, key: Uint8Array) {
    if (scheme.logN) {
        return scheme.algorithm.getPublicKey(key)
    }
    const {publicKey, secretKey} = scheme.algorithm.keygen(key)
    try {
        return publicKey.slice()
    } finally {
        secretKey.fill(0)
    }
}

/** Sign the transaction digest and embed the full public key. */
export function sign(scheme: Scheme, key: Uint8Array, digest: Uint8Array) {
    const {algorithm, domain, publicKeySize, signatureSize} = scheme
    const data = new Uint8Array(publicKeySize + signatureSize)
    if (scheme.logN) {
        // Falcon has no context parameter. Include the domain in the signed bytes.
        data.set(algorithm.getPublicKey(key))
        data.set(algorithm.sign(Bytes.from(domain).appending(digest).array, key), publicKeySize)
    } else {
        const {publicKey, secretKey} = algorithm.keygen(key)
        try {
            data.set(publicKey)
            data.set(algorithm.sign(digest, secretKey, {context: domain}), publicKeySize)
        } finally {
            secretKey.fill(0)
        }
    }
    return data
}

/** Verify the signature and require its embedded key to match the supplied key. */
export function verify(
    scheme: Scheme,
    data: Uint8Array,
    digest: Uint8Array,
    publicKey: Uint8Array
) {
    const {algorithm, domain, publicKeySize, signatureSize} = scheme
    if (data.length !== publicKeySize + signatureSize || publicKey.length !== publicKeySize) {
        return false
    }
    if (!arrayEquals(data.subarray(0, publicKeySize), publicKey)) {
        return false
    }
    const signature = data.subarray(publicKeySize)
    try {
        if (scheme.logN) {
            const message = Bytes.from(domain).appending(digest)
            return algorithm.verify(signature, message.array, publicKey)
        }
        return algorithm.verify(signature, digest, publicKey, {context: domain})
    } catch {
        return false
    }
}

/** Verify the signature before returning its embedded public key. */
export function recover(scheme: Scheme, data: Uint8Array, digest: Uint8Array) {
    const publicKey = data.subarray(0, scheme.publicKeySize)
    if (!verify(scheme, data, digest, publicKey)) {
        throw new Error(`Invalid ${scheme.name} signature`)
    }
    return publicKey.slice()
}
