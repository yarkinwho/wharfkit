import {falcon1024padded} from '@noble/post-quantum/falcon.js'

import {Base58} from '../base58'
import {Bytes} from '../chain/bytes'

const suffix = 'FALCON1024'
const privatePrefix = 'PVT_FALCON1024_'
const publicPrefix = 'PUB_FALCON1024_'

function decode(text: string, prefix: string, size: number, header: number): Bytes {
    const maxLength = Math.floor(((size + 4) * 138) / 100) + 1
    if (!text.startsWith(prefix) || text.length > prefix.length + maxLength) {
        throw new Error('Invalid Falcon-1024 encoding')
    }
    const encoded = text.slice(prefix.length)
    if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(encoded)) {
        throw new Error('Invalid Falcon-1024 encoding')
    }
    const data = Base58.decodeRipemd160Check(encoded, undefined, suffix)
    if (data.length !== size || data.array[0] !== header) {
        throw new Error('Invalid Falcon-1024 key')
    }
    return data
}

/** @internal */
export function decodePrivateKey(privateKey: string): Uint8Array {
    try {
        return decode(privateKey, privatePrefix, 2305, 0x5a).array
    } catch {
        // Base58 checksum errors may contain the decoded private key.
        throw new Error('Invalid Falcon-1024 private key')
    }
}

/** Falcon-1024 finalizer keys are separate from transaction keys. */
export namespace Falcon1024 {
    /** Encode the complete private key so it can be imported by a native finalizer. */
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

    /** Derive the finalizer public key from an encoded private key. */
    export function getPublicKey(privateKey: string): string {
        const secretKey = decodePrivateKey(privateKey)
        try {
            const publicKey = falcon1024padded.getPublicKey(secretKey)
            return publicPrefix + Base58.encodeRipemd160Check(publicKey, suffix)
        } finally {
            secretKey.fill(0)
        }
    }

    /** Decode the raw public key for finalizer registration. */
    export function decodePublicKey(publicKey: string): Bytes {
        return decode(publicKey, publicPrefix, 1793, 0x0a)
    }
}
