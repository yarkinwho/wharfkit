import {schemeFor, validatePublicKey} from '../crypto/pq'

import {Blob} from './blob'
import {Bytes, BytesType} from './bytes'
import {Checksum160} from './checksum'
import {KeyType} from './key-type'
import {PublicKey, PublicKeyType} from './public-key'

type PayloadKind = 'PUB' | 'POP'

function payloadSize(kind: PayloadKind, type: KeyType) {
    const scheme = schemeFor(type)
    if (!scheme) {
        throw new Error('Expected a full PQ finalizer key type')
    }
    return kind === 'PUB' ? scheme.publicKeySize : scheme.signatureSize
}

function encodePayload(kind: PayloadKind, type: KeyType, data: Bytes) {
    if (data.length !== payloadSize(kind, type)) {
        throw new Error('Invalid finalizer payload length')
    }
    const suffix = kind === 'PUB' ? type : `${type}_POP`
    const input = data.appending(Bytes.from(suffix, 'utf8'))
    const checksum = Checksum160.hash(input).array.subarray(0, 4)
    const bytes = data.appending(checksum).array
    const encoded = btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '')
    return `${kind}_${type}_B64_${encoded}`
}

function decodePayload(kind: PayloadKind, text: string) {
    // The payload can itself contain underscores.
    const header = /^(PUB|POP)_([A-Z0-9]+)_B64_/.exec(text)
    if (!header || header[1] !== kind) {
        throw new Error('Invalid finalizer text prefix')
    }
    const type = KeyType.from(header[2])
    const size = payloadSize(kind, type)
    const encoded = text.slice(header[0].length)
    if (encoded.length !== Math.ceil(((size + 4) * 4) / 3) || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
        throw new Error('Invalid finalizer base64url payload')
    }
    const decoded = Blob.fromString(encoded.replace(/-/g, '+').replace(/_/g, '/'))
    const data = Bytes.from(decoded.array.subarray(0, size))
    // Re-encoding checks both the typed checksum and unused bits in the last character.
    if (encodePayload(kind, type, data) !== text) {
        throw new Error('Invalid finalizer checksum or noncanonical encoding')
    }
    return {type, data}
}

/** Decode a system contract finalizer key into a full Antelope public key. */
export function decodeFinalizerPublicKey(text: string): PublicKey {
    const {type, data} = decodePayload('PUB', text)
    return PublicKey.from({type, compressed: data.array})
}

/** @internal */
export function finalizerPublicKey(value: PublicKeyType): PublicKey {
    if (typeof value === 'string' && value.startsWith('PUB_') && value.includes('_B64_')) {
        return decodeFinalizerPublicKey(value)
    }
    const key = PublicKey.from(value)
    const scheme = schemeFor(key.type)
    if (!scheme) {
        throw new Error('Expected a full PQ finalizer public key')
    }
    validatePublicKey(scheme, key.data.array)
    return key
}

/** Encode a full PQ public key for finalizer actions without changing its transaction encoding. */
export function encodeFinalizerPublicKey(publicKey: PublicKeyType): string {
    const key = finalizerPublicKey(publicKey)
    return encodePayload('PUB', key.type, key.data)
}

/** Decode a registration proof. Verification also requires the chain, account and public key. */
export function decodeFinalizerProof(text: string): {type: KeyType; proof: Bytes} {
    const {type, data} = decodePayload('POP', text)
    return {type, proof: data}
}

/** @internal */
export function finalizerProofBytes(type: KeyType, proof: BytesType): Bytes {
    if (typeof proof === 'string' && proof.startsWith('POP_')) {
        const decoded = decodeFinalizerProof(proof)
        if (decoded.type !== type) {
            throw new Error('Finalizer key and proof types do not match')
        }
        return decoded.proof
    }
    return Bytes.from(proof)
}

/** Encode a raw finalizer proof of possession using its parameter-specific checksum. */
export function encodeFinalizerProof(type: KeyType, proof: BytesType): string {
    return encodePayload('POP', type, finalizerProofBytes(type, proof))
}
