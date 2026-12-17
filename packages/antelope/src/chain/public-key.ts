import {ABIDecoder} from '../serializer/decoder'
import {ABIEncoder} from '../serializer/encoder'
import {ABISerializableObject} from '../serializer/serializable'

import {Base58} from '../base58'
import * as pq from '../crypto/pq'
import {isInstanceOf} from '../utils'

import {Bytes, Checksum256, Checksum512, KeyType} from '../'

export type PublicKeyType = PublicKey | string | {type: string; compressed: Uint8Array}

export class PublicKey implements ABISerializableObject {
    static abiName = 'public_key'

    /** Type, e.g. `K1` */
    type: KeyType
    /** Encoded public key data; a compressed point for K1/R1. */
    data: Bytes

    /** Create PublicKey object from representing types. */
    static from(value: PublicKeyType) {
        if (isInstanceOf(value, PublicKey)) {
            return value
        }
        if (typeof value === 'object' && value.type && value.compressed) {
            return new PublicKey(KeyType.from(value.type), new Bytes(value.compressed))
        }
        if (typeof value !== 'string') {
            throw new Error('Invalid public key')
        }
        if (value.startsWith('PUB_')) {
            const parts = value.split('_')
            if (parts.length !== 3) {
                throw new Error('Invalid public key string')
            }
            const type = KeyType.from(parts[1])
            if (KeyType.isKeyId(type)) {
                return new PublicKey(type, pq.decode(type, parts[2], keyIdFormat(type).size))
            }
            const scheme = pq.schemeFor(type)
            const size = type === KeyType.K1 || type === KeyType.R1 ? 33 : undefined
            const data = scheme
                ? pq.decode(type, parts[2], scheme.publicKeySize)
                : Base58.decodeRipemd160Check(parts[2], size, type)
            return new PublicKey(type, data)
        } else if (value.startsWith('EOS') || value.length >= 50) {
            // Legacy EOS key; leading zero bytes shorten the encoding, e.g. the null key
            const encoded = value.startsWith('EOS') ? value.slice(3) : value.slice(-50)
            const data = Base58.decodeRipemd160Check(encoded, 33)
            return new PublicKey(KeyType.K1, data)
        } else {
            throw new Error('Invalid public key string')
        }
    }

    /** @internal */
    static fromABI(decoder: ABIDecoder) {
        const type = KeyType.from(decoder.readByte())
        if (KeyType.isKeyId(type)) {
            return new PublicKey(type, new Bytes(decoder.readArray(keyIdFormat(type).size)))
        }
        const scheme = pq.schemeFor(type)
        if (scheme) {
            return new PublicKey(type, new Bytes(decoder.readArray(scheme.publicKeySize)))
        }
        if (type == KeyType.WA) {
            const startPos = decoder.getPosition()
            decoder.advance(33) // key_data
            decoder.advance(1) // user presence
            decoder.advance(decoder.readVaruint32()) // rpid
            const len = decoder.getPosition() - startPos
            decoder.setPosition(startPos)
            const data = Bytes.from(decoder.readArray(len))
            return new PublicKey(KeyType.WA, data)
        }
        return new PublicKey(type, new Bytes(decoder.readArray(33)))
    }

    /** @internal */
    constructor(type: KeyType, data: Bytes) {
        validatePublicKey(type, data)
        this.type = type
        this.data = data
    }

    /**
     * Returns public key bytes, including the core 33-byte point for WebAuthn.
     * This is suitable for cryptographic operations like verification.
     */
    getCompressedKeyBytes(): Uint8Array {
        if (KeyType.isKeyId(this.type)) {
            throw new Error('A permission key ID does not contain a public key')
        }
        return this.type === KeyType.WA ? this.data.array.slice(0, 33) : this.data.array
    }

    /** Derive the permission reference for a full PQ key, or return an existing reference. */
    toKeyId(): PublicKey {
        validatePublicKey(this.type, this.data)
        if (KeyType.isKeyId(this.type)) {
            return this
        }
        const scheme = pq.schemeFor(this.type)
        if (!scheme) {
            throw new Error('Only PQ keys have permission key IDs')
        }
        const {tag, hash} = keyIdFormat(scheme.keyIdType)
        const message = Bytes.from('Antelope-KeyID-v1', 'utf8')
            .appending([KeyType.indexFor(this.type), tag])
            .appending(this.data)
        return new PublicKey(scheme.keyIdType, Bytes.from([tag]).appending(hash(message)))
    }

    /** Match a permission key with its full public key in either direction. */
    matches(other: PublicKeyType): boolean {
        const key = PublicKey.from(other)
        if (this.type === key.type) {
            return this.equals(key)
        }
        if (pq.schemeFor(this.type)?.keyIdType === key.type) {
            return this.toKeyId().equals(key)
        }
        if (pq.schemeFor(key.type)?.keyIdType === this.type) {
            return this.equals(key.toKeyId())
        }
        return false
    }

    equals(other: PublicKeyType) {
        const otherKey = PublicKey.from(other)
        return this.type === otherKey.type && this.data.equals(otherKey.data)
    }

    /** Compare with another key using the ordering nodeos enforces on authority keys. */
    compare(other: PublicKeyType): number {
        const otherKey = PublicKey.from(other)
        const type = KeyType.indexFor(this.type)
        const otherType = KeyType.indexFor(otherKey.type)
        if (type !== otherType) {
            return type < otherType ? -1 : 1
        }
        if (this.type === KeyType.WA) {
            return compareWebAuthn(this.data.array, otherKey.data.array)
        }
        return compareBytes(this.data.array, otherKey.data.array)
    }

    /**
     * Return Antelope/EOSIO legacy (`EOS<base58data>`) formatted key.
     * @throws If the key type isn't `K1`
     */
    toLegacyString(prefix = 'EOS') {
        if (this.type !== KeyType.K1) {
            throw new Error('Unable to create legacy formatted string for non-K1 key')
        }
        return `${prefix}${Base58.encodeRipemd160Check(this.data)}`
    }

    /** Return key in modern Antelope/EOSIO format (`PUB_<type>_<base58data>`) */
    toString() {
        validatePublicKey(this.type, this.data)
        return `PUB_${this.type}_${Base58.encodeRipemd160Check(this.data, this.type)}`
    }

    /** @internal */
    toABI(encoder: ABIEncoder) {
        validatePublicKey(this.type, this.data)
        encoder.writeByte(KeyType.indexFor(this.type))
        encoder.writeArray(this.data.array)
    }

    /** @internal */
    toJSON() {
        return this.toString()
    }
}

// The hash tag is part of the encoded key ID. Each parameter set permits one hash.
function keyIdFormat(type: KeyType) {
    switch (type) {
        case KeyType.MLDSA87ID:
        case KeyType.FALCON1024ID:
            return {tag: 1, size: 65, hash: Checksum512.hash}
        case KeyType.MLDSA65ID:
        case KeyType.FALCON512ID:
            return {tag: 0, size: 33, hash: Checksum256.hash}
        default:
            throw new Error('Invalid permission key ID type')
    }
}

function validatePublicKey(type: KeyType, data: Bytes) {
    if (KeyType.isKeyId(type)) {
        const {tag, size} = keyIdFormat(type)
        if (data.length !== size || data.array[0] !== tag) {
            throw new Error('Invalid permission key ID')
        }
        return
    }
    const scheme = pq.schemeFor(type)
    if (scheme) {
        pq.validatePublicKey(scheme, data.array)
    }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const length = Math.min(a.length, b.length)
    for (let i = 0; i < length; i++) {
        if (a[i] !== b[i]) {
            return a[i] < b[i] ? -1 : 1
        }
    }
    if (a.length === b.length) {
        return 0
    }
    return a.length < b.length ? -1 : 1
}

function compareWebAuthn(a: Uint8Array, b: Uint8Array): number {
    // fc compares (key, user presence, rpid) as a tuple, the rpid as a string.
    const prefix = compareBytes(a.subarray(0, 34), b.subarray(0, 34))
    if (prefix !== 0) {
        return prefix
    }
    return compareBytes(readRpid(a), readRpid(b))
}

function readRpid(data: Uint8Array): Uint8Array {
    // Skip the varuint32 that length-prefixes the rpid on the wire.
    let offset = 34
    while (data[offset] & 0x80) {
        offset++
    }
    return data.subarray(offset + 1)
}
