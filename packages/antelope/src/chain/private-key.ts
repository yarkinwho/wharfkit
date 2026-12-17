import {Base58} from '../base58'
import {isInstanceOf} from '../utils'
import * as falcon1024 from '../crypto/falcon1024'
import * as mldsa87 from '../crypto/mldsa87'

import {getPublic} from '../crypto/get-public'
import {sharedSecret} from '../crypto/shared-secret'
import {sign} from '../crypto/sign'
import {generate} from '../crypto/generate'

import {
    Bytes,
    BytesType,
    Checksum256,
    Checksum256Type,
    Checksum512,
    KeyType,
    PublicKey,
    Signature,
} from '../'

export type PrivateKeyType = PrivateKey | string

export class PrivateKey {
    type: KeyType
    data: Bytes

    /** Create PrivateKey object from representing types. */
    static from(value: PrivateKeyType) {
        if (isInstanceOf(value, PrivateKey)) {
            return value
        } else {
            return this.fromString(value)
        }
    }

    /**
     * Create PrivateKey object from a string representation.
     * Accepts WIF (5...) and Antelope/EOSIO (PVT_...) style private keys.
     */
    static fromString(string: string, ignoreChecksumError = false) {
        try {
            const {type, data} = decodeKey(string)
            if (type !== KeyType.MLDSA87 && this.isAllZero(data)) {
                throw new Error('Invalid private key: All-zero private key is not allowed')
            }
            return new this(type, data)
        } catch (error: any) {
            if (typeof string === 'string' && string.startsWith('PVT_MLDSA87_')) {
                // Base58 errors can contain decoded private data; do not retain their context.
                throw new Error('Invalid ML-DSA-87 private key')
            }
            if (typeof string === 'string' && string.startsWith('PVT_FALCON1024_')) {
                throw new Error('Invalid Falcon-1024 private key')
            }
            error.message = `Invalid private key (${error.message})`
            if (
                ignoreChecksumError &&
                isInstanceOf(error, Base58.DecodingError) &&
                error.code === Base58.ErrorCode.E_CHECKSUM
            ) {
                const type = string.startsWith('PVT_R1') ? KeyType.R1 : KeyType.K1
                const data = new Bytes(error.info.data)
                if (data.length === 33) {
                    data.dropFirst()
                }
                data.zeropad(32, true)
                if (this.isAllZero(data)) {
                    throw new Error('Invalid private key: All-zero private key is not allowed')
                }
                return new this(type, data)
            }
            throw error
        }
    }

    /**
     * Generate new PrivateKey.
     * @throws If a secure random source isn't available.
     */
    static generate(type: KeyType | string) {
        const keyType = KeyType.from(type)
        if (keyType === KeyType.MLDSA87) {
            return new PrivateKey(keyType, new Bytes(mldsa87.generate()))
        }
        if (keyType === KeyType.FALCON1024) {
            return new PrivateKey(keyType, new Bytes(falcon1024.generate()))
        }
        const maxRetries = 3
        let attempts = 0
        let data: Bytes

        do {
            if (attempts >= maxRetries) {
                throw new Error('Failed to generate valid private key: Maximum retries exceeded')
            }
            data = new Bytes(generate(keyType))
            attempts++
        } while (this.isAllZero(data))
        return new PrivateKey(keyType, data)
    }

    /** @internal */
    constructor(type: KeyType, data: Bytes) {
        if ((type === KeyType.K1 || type === KeyType.R1) && data.length !== 32) {
            throw new Error('Invalid private key length')
        }
        if (type === KeyType.MLDSA87 && data.length !== mldsa87.seedSize) {
            throw new Error('Invalid ML-DSA-87 private key length')
        }
        if (type === KeyType.FALCON1024) {
            validateFalconKey(data)
        }
        this.type = type
        this.data = data
    }

    /**
     * Sign message digest using this key.
     * @throws If the key type does not support signing.
     */
    signDigest(digest: Checksum256Type) {
        digest = Checksum256.from(digest)
        if (this.type === KeyType.MLDSA87) {
            return Signature.from({
                type: this.type,
                data: mldsa87.sign(this.data.array, digest.array),
            })
        }
        if (this.type === KeyType.FALCON1024) {
            return Signature.from({
                type: this.type,
                data: falcon1024.sign(this.data.array, digest.array),
            })
        }
        return Signature.from(sign(this.data.array, digest.array, this.type))
    }

    /**
     * Sign message using this key.
     * @throws If the key type does not support signing.
     */
    signMessage(message: BytesType) {
        return this.signDigest(Checksum256.hash(message))
    }

    /**
     * Derive the shared secret between this private key and given public key.
     * The `legacy` option replicates the divergent pre-2.0 x-coordinate derivation.
     * @throws If the key type isn't R1 or K1.
     */
    sharedSecret(publicKey: PublicKey, options?: {legacy?: boolean}) {
        if (this.type === KeyType.MLDSA87 || publicKey.type === KeyType.MLDSA87) {
            throw new Error('ML-DSA-87 does not support shared secrets')
        }
        if (this.type === KeyType.FALCON1024 || publicKey.type === KeyType.FALCON1024) {
            throw new Error('Falcon-1024 does not support shared secrets')
        }
        const shared = sharedSecret(
            this.data.array,
            publicKey.data.array,
            this.type,
            options && options.legacy
        )
        return Checksum512.hash(shared)
    }

    /**
     * Get the corresponding public key.
     * @throws If the key type does not support public key derivation.
     */
    toPublic() {
        let compressed: Uint8Array
        if (this.type === KeyType.MLDSA87) {
            compressed = mldsa87.getPublic(this.data.array)
        } else if (this.type === KeyType.FALCON1024) {
            compressed = falcon1024.getPublic(this.data.array)
        } else {
            compressed = getPublic(this.data.array, this.type)
        }
        return PublicKey.from({compressed, type: this.type})
    }

    /**
     * Return WIF representation of this private key
     * @throws If the key type isn't K1.
     */
    toWif() {
        if (this.type !== KeyType.K1) {
            throw new Error('Unable to generate WIF for non-k1 key')
        }
        return Base58.encodeCheck(Bytes.from([0x80]).appending(this.data))
    }

    static isAllZero(data: Bytes): boolean {
        return data.array.every((byte) => byte === 0)
    }

    /**
     * Return the key in Antelope/EOSIO PVT_<type>_<base58check> format.
     */
    toString() {
        if (this.type === KeyType.MLDSA87 && this.data.length !== mldsa87.seedSize) {
            throw new Error('Invalid ML-DSA-87 private key length')
        }
        if (this.type === KeyType.FALCON1024) {
            validateFalconKey(this.data)
        }
        return `PVT_${this.type}_${Base58.encodeRipemd160Check(this.data, this.type)}`
    }

    toJSON() {
        return this.toString()
    }
}

function validateFalconKey(data: Bytes) {
    if (data.length !== falcon1024.privateKeySize || data.array[0] !== 0x5a) {
        throw new Error('Invalid Falcon-1024 private key')
    }
}

/** @internal */
function decodeKey(value: string) {
    const type = typeof value
    if (type !== 'string') {
        throw new Error(`Expected string, got ${type}`)
    }
    if (value.startsWith('PVT_')) {
        // Antelope/EOSIO format
        const parts = value.split('_')
        if (parts.length !== 3) {
            throw new Error('Invalid PVT format')
        }
        const type = KeyType.from(parts[1])
        if (type === KeyType.MLDSA87) {
            return {type, data: mldsa87.decode(parts[2], mldsa87.seedSize)}
        }
        if (type === KeyType.FALCON1024) {
            return {type, data: new Bytes(falcon1024.decodePrivateKey(value))}
        }
        let size: number | undefined
        switch (type) {
            case KeyType.K1:
            case KeyType.R1:
                size = 32
                break
        }
        const data = Base58.decodeRipemd160Check(parts[2], size, type)
        return {type, data}
    } else {
        // WIF format
        const type = KeyType.K1
        const data = Base58.decodeCheck(value)
        if (data.array[0] !== 0x80) {
            throw new Error('Invalid WIF')
        }
        return {type, data: data.droppingFirst()}
    }
}
