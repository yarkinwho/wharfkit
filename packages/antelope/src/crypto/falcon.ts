import {KeyType} from '../chain/key-type'
import {PrivateKey} from '../chain/private-key'
import {PublicKey} from '../chain/public-key'

function falconKeys(type: KeyType) {
    return {
        /** Encode the complete private key for native import. */
        generate() {
            const key = PrivateKey.generate(type)
            try {
                return {privateKey: String(key), publicKey: String(key.toPublic())}
            } finally {
                key.data.array.fill(0)
            }
        },

        /** Derive the public key from an encoded private key. */
        getPublicKey(privateKey: string) {
            if (!privateKey.startsWith(`PVT_${type}_`)) {
                throw new Error('Invalid Falcon private key')
            }
            const key = PrivateKey.from(privateKey)
            try {
                return String(key.toPublic())
            } finally {
                key.data.array.fill(0)
            }
        },

        /** Decode the raw public key. */
        decodePublicKey(publicKey: string) {
            if (!publicKey.startsWith(`PUB_${type}_`)) {
                throw new Error('Invalid Falcon public key')
            }
            return PublicKey.from(publicKey).data
        },
    }
}

/** Text helpers for Falcon-1024 keys. */
export const Falcon1024 = falconKeys(KeyType.FALCON1024)

/** Text helpers for Falcon-512 keys. */
export const Falcon512 = falconKeys(KeyType.FALCON512)
