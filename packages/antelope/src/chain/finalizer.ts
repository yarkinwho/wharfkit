import {schemeFor} from '../crypto/pq'
import {Serializer} from '../serializer'

import {Bytes, BytesType} from './bytes'
import {Checksum256, Checksum256Type} from './checksum'
import {KeyType} from './key-type'
import {Name, NameType} from './name'
import {PrivateKey, PrivateKeyType} from './private-key'
import {PublicKey, PublicKeyType} from './public-key'

const encoder = new TextEncoder()
const proofDomains: Partial<Record<KeyType, Uint8Array>> = {
    [KeyType.MLDSA87]: encoder.encode('Antelope-MLDSA87-Finalizer-PoP-v1'),
    [KeyType.FALCON1024]: encoder.encode('Antelope-Falcon1024-Finalizer-PoP-v1'),
}

function proofParameters(type: KeyType) {
    const scheme = schemeFor(type)
    const domain = proofDomains[type]
    if (!scheme || !domain) {
        throw new Error('Finalizer proofs require a full PQ key')
    }
    return {scheme, domain}
}

function proofDigest(publicKey: Bytes, chainId: Checksum256Type, account: NameType) {
    const message = Bytes.from(Checksum256.from(chainId).array)
        .appending(Serializer.encode({object: Name.from(account)}))
        .appending(publicKey)
    return Checksum256.hash(message)
}

/** Sign a proof of possession bound to an ML-DSA finalizer key, chain, and account. */
export function signFinalizerProof(
    privateKey: PrivateKeyType,
    chainId: Checksum256Type,
    account: NameType
): Bytes {
    const key = PrivateKey.from(privateKey)
    try {
        const {scheme, domain} = proofParameters(key.type)
        if (scheme.logN) {
            throw new Error('Finalizer proofs require ML-DSA')
        }
        const {publicKey, secretKey} = scheme.algorithm.keygen(key.data.array)
        try {
            const digest = proofDigest(Bytes.from(publicKey), chainId, account)
            return Bytes.from(scheme.algorithm.sign(digest.array, secretKey, {context: domain}))
        } finally {
            secretKey.fill(0)
        }
    } finally {
        if (typeof privateKey === 'string') {
            key.data.array.fill(0)
        }
    }
}

/** Verify an ML-DSA proof against the chain and account used for registration. */
export function verifyFinalizerProof(
    publicKey: PublicKeyType,
    proof: BytesType,
    chainId: Checksum256Type,
    account: NameType
): boolean {
    try {
        const key = PublicKey.from(publicKey)
        const {scheme, domain} = proofParameters(key.type)
        const signature = Bytes.from(proof)
        if (scheme.logN || signature.length !== scheme.signatureSize) {
            return false
        }
        const digest = proofDigest(key.data, chainId, account)
        return scheme.algorithm.verify(signature.array, digest.array, key.data.array, {
            context: domain,
        })
    } catch {
        return false
    }
}

function falconProofMessage(key: PublicKey, chainId: Checksum256Type, account: NameType) {
    const {scheme, domain} = proofParameters(key.type)
    if (!scheme.logN) {
        throw new Error('Finalizer proofs require Falcon')
    }
    // Falcon has no context parameter. Include the domain in the signed bytes.
    const message = Bytes.from(domain).appending(proofDigest(key.data, chainId, account))
    return {scheme, message}
}

/** Sign a padded Falcon proof for a finalizer registration. */
export function signFalconFinalizerProof(
    privateKey: PrivateKeyType,
    chainId: Checksum256Type,
    account: NameType
): Bytes {
    const key = PrivateKey.from(privateKey)
    try {
        const {scheme, message} = falconProofMessage(key.toPublic(), chainId, account)
        return Bytes.from(scheme.algorithm.sign(message.array, key.data.array))
    } finally {
        // Only clear temporary keys decoded from text. The caller owns typed keys.
        if (typeof privateKey === 'string') {
            key.data.array.fill(0)
        }
    }
}

/** Verify a Falcon proof bound to the finalizer key, chain, and account. */
export function verifyFalconFinalizerProof(
    publicKey: PublicKeyType,
    proof: BytesType,
    chainId: Checksum256Type,
    account: NameType
): boolean {
    try {
        const key = PublicKey.from(publicKey)
        const {scheme, message} = falconProofMessage(key, chainId, account)
        const signature = Bytes.from(proof)
        if (signature.length !== scheme.signatureSize) {
            return false
        }
        return scheme.algorithm.verify(signature.array, message.array, key.data.array)
    } catch {
        return false
    }
}
