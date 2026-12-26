import {ABIEncoder} from '../serializer'

import {BytesType} from './bytes'
import {Checksum256, Checksum256Type} from './checksum'
import {getPQFinalizerFormat} from './finalizer'
import {encodeFinalizerProof, encodeFinalizerPublicKey, finalizerPublicKey} from './finalizer-text'
import {UInt64} from './integer'
import {Name, NameType} from './name'
import {PublicKeyType} from './public-key'

function finalizerKeyData(account: NameType, publicKey: PublicKeyType) {
    return {
        finalizer_name: Name.from(account).toString(),
        finalizer_key: encodeFinalizerPublicKey(publicKey),
    }
}

/** Build the data for eosio.system::regfinkey using a full key and a proof of possession. */
export function regfinkey(account: NameType, publicKey: PublicKeyType, proof: BytesType) {
    const key = finalizerPublicKey(publicKey)
    return {
        ...finalizerKeyData(account, key),
        proof_of_possession: encodeFinalizerProof(key.type, proof),
    }
}

/** Build the data for eosio.system::actfinkey. */
export function actfinkey(account: NameType, publicKey: PublicKeyType) {
    return finalizerKeyData(account, publicKey)
}

/** Build the data for eosio.system::delfinkey. */
export function delfinkey(account: NameType, publicKey: PublicKeyType) {
    return finalizerKeyData(account, publicKey)
}

export interface FinalizerPolicyMember {
    /** Registration ID from the finalizer key table. */
    id: string | number | UInt64
    account: NameType
    publicKey: PublicKeyType
}

function registrationId(id: FinalizerPolicyMember['id']): UInt64 {
    if (
        (typeof id === 'number' && !Number.isSafeInteger(id)) ||
        (typeof id === 'string' && !/^[0-9]+$/.test(id))
    ) {
        throw new Error('Invalid finalizer registration ID')
    }
    return UInt64.from(id)
}

/** Hash the exact policy proposed by setfinalgo, ordered by numeric registration ID. */
export function finalizerPolicyDigest(
    current: number,
    target: number,
    members: readonly FinalizerPolicyMember[]
): Checksum256 {
    if (!Number.isInteger(current) || current < 0 || current > 4) {
        throw new Error('Invalid current finalizer format')
    }
    const entries = members.map(({id, account, publicKey}) => ({
        id: registrationId(id),
        description: Name.from(account).toString(),
        key: finalizerPublicKey(publicKey),
    }))
    if (getPQFinalizerFormat(entries.map(({key}) => key)) !== target) {
        throw new Error('Finalizer keys do not match the target format')
    }
    entries.sort((a, b) => a.id.value.cmp(b.id.value))

    const encoder = new ABIEncoder()
    UInt64.from(current).toABI(encoder)
    UInt64.from(target).toABI(encoder)
    UInt64.from(Math.floor((2 * entries.length) / 3) + 1).toABI(encoder)
    encoder.writeVaruint32(entries.length)
    const accounts = new Set<string>()
    const weight = UInt64.from(1)
    for (const [index, entry] of entries.entries()) {
        if (index > 0 && entries[index - 1].id.equals(entry.id)) {
            throw new Error('Duplicate finalizer registration ID')
        }
        if (accounts.has(entry.description)) {
            throw new Error('Duplicate finalizer account')
        }
        accounts.add(entry.description)
        encoder.writeString(entry.description)
        weight.toABI(encoder)
        entry.key.data.toABI(encoder)
    }
    return Checksum256.hash(encoder.getData())
}

/** Build the data for eosio.system::setfinalgo with a PQ target. */
export function setfinalgo(algorithm: number, policyDigest: Checksum256Type) {
    if (!Number.isInteger(algorithm) || algorithm < 1 || algorithm > 4) {
        throw new Error('Invalid PQ finalizer format')
    }
    return {algorithm, policy_digest: Checksum256.from(policyDigest).hexString}
}
