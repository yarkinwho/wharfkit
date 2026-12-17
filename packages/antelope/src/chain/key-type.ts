/** Supported Antelope/EOSIO key types. */
export enum KeyType {
    K1 = 'K1',
    R1 = 'R1',
    WA = 'WA',
    MLDSA87 = 'MLDSA87',
    FALCON1024 = 'FALCON1024',
    MLDSA65 = 'MLDSA65',
    FALCON512 = 'FALCON512',
    MLDSA87ID = 'MLDSA87ID',
    FALCON1024ID = 'FALCON1024ID',
    MLDSA65ID = 'MLDSA65ID',
    FALCON512ID = 'FALCON512ID',
}

// The index is the variant tag in the ABI.
const keyTypes = [
    KeyType.K1,
    KeyType.R1,
    KeyType.WA,
    KeyType.MLDSA87,
    KeyType.FALCON1024,
    KeyType.MLDSA65,
    KeyType.FALCON512,
    KeyType.MLDSA87ID,
    KeyType.FALCON1024ID,
    KeyType.MLDSA65ID,
    KeyType.FALCON512ID,
]

export namespace KeyType {
    export function indexFor(value: KeyType) {
        const index = keyTypes.indexOf(value)
        if (index < 0) {
            throw new Error(`Unknown curve type: ${value}`)
        }
        return index
    }

    export function from(value: number | string): KeyType {
        const index = typeof value === 'number' ? value : keyTypes.indexOf(value as KeyType)
        if (!keyTypes[index]) {
            throw new Error('Unknown curve type')
        }
        return keyTypes[index]
    }

    /** Key IDs are valid only as public key references in permissions. */
    export function isKeyId(type: KeyType): boolean {
        return (
            type === KeyType.MLDSA87ID ||
            type === KeyType.FALCON1024ID ||
            type === KeyType.MLDSA65ID ||
            type === KeyType.FALCON512ID
        )
    }

    /** @internal */
    export function signingType(value: number | string): KeyType {
        const type = from(value)
        if (isKeyId(type)) {
            throw new Error('A permission key ID cannot be used for signing')
        }
        return type
    }
}
