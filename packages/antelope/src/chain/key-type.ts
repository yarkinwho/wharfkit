/** Supported Antelope/EOSIO key types. */
export enum KeyType {
    K1 = 'K1',
    R1 = 'R1',
    WA = 'WA',
    MLDSA87 = 'MLDSA87',
    FALCON1024 = 'FALCON1024',
    MLDSA65 = 'MLDSA65',
    FALCON512 = 'FALCON512',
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
}
