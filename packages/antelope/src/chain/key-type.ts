/** Supported Antelope/EOSIO key types. */
export enum KeyType {
    K1 = 'K1',
    R1 = 'R1',
    WA = 'WA',
    MLDSA87 = 'MLDSA87',
    FALCON1024 = 'FALCON1024',
}

export namespace KeyType {
    export function indexFor(value: KeyType) {
        switch (value) {
            case KeyType.K1:
                return 0
            case KeyType.R1:
                return 1
            case KeyType.WA:
                return 2
            case KeyType.MLDSA87:
                return 3
            case KeyType.FALCON1024:
                return 4
            default:
                throw new Error(`Unknown curve type: ${value}`)
        }
    }
    export function from(value: number | string) {
        let index: number
        if (typeof value !== 'number') {
            index = KeyType.indexFor(value as KeyType)
        } else {
            index = value
        }
        switch (index) {
            case 0:
                return KeyType.K1
            case 1:
                return KeyType.R1
            case 2:
                return KeyType.WA
            case 3:
                return KeyType.MLDSA87
            case 4:
                return KeyType.FALCON1024
            default:
                throw new Error('Unknown curve type')
        }
    }
}
