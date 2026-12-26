import {assert} from 'chai'
import {ripemd160} from '@noble/hashes/legacy.js'

import {
    actfinkey,
    Base58,
    Blob,
    Bytes,
    Checksum256,
    decodeFinalizerProof,
    decodeFinalizerPublicKey,
    delfinkey,
    encodeFinalizerProof,
    encodeFinalizerPublicKey,
    finalizerPolicyDigest,
    getPQFinalizerFormat,
    KeyType,
    Name,
    PrivateKey,
    PublicKey,
    regfinkey,
    Serializer,
    setfinalgo,
    signFalconFinalizerProof,
    signFinalizerProof,
    Struct,
    UInt64,
    verifyFalconFinalizerProof,
    verifyFinalizerProof,
} from '$lib'

const chainId = 'ab'.repeat(32)
const account = 'alice'

function payload(text: string, prefix: string) {
    assert.isTrue(text.startsWith(prefix))
    const encoded = text.slice(prefix.length)
    assert.match(encoded, /^[A-Za-z0-9_-]+$/)
    return Blob.fromString(encoded.replace(/-/g, '+').replace(/_/g, '/')).array
}

function checkCanonical(text: string, prefix: string, decode: (text: string) => unknown) {
    const encoded = text.slice(prefix.length)
    for (const invalid of [
        text + '=',
        text + '\n',
        text.slice(0, -1),
        prefix + '+' + encoded.slice(1),
        prefix + '/' + encoded.slice(1),
        prefix + ' ' + encoded.slice(1),
        prefix + (encoded[0] === 'A' ? 'B' : 'A') + encoded.slice(1),
    ]) {
        assert.throws(() => decode(invalid))
    }
    if (encoded.length % 4 !== 0) {
        // Set an unused bit. Permissive decoders produce the same bytes for these two strings.
        const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        const last = chars.indexOf(encoded[encoded.length - 1])
        const alias = text.slice(0, -1) + chars[last ^ 1]
        assert.deepEqual(payload(alias, prefix), payload(text, prefix))
        assert.throws(() => decode(alias))
    }
}

for (const [type, format, sign, verify] of [
    [KeyType.MLDSA87, 1, signFinalizerProof, verifyFinalizerProof],
    [KeyType.FALCON1024, 2, signFalconFinalizerProof, verifyFalconFinalizerProof],
    [KeyType.MLDSA65, 3, signFinalizerProof, verifyFinalizerProof],
    [KeyType.FALCON512, 4, signFalconFinalizerProof, verifyFalconFinalizerProof],
] as const) {
    suite(`${type} finalizer action text`, function () {
        this.slow(1000)
        this.timeout(30000)

        const pubPrefix = `PUB_${type}_B64_`
        const popPrefix = `POP_${type}_B64_`
        let publicKey: PublicKey
        let proof: Bytes
        let pub: string
        let pop: string

        suiteSetup(function () {
            const key = PrivateKey.generate(type)
            publicKey = key.toPublic()
            proof = sign(key, chainId, account)
            pub = encodeFinalizerPublicKey(publicKey)
            pop = encodeFinalizerProof(type, proof)
        })

        test('preserves the public key checksum and separates the proof checksum', function () {
            const base58 = String(publicKey)
            const checkedKey = Base58.decode(base58.slice(`PUB_${type}_`.length))
            assert.deepEqual(payload(pub, pubPrefix), checkedKey.array)
            assert.equal(encodeFinalizerPublicKey(base58), pub)
            assert.isTrue(decodeFinalizerPublicKey(pub).equals(publicKey))
            assert.equal(String(decodeFinalizerPublicKey(pub)), base58)
            assert.throws(() => PublicKey.from(pub))

            const suffix = new TextEncoder().encode(`${type}_POP`)
            const check = ripemd160(proof.appending(suffix).array).subarray(0, 4)
            assert.deepEqual(payload(pop, popPrefix), proof.appending(check).array)
            const decoded = decodeFinalizerProof(pop)
            assert.equal(decoded.type, type)
            assert.isTrue(decoded.proof.equals(proof))
            assert.isTrue(verify(pub, pop, chainId, account))
            assert.isFalse(verify(pub, pop, chainId, 'bob'))
            assert.equal(getPQFinalizerFormat([pub, base58]), format)
        })

        test('builds the original registration, activation and deletion fields', function () {
            const fields = {finalizer_name: account, finalizer_key: pub}
            const registration = {...fields, proof_of_possession: pop}
            assert.deepEqual(regfinkey(account, publicKey, proof), registration)
            assert.deepEqual(regfinkey(account, String(publicKey), proof.hexString), registration)
            assert.deepEqual(regfinkey(Name.from(account), pub, pop), registration)
            assert.deepEqual(actfinkey(account, pub), fields)
            assert.deepEqual(delfinkey(account, publicKey), fields)
            const entry = {id: '1', account, publicKey: pub}
            assert.isTrue(
                finalizerPolicyDigest(0, format, [entry]).equals(
                    finalizerPolicyDigest(0, format, [{...entry, publicKey}])
                )
            )
        })

        test('rejects aliases, wrong prefixes, checksum changes and key IDs', function () {
            checkCanonical(pub, pubPrefix, decodeFinalizerPublicKey)
            checkCanonical(pop, popPrefix, decodeFinalizerProof)
            assert.throws(() => decodeFinalizerPublicKey(pop))
            assert.throws(() => decodeFinalizerProof(pub))
            assert.throws(() => decodeFinalizerPublicKey(String(publicKey)))
            assert.throws(() => encodeFinalizerProof(type, proof.array.subarray(1)))
            assert.throws(() => encodeFinalizerProof(publicKey.toKeyId().type, proof))
            assert.throws(() => encodeFinalizerPublicKey(publicKey.toKeyId()))
            assert.throws(() => regfinkey(account, publicKey.toKeyId(), proof))
            assert.throws(() => actfinkey(account, publicKey.toKeyId()))
            assert.throws(() => delfinkey(account, publicKey.toKeyId()))
            const other = type === KeyType.MLDSA87 ? KeyType.MLDSA65 : KeyType.MLDSA87
            assert.throws(() => encodeFinalizerProof(other, pop))
            assert.throws(() => decodeFinalizerPublicKey(pub.replace(type, other)))
            assert.throws(() => decodeFinalizerProof(pop.replace(type, other)))
        })
    })
}

@Struct.type('test_finalizer_authority')
class FinalizerAuthority extends Struct {
    @Struct.field('string') declare description: string
    @Struct.field(UInt64) declare weight: UInt64
    @Struct.field(Bytes) declare public_key: Bytes
}

@Struct.type('test_finalizer_policy_input')
class PolicyInput extends Struct {
    @Struct.field(UInt64) declare current: UInt64
    @Struct.field(UInt64) declare target: UInt64
    @Struct.field(UInt64) declare threshold: UInt64
    @Struct.field(FinalizerAuthority, {array: true}) declare finalizers: FinalizerAuthority[]
}

suite('Finalizer policy digest', function () {
    const members = [
        {id: '18446744073709551615', account: 'carol'},
        {id: UInt64.from('9007199254740993'), account: 'bob'},
        {id: '9007199254740992', account: 'alice'},
    ].map((entry, index) => ({
        ...entry,
        publicKey: PublicKey.from({type: 'MLDSA65', compressed: new Uint8Array(1952).fill(index)}),
    }))

    test('packs raw keys in numeric uint64 registration order without hashing the IDs', function () {
        const input = PolicyInput.from({
            current: 2,
            target: 3,
            threshold: 3,
            finalizers: [...members].reverse().map(({account, publicKey}) => ({
                description: account,
                weight: 1,
                public_key: publicKey.data,
            })),
        })
        const expected = Checksum256.hash(Serializer.encode({object: input}))
        const actual = finalizerPolicyDigest(2, 3, members)
        assert.isTrue(actual.equals(expected))
        assert.deepEqual(setfinalgo(3, actual), {algorithm: 3, policy_digest: expected.hexString})
        assert.equal(members[0].account, 'carol')
        const renumbered = [...members].reverse().map((member, id) => ({...member, id}))
        assert.isTrue(finalizerPolicyDigest(2, 3, renumbered).equals(actual))
        assert.isFalse(finalizerPolicyDigest(0, 3, members).equals(actual))
    })

    test('rejects invalid formats, empty or mixed sets, key IDs and ambiguous ordering', function () {
        const member = members[0]
        const other = PrivateKey.generate(KeyType.MLDSA87).toPublic()
        assert.throws(() => finalizerPolicyDigest(0, 3, []))
        assert.throws(() => finalizerPolicyDigest(0, 4, members))
        assert.throws(() => finalizerPolicyDigest(5, 3, members))
        assert.throws(() =>
            finalizerPolicyDigest(0, 3, [member, {...members[1], publicKey: other}])
        )
        assert.throws(() =>
            finalizerPolicyDigest(0, 3, [{...member, publicKey: member.publicKey.toKeyId()}])
        )
        assert.throws(() => finalizerPolicyDigest(0, 3, [member, {...members[1], id: member.id}]))
        assert.throws(() => finalizerPolicyDigest(0, 3, [member, {...member, id: 2}]))
        for (const id of ['18446744073709551616', '0x10', -1, 1.1, Number.MAX_SAFE_INTEGER + 1]) {
            assert.throws(() => finalizerPolicyDigest(0, 3, [{...member, id}]))
        }
        assert.throws(() => setfinalgo(0, '00'.repeat(32)))
        assert.throws(() => setfinalgo(5, '00'.repeat(32)))
    })
})
