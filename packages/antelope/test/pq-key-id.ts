import {assert} from 'chai'
import {sha256, sha512} from '@noble/hashes/sha2.js'

import {
    ABIDecoder,
    Authority,
    Base58,
    Bytes,
    Checksum256,
    KeyType,
    PrivateKey,
    PublicKey,
    Serializer,
    Signature,
} from '$lib'

const digest = Checksum256.hash(Bytes.from('Antelope KeyID test', 'utf8'))
const keyTypes = [
    [KeyType.MLDSA87, KeyType.MLDSA87ID, 3, 7, 1],
    [KeyType.FALCON1024, KeyType.FALCON1024ID, 4, 8, 1],
    [KeyType.MLDSA65, KeyType.MLDSA65ID, 5, 9, 0],
    [KeyType.FALCON512, KeyType.FALCON512ID, 6, 10, 0],
] as const

for (const [type, idType, tag, idTag, hashTag] of keyTypes) {
    suite(`${type} permission key IDs`, function () {
        this.slow(1000)
        this.timeout(30000)

        let key: PrivateKey
        let pub: PublicKey
        let id: PublicKey

        suiteSetup(function () {
            key = PrivateKey.generate(type)
            pub = key.toPublic()
            id = pub.toKeyId()
        })

        test('binds the domain, algorithm, hash tag and canonical public key', function () {
            const domain = new TextEncoder().encode('Antelope-KeyID-v1')
            const message = Uint8Array.of(...domain, tag, hashTag, ...pub.data.array)
            const hash = hashTag === 1 ? sha512(message) : sha256(message)
            const data = Uint8Array.of(hashTag, ...hash)
            assert.equal(id.type, idType)
            assert.equal(KeyType.indexFor(id.type), idTag)
            assert.deepEqual(id.data.array, data)
            assert.equal(String(id), `PUB_${idType}_${Base58.encodeRipemd160Check(data, idType)}`)
            assert.isTrue(PublicKey.from(String(id)).equals(id))
            assert.isTrue(id.toKeyId().equals(id))
            assert.isFalse(id.equals(pub))
            assert.isTrue(id.matches(pub))
            assert.isTrue(pub.matches(id))
            const encoded = Serializer.encode({object: id})
            assert.deepEqual(encoded.array, Uint8Array.of(idTag, ...data))
            const decoder = new ABIDecoder(encoded.appending([0xab]).array)
            assert.isTrue(PublicKey.fromABI(decoder).equals(id))
            assert.equal(decoder.readByte(), 0xab)
        })

        test('checks full keys against references after signature verification', function () {
            const signature = key.signDigest(digest)
            const recovered = signature.recoverDigest(digest)
            assert.isTrue(signature.verifyDigest(digest, pub))
            assert.isFalse(signature.verifyDigest(digest, id))
            assert.isTrue(recovered.equals(pub))
            const authority = Authority.from({threshold: 3, keys: [{key: String(id), weight: 2}]})
            assert.equal(authority.keyWeight(recovered), 2)
            assert.isTrue(authority.hasPermission(recovered, true))
            assert.isFalse(authority.hasPermission(recovered))
            const byKey = Authority.from({threshold: 2, keys: [{key: pub, weight: 2}]})
            assert.isTrue(byKey.hasPermission(id))
            const wrong = id.data.array.slice()
            wrong[1] ^= 1
            assert.equal(authority.keyWeight({type: idType, compressed: wrong}), 0)
            assert.isFalse(byKey.hasPermission({type: idType, compressed: wrong}))
        })

        test('rejects wrong hash tags, lengths, checksums and truncated wire data', function () {
            const raw = id.data.array
            const wrongTag = raw.slice()
            wrongTag[0] ^= 1
            const otherHash = new Uint8Array(hashTag === 1 ? 33 : 65)
            otherHash[0] = hashTag ^ 1
            for (const compressed of [
                wrongTag,
                otherHash,
                raw.slice(1),
                Uint8Array.of(...raw, 0),
            ]) {
                const text = `PUB_${idType}_${Base58.encodeRipemd160Check(compressed, idType)}`
                assert.throws(() => PublicKey.from({type: idType, compressed}))
                assert.throws(() => PublicKey.from(text))
            }
            const wrongSuffix = `PUB_${idType}_${Base58.encodeRipemd160Check(raw, type)}`
            assert.throws(() => PublicKey.from(wrongSuffix))
            assert.throws(() => PublicKey.from(String(id) + '0'))
            assert.throws(() => Serializer.decode({data: [idTag, ...wrongTag], type: PublicKey}))
            assert.throws(() =>
                Serializer.decode({data: [idTag, ...raw.slice(0, -1)], type: PublicKey})
            )
        })

        test('rejects key IDs in every signing and signature representation', function () {
            assert.throws(() => id.getCompressedKeyBytes())
            assert.throws(() => PrivateKey.generate(idType))
            assert.throws(() => new PrivateKey(idType, id.data))
            assert.throws(() => PrivateKey.fromString(String(id).replace('PUB_', 'PVT_'), true))
            assert.throws(() => Signature.from(String(id).replace('PUB_', 'SIG_')))
            assert.throws(() => Signature.from({type: idType, data: id.data}))
            assert.throws(() =>
                Serializer.decode({data: [idTag, ...new Uint8Array(65)], type: Signature})
            )
            const classical = PrivateKey.generate('K1')
            assert.isFalse(classical.signDigest(digest).verifyDigest(digest, id))
            assert.throws(() => classical.sharedSecret(id))
        })
    })
}

suite('Mixed permission keys', function () {
    test('preserves each representation and sorts by wire tag then data', function () {
        const k1 = PrivateKey.generate('K1').toPublic()
        assert.throws(() => k1.toKeyId())
        const full = PublicKey.from({type: 'MLDSA65', compressed: new Uint8Array(1952)})
        const low = PublicKey.from({
            type: 'MLDSA87ID',
            compressed: Uint8Array.of(1, ...new Uint8Array(64)),
        })
        const bytes = low.data.array.slice()
        bytes[64] = 1
        const high = PublicKey.from({type: 'MLDSA87ID', compressed: bytes})
        const authority = Authority.from({
            threshold: 3,
            keys: [high, k1, low, full].map((key) => ({key, weight: 1})),
            accounts: [{permission: {actor: 'other', permission: 'active'}, weight: 1}],
            waits: [{wait_sec: 42, weight: 1}],
        })
        assert.deepEqual(
            authority.keys.map(({key}) => String(key)),
            [k1, full, low, high].map(String)
        )
        assert.equal(authority.keyWeight(full.toKeyId()), 1)
        const restored = Serializer.decode({
            data: Serializer.encode({object: authority}),
            type: Authority,
        })
        assert.isTrue(restored.equals(authority))
        assert.lengthOf(restored.accounts, 1)
        assert.lengthOf(restored.waits, 1)
    })
})
