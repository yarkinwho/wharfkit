import {assert} from 'chai'
import {ml_dsa87} from '@noble/post-quantum/ml-dsa.js'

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

const seed = Uint8Array.from({length: 32}, (_, i) => i)
const privateKeyText = 'PVT_MLDSA87_16qJFWMMHFy3xDdLmvUeyc2S6FrWRhJP51HsvDYdz9e53ySK'
const digest = Checksum256.hash(Bytes.from('FC ML-DSA-87 private key test', 'utf8'))

function fixtureKey() {
    return PrivateKey.from(privateKeyText)
}

function encodedPrivateKey(data: Uint8Array, suffix = 'MLDSA87') {
    return 'PVT_MLDSA87_' + Base58.encodeRipemd160Check(data, suffix)
}

suite('ML-DSA-87', function () {
    this.slow(1000)
    this.timeout(10000)

    test('matches the FC seed and public key fixture', function () {
        const key = fixtureKey()
        assert.equal(key.type, KeyType.MLDSA87)
        assert.deepEqual(key.data.array, seed)
        assert.equal(key.toString(), privateKeyText)
        assert.equal(JSON.parse(JSON.stringify(key)), privateKeyText)
        const publicKey = key.toPublic()
        assert.equal(publicKey.data.length, 2592)
        // Spring's test_mldsa_private.cpp pins this hash for the BoringSSL seed 00..1f.
        assert.equal(
            Checksum256.hash(publicKey.data).hexString,
            '91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd'
        )
        assert.isTrue(PublicKey.from(String(publicKey)).equals(publicKey))
        assert.isTrue(PublicKey.from(JSON.parse(JSON.stringify(publicKey))).equals(publicKey))
        assert.throws(() => key.toWif())
        assert.throws(() => publicKey.toLegacyString())
    })

    test('preserves existing public key and signature tags', function () {
        assert.deepEqual(
            [KeyType.K1, KeyType.R1, KeyType.WA, KeyType.MLDSA87].map(KeyType.indexFor),
            [0, 1, 2, 3]
        )
        assert.equal(KeyType.from(3), KeyType.MLDSA87)
        assert.equal(KeyType.from('MLDSA87'), KeyType.MLDSA87)
        assert.throws(() => KeyType.from(11))
        assert.throws(() => KeyType.from('MLDSA44'))
    })

    test('generates fresh seeds and accepts an all-zero PQ seed', function () {
        const first = PrivateKey.generate('MLDSA87')
        const second = PrivateKey.generate('MLDSA87')
        assert.equal(first.data.length, 32)
        assert.isFalse(first.data.equals(second.data))
        assert.isFalse(first.toPublic().equals(second.toPublic()))
        const zero = PrivateKey.from(encodedPrivateKey(new Uint8Array(32)))
        assert.isTrue(zero.data.array.every((byte) => byte === 0))
        assert.isTrue(zero.signDigest(digest).verifyDigest(digest, zero.toPublic()))
        for (const type of ['K1', 'R1']) {
            const text = `PVT_${type}_${Base58.encodeRipemd160Check(new Uint8Array(32), type)}`
            assert.throws(() => PrivateKey.from(text), /All-zero/)
        }
    })

    test('rejects malformed private keys without exposing input or bypassing checksums', function () {
        const corrupted = Base58.decode(privateKeyText.slice(12)).array.slice()
        corrupted[corrupted.length - 1] ^= 1
        const invalid = [
            'PVT_MLDSA87_',
            privateKeyText + '0',
            privateKeyText + ' ',
            privateKeyText + '\0hidden',
            'PVT_MLDSA87_1' + privateKeyText.slice(12),
            'PVT_MLDSA87_' + '1'.repeat(100000),
            'PVT_MLDSA87_' + Base58.encode(corrupted),
            encodedPrivateKey(seed, 'R1'),
            ...[0, 31, 33, 4896].map((length) => encodedPrivateKey(new Uint8Array(length))),
        ]
        for (const text of invalid) {
            for (const ignoreChecksumError of [false, true]) {
                let failure: Error | undefined
                try {
                    PrivateKey.fromString(text, ignoreChecksumError)
                } catch (error) {
                    failure = error
                }
                assert.instanceOf(failure, Error)
                const details = String(failure) + JSON.stringify(failure)
                assert.notInclude(details, text)
                assert.notInclude(details, privateKeyText.slice(12))
                assert.isBelow(details.length, 4096)
            }
        }
        assert.equal(PrivateKey.fromString(privateKeyText, true).toString(), privateKeyText)
        assert.throws(() => new PrivateKey(KeyType.MLDSA87, new Bytes(new Uint8Array(31))))
    })

    test('uses fixed-width ABI payloads without vector length prefixes', function () {
        const publicKey = fixtureKey().toPublic()
        const signature = fixtureKey().signDigest(digest)
        const publicBytes = Serializer.encode({object: publicKey})
        const signatureBytes = Serializer.encode({object: signature})
        assert.equal(publicBytes.length, 2593)
        assert.equal(signatureBytes.length, 7220)
        assert.equal(publicBytes.array[0], 3)
        assert.equal(signatureBytes.array[0], 3)
        assert.deepEqual(publicBytes.array.subarray(1), publicKey.data.array)
        assert.deepEqual(signatureBytes.array.subarray(1, 2593), publicKey.data.array)
        assert.equal(signature.data.length, 2592 + 4627)
        assert.isTrue(Serializer.decode({data: publicBytes, type: PublicKey}).equals(publicKey))
        assert.isTrue(Serializer.decode({data: signatureBytes, type: Signature}).equals(signature))

        const publicDecoder = new ABIDecoder(publicBytes.appending([0xab]).array)
        assert.isTrue(PublicKey.fromABI(publicDecoder).equals(publicKey))
        assert.equal(publicDecoder.getPosition(), 2593)
        assert.equal(publicDecoder.readByte(), 0xab)
        const signatureDecoder = new ABIDecoder(signatureBytes.appending([0xab]).array)
        assert.isTrue(Signature.fromABI(signatureDecoder).equals(signature))
        assert.equal(signatureDecoder.getPosition(), 7220)
        assert.equal(signatureDecoder.readByte(), 0xab)
        assert.throws(() => {
            Serializer.decode({data: publicBytes.array.subarray(0, -1), type: PublicKey})
        })
        assert.throws(() => {
            Serializer.decode({data: signatureBytes.array.subarray(0, -1), type: Signature})
        })
        assert.throws(() => Serializer.decode({data: [11], type: PublicKey}))
        assert.throws(() => Serializer.decode({data: [11], type: Signature}))
    })

    test('rejects incorrect public key and signature lengths', function () {
        for (const length of [2591, 2593]) {
            const data = new Uint8Array(length)
            const text = 'PUB_MLDSA87_' + Base58.encodeRipemd160Check(data, 'MLDSA87')
            assert.throws(() => PublicKey.from(text))
            assert.throws(() => PublicKey.from({type: 'MLDSA87', compressed: data}))
        }
        for (const length of [65, 4627, 7218, 7220]) {
            const data = new Uint8Array(length)
            const text = 'SIG_MLDSA87_' + Base58.encodeRipemd160Check(data, 'MLDSA87')
            assert.throws(() => Signature.from(text))
            assert.throws(() => Signature.from({type: 'MLDSA87', data}))
        }
        assert.throws(() => {
            Signature.from({type: 'MLDSA87', r: seed, s: seed, recid: 0})
        })
    })

    test('rejects noncanonical public key and signature text', function () {
        const publicKey = fixtureKey().toPublic()
        const signature = fixtureKey().signDigest(digest)
        for (const [prefix, text, decode] of [
            ['PUB_MLDSA87_', String(publicKey), (value: string) => PublicKey.from(value)],
            ['SIG_MLDSA87_', String(signature), (value: string) => Signature.from(value)],
        ] as const) {
            const payload = text.slice(prefix.length)
            const corrupted = Base58.decode(payload).array.slice()
            corrupted[corrupted.length - 1] ^= 1
            for (const invalid of [
                prefix,
                prefix + '1' + payload,
                prefix + Base58.encode(corrupted),
                text + '0',
                text + ' ',
                text + '\0hidden',
                prefix + '1'.repeat(100000),
            ]) {
                assert.throws(() => decode(invalid))
            }
        }
    })

    test('verifies before recovering the embedded key', function () {
        const key = fixtureKey()
        const publicKey = key.toPublic()
        const signature = key.signDigest(digest)
        const another = key.signDigest(digest)
        assert.isFalse(signature.equals(another))
        assert.match(String(signature), /^SIG_MLDSA87_/)
        assert.isTrue(Signature.from(String(signature)).equals(signature))
        assert.isTrue(signature.verifyDigest(digest, publicKey))
        assert.isTrue(signature.recoverDigest(digest).equals(publicKey))
        const wrongDigest = Checksum256.hash(Bytes.from('different transaction', 'utf8'))
        assert.isFalse(signature.verifyDigest(wrongDigest, publicKey))
        assert.throws(() => signature.recoverDigest(wrongDigest))
        assert.isFalse(signature.verifyDigest(digest, PrivateKey.generate('MLDSA87').toPublic()))
        assert.isFalse(signature.verifyDigest(digest, PrivateKey.generate('K1').toPublic()))
        const classical = PrivateKey.generate('R1')
        assert.isFalse(classical.signDigest(digest).verifyDigest(digest, publicKey))

        for (const offset of [0, 2592, signature.data.length - 1]) {
            const data = signature.data.array.slice()
            data[offset] ^= 1
            const invalid = Signature.from({type: 'MLDSA87', data})
            assert.isFalse(invalid.verifyDigest(digest, publicKey))
            assert.throws(() => invalid.recoverDigest(digest))
        }
    })

    test('requires the Antelope context and the unmodified digest bytes', function () {
        const {publicKey, secretKey} = ml_dsa87.keygen(seed)
        const noContext = ml_dsa87.sign(digest.array, secretKey)
        const envelope = Bytes.from(publicKey).appending(noContext)
        const signature = Signature.from({type: 'MLDSA87', data: envelope})
        assert.isFalse(signature.verifyDigest(digest, fixtureKey().toPublic()))
        assert.throws(() => signature.recoverDigest(digest))

        const context = new TextEncoder().encode('Antelope-MLDSA87-Digest-v1')
        const valid = fixtureKey().signDigest(digest)
        assert.isTrue(
            ml_dsa87.verify(valid.data.array.subarray(2592), digest.array, publicKey, {context})
        )
        assert.isFalse(ml_dsa87.verify(valid.data.array.subarray(2592), digest.array, publicKey))
        secretKey.fill(0)
    })

    test('rejects shared secrets involving a PQ key in either position', function () {
        const pq = fixtureKey()
        for (const key of [PrivateKey.generate('K1'), PrivateKey.generate('R1'), pq]) {
            assert.throws(() => pq.sharedSecret(key.toPublic()))
            assert.throws(() => key.sharedSecret(pq.toPublic()))
        }
    })

    test('sorts mixed authorities by type and the full PQ public key', function () {
        const low = PublicKey.from({type: 'MLDSA87', compressed: new Uint8Array(2592)})
        const highBytes = new Uint8Array(2592)
        highBytes[100] = 1
        const high = PublicKey.from({type: 'MLDSA87', compressed: highBytes})
        const k1 = PrivateKey.generate('K1').toPublic()
        const r1 = PrivateKey.generate('R1').toPublic()
        const wa = PublicKey.from(
            'PUB_WA_WdCPfafVNxVMiW5ybdNs83oWjenQXvSt1F49fg9mv7qrCiRwHj5b38U3ponCFWxQTkDsMC'
        )
        const authority = Authority.from({
            threshold: 1,
            keys: [high, wa, r1, low, k1].map((key) => ({key, weight: 1})),
        })
        assert.deepEqual(
            authority.keys.map(({key}) => String(key)),
            [k1, r1, wa, low, high].map(String)
        )
        assert.isTrue(authority.hasPermission(high))
        const restored = Serializer.decode({
            data: Serializer.encode({object: authority}),
            type: Authority,
        })
        assert.isTrue(restored.equals(authority))
    })
})
