import {assert} from 'chai'
import {falcon1024padded} from '@noble/post-quantum/falcon.js'

import {
    ABIDecoder,
    Authority,
    Base58,
    Bytes,
    Checksum256,
    Falcon1024,
    KeyType,
    PrivateKey,
    PublicKey,
    Serializer,
    Signature,
} from '$lib'

suite('Falcon-1024 keys', function () {
    this.slow(1000)
    this.timeout(30000)

    test('round-trips the same key encoding through typed and text APIs', function () {
        const {privateKey, publicKey} = Falcon1024.generate()
        assert.match(privateKey, /^PVT_FALCON1024_/)
        assert.match(publicKey, /^PUB_FALCON1024_/)
        const raw = Base58.decodeRipemd160Check(
            privateKey.slice('PVT_FALCON1024_'.length),
            undefined,
            'FALCON1024'
        )
        assert.equal(raw.length, 2305)
        const pub = Falcon1024.decodePublicKey(publicKey)
        assert.equal(pub.length, 1793)
        assert.deepEqual(pub.array, falcon1024padded.getPublicKey(raw.array))
        assert.equal(Falcon1024.getPublicKey(privateKey), publicKey)
        assert.equal(KeyType.from(4), KeyType.FALCON1024)
        assert.equal(KeyType.indexFor(KeyType.FALCON1024), 4)
        const key = PrivateKey.from(privateKey)
        assert.equal(String(key), privateKey)
        assert.isTrue(PublicKey.from(publicKey).equals(key.toPublic()))
        assert.equal(String(key.toPublic()), publicKey)
        assert.throws(() => key.toWif())
        assert.throws(() => key.toPublic().toLegacyString())
    })

    test('rejects incorrect key headers, lengths, prefixes and checksums', function () {
        const raw = new Uint8Array(1793)
        const encode = () => 'PUB_FALCON1024_' + Base58.encodeRipemd160Check(raw, 'FALCON1024')
        assert.throws(() => Falcon1024.decodePublicKey(encode()))
        raw[0] = 0x0a
        const text = encode()
        assert.throws(() => Falcon1024.decodePublicKey(text.replace('PUB_', 'PVT_')))
        assert.throws(() => Falcon1024.decodePublicKey(text.replace('1024_', '1024_1')))
        assert.throws(() => Falcon1024.decodePublicKey(text + '0'))
        assert.throws(() => Falcon1024.decodePublicKey(text + '1'.repeat(10000)))
        const corrupt = Base58.decode(text.slice('PUB_FALCON1024_'.length)).array
        corrupt[corrupt.length - 1] ^= 1
        assert.throws(() => Falcon1024.decodePublicKey('PUB_FALCON1024_' + Base58.encode(corrupt)))
    })

    test('does not expose private data in checksum errors', function () {
        const raw = new Uint8Array(2305)
        raw[0] = 0x5a
        const text = 'PVT_FALCON1024_' + Base58.encodeRipemd160Check(raw, 'MLDSA87')
        assert.throws(() => Falcon1024.getPublicKey(text), 'Invalid Falcon-1024 private key')
        for (const value of [text, text + '0', 'PVT_FALCON1024_' + '1'.repeat(5000)]) {
            for (const ignoreChecksumError of [false, true]) {
                assert.throws(
                    () => PrivateKey.fromString(value, ignoreChecksumError),
                    /^Invalid Falcon-1024 private key$/
                )
            }
        }
    })
})

suite('Falcon-1024 transactions', function () {
    this.slow(1000)
    this.timeout(30000)

    const digest = Checksum256.hash(Bytes.from('Antelope transaction', 'utf8'))
    let key: PrivateKey
    let publicKey: PublicKey
    let signature: Signature

    suiteSetup(function () {
        key = PrivateKey.generate('FALCON1024')
        publicKey = key.toPublic()
        signature = key.signDigest(digest)
    })

    test('signs exactly the domain and digest with a padded signature', function () {
        const message = Bytes.from('Antelope-Falcon1024-Digest-v1', 'utf8').appending(digest)
        const proof = signature.data.array.subarray(1793)
        assert.lengthOf(proof, 1280)
        assert.deepEqual(signature.data.array.subarray(0, 1793), publicKey.data.array)
        assert.isTrue(falcon1024padded.verify(proof, message.array, publicKey.data.array))
        assert.isFalse(falcon1024padded.verify(proof, digest.array, publicKey.data.array))
        assert.isTrue(signature.verifyDigest(digest, publicKey))
        assert.isTrue(signature.recoverDigest(digest).equals(publicKey))
        assert.isTrue(Signature.from(String(signature)).equals(signature))
        assert.match(String(signature), /^SIG_FALCON1024_/)
        assert.equal(Falcon1024.getPublicKey(String(key)), String(publicKey))
    })

    test('uses fixed-width ABI payloads with tag 4', function () {
        const pub = Serializer.encode({object: publicKey})
        const sig = Serializer.encode({object: signature})
        assert.equal(pub.length, 1794)
        assert.equal(sig.length, 3074)
        assert.equal(pub.array[0], 4)
        assert.equal(sig.array[0], 4)
        assert.deepEqual(pub.array.subarray(1), publicKey.data.array)
        assert.deepEqual(sig.array.subarray(1), signature.data.array)
        const decoder = new ABIDecoder(pub.appending(sig).appending([0xab]).array)
        assert.isTrue(PublicKey.fromABI(decoder).equals(publicKey))
        assert.isTrue(Signature.fromABI(decoder).equals(signature))
        assert.equal(decoder.readByte(), 0xab)
        assert.throws(() => Serializer.decode({data: pub.array.subarray(0, -1), type: PublicKey}))
        assert.throws(() => Serializer.decode({data: sig.array.subarray(0, -1), type: Signature}))
    })

    test('checks the digest, embedded public key, signature and padding before recovery', function () {
        const wrong = Checksum256.hash(digest.array)
        assert.isFalse(signature.verifyDigest(wrong, publicKey))
        assert.throws(() => signature.recoverDigest(wrong))
        const other = PrivateKey.generate('FALCON1024').toPublic()
        assert.isFalse(signature.verifyDigest(digest, other))
        for (const offset of [0, 1793, 1794, 3072]) {
            const data = signature.data.array.slice()
            if (offset === 0) {
                data.set(other.data.array)
            } else {
                data[offset] ^= 1
            }
            const altered = Signature.from({type: 'FALCON1024', data})
            assert.isFalse(altered.verifyDigest(digest, offset === 0 ? other : publicKey))
            assert.throws(() => altered.recoverDigest(digest))
        }
    })

    test('rejects malformed keys, signature envelopes and noncanonical strings', function () {
        const invalid = publicKey.data.array.slice()
        invalid[1] = invalid[2] = 0xff
        assert.throws(() => PublicKey.from({compressed: invalid, type: 'FALCON1024'}))
        const data = signature.data.array.slice()
        data.set(invalid)
        assert.throws(() => Signature.from({type: 'FALCON1024', data}))
        for (const size of [65, 1280, 3072, 3074]) {
            assert.throws(() => Signature.from({type: 'FALCON1024', data: new Uint8Array(size)}))
        }
        const sig = String(signature)
        const payload = sig.slice('SIG_FALCON1024_'.length)
        assert.throws(() => Signature.from('SIG_FALCON1024_1' + payload))
        assert.throws(() => Signature.from('SIG_FALCON1024_FINAL_' + payload))
        assert.throws(() => Signature.from(sig + '0'))
        const corrupt = Base58.decode(payload).array
        corrupt[corrupt.length - 1] ^= 1
        assert.throws(() => Signature.from('SIG_FALCON1024_' + Base58.encode(corrupt)))
        const badKey = key.data.array.slice()
        badKey[badKey.length - 1] ^= 1
        assert.throws(() =>
            new PrivateKey(KeyType.FALCON1024, new Bytes(badKey)).signDigest(digest)
        )
    })

    test('keeps schemes distinct and sorts authorities by type', function () {
        const k1 = PrivateKey.generate('K1')
        const ml = PrivateKey.generate('MLDSA87')
        for (const other of [k1, ml]) {
            assert.isFalse(signature.verifyDigest(digest, other.toPublic()))
            assert.isFalse(other.signDigest(digest).verifyDigest(digest, publicKey))
            assert.throws(() => other.sharedSecret(publicKey))
            assert.throws(() => key.sharedSecret(other.toPublic()))
        }
        const authority = Authority.from({
            threshold: 2,
            keys: [publicKey, ml.toPublic(), k1.toPublic()].map((key) => ({key, weight: 1})),
        })
        assert.deepEqual(
            authority.keys.map(({key}) => key.type),
            [KeyType.K1, KeyType.MLDSA87, KeyType.FALCON1024]
        )
        const restored = Serializer.decode({
            data: Serializer.encode({object: authority}),
            type: Authority,
        })
        assert.isTrue(restored.equals(authority))
    })
})
