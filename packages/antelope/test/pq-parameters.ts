import {assert} from 'chai'
import {falcon512padded} from '@noble/post-quantum/falcon.js'
import {ml_dsa65} from '@noble/post-quantum/ml-dsa.js'

import {
    Base58,
    Bytes,
    Checksum256,
    Falcon1024,
    Falcon512,
    KeyType,
    PrivateKey,
    PublicKey,
    Serializer,
    Signature,
} from '$lib'

const digest = Checksum256.hash(Bytes.from('Antelope transaction', 'utf8'))

for (const [type, tag, privateSize, publicSize, signatureSize] of [
    [KeyType.MLDSA65, 5, 32, 1952, 3309],
    [KeyType.FALCON512, 6, 1281, 897, 666],
] as const) {
    suite(`${type} transactions`, function () {
        this.slow(1000)
        this.timeout(30000)

        let key: PrivateKey
        let publicKey: PublicKey
        let signature: Signature

        suiteSetup(function () {
            key = PrivateKey.generate(type)
            publicKey = key.toPublic()
            signature = key.signDigest(digest)
        })

        test('round-trips text and fixed-width ABI data', function () {
            assert.equal(KeyType.from(tag), type)
            assert.equal(KeyType.indexFor(type), tag)
            assert.equal(key.data.length, privateSize)
            assert.equal(publicKey.data.length, publicSize)
            assert.equal(signature.data.length, publicSize + signatureSize)
            assert.isTrue(String(key).startsWith(`PVT_${type}_`))
            assert.isTrue(String(publicKey).startsWith(`PUB_${type}_`))
            assert.isTrue(String(signature).startsWith(`SIG_${type}_`))
            assert.isTrue(PrivateKey.from(String(key)).toPublic().equals(publicKey))
            assert.isTrue(PublicKey.from(String(publicKey)).equals(publicKey))
            assert.isTrue(Signature.from(String(signature)).equals(signature))
            const pub = Serializer.encode({object: publicKey})
            const sig = Serializer.encode({object: signature})
            assert.equal(pub.length, 1 + publicSize)
            assert.equal(sig.length, 1 + publicSize + signatureSize)
            assert.equal(pub.array[0], tag)
            assert.equal(sig.array[0], tag)
            assert.deepEqual(sig.array.subarray(1, 1 + publicSize), publicKey.data.array)
            assert.isTrue(Serializer.decode({data: pub, type: PublicKey}).equals(publicKey))
            assert.isTrue(Serializer.decode({data: sig, type: Signature}).equals(signature))
            assert.throws(() => Serializer.decode({data: sig.array.slice(0, -1), type: Signature}))
        })

        test('uses the parameter-specific domain and requires the embedded public key', function () {
            const proof = signature.data.array.subarray(publicSize)
            const pub = publicKey.data.array
            if (type === KeyType.MLDSA65) {
                const context = new TextEncoder().encode('Antelope-MLDSA65-Digest-v1')
                assert.isTrue(ml_dsa65.verify(proof, digest.array, pub, {context}))
                assert.isFalse(ml_dsa65.verify(proof, digest.array, pub))
            } else {
                const message = Bytes.from('Antelope-Falcon512-Digest-v1', 'utf8').appending(digest)
                assert.isTrue(falcon512padded.verify(proof, message.array, pub))
                assert.isFalse(falcon512padded.verify(proof, digest.array, pub))
                assert.equal(Falcon512.getPublicKey(String(key)), String(publicKey))
                assert.isTrue(Falcon512.decodePublicKey(String(publicKey)).equals(pub))
                assert.throws(() => Falcon1024.decodePublicKey(String(publicKey)))
            }
            assert.isTrue(signature.verifyDigest(digest, publicKey))
            assert.isTrue(signature.recoverDigest(digest).equals(publicKey))
            const wrong = Checksum256.hash(digest.array)
            assert.isFalse(signature.verifyDigest(wrong, publicKey))
            assert.throws(() => signature.recoverDigest(wrong))
            const other = PrivateKey.generate(type).toPublic()
            assert.isFalse(signature.verifyDigest(digest, other))
            const data = signature.data.array.slice()
            data.set(other.data.array)
            const forged = Signature.from({type, data})
            assert.isFalse(forged.verifyDigest(digest, other))
            assert.throws(() => forged.recoverDigest(digest))
        })

        test('rejects noncanonical payloads and private key checksum recovery', function () {
            const bad = `PVT_${type}_` + Base58.encodeRipemd160Check(key.data, 'K1')
            assert.throws(() => PrivateKey.fromString(bad, true))
            assert.throws(() => PrivateKey.from(String(key) + '0'))
            assert.throws(() => PublicKey.from(String(publicKey) + '0'))
            assert.throws(() => Signature.from(String(signature) + '0'))
            assert.throws(() => Signature.from({type, data: new Uint8Array(signatureSize)}))
            assert.throws(() => key.sharedSecret(publicKey))
            assert.throws(() => PrivateKey.generate('K1').sharedSecret(publicKey))
            if (type === KeyType.FALCON512) {
                const compressed = publicKey.data.array.slice()
                compressed[0] = 0x0a
                assert.throws(() => PublicKey.from({type, compressed}))
                compressed[0] = 0x09
                compressed[1] = compressed[2] = 0xff
                assert.throws(() => PublicKey.from({type, compressed}))
            }
        })
    })
}
