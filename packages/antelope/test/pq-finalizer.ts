import {assert} from 'chai'
import {falcon512padded} from '@noble/post-quantum/falcon.js'
import {ml_dsa65} from '@noble/post-quantum/ml-dsa.js'

import {
    Bytes,
    Checksum256,
    getPQFinalizerFormat,
    KeyType,
    Name,
    PrivateKey,
    PublicKey,
    Serializer,
    Signature,
    signFalconFinalizerProof,
    signFinalizerProof,
    verifyFalconFinalizerProof,
    verifyFinalizerProof,
} from '$lib'

const chainId = 'ab'.repeat(32)
const account = 'alice'

for (const [type, size, sign, verify] of [
    [KeyType.MLDSA65, 3309, signFinalizerProof, verifyFinalizerProof],
    [KeyType.FALCON512, 666, signFalconFinalizerProof, verifyFalconFinalizerProof],
] as const) {
    suite(`${type} finalizers`, function () {
        this.slow(1000)
        this.timeout(30000)

        let key: PrivateKey
        let publicKey: PublicKey
        let proof: Bytes
        let digest: Checksum256

        suiteSetup(function () {
            key = PrivateKey.generate(type)
            publicKey = key.toPublic()
            proof = sign(key, chainId, account)
            digest = Checksum256.hash(
                Bytes.from(chainId)
                    .appending(Serializer.encode({object: Name.from(account)}))
                    .appending(publicKey.data)
            )
        })

        test('binds raw registration proofs to the parameter set, account and chain', function () {
            assert.equal(proof.length, size)
            assert.isTrue(verify(publicKey, proof, chainId, account))
            const second = sign(String(key), chainId, account)
            assert.isTrue(verify(String(publicKey), second.hexString, chainId, account))
            assert.isTrue(key.toPublic().equals(publicKey))
            const raw = publicKey.data.array
            if (type === KeyType.MLDSA65) {
                const context = new TextEncoder().encode('Antelope-MLDSA65-Finalizer-PoP-v1')
                assert.isTrue(ml_dsa65.verify(proof.array, digest.array, raw, {context}))
                assert.isFalse(ml_dsa65.verify(proof.array, digest.array, raw))
                assert.throws(() => signFalconFinalizerProof(key, chainId, account))
                assert.isFalse(verifyFalconFinalizerProof(publicKey, proof, chainId, account))
            } else {
                const domain = Bytes.from('Antelope-Falcon512-Finalizer-PoP-v1', 'utf8')
                const message = domain.appending(digest)
                assert.isTrue(falcon512padded.verify(proof.array, message.array, raw))
                assert.isFalse(falcon512padded.verify(proof.array, digest.array, raw))
                assert.throws(() => signFinalizerProof(key, chainId, account))
                assert.isFalse(verifyFinalizerProof(publicKey, proof, chainId, account))
            }
            assert.isFalse(verify(publicKey, proof, '00'.repeat(32), account))
            assert.isFalse(verify(publicKey, proof, chainId, 'bob'))
            assert.isFalse(verify(publicKey.toKeyId(), proof, chainId, account))
            assert.isFalse(verify(publicKey, proof.array.subarray(1), chainId, account))
            const corrupt = proof.array.slice()
            corrupt[corrupt.length - 1] ^= 1
            assert.isFalse(verify(publicKey, corrupt, chainId, account))
        })

        test('separates registration proofs from transaction signatures in both directions', function () {
            const transaction = key.signDigest(digest)
            const raw = transaction.data.array.subarray(publicKey.data.length)
            assert.isFalse(verify(publicKey, raw, chainId, account))
            const forged = Signature.from({type, data: publicKey.data.appending(proof)})
            assert.isFalse(forged.verifyDigest(digest, publicKey))
            assert.throws(() => forged.recoverDigest(digest))
        })
    })
}

suite('PQ finalizer policy formats', function () {
    this.slow(1000)
    this.timeout(30000)

    const types = [KeyType.MLDSA87, KeyType.FALCON1024, KeyType.MLDSA65, KeyType.FALCON512]
    let keys: PublicKey[]

    suiteSetup(function () {
        keys = types.map((type) => PrivateKey.generate(type).toPublic())
    })

    test('selects formats 1 to 4 by full finalizer key type', function () {
        for (const [index, key] of keys.entries()) {
            const other = PrivateKey.generate(key.type).toPublic()
            assert.equal(getPQFinalizerFormat([key, String(other)]), index + 1)
        }
    })

    test('rejects empty, classical, mixed and key ID policies', function () {
        assert.throws(() => getPQFinalizerFormat([]))
        assert.throws(() => getPQFinalizerFormat([PrivateKey.generate('K1').toPublic()]))
        for (const [index, key] of keys.entries()) {
            assert.throws(() => getPQFinalizerFormat([key.toKeyId()]))
            assert.throws(() => getPQFinalizerFormat([key, key.toKeyId()]))
            for (const other of keys.slice(index + 1)) {
                assert.throws(() => getPQFinalizerFormat([key, other]), /Mixed finalizer/)
            }
        }
    })
})
