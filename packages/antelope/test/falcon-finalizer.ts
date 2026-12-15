import {assert} from 'chai'
import {falcon1024padded} from '@noble/post-quantum/falcon.js'

import {
    Bytes,
    Checksum256,
    Falcon1024,
    Name,
    PrivateKey,
    Serializer,
    Signature,
    signFalconFinalizerProof,
    verifyFalconFinalizerProof,
} from '$lib'

suite('Falcon-1024 finalizers', function () {
    this.slow(1000)
    this.timeout(30000)

    const chainId = 'ab'.repeat(32)
    const account = 'alice'

    test('binds the padded proof to the chain, account, key, and registration domain', function () {
        const {privateKey, publicKey} = Falcon1024.generate()
        const key = Falcon1024.decodePublicKey(publicKey)
        const proof = signFalconFinalizerProof(privateKey, Checksum256.from(chainId), account)
        assert.equal(proof.length, 1280)
        assert.isTrue(verifyFalconFinalizerProof(publicKey, proof.hexString, chainId, account))
        const input = Bytes.from(chainId)
            .appending(Serializer.encode({object: Name.from(account)}))
            .appending(key)
        const digest = Checksum256.hash(input)
        const domain = Bytes.from('Antelope-Falcon1024-Finalizer-PoP-v1', 'utf8')
        const message = domain.appending(digest)
        assert.isTrue(falcon1024padded.verify(proof.array, message.array, key.array))
        assert.isFalse(falcon1024padded.verify(proof.array, digest.array, key.array))
        assert.isFalse(verifyFalconFinalizerProof(publicKey, proof, '00'.repeat(32), account))
        assert.isFalse(verifyFalconFinalizerProof(publicKey, proof, chainId, 'bob'))
        const other = Falcon1024.generate()
        assert.isFalse(verifyFalconFinalizerProof(other.publicKey, proof, chainId, account))
    })

    test('keeps registration proofs and transaction signatures in separate domains', function () {
        const privateKey = PrivateKey.generate('FALCON1024')
        const publicKey = privateKey.toPublic()
        const proof = signFalconFinalizerProof(privateKey, chainId, account)
        assert.isTrue(verifyFalconFinalizerProof(publicKey, proof, chainId, account))

        const digest = Checksum256.hash(
            Bytes.from(chainId)
                .appending(Serializer.encode({object: Name.from(account)}))
                .appending(publicKey.data)
        )
        const transaction = privateKey.signDigest(digest)
        assert.isTrue(transaction.verifyDigest(digest, publicKey))
        const raw = transaction.data.array.subarray(publicKey.data.length)
        assert.isFalse(verifyFalconFinalizerProof(publicKey, raw, chainId, account))
        const forged = Signature.from({type: publicKey.type, data: publicKey.data.appending(proof)})
        assert.isFalse(forged.verifyDigest(digest, publicKey))
        assert.throws(() => forged.recoverDigest(digest))
    })

    test('rejects invalid proofs and keys from other signature schemes', function () {
        const {privateKey, publicKey} = Falcon1024.generate()
        const proof = signFalconFinalizerProof(privateKey, chainId, account)
        for (const size of [0, 666, 1279, 1281, 4627]) {
            const malformed = new Uint8Array(size)
            assert.isFalse(verifyFalconFinalizerProof(publicKey, malformed, chainId, account))
        }
        assert.isFalse(verifyFalconFinalizerProof('PUB_MLDSA87_invalid', proof, chainId, account))
        assert.throws(() => signFalconFinalizerProof('PVT_MLDSA87_invalid', chainId, account))
        proof.array[proof.length - 1] ^= 1
        assert.isFalse(verifyFalconFinalizerProof(publicKey, proof, chainId, account))
    })
})
