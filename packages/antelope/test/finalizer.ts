import {assert} from 'chai'
import {ml_dsa87} from '@noble/post-quantum/ml-dsa.js'

import {
    API,
    APIClient,
    Base58,
    Bytes,
    Checksum256,
    KeyType,
    Name,
    PrivateKey,
    PublicKey,
    Serializer,
    signFinalizerProof,
    verifyFinalizerProof,
} from '$lib'

import vector from './data/mldsa87-finalizer-proof.json'

function fixtureKey() {
    return PrivateKey.from(
        'PVT_MLDSA87_' + Base58.encodeRipemd160Check(Bytes.from(vector.seed_hex), 'MLDSA87')
    )
}

suite('ML-DSA-87 finalizers', function () {
    this.slow(1000)
    this.timeout(10000)

    test('verifies the deterministic proof checked by FC and BoringSSL', function () {
        const publicKey = fixtureKey().toPublic()
        assert.equal(publicKey.data.hexString, vector.public_key_hex)
        assert.equal(Checksum256.hash(publicKey.data).hexString, vector.public_key_sha256)
        assert.equal(
            Serializer.encode({object: Name.from(vector.account)}).hexString,
            vector.account_le_hex
        )
        assert.isTrue(
            verifyFinalizerProof(publicKey, vector.signature_hex, vector.chain_id, vector.account)
        )
        assert.equal(
            Checksum256.hash(Bytes.from(vector.signature_hex)).hexString,
            vector.signature_sha256
        )
    })

    test('signs a raw proof bound to the account, chain, and public key', function () {
        const key = fixtureKey()
        const publicKey = key.toPublic()
        const proof = signFinalizerProof(key, vector.chain_id, vector.account)
        assert.equal(proof.length, 4627)
        assert.isTrue(verifyFinalizerProof(publicKey, proof, vector.chain_id, vector.account))
        assert.isTrue(
            ml_dsa87.verify(
                proof.array,
                Bytes.from(vector.pop_preimage_sha256).array,
                publicKey.data.array,
                {context: new TextEncoder().encode(vector.context)}
            )
        )
        assert.isFalse(verifyFinalizerProof(publicKey, proof, '00'.repeat(32), vector.account))
        assert.isFalse(verifyFinalizerProof(publicKey, proof, vector.chain_id, 'bob'))
        assert.isFalse(
            verifyFinalizerProof(
                PrivateKey.generate(KeyType.MLDSA87).toPublic(),
                proof,
                vector.chain_id,
                vector.account
            )
        )
        assert.equal(key.data.hexString, vector.seed_hex)
    })

    test('rejects transaction signatures, malformed proofs, and ECC keys', function () {
        const key = fixtureKey()
        const publicKey = key.toPublic()
        const transactionSignature = key.signDigest(vector.pop_preimage_sha256)
        const rawTransactionSignature = transactionSignature.data.array.subarray(2592)
        assert.isFalse(
            verifyFinalizerProof(
                publicKey,
                rawTransactionSignature,
                vector.chain_id,
                vector.account
            )
        )
        for (const size of [0, 4626, 4628, 7219]) {
            assert.isFalse(
                verifyFinalizerProof(
                    publicKey,
                    new Uint8Array(size),
                    vector.chain_id,
                    vector.account
                )
            )
        }
        const corrupt = Bytes.from(vector.signature_hex)
        corrupt.array[0] ^= 1
        assert.isFalse(verifyFinalizerProof(publicKey, corrupt, vector.chain_id, vector.account))
        for (const type of [KeyType.K1, KeyType.R1]) {
            const legacy = PrivateKey.generate(type)
            assert.throws(() => signFinalizerProof(legacy, vector.chain_id, vector.account))
            assert.isFalse(
                verifyFinalizerProof(
                    legacy.toPublic(),
                    vector.signature_hex,
                    vector.chain_id,
                    vector.account
                )
            )
        }
    })

    test('accepts serialized keys and preserves existing transaction signing', function () {
        const key = fixtureKey()
        const proof = signFinalizerProof(key.toString(), Checksum256.from(vector.chain_id), 'alice')
        assert.isTrue(
            verifyFinalizerProof(key.toPublic().toString(), proof, vector.chain_id, vector.account)
        )
        const signature = key.signDigest(vector.pop_preimage_sha256)
        assert.isTrue(signature.verifyDigest(vector.pop_preimage_sha256, key.toPublic()))
        assert.isTrue(signature.recoverDigest(vector.pop_preimage_sha256).equals(key.toPublic()))
    })

    test('decodes BLS and PQ policies without treating BLS keys as transaction keys', async function () {
        const publicKey = fixtureKey().toPublic().toString()
        const policy = {
            generation: 2,
            threshold: '18446744073709551615',
            finalizers: [
                {description: 'alice', weight: '18446744073709551615', public_key: publicKey},
            ],
        }
        const response = {
            active_finalizer_policy: {
                generation: 1,
                threshold: 1,
                finalizers: [{description: 'alice', weight: 1, public_key: 'PUB_BLS_test'}],
            },
            pending_finalizer_policy: policy,
            last_tracked_votes: [],
            block_id: '00'.repeat(31) + '01',
            block_num: 10,
            finality_digest: '02'.repeat(32),
            pending_finalizer_policy_block_num: 9,
            proposed_finalizer_policies: [{block_num: 10, policy}],
        }
        const client = new APIClient({
            provider: {
                async call(args) {
                    assert.equal(args.path, '/v1/chain/get_finalizer_info')
                    assert.deepEqual(JSON.parse(JSON.stringify(args.params)), {
                        block_id: response.block_id,
                    })
                    return {json: response, text: '', status: 200, headers: {}}
                },
            },
        })
        const result = await client.v1.chain.get_finalizer_info(response.block_id)
        assert.equal(result.block_num?.toNumber(), 10)
        assert.equal(result.active_finalizer_policy?.finalizers[0].public_key, 'PUB_BLS_test')
        assert.equal(result.pending_finalizer_policy?.threshold.toString(), policy.threshold)
        assert.equal(result.pending_finalizer_policy?.finalizers[0].public_key, publicKey)
        assert.equal(result.proposed_finalizer_policies?.[0].block_num.toNumber(), 10)
        assert.isTrue(PublicKey.from(publicKey).equals(fixtureKey().toPublic()))
    })

    test('accepts legacy responses and requests the head by default', async function () {
        const response = {
            active_finalizer_policy: null,
            pending_finalizer_policy: null,
            last_tracked_votes: [],
        }
        const client = new APIClient({
            provider: {
                async call(args) {
                    assert.deepEqual(args.params, {})
                    return {json: response, text: '', status: 200, headers: {}}
                },
            },
        })
        const result = await client.v1.chain.get_finalizer_info()
        assert.instanceOf(result, API.v1.GetFinalizerInfoResponse)
        assert.isUndefined(result.active_finalizer_policy)
        assert.isUndefined(result.block_id)
        assert.deepEqual(result.last_tracked_votes, [])
    })
})
