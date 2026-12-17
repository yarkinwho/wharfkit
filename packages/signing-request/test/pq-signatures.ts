import * as assert from 'assert'
import 'mocha'

import {
    Action,
    Authority,
    Name,
    PrivateKey,
    Serializer,
    Signature,
    Struct,
} from '@wharfkit/antelope'

import {IdentityProof, SigningRequest} from '../src'

@Struct.type('updateauth')
class UpdateAuth extends Struct {
    @Struct.field('name') account!: Name
    @Struct.field('name') permission!: Name
    @Struct.field('name') parent!: Name
    @Struct.field(Authority) auth!: Authority
}

const privateKeyText = 'PVT_MLDSA87_16qJFWMMHFy3xDdLmvUeyc2S6FrWRhJP51HsvDYdz9e53ySK'
const chainId = '73e4385a2708e6d7048834fbc1079f2fabb17b3c125b146af438971e90716c4d'
const permissionLevel = {actor: 'pqtest', permission: 'active'}

describe('ML-DSA-87 signing requests', function () {
    this.slow(1000)
    this.timeout(10000)
    testSigningRequests(() => PrivateKey.from(privateKeyText))
})

describe('Falcon-1024 signing requests', function () {
    this.slow(1000)
    this.timeout(30000)
    testSigningRequests(() => PrivateKey.generate('FALCON1024'))
})

for (const type of ['MLDSA65', 'FALCON512']) {
    describe(`${type} signing requests`, function () {
        this.slow(1000)
        this.timeout(30000)
        testSigningRequests(() => PrivateKey.generate(type))
    })
}

function testSigningRequests(makeKey: () => PrivateKey) {
    it('round-trips a typed PQ authority and transaction signature callback', function () {
        const key = makeKey()
        const data = UpdateAuth.from({
            account: 'pqtest',
            permission: 'pqchild',
            parent: 'active',
            auth: Authority.from({threshold: 1, keys: [{key: key.toPublic(), weight: 1}]}),
        })
        const action = Action.from({
            account: 'eosio',
            name: 'updateauth',
            authorization: [permissionLevel],
            data,
        })
        const abi = Serializer.synthesize(UpdateAuth)
        abi.actions = [{name: 'updateauth', type: 'updateauth', ricardian_contract: ''}]
        const request = SigningRequest.createSync({
            chainId,
            action,
            callback: {url: 'https://example.com/pq', background: true},
        })
        const restored = SigningRequest.from(request.encode(false))
        assert.strictEqual(restored.data.equals(request.data), true)
        const resolved = restored.resolve(new Map([['eosio', abi]]), permissionLevel, {
            expiration: '2025-01-02T00:00:00',
            ref_block_num: 10,
            ref_block_prefix: 20,
        })
        const decoded = resolved.transaction.actions[0].decodeData(UpdateAuth)
        assert.strictEqual(decoded.auth.keys[0].key.equals(key.toPublic()), true)
        assert.strictEqual(resolved.transaction.actions[0].data.equals(action.data), true)
        const signature = key.signDigest(resolved.signingDigest)
        const callback = resolved.getCallback([signature])!
        assert.strictEqual(callback.payload.sig, String(signature))
        assert.strictEqual(
            Signature.from(callback.payload.sig).verifyDigest(
                resolved.signingDigest,
                key.toPublic()
            ),
            true
        )
        assert.strictEqual(
            SigningRequest.from(callback.payload.req).data.equals(request.data),
            true
        )
    })

    it('preserves and verifies a PQ signature on an ESR request', function () {
        const key = makeKey()
        const request = SigningRequest.createSync({
            chainId,
            action: {account: 'eosio', name: 'noop', authorization: [permissionLevel], data: ''},
        })
        request.sign({
            sign(message) {
                return {signer: 'pqtest', signature: key.signDigest(message)}
            },
        })
        const restored = SigningRequest.from(request.encode(false))
        assert.strictEqual(restored.signature!.signature.type, key.type)
        assert.strictEqual(
            restored.signature!.signature.verifyDigest(
                restored.getSignatureDigest(),
                key.toPublic()
            ),
            true
        )
        restored.setCallback('https://example.com/changed', false)
        assert.strictEqual(
            restored.signature!.signature.verifyDigest(
                restored.getSignatureDigest(),
                key.toPublic()
            ),
            false
        )
    })

    it('rejects a forged PQ identity proof instead of trusting the embedded key', function () {
        const key = makeKey()
        const request = SigningRequest.identity({
            chainId,
            scope: 'pqtest',
            account: 'pqtest',
            permission: 'active',
            callback: 'https://example.com/pq',
        })
        const resolved = request.resolve(new Map(), permissionLevel, {
            expiration: '2025-01-02T00:00:00',
        })
        const signature = key.signDigest(resolved.signingDigest)
        const proof = resolved.getIdentityProof(signature)
        const authority = Authority.from({threshold: 1, keys: [{key: key.toPublic(), weight: 1}]})
        const byId = Authority.from({
            threshold: 1,
            keys: [{key: key.toPublic().toKeyId(), weight: 1}],
        })
        const restored = IdentityProof.from(String(proof))
        assert.strictEqual(restored.verify(byId, '2025-01-01T00:00:00'), true)
        assert.strictEqual(restored.verify(authority, '2025-01-01T00:00:00'), true)
        assert.strictEqual(restored.verify(authority, '2025-01-03T00:00:00'), false)
        const forged = signature.data.array.slice()
        forged[key.toPublic().data.length] ^= 1
        restored.signature = Signature.from({type: key.type, data: forged})
        assert.throws(() => restored.recover())
        assert.throws(() => restored.verify(byId, '2025-01-01T00:00:00'))
        assert.throws(() => restored.verify(authority, '2025-01-01T00:00:00'))
    })
}
