import {assert} from 'chai'
import {PermissionLevel, PrivateKey, Session, Signature} from '@wharfkit/session'

import {WalletPluginPrivateKey} from '$lib'
import {mockFetch} from '$test/utils/mock-fetch'

const chain = {
    id: '73e4385a2708e6d7048834fbc1079f2fabb17b3c125b146af438971e90716c4d',
    url: 'https://jungle4.greymass.com',
}
const permissionLevel = PermissionLevel.from('wharfkit1115@test')
const privateKeyText = 'PVT_MLDSA87_16qJFWMMHFy3xDdLmvUeyc2S6FrWRhJP51HsvDYdz9e53ySK'

suite('ML-DSA-87 private key wallet', function () {
    this.slow(1000)
    this.timeout(10000)
    testPrivateKeyWallet(() => PrivateKey.from(privateKeyText))
})

suite('Falcon-1024 private key wallet', function () {
    this.slow(1000)
    this.timeout(30000)
    testPrivateKeyWallet(() => PrivateKey.generate('FALCON1024'))
})

for (const type of ['MLDSA65', 'FALCON512']) {
    suite(`${type} private key wallet`, function () {
        this.slow(1000)
        this.timeout(30000)
        testPrivateKeyWallet(() => PrivateKey.generate(type))
    })
}

function testPrivateKeyWallet(makeKey: () => PrivateKey) {
    test('constructs from text and typed keys', function () {
        const key = makeKey()
        for (const value of [key.toString(), key]) {
            const wallet = new WalletPluginPrivateKey(value)
            assert.equal(String(wallet.metadata.publicKey), String(key.toPublic()))
        }
    })

    test('signs through Session.transact after restoring the private key text', async function () {
        const original = makeKey()
        const restored = PrivateKey.from(original.toString())
        const session = new Session(
            {chain, permissionLevel, walletPlugin: new WalletPluginPrivateKey(restored)},
            {fetch: mockFetch}
        )
        const result = await session.transact(
            {
                action: {
                    authorization: [permissionLevel],
                    account: 'eosio.token',
                    name: 'transfer',
                    data: {
                        from: permissionLevel.actor,
                        to: 'wharfkittest',
                        quantity: '0.0001 EOS',
                        memo: 'wharfkit/session wallet plugin template',
                    },
                },
            },
            {broadcast: false, allowModify: false}
        )
        assert.isTrue(result.signer.equals(permissionLevel))
        assert.lengthOf(result.signatures, 1)
        assert.isDefined(result.resolved)
        const signature = result.signatures[0]
        assert.instanceOf(signature, Signature)
        assert.equal(signature.type, original.type)
        assert.isTrue(signature.verifyDigest(result.resolved!.signingDigest, original.toPublic()))
        assert.isTrue(
            signature.recoverDigest(result.resolved!.signingDigest).equals(original.toPublic())
        )
        assert.isUndefined(result.response)
    })
}
