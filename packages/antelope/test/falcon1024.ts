import {assert} from 'chai'
import {falcon1024padded} from '@noble/post-quantum/falcon.js'

import {Base58, Falcon1024, KeyType, PrivateKey, PublicKey} from '$lib'

suite('Falcon-1024 finalizer keys', function () {
    this.slow(1000)
    this.timeout(30000)

    test('round-trips encoded keys without adding a transaction key type', function () {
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
        assert.throws(() => KeyType.from('FALCON1024'))
        assert.throws(() => PrivateKey.from(privateKey))
        assert.throws(() => PublicKey.from(publicKey))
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
    })
})
