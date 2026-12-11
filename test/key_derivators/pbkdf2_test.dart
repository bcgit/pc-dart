// See file LICENSE for more information.

import 'package:pointycastle/pointycastle.dart';

import '../test/runners/key_derivators.dart';
import '../test/src/helpers.dart';

void main() {
  var salt = createUint8ListFromString('salt');
  var pkcs = KeyDerivator('SHA-1/HMAC/PBKDF2');
  var params = Pbkdf2Parameters(salt, 100, 16);

  runKeyDerivatorTests(pkcs, [
    params,
    'Lorem ipsum dolor sit amet, consectetur adipiscing elit...',
    '12aaf52b2fc239db41778c59d0e3c927',
    params,
    'En un lugar de La Mancha, de cuyo nombre no quiero acordarme...',
    '5b78b99ac2cc6b6626558f53c7490f4a',
  ]);

  // RFC 6070: PBKDF2 HMAC-SHA1 test vectors.
  runKeyDerivatorTests(KeyDerivator('SHA-1/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 1, 20),
    'password',
    '0c60c80f961f0e71f3a9b524af6012062fe037a6',
    Pbkdf2Parameters(salt, 2, 20),
    'password',
    'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957',
    Pbkdf2Parameters(salt, 4096, 20),
    'password',
    '4b007901b765489abead49d926f721d065a429c1',
    Pbkdf2Parameters(
        createUint8ListFromString('saltSALTsaltSALTsaltSALTsaltSALTsalt'),
        4096,
        25),
    'passwordPASSWORDpassword',
    '3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038',
    Pbkdf2Parameters(createUint8ListFromString('sa\x00lt'), 4096, 16),
    'pass\x00word',
    '56fa6aa75548099dcc37d7f03425e0c3',
  ]);

  // RFC 7914, section 11: PBKDF2-HMAC-SHA-256 test vectors.
  runKeyDerivatorTests(KeyDerivator('SHA-256/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 1, 64),
    'passwd',
    '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc'
        '49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
    Pbkdf2Parameters(createUint8ListFromString('NaCl'), 80000, 64),
    'Password',
    '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56'
        'a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
  ]);

  // Not from a standard: the inputs of RFC 6070 with other digests. The
  // expected values were computed with OpenSSL.
  runKeyDerivatorTests(KeyDerivator('SHA-256/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 4096, 32),
    'password',
    'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
    Pbkdf2Parameters(
        createUint8ListFromString('saltSALTsaltSALTsaltSALTsaltSALTsalt'),
        4096,
        40),
    'passwordPASSWORDpassword',
    '348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1'
        'c635518c7dac47e9',
  ]);

  runKeyDerivatorTests(KeyDerivator('SHA-512/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 1, 64),
    'password',
    '867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252'
        'c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce',
    Pbkdf2Parameters(salt, 4096, 64),
    'password',
    'd197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5'
        '143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5',
    // A password longer than the block of the digest, and more output than
    // one block of the PRF.
    Pbkdf2Parameters(salt, 100, 70),
    'k' * 200,
    '7ea57cfb469156c73f638a273d6608bb7039c3231a6b70dc787f91cc3bc9df9e'
        'ff2c24e2234818182ed0e6e492c46afe76ae561a3d26a23c1c594dbb93244cf3'
        '5593d9234a12',
  ]);

  runKeyDerivatorTests(KeyDerivator('SHA-384/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 4096, 48),
    'password',
    '559726be38db125bc85ed7895f6e3cf574c7a01c080c3447db1e8a76764deb3c'
        '307b94853fbe424f6488c5f4f1289626',
  ]);

  runKeyDerivatorTests(KeyDerivator('SHA-224/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 4096, 28),
    'password',
    '218c453bf90635bd0a21a75d172703ff6108ef603f65bb821aedade1',
  ]);

  runKeyDerivatorTests(KeyDerivator('MD5/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 4096, 16),
    'password',
    '15001f89b9c29ee6998c520d1a0629e8',
  ]);

  runKeyDerivatorTests(KeyDerivator('RIPEMD-160/HMAC/PBKDF2'), [
    Pbkdf2Parameters(salt, 4096, 20),
    'password',
    '99a40d3fe4ee95869791d9faa248645627827621',
  ]);
}
