// See file LICENSE for more information.

import 'dart:typed_data';

import 'package:pointycastle/export.dart';
import 'package:pointycastle/src/impl/memoable_digest.dart';
import 'package:test/test.dart';

import '../test/src/helpers.dart';

/// A digest that hides the fact that the wrapped digest can save its state,
/// so that [HMac] processes the padded keys again for every message.
class _PlainDigest implements Digest {
  final Digest _digest;

  _PlainDigest(this._digest);

  @override
  String get algorithmName => _digest.algorithmName;

  @override
  int get byteLength => _digest.byteLength;

  @override
  int get digestSize => _digest.digestSize;

  @override
  void reset() => _digest.reset();

  @override
  Uint8List process(Uint8List data) => _digest.process(data);

  @override
  void updateByte(int inp) => _digest.updateByte(inp);

  @override
  void update(Uint8List inp, int inpOff, int len) =>
      _digest.update(inp, inpOff, len);

  @override
  int doFinal(Uint8List out, int outOff) => _digest.doFinal(out, outOff);
}

Uint8List _data(int length, int seed) {
  var data = Uint8List(length);
  for (var i = 0; i < length; i++) {
    data[i] = (i * 29 + seed * 13 + (i >> 2)) & 0xff;
  }
  return data;
}

String _finish(Mac mac) {
  var out = Uint8List(mac.macSize);
  mac.doFinal(out, 0);
  return formatBytesAsHexString(out);
}

void main() {
  const algorithmNames = [
    'MD5',
    'RIPEMD-160',
    'SHA-1',
    'SHA-224',
    'SHA-256',
    'SM3',
    'SHA-384',
    'SHA-512',
    'SHA-512/256',
  ];

  group('HMAC with saved digest states gives the same results:', () {
    for (var algorithmName in algorithmNames) {
      test(algorithmName, () {
        expect(Digest(algorithmName), isA<MemoableDigest>());

        var blockLength = Digest(algorithmName).byteLength;

        // The same instances are used for all the keys and messages.
        var fast = HMac.withDigest(Digest(algorithmName));
        var plain = HMac.withDigest(_PlainDigest(Digest(algorithmName)));
        expect(plain.macSize, fast.macSize);

        var keyLengths = [
          0,
          1,
          20,
          blockLength - 1,
          blockLength,
          blockLength + 1,
          3 * blockLength + 5
        ];
        var messageLengths = [
          0,
          1,
          fast.macSize,
          blockLength - 9,
          blockLength - 1,
          blockLength,
          blockLength + 1,
          2 * blockLength + 17
        ];

        for (var keyLength in keyLengths) {
          var key = KeyParameter(_data(keyLength, keyLength));
          fast.init(key);
          plain.init(key);

          for (var messageLength in messageLengths) {
            var reason = 'key $keyLength, message $messageLength';
            var message = _data(messageLength, 3);

            // Several messages in a row with the same key.
            for (var i = 0; i < 3; i++) {
              fast.update(message, 0, message.length);
              plain.update(message, 0, message.length);
              expect(_finish(fast), _finish(plain), reason: reason);
            }

            // reset() discards the data given so far.
            fast.update(message, 0, message.length);
            fast.updateByte(0x42);
            fast.reset();
            fast.update(message, 0, message.length);
            plain.update(message, 0, message.length);
            expect(_finish(fast), _finish(plain), reason: reason);

            // Byte by byte.
            for (var byte in message) {
              fast.updateByte(byte);
              plain.updateByte(byte);
            }
            expect(_finish(fast), _finish(plain), reason: reason);

            expect(formatBytesAsHexString(fast.process(message)),
                formatBytesAsHexString(plain.process(message)),
                reason: reason);
          }
        }
      });
    }
  });

  // RFC 4231, test case 2, used several times with the same instance.
  test('HMAC-SHA-256 known answer, repeated', () {
    var mac = Mac('SHA-256/HMAC')
      ..init(KeyParameter(createUint8ListFromString('Jefe')));
    var data = createUint8ListFromString('what do ya want for nothing?');

    for (var i = 0; i < 3; i++) {
      expect(
          formatBytesAsHexString(mac.process(data)),
          '5bdcc146bf60754e6a042426089575c7'
          '5a003f089d2739839dec58b964ec3843');
    }
  });
}
