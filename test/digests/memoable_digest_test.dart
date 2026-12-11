// See file LICENSE for more information.

import 'dart:typed_data';

import 'package:pointycastle/pointycastle.dart';
import 'package:pointycastle/src/impl/memoable_digest.dart';
import 'package:test/test.dart';

import '../test/src/helpers.dart';

Uint8List _data(int length, int seed) {
  var data = Uint8List(length);
  for (var i = 0; i < length; i++) {
    data[i] = (i * 31 + seed * 17 + (i >> 3)) & 0xff;
  }
  return data;
}

String _finish(Digest digest) {
  var out = Uint8List(digest.digestSize);
  digest.doFinal(out, 0);
  return formatBytesAsHexString(out);
}

String _hash(String algorithmName, List<Uint8List> parts) {
  var digest = Digest(algorithmName);
  for (var part in parts) {
    digest.update(part, 0, part.length);
  }
  return _finish(digest);
}

void main() {
  const algorithmNames = [
    'MD4',
    'MD5',
    'RIPEMD-128',
    'RIPEMD-160',
    'RIPEMD-256',
    'RIPEMD-320',
    'SHA-1',
    'SHA-224',
    'SHA-256',
    'SM3',
    'SHA-384',
    'SHA-512',
    'SHA-512/224',
    'SHA-512/256',
  ];

  // Lengths around the word and block boundaries of the digests (blocks of 64
  // and 128 bytes, words of 4 and 8 bytes).
  const lengths = [0, 1, 3, 4, 5, 8, 55, 56, 63, 64, 65, 111, 112, 127, 128];
  const longLengths = [129, 200, 300];

  group('MemoableDigest:', () {
    for (var algorithmName in algorithmNames) {
      group('$algorithmName:', () {
        test('restoring a state continues from the saved point', () {
          var digest = Digest(algorithmName);
          var memoable = digest as MemoableDigest;

          for (var prefixLength in [...lengths, ...longLengths]) {
            var prefix = _data(prefixLength, 1);

            digest.reset();
            digest.update(prefix, 0, prefix.length);
            var state = memoable.saveState();

            for (var suffixLength in lengths) {
              var suffix = _data(suffixLength, 2);
              var expected = _hash(algorithmName, [prefix, suffix]);

              // The digest is in an unrelated state at this point: it was
              // used for something else or it has just been finished.
              memoable.restoreState(state);
              digest.update(suffix, 0, suffix.length);
              expect(_finish(digest), expected,
                  reason: 'prefix $prefixLength, suffix $suffixLength');

              // The same again, feeding the suffix byte by byte, and from
              // the middle of another message.
              digest.update(suffix, 0, suffix.length);
              digest.updateByte(0x5a);
              memoable.restoreState(state);
              for (var byte in suffix) {
                digest.updateByte(byte);
              }
              expect(_finish(digest), expected,
                  reason: 'prefix $prefixLength, suffix $suffixLength');
            }
          }
        });

        test('a state is not changed by later use of the digest', () {
          var digest = Digest(algorithmName);
          var memoable = digest as MemoableDigest;
          var prefix = _data(70, 3);
          var other = _data(333, 4);
          var suffix = _data(150, 5);

          digest.update(prefix, 0, prefix.length);
          var state = memoable.saveState();

          digest.update(other, 0, other.length);
          var otherState = memoable.saveState();
          expect(_finish(digest), _hash(algorithmName, [prefix, other]));

          memoable.restoreState(state);
          digest.update(suffix, 0, suffix.length);
          expect(_finish(digest), _hash(algorithmName, [prefix, suffix]));

          memoable.restoreState(otherState);
          digest.update(suffix, 0, suffix.length);
          expect(
              _finish(digest), _hash(algorithmName, [prefix, other, suffix]));
        });

        test('a state can be restored in another digest', () {
          var digest = Digest(algorithmName);
          var prefix = _data(100, 6);
          var suffix = _data(100, 7);

          digest.update(prefix, 0, prefix.length);
          var state = (digest as MemoableDigest).saveState();

          var other = Digest(algorithmName);
          other.update(suffix, 0, 13);
          (other as MemoableDigest).restoreState(state);
          other.update(suffix, 0, suffix.length);
          expect(_finish(other), _hash(algorithmName, [prefix, suffix]));

          // The first digest goes on independently.
          digest.update(prefix, 0, prefix.length);
          expect(_finish(digest), _hash(algorithmName, [prefix, prefix]));
        });

        test('the state of a new digest is the initial state', () {
          var digest = Digest(algorithmName);
          var memoable = digest as MemoableDigest;
          var state = memoable.saveState();
          var data = _data(77, 8);

          digest.update(data, 0, data.length);
          memoable.restoreState(state);
          expect(_finish(digest), _hash(algorithmName, []));
        });

        test('states of other digests are rejected', () {
          var digest = Digest(algorithmName) as MemoableDigest;
          expect(() => digest.restoreState(Object()), throwsArgumentError);

          for (var otherName in algorithmNames) {
            if (otherName != algorithmName) {
              var state = (Digest(otherName) as MemoableDigest).saveState();
              expect(() => digest.restoreState(state), throwsArgumentError,
                  reason: otherName);
            }
          }
        });
      });
    }
  });
}
