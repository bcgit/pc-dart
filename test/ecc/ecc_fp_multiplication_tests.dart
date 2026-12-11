// See file LICENSE for more information.

// Tests of the scalar multiplication of points of curves over Fp, shared by
// ecc_fp_multiplication_test.dart (a quick subset, for all platforms) and
// ecc_fp_multiplication_vm_test.dart (the thorough version).

import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/ecc/ecc_fp.dart' as fp;
import 'package:pointycastle/pointycastle.dart';
import 'package:test/test.dart';

/// Reference scalar multiplication: plain double-and-add that only uses the
/// affine [ECPoint.twice] and [ECPoint.+] operators.
ECPoint affineMultiply(ECPoint p, BigInt k) {
  var result = p.curve.infinity!;
  for (var i = k.bitLength - 1; i >= 0; i--) {
    result = result.twice()!;
    if ((k >> i).isOdd) {
      result = (result + p)!;
    }
  }
  return result;
}

/// A seed for [Random] that depends only on the characters of [name].
int seedOf(String name) =>
    name.codeUnits.fold(0, (hash, c) => (hash * 31 + c) & 0x3fffffff);

BigInt randomBigInt(Random random, int bits) {
  var result = BigInt.zero;
  for (var i = 0; i < bits; i += 16) {
    result = (result << 16) | BigInt.from(random.nextInt(1 << 16));
  }
  return result >> (-bits % 16);
}

/// All points of [curve] (a curve over a very small field), including infinity.
List<fp.ECPoint> allPoints(fp.ECCurve curve) {
  var q = curve.q!.toInt();
  var a = curve.a!.toBigInteger()!.toInt();
  var b = curve.b!.toBigInteger()!.toInt();
  var points = <fp.ECPoint>[curve.infinity!];
  for (var x = 0; x < q; x++) {
    for (var y = 0; y < q; y++) {
      if ((y * y - (x * x * x + a * x + b)) % q == 0) {
        points.add(curve.createPoint(BigInt.from(x), BigInt.from(y)));
      }
    }
  }
  return points;
}

void expectSamePoint(ECPoint? actual, ECPoint expected, String reason) {
  expect(actual, isNotNull, reason: reason);
  expect(actual!.isInfinity, expected.isInfinity, reason: reason);
  if (!expected.isInfinity) {
    expect(actual.x!.toBigInteger(), expected.x!.toBigInteger(),
        reason: reason);
    expect(actual.y!.toBigInteger(), expected.y!.toBigInteger(),
        reason: reason);
  }
  expect(actual, expected, reason: reason);
}

/// Compares `P * k` with [affineMultiply] on the named curves.
void multiplicationTests(List<String> curveNames, {required bool thorough}) {
  group('Fp scalar multiplication matches affine arithmetic:', () {
    for (var name in curveNames) {
      test(name, () {
        var random = Random(seedOf(name));
        var domain = ECDomainParameters(name);
        var n = domain.n;
        var bits = n.bitLength;
        var G = domain.G;

        var scalars = <BigInt>[
          BigInt.zero,
          BigInt.one,
          BigInt.two,
          BigInt.from(0xffff),
          n - BigInt.one,
          n,
          n + BigInt.one,
          randomBigInt(random, bits) % n,
        ];
        if (thorough) {
          scalars.addAll([
            BigInt.from(3),
            BigInt.from(4),
            n - BigInt.two,
            n + BigInt.two,
            (n << 1) - BigInt.one,
            n << 1,
            (n << 1) + BigInt.one,
            n >> 1,
            (n >> 1) + BigInt.one,
            BigInt.one << (bits - 1),
            (BigInt.one << bits) - BigInt.one,
            BigInt.one << bits,
            // Scalars longer than the group order (other window widths).
            randomBigInt(random, 2 * bits),
            randomBigInt(random, 1000),
          ]);
          // Random scalars of assorted lengths (exercises every window
          // width up to the size of the curve).
          for (var len in [5, 12, 13, 30, 41, 64, 120, 121, 200, bits - 1]) {
            scalars.add(randomBigInt(random, len));
            scalars.add(randomBigInt(random, len) | (BigInt.one << (len - 1)));
          }
          for (var i = 0; i < 6; i++) {
            scalars.add(randomBigInt(random, bits) % n);
          }
        }

        // The same point object is multiplied many times, so the cached
        // precomputation is reused and extended between multiplications.
        for (var k in scalars) {
          expectSamePoint(G * k, affineMultiply(G, k), 'G * $k');
        }

        // Fresh, random points (no cached precomputation), in both
        // compression modes.
        for (var i = 0; i < (thorough ? 4 : 2); i++) {
          var base = affineMultiply(G, randomBigInt(random, bits) % n);
          var P = domain.curve.createPoint(
              base.x!.toBigInteger()!, base.y!.toBigInteger()!, i.isOdd);
          var multipliers = [randomBigInt(random, bits) % n];
          if (thorough) {
            multipliers.addAll([
              randomBigInt(random, 20),
              n - BigInt.one,
              n,
              n + BigInt.one,
            ]);
          }
          for (var k in multipliers) {
            var product = P * k;
            expectSamePoint(product, affineMultiply(P, k), 'P * $k');
            if (!product!.isInfinity) {
              expect(product.isCompressed, P.isCompressed);
            }
          }
        }

        expect((G * n)!.isInfinity, isTrue);
        expect(G * (n - BigInt.one), -G);
        expect((domain.curve.infinity! * BigInt.from(5))!.isInfinity, isTrue);
        expect(() => G * BigInt.from(-1), throwsArgumentError);
      });
    }
  });

  group('Fp sum of two multiplications matches affine arithmetic:', () {
    for (var name in curveNames) {
      test(name, () {
        var random = Random(seedOf(name) + 1);
        var domain = ECDomainParameters(name);
        var n = domain.n;
        var bits = n.bitLength;
        var G = domain.G as fp.ECPoint;
        var Q = (G * (randomBigInt(random, bits) % n)) as fp.ECPoint;
        var infinity = domain.curve.infinity as fp.ECPoint;

        void check(fp.ECPoint p, BigInt k, fp.ECPoint q, BigInt l) {
          var expected = (affineMultiply(p, k) + affineMultiply(q, l))!;
          expectSamePoint(
              fp.sumOfTwoMultiplies(p, k, q, l), expected, 'k=$k l=$l');
        }

        if (thorough) {
          var edge = <BigInt>[
            BigInt.zero,
            BigInt.one,
            BigInt.two,
            n - BigInt.one,
            n,
            n + BigInt.one,
            randomBigInt(random, 17),
            randomBigInt(random, bits) % n,
          ];
          for (var k in edge) {
            for (var l in edge) {
              check(G, k, Q, l);
            }
          }
        }
        for (var i = 0; i < (thorough ? 6 : 2); i++) {
          check(G, randomBigInt(random, bits) % n, Q,
              randomBigInt(random, bits) % n);
        }

        // Zero multipliers, the same point twice, opposite points, the point
        // at infinity.
        var k = randomBigInt(random, bits) % n;
        var l = randomBigInt(random, bits) % n;
        check(G, BigInt.zero, Q, l);
        check(G, k, Q, BigInt.zero);
        check(G, k, G, n - k);
        check(G, k, -G, k);
        check(infinity, k, Q, l);
        if (thorough) {
          check(G, k, G, l);
          check(Q, k, -Q, l);
          check(G, k, infinity, l);
          check(infinity, k, infinity, l);
        }

        expect(() => fp.sumOfTwoMultiplies(G, BigInt.from(-1), Q, l),
            throwsArgumentError);
        expect(() => fp.sumOfTwoMultiplies(G, k, Q, BigInt.from(-1)),
            throwsArgumentError);
      });
    }
  });
}

fp.ECCurve _tinyCurve(int q, int a, int b) =>
    fp.ECCurve(BigInt.from(q), BigInt.from(a % q), BigInt.from(b));

/// Curves over tiny fields: every point (including points of order 2, i.e.
/// y = 0, points of small odd order and the point at infinity) is multiplied
/// by every small scalar, so all the exceptional cases of the group law
/// (P + P, P + (-P), doubling a point of order 2, intermediate results at
/// infinity, precomputed multiples at infinity) are hit.
void tinyCurveTests({required bool thorough}) {
  group('Fp multiplication on tiny curves (exhaustive):', () {
    var tinyCurves = <String, fp.ECCurve>{
      // a = -3: 116 points, three of them of order 2
      'q=97 a=-3 b=0': _tinyCurve(97, -3, 0),
      // a = -3: cyclic group of 99 points, two of them of order 3
      'q=103 a=-3 b=1': _tinyCurve(103, -3, 1),
      // a = -3: cyclic group of 104 points, one of them of order 2
      'q=103 a=-3 b=5': _tinyCurve(103, -3, 5),
      // a = 0: group of prime order 79
      'q=97 a=0 b=7': _tinyCurve(97, 0, 7),
      // a = 0: 84 points, three of order 2 and two of order 3
      'q=103 a=0 b=1': _tinyCurve(103, 0, 1),
      // general a: cyclic group of 96 points, with points of order 2 and 3
      'q=101 a=2 b=3': _tinyCurve(101, 2, 3),
      // general a: 80 points, three of them of order 2
      'q=89 a=1 b=0': _tinyCurve(89, 1, 0),
    };

    tinyCurves.forEach((name, curve) {
      test(name, () {
        var random = Random(seedOf(name));
        var points = allPoints(curve);
        var order = points.length;
        var maxScalar = thorough ? 2 * order + 2 : order + 2;

        // Scalars long enough for the wider windows.
        var bigScalars = [
          for (var len in thorough ? [14, 45, 130, 350, 900] : [14, 45, 130])
            randomBigInt(random, len)
        ];

        for (var p in points) {
          var multiples = <ECPoint>[curve.infinity!];
          for (var k = 1; k <= maxScalar; k++) {
            multiples.add((multiples.last + p)!);
          }
          // The same point object for all the small scalars, in increasing
          // order: its precomputation is extended on the way.
          for (var k = 0; k <= maxScalar; k++) {
            expectSamePoint(p * BigInt.from(k), multiples[k], '$p * $k');
          }
          // k * P only depends on k modulo the number of points.
          for (var k in bigScalars) {
            var expected = multiples[(k % BigInt.from(order)).toInt()];
            var fresh = p.isInfinity
                ? p
                : curve.createPoint(p.x!.toBigInteger()!, p.y!.toBigInteger()!);
            expectSamePoint(fresh * k, expected, '$p * $k');
            expectSamePoint(p * k, expected, '$p * $k');
          }
        }

        // Sum of two multiplications for many pairs of points.
        for (var i = 0; i < (thorough ? 4000 : 400); i++) {
          var p = points[random.nextInt(order)];
          var q = i % 7 == 0 ? p : points[random.nextInt(order)];
          if (i % 11 == 0 && !p.isInfinity) q = -p;
          var bits = const [3, 8, 14, 45, 130][i % 5];
          var k = randomBigInt(random, bits);
          var l = i % 13 == 0 ? k : randomBigInt(random, bits);
          var expected = (affineMultiply(p, k) + affineMultiply(q, l))!;
          expectSamePoint(
              fp.sumOfTwoMultiplies(p, k, q, l), expected, '$p * $k + $q * $l');
        }
      });
    });

    test('tiny curves contain points of order 2 and 3', () {
      var three = BigInt.from(3);
      for (var name in ['q=97 a=-3 b=0', 'q=103 a=0 b=1', 'q=101 a=2 b=3']) {
        var points = allPoints(tinyCurves[name]!).where((p) => !p.isInfinity);
        expect(
            points.where((p) => p.y!.toBigInteger() == BigInt.zero), isNotEmpty,
            reason: name);
      }
      for (var name in ['q=103 a=-3 b=1', 'q=103 a=0 b=1', 'q=101 a=2 b=3']) {
        var points = allPoints(tinyCurves[name]!).where((p) => !p.isInfinity);
        expect(points.where((p) => affineMultiply(p, three).isInfinity),
            isNotEmpty,
            reason: name);
      }
    });
  });
}

/// ECDSA signatures made and verified on the named curves.
void ecdsaTests(List<String> curveNames, {required bool thorough}) {
  group('ECDSA round trips:', () {
    for (var name in curveNames) {
      test(name, () {
        var domain = ECDomainParameters(name);
        var random = Random(seedOf(name) + 2);
        var message = Uint8List.fromList(
            List<int>.generate(100, (_) => random.nextInt(256)));

        for (var i = 0; i < (thorough ? 3 : 1); i++) {
          var d = BigInt.one +
              randomBigInt(random, domain.n.bitLength) %
                  (domain.n - BigInt.one);
          var Q = affineMultiply(domain.G, d);
          var privateKey = ECPrivateKey(d, domain);
          var publicKey = ECPublicKey(Q, domain);

          var signer = Signer('SHA-256/DET-ECDSA')
            ..init(true, PrivateKeyParameter<ECPrivateKey>(privateKey));
          var signature = signer.generateSignature(message) as ECSignature;

          // The nonce of RFC 6979 is deterministic, so signing twice must
          // give the same signature.
          expect(signer.generateSignature(message), signature);

          var verifier = Signer('SHA-256/ECDSA')
            ..init(false, PublicKeyParameter<ECPublicKey>(publicKey));
          // Verified twice: without and with cached precomputation.
          expect(verifier.verifySignature(message, signature), isTrue);
          expect(verifier.verifySignature(message, signature), isTrue);

          var tampered = Uint8List.fromList(message)..[0] ^= 1;
          expect(verifier.verifySignature(tampered, signature), isFalse);
          expect(
              verifier.verifySignature(
                  message, ECSignature(signature.r, signature.s + BigInt.one)),
              isFalse);
          expect(
              verifier.verifySignature(
                  message, ECSignature(signature.r + BigInt.one, signature.s)),
              isFalse);
          expect(
              verifier.verifySignature(
                  message, ECSignature(BigInt.zero, signature.s)),
              isFalse);
          expect(
              verifier.verifySignature(
                  message, ECSignature(signature.r, domain.n)),
              isFalse);

          // The public key of another private key must not verify.
          var otherKey =
              ECPublicKey(affineMultiply(domain.G, d + BigInt.one), domain);
          var otherVerifier = Signer('SHA-256/ECDSA')
            ..init(false, PublicKeyParameter<ECPublicKey>(otherKey));
          expect(otherVerifier.verifySignature(message, signature), isFalse);
        }
      });
    }

    // RFC 6979, appendix A.2.5: P-256, SHA-256, message "sample".
    test('RFC 6979 A.2.5 (P-256, SHA-256)', () {
      var domain = ECDomainParameters('secp256r1');
      var d = BigInt.parse(
          'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721',
          radix: 16);
      var Q = domain.curve.createPoint(
          BigInt.parse(
              '60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6',
              radix: 16),
          BigInt.parse(
              '7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299',
              radix: 16));
      expect(domain.G * d, Q);

      var message = Uint8List.fromList('sample'.codeUnits);
      var signer = Signer('SHA-256/DET-ECDSA')
        ..init(
            true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(d, domain)));
      var signature = signer.generateSignature(message) as ECSignature;
      expect(
          signature.r,
          BigInt.parse(
              'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716',
              radix: 16));
      expect(
          signature.s,
          BigInt.parse(
              'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8',
              radix: 16));

      var verifier = Signer('SHA-256/ECDSA')
        ..init(false, PublicKeyParameter<ECPublicKey>(ECPublicKey(Q, domain)));
      expect(verifier.verifySignature(message, signature), isTrue);
    });
  });
}
