// See file LICENSE for more information.

library impl.ecc.ecc_fp;

import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/api.dart';
import 'package:pointycastle/ecc/ecc_base.dart'
    hide ECCurveBase, ECFieldElementBase, ECPointBase;
import 'package:pointycastle/ecc/ecc_base.dart' as ecc;
import 'package:pointycastle/src/utils.dart' as utils;

/// return index of lowest 1-bit in x, x < 2^31 */
int _lbit(BigInt x) {
  // Implementation borrowed from bignum.BigIntegerDartvm.
  if (x == BigInt.zero) return -1;
  var r = 0;
  while ((x & BigInt.from(0xffffffff)) == BigInt.zero) {
    x >>= 32;
    r += 32;
  }
  if ((x & BigInt.from(0xffff)) == BigInt.zero) {
    x >>= 16;
    r += 16;
  }
  if ((x & BigInt.from(0xff)) == BigInt.zero) {
    x >>= 8;
    r += 8;
  }
  if ((x & BigInt.from(0xf)) == BigInt.zero) {
    x >>= 4;
    r += 4;
  }
  if ((x & BigInt.from(3)) == BigInt.zero) {
    x >>= 2;
    r += 2;
  }
  if ((x & BigInt.one) == BigInt.zero) ++r;
  return r;
}

bool _testBit(BigInt i, int n) {
  return i & (BigInt.one << n) != BigInt.zero;
}

class ECFieldElement extends ecc.ECFieldElementBase {
  final BigInt? q;
  final BigInt? x;

  ECFieldElement(this.q, this.x) {
    if (x! >= q!) {
      throw ArgumentError('Value x must be smaller than q');
    }
  }

  @override
  String get fieldName => 'Fp';
  @override
  int get fieldSize => q!.bitLength;

  @override
  BigInt? toBigInteger() => x;

  @override
  ECFieldElement operator +(ECFieldElement b) =>
      ECFieldElement(q, (x! + b.toBigInteger()!) % q!);
  @override
  ECFieldElement operator -(ECFieldElement b) =>
      ECFieldElement(q, (x! - b.toBigInteger()!) % q!);
  @override
  ECFieldElement operator *(ECFieldElement b) =>
      ECFieldElement(q, (x! * b.toBigInteger()!) % q!);
  @override
  ECFieldElement operator /(ECFieldElement b) =>
      ECFieldElement(q, (x! * b.toBigInteger()!.modInverse(q!)) % q!);

  @override
  ECFieldElement operator -() => ECFieldElement(q, -x! % q!);

  @override
  ECFieldElement invert() => ECFieldElement(q, x!.modInverse(q!));
  @override
  ECFieldElement square() => ECFieldElement(q, x!.modPow(BigInt.two, q!));

  // D.1.4 91
  /// return a sqrt root - the routine verifies that the calculation
  /// returns the right value - if none exists it returns null.
  @override
  ECFieldElement? sqrt() {
    if (!_testBit(q!, 0)) {
      throw UnimplementedError('Not implemented yet');
    }

    // p % 4 == 3
    if (_testBit(q!, 1)) {
      // z = g^(u+1) + p, p = 4u + 3
      var z = ECFieldElement(q, x!.modPow((q! >> 2) + BigInt.one, q!));
      return z.square() == this ? z : null;
    }

    // p % 4 == 1
    var qMinusOne = q! - BigInt.one;

    var legendreExponent = qMinusOne >> 1;
    if (x!.modPow(legendreExponent, q!) != BigInt.one) {
      return null;
    }

    var u = qMinusOne >> 2;
    var k = (u << 1) + BigInt.one;

    var Q = x!;
    var fourQ = (Q >> 2) % q!;

    BigInt U, V;
    var rand = SecureRandom();
    do {
      BigInt? P;
      do {
        P = rand.nextBigInteger(q!.bitLength);
      } while ((P >= q!) ||
          (((P * P) - fourQ).modPow(legendreExponent, q!) != qMinusOne));

      var result = _lucasSequence(q!, P, Q, k);
      U = result[0];
      V = result[1];

      if (((V * V) % q!) == fourQ) {
        // Integer division by 2, mod q
        if (_testBit(V, 0)) {
          V = V + q!;
        }

        V = V >> 1;

        //assert V.multiply(V).mod(q).equals(x);

        return ECFieldElement(q, V);
      }
    } while ((U == BigInt.one) || (U == qMinusOne));

    return null;
  }

  List<BigInt> _lucasSequence(BigInt p, BigInt P, BigInt Q, BigInt k) {
    var n = k.bitLength;
    var s = _lbit(k);

    var uh = BigInt.one;
    var vl = BigInt.two;
    var vh = P;
    var ql = BigInt.one;
    var qh = BigInt.one;

    for (var j = n - 1; j >= (s + 1); j--) {
      ql = (ql * qh) % p;

      if (_testBit(k, j)) {
        qh = (ql * Q) % p;
        uh = (uh * vh) % p;
        vl = ((vh * vl) - (P * ql)) % p;
        vh = ((vh * vh) - (qh << 1)) % p;
      } else {
        qh = ql;
        uh = ((uh * vl) - ql) % p;
        vh = ((vh * vl) - (P * ql)) % p;
        vl = ((vl * vl) - (ql << 1)) % p;
      }
    }

    ql = (ql * qh) % p;
    qh = (ql * Q) % p;
    uh = ((uh * vl) - ql) % p;
    vl = ((vh * vl) - (P * ql)) % p;
    ql = (ql * qh) % p;

    for (var j = 1; j <= s; j++) {
      uh = (uh * vl) % p;
      vl = ((vl * vl) - (ql << 1)) % p;
      ql = (ql * ql) % p;
    }

    return [uh, vl];
  }

  @override
  bool operator ==(Object other) {
    if (other is ECFieldElement) {
      return (q == other.q) && (x == other.x);
    }
    return false;
  }

  @override
  int get hashCode => q.hashCode ^ x.hashCode;
}

/// Elliptic curve points over Fp
class ECPoint extends ecc.ECPointBase {
  /// Create a point that encodes with or without point compression.
  ///
  /// @param curve the curve to use
  /// @param x affine x co-ordinate
  /// @param y affine y co-ordinate
  /// @param withCompression if true encode with point compression
  ECPoint(ECCurve curve, ECFieldElement? x, ECFieldElement? y,
      [bool withCompression = false])
      : super(curve, x, y, withCompression, _wNafMultiplier) {
    if ((x != null && y == null) || (x == null && y != null)) {
      throw ArgumentError('Exactly one of the field elements is null');
    }
  }

  /// return the field element encoded with point compression. (S 4.3.6)
  @override
  Uint8List getEncoded([bool compressed = true]) {
    if (isInfinity) {
      return Uint8List.fromList([1]);
    }

    var qLength = x!.byteLength;
    if (compressed) {
      int pc;

      if (_testBit(y!.toBigInteger()!, 0)) {
        pc = 0x03;
      } else {
        pc = 0x02;
      }

      var X = _x9IntegerToBytes(x!.toBigInteger(), qLength);
      var po = Uint8List(X.length + 1);

      po[0] = pc.toInt();
      po.setAll(1, X);

      return po;
    } else {
      var X = _x9IntegerToBytes(x!.toBigInteger(), qLength);
      var Y = _x9IntegerToBytes(y!.toBigInteger(), qLength);
      var po = Uint8List(X.length + Y.length + 1);

      po[0] = 0x04;
      po.setAll(1, X);
      po.setAll(X.length + 1, Y);

      return po;
    }
  }

  // B.3 pg 62
  @override
  ECPoint? operator +(ECPoint? b) {
    if (isInfinity) {
      return b;
    }

    if (b!.isInfinity) {
      return this;
    }

    // Check if b = this or b = -this
    if (x == b.x) {
      if (y == b.y) {
        // this = b, i.e. this must be doubled
        return twice();
      }

      // this = -b, i.e. the result is the point at infinity
      return curve.infinity as ECPoint?;
    }

    var gamma = (b.y! - y!) / (b.x! - x!);

    var x3 = (gamma.square() - x!) - b.x!;
    var y3 = (gamma * (x! - x3)) - y!;

    return ECPoint(curve as ECCurve, x3 as ECFieldElement?,
        y3 as ECFieldElement?, isCompressed);
  }

  // B.3 pg 62
  @override
  ECPoint? twice() {
    if (isInfinity) {
      // Twice identity element (point at infinity) is identity
      return this;
    }

    if (y!.toBigInteger() == BigInt.zero) {
      // if y1 == 0, then (x1, y1) == (x1, -y1)
      // and hence this = -this and thus 2(x1, y1) == infinity
      return curve.infinity as ECPoint?;
    }

    var two = curve.fromBigInteger(BigInt.two);
    var three = curve.fromBigInteger(BigInt.from(3));
    var gamma = ((x!.square() * three) + curve.a!) / (y! * two);

    var x3 = gamma.square() - (x! * two);
    var y3 = (gamma * (x! - x3)) - y!;

    return ECPoint(curve as ECCurve, x3 as ECFieldElement?,
        y3 as ECFieldElement?, isCompressed);
  }

  // D.3.2 pg 102 (see Note:)
  @override
  ECPoint? operator -(ECPoint b) {
    if (b.isInfinity) {
      return this;
    }

    // Add -b
    return this + (-b);
  }

  @override
  ECPoint operator -() {
    return ECPoint(curve as ECCurve, x as ECFieldElement?,
        -y! as ECFieldElement?, isCompressed);
  }
}

/// Elliptic curve over Fp
class ECCurve extends ecc.ECCurveBase {
  final BigInt? q;
  ECPoint? _infinity;

  ECCurve(this.q, BigInt? a, BigInt? b) : super(a, b) {
    _infinity = ECPoint(this, null, null);
  }

  @override
  int get fieldSize => q!.bitLength;
  @override
  ECPoint? get infinity => _infinity;

  @override
  ECFieldElement fromBigInteger(BigInt? x) => ECFieldElement(q, x);
  @override
  ECPoint createPoint(BigInt x, BigInt y, [bool withCompression = false]) =>
      ECPoint(this, fromBigInteger(x), fromBigInteger(y), withCompression);

  @override
  ECPoint decompressPoint(int yTilde, BigInt x1) {
    var x = fromBigInteger(x1);
    var alpha = (x * ((x * x) + (a as ECFieldElement))) + (b as ECFieldElement);
    var beta = alpha.sqrt();

    //
    // if we can't find a sqrt we haven't got a point on the
    // curve - run!
    //
    if (beta == null) {
      throw ArgumentError('Invalid point compression');
    }

    var betaValue = beta.toBigInteger()!;
    var bit0 = _testBit(betaValue, 0) ? 1 : 0;

    if (bit0 != yTilde) {
      // Use the other root
      beta = fromBigInteger(q! - betaValue);
    }

    return ECPoint(this, x, beta, true);
  }

  @override
  bool operator ==(Object other) {
    if (other is ECCurve) {
      return q == other.q && a == other.a && b == other.b;
    }
    return false;
  }

  @override
  int get hashCode => a.hashCode ^ b.hashCode ^ q.hashCode;
}

/// Class holding precomputation data for the WNAF (Window Non-Adjacent Form)
/// algorithm.
class _WNafPreCompInfo implements PreCompInfo {
  /// Array holding the precomputed [ECPoint]s used for the Window NAF multiplication.
  List<ECPoint>? preComp;

  /// Holds an [ECPoint] representing twice(this). Used for the Window NAF multiplication.
  ECPoint? twiceP;
}

/// A mutable point in Jacobian coordinates: (X, Y, Z) represents the affine
/// point (X / Z^2, Y / Z^3) and any triple with Z == 0 represents the point at
/// infinity.
///
/// Used as the accumulator of the multiplication algorithms below, so that a
/// whole multiplication needs a single modular inversion (when the result is
/// converted back to affine coordinates) instead of one inversion per point
/// addition and doubling. All coordinates are kept reduced modulo [q].
class _JacobianPoint {
  final ECCurve curve;
  final BigInt q;
  final BigInt a;
  final bool _aIsZero;
  final bool _aIsMinusThree;

  BigInt x = BigInt.zero;
  BigInt y = BigInt.one;
  BigInt z = BigInt.zero;

  /// Creates a point at infinity on [curve].
  _JacobianPoint(this.curve)
      : q = curve.q!,
        a = curve.a!.toBigInteger()!,
        _aIsZero = curve.a!.toBigInteger()! == BigInt.zero,
        _aIsMinusThree = curve.a!.toBigInteger()! == curve.q! - BigInt.from(3);

  bool get isInfinity => z.sign == 0;

  /// Replaces this point by twice this point.
  void twice() {
    if (z.sign == 0) {
      return;
    }
    if (y.sign == 0) {
      // A point of order 2: the tangent is vertical.
      z = BigInt.zero;
      return;
    }

    var yy = (y * y) % q;
    var s = ((x * yy) << 2) % q;

    // m = 3 * X^2 + a * Z^4
    BigInt m;
    if (_aIsZero) {
      m = (x * x * _three) % q;
    } else {
      var zz = (z * z) % q;
      if (_aIsMinusThree) {
        m = ((x - zz) * (x + zz) * _three) % q;
      } else {
        m = (x * x * _three + a * ((zz * zz) % q)) % q;
      }
    }

    var x3 = (m * m - (s << 1)) % q;
    var y3 = (m * (s - x3) - ((yy * yy) << 3)) % q;
    z = ((y * z) << 1) % q;
    x = x3;
    y = y3;
  }

  /// Adds the affine point ([x2], [y2]), which must not be the point at
  /// infinity, to this point (mixed addition).
  void _addAffine(BigInt x2, BigInt y2) {
    if (z.sign == 0) {
      x = x2;
      y = y2;
      z = BigInt.one;
      return;
    }

    var zz = (z * z) % q;
    var h = (x2 * zz - x) % q;
    var r = (y2 * ((zz * z) % q) - y) % q;

    if (h.sign == 0) {
      if (r.sign == 0) {
        // Both points are the same: the addition formula does not apply.
        twice();
      } else {
        // The points are opposite.
        z = BigInt.zero;
      }
      return;
    }

    var hh = (h * h) % q;
    var hhh = (h * hh) % q;
    var v = (x * hh) % q;

    var x3 = (r * r - hhh - (v << 1)) % q;
    y = (r * (v - x3) - y * hhh) % q;
    z = (z * h) % q;
    x = x3;
  }

  /// Adds [p] to this point.
  void add(ECPoint p) {
    if (!p.isInfinity) {
      _addAffine(p.x!.toBigInteger()!, p.y!.toBigInteger()!);
    }
  }

  /// Subtracts [p] from this point.
  void subtract(ECPoint p) {
    if (!p.isInfinity) {
      var y2 = p.y!.toBigInteger()!;
      _addAffine(p.x!.toBigInteger()!, y2.sign == 0 ? y2 : q - y2);
    }
  }

  /// Adds the digit [digit] of a window NAF times the point whose odd
  /// multiples 1, 3, 5, ... are in [preComp].
  void addMultiple(List<ECPoint> preComp, int digit) {
    if (digit > 0) {
      add(preComp[(digit - 1) ~/ 2]);
    } else {
      subtract(preComp[(-digit - 1) ~/ 2]);
    }
  }

  /// Returns this point in affine coordinates.
  ECPoint toAffine(bool withCompression) => _toAffine(
      curve, x, y, z, z.sign == 0 ? z : z.modInverse(q), withCompression);
}

final BigInt _three = BigInt.from(3);

/// Converts the Jacobian point ([x], [y], [z]) to affine coordinates, given
/// the inverse [zInv] of [z].
ECPoint _toAffine(ECCurve curve, BigInt x, BigInt y, BigInt z, BigInt zInv,
    bool withCompression) {
  if (z.sign == 0) {
    return curve.infinity!;
  }
  var q = curve.q!;
  var zInv2 = (zInv * zInv) % q;
  return ECPoint(curve, ECFieldElement(q, (x * zInv2) % q),
      ECFieldElement(q, (y * ((zInv2 * zInv) % q)) % q), withCompression);
}

/// Returns the width of the Window NAF to use for a multiplier of [bits] bits,
/// based on literature values.
int _wNafWidth(int bits) {
  if (bits < 13) return 2;
  if (bits < 41) return 3;
  if (bits < 121) return 4;
  if (bits < 337) return 5;
  if (bits < 897) return 6;
  if (bits < 2305) return 7;
  return 8;
}

/// Returns the odd multiples 1, 3, 5, ..., 2^([width]-1)-1 times [p], which
/// are the points needed by a Window NAF multiplication of the given [width].
///
/// The points are cached in the [PreCompInfo] of [p], such that they are
/// available for the next multiplication. They are kept in affine coordinates
/// so that the multiplication can use mixed additions; converting all the
/// missing ones takes a single modular inversion.
List<ECPoint> _wNafPreComp(ECPoint p, PreCompInfo? preCompInfo, int width) {
  // Ignore empty PreCompInfo or PreCompInfo of incorrect type
  _WNafPreCompInfo wnafPreCompInfo;
  if (preCompInfo is! _WNafPreCompInfo) {
    wnafPreCompInfo = _WNafPreCompInfo();
  } else {
    wnafPreCompInfo = preCompInfo;
  }

  // Required length of precomputation array
  var reqPreCompLen = 1 << (width - 2);

  var preComp = wnafPreCompInfo.preComp ?? <ECPoint>[p];
  var preCompLen = preComp.length;

  if (preCompLen < reqPreCompLen) {
    var curve = p.curve as ECCurve;
    var q = curve.q!;
    var acc = _JacobianPoint(curve);

    var twiceP = wnafPreCompInfo.twiceP;
    if (twiceP == null) {
      acc.add(p);
      acc.twice();
      twiceP = acc.toAffine(p.isCompressed);
      wnafPreCompInfo.twiceP = twiceP;
    }

    // Compute the missing ECPoints in Jacobian coordinates: each one is the
    // previous one plus twice p.
    var count = reqPreCompLen - preCompLen;
    var xs = List<BigInt>.filled(count, BigInt.zero);
    var ys = List<BigInt>.filled(count, BigInt.zero);
    var zs = List<BigInt>.filled(count, BigInt.zero);
    // products[i] is the product of the non zero zs[j] for j <= i
    var products = List<BigInt>.filled(count, BigInt.one);
    var product = BigInt.one;

    acc.z = BigInt.zero;
    acc.add(preComp[preCompLen - 1]);
    for (var i = 0; i < count; i++) {
      acc.add(twiceP);
      xs[i] = acc.x;
      ys[i] = acc.y;
      zs[i] = acc.z;
      if (acc.z.sign != 0) {
        product = (product * acc.z) % q;
      }
      products[i] = product;
    }

    // Convert them to affine coordinates, inverting all the z coordinates
    // with a single modular inversion (Montgomery's trick).
    var points = List<ECPoint>.filled(count, p);
    var inverse = product.modInverse(q);
    for (var i = count - 1; i >= 0; i--) {
      var zInv = zs[i];
      if (zInv.sign != 0) {
        // inverse is the inverse of products[i]
        zInv = i == 0 ? inverse : (inverse * products[i - 1]) % q;
        inverse = (inverse * zs[i]) % q;
      }
      points[i] = _toAffine(curve, xs[i], ys[i], zs[i], zInv, p.isCompressed);
    }

    preComp = [...preComp, ...points];
    wnafPreCompInfo.preComp = preComp;
  }

  // Set PreCompInfo in ECPoint, such that it is available for next
  // multiplication.
  p.preCompInfo = wnafPreCompInfo;
  return preComp;
}

/// Function implementing the WNAF (Window Non-Adjacent Form) multiplication algorithm. Multiplies [p]] by an integer [k] using
/// the Window NAF method.
///
/// The intermediate results are kept in Jacobian coordinates, so only the
/// final conversion of the result to affine coordinates needs a modular
/// inversion.
ecc.ECPointBase? _wNafMultiplier(
    ecc.ECPointBase p, BigInt? k, PreCompInfo? preCompInfo) {
  // width of the Window NAF
  var width = _wNafWidth(k!.bitLength);

  // The values 1, 3, 5, ..., 2^(width-1)-1 times p
  var preComp = _wNafPreComp(p as ECPoint, preCompInfo, width);

  // Compute the Window NAF of the desired width
  var wnaf = _windowNaf(width, k);

  // Apply the Window NAF to p using the precomputed ECPoint values.
  var q = _JacobianPoint(p.curve as ECCurve);
  for (var i = wnaf.length - 1; i >= 0; i--) {
    q.twice();

    var digit = wnaf[i]!;
    if (digit != 0) {
      q.addMultiple(preComp, digit);
    }
  }

  return q.toAffine(p.isCompressed);
}

/// Computes `p * k + q * l`, where [k] and [l] are not negative.
///
/// This is faster than two multiplications followed by an addition, because
/// the doublings are shared between the two multiplications (Shamir's trick
/// with interleaved Window NAFs) and are done in Jacobian coordinates. The
/// result is the same point that `(p * k) + (q * l)` gives.
ECPoint? sumOfTwoMultiplies(ECPoint p, BigInt k, ECPoint q, BigInt l) {
  if (p.curve != q.curve) {
    throw ArgumentError('P and Q must be on same curve');
  }
  if (k.sign < 0 || l.sign < 0) {
    throw ArgumentError('The multiplicator cannot be negative');
  }

  var noDigits = const <int?>[];
  var noPoints = const <ECPoint>[];

  var wnafP = noDigits;
  var preCompP = noPoints;
  if (k.sign != 0 && !p.isInfinity) {
    var width = _wNafWidth(k.bitLength);
    preCompP = _wNafPreComp(p, p.preCompInfo, width);
    wnafP = _windowNaf(width, k);
  }

  var wnafQ = noDigits;
  var preCompQ = noPoints;
  if (l.sign != 0 && !q.isInfinity) {
    var width = _wNafWidth(l.bitLength);
    preCompQ = _wNafPreComp(q, q.preCompInfo, width);
    wnafQ = _windowNaf(width, l);
  }

  var r = _JacobianPoint(p.curve as ECCurve);
  for (var i = max(wnafP.length, wnafQ.length) - 1; i >= 0; i--) {
    r.twice();

    var digit = i < wnafP.length ? wnafP[i]! : 0;
    if (digit != 0) {
      r.addMultiple(preCompP, digit);
    }

    digit = i < wnafQ.length ? wnafQ[i]! : 0;
    if (digit != 0) {
      r.addMultiple(preCompQ, digit);
    }
  }

  return r.toAffine(p.isCompressed);
}

/// Computes the Window NAF (non-adjacent Form) of an integer.
/// @param width The width <code>w</code> of the Window NAF. The width is
/// defined as the minimal number <code>w</code>, such that for any
/// <code>w</code> consecutive digits in the resulting representation, at
/// most one is non-zero.
/// @param k The integer of which the Window NAF is computed.
/// @return The Window NAF of the given width, such that the following holds:
/// <code>k = &sum;<sub>i=0</sub><sup>l-1</sup> k<sub>i</sub>2<sup>i</sup>
/// </code>, where the <code>k<sub>i</sub></code> denote the elements of the
/// returned <code>byte[]</code>.
List<int?> _windowNaf(int width, BigInt k) {
  // The window NAF is at most 1 element longer than the binary
  // representation of the integer k. byte can be used instead of short or
  // int unless the window width is larger than 8. For larger width use
  // short or int. However, a width of more than 8 is not efficient for
  // m = log2(q) smaller than 2305 Bits. Note: Values for m larger than
  // 1000 Bits are currently not used in practice.
  var wnaf = List<int?>.filled(k.bitLength + 1, null, growable: false);

  // 2^width as short and BigInt
  var pow2wB = 1 << width;
  var pow2wBI = BigInt.from(pow2wB);

  var i = 0;

  // The actual length of the WNAF
  var length = 0;

  // while k >= 1
  while (k.sign > 0) {
    // if k is odd
    if (_testBit(k, 0)) {
      // k mod 2^width
      var remainder = k % pow2wBI;

      // if remainder > 2^(width - 1) - 1
      if (_testBit(remainder, width - 1)) {
        wnaf[i] = remainder.toInt() - pow2wB;
      } else {
        wnaf[i] = remainder.toInt();
      }

      // convert to 'Java byte'
      wnaf[i] = wnaf[i]! % 0x100;
      if ((wnaf[i]! & 0x80) != 0) {
        wnaf[i] = wnaf[i]! - 256;
      }

      // wnaf[i] is now in [-2^(width-1), 2^(width-1)-1]

      k = k - BigInt.from(wnaf[i]!);
      length = i;
    } else {
      wnaf[i] = 0;
    }

    // k = k/2
    k = k >> 1;
    i++;
  }

  length++;

  // Reduce the WNAF array to its actual length
  var wnafShort = List<int?>.filled(length, null, growable: false);
  wnafShort.setAll(0, wnaf.sublist(0, length));
  return wnafShort;
}

Uint8List _x9IntegerToBytes(BigInt? s, int qLength) {
  var bytes = Uint8List.fromList(utils.encodeBigInt(s));

  if (qLength < bytes.length) {
    return bytes.sublist(bytes.length - qLength);
  } else if (qLength > bytes.length) {
    return Uint8List(qLength)..setAll(qLength - bytes.length, bytes);
  }

  return bytes;
}
