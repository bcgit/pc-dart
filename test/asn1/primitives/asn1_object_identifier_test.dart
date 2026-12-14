import 'dart:typed_data';

import 'package:pointycastle/asn1/primitives/asn1_object_identifier.dart';
import 'package:pointycastle/asn1/unsupported_object_identifier_exception.dart';
import 'package:test/test.dart';

void main() {
  test('Test named constructor fromBytes', () {
    var bytes = Uint8List.fromList([0x06, 0x03, 0x55, 0x04, 0x03]);

    var valueBytes = Uint8List.fromList([0x55, 0x04, 0x03]);

    var asn1Object = ASN1ObjectIdentifier.fromBytes(bytes);
    expect(asn1Object.tag, 6);
    expect(asn1Object.isConstructed, false);
    expect(asn1Object.encodedBytes, bytes);
    expect(asn1Object.valueByteLength, 3);
    expect(asn1Object.valueStartPosition, 2);
    expect(asn1Object.valueBytes, valueBytes);
    expect(asn1Object.objectIdentifier!.length, 4);
    expect(asn1Object.objectIdentifier!.elementAt(0), 2);
    expect(asn1Object.objectIdentifier!.elementAt(1), 5);
    expect(asn1Object.objectIdentifier!.elementAt(2), 4);
    expect(asn1Object.objectIdentifier!.elementAt(3), 3);
    expect(asn1Object.objectIdentifierAsString, '2.5.4.3');
  });

  test('Test encode', () {
    var oiBytes = Uint8List.fromList([2, 5, 4, 3]);
    var asn1Object = ASN1ObjectIdentifier(oiBytes);

    var bytes = Uint8List.fromList([0x06, 0x03, 0x55, 0x04, 0x03]);

    expect(asn1Object.encode(), bytes);
  });

  test('Test named constructor fromName', () {
    var asn1Object = ASN1ObjectIdentifier.fromName('commonName');
    expect(asn1Object.objectIdentifierAsString, '2.5.4.3');
    expect(asn1Object.readableName, 'commonName');
    expect(asn1Object.objectIdentifier, [2, 5, 4, 3]);

    try {
      ASN1ObjectIdentifier.fromName('foo1234bar1234');
      fail('Exptected UnsupportedObjectIdentifierException');
    } on UnsupportedObjectIdentifierException {
      // Expected
    } on Exception {
      fail('Exptected UnsupportedObjectIdentifierException');
    }
  });

  test('Test named constructor fromIdentifierString', () {
    var bytes = Uint8List.fromList([0x06, 0x03, 0x55, 0x04, 0x03]);

    var valueBytes = Uint8List.fromList([0x55, 0x04, 0x03]);

    var asn1Object = ASN1ObjectIdentifier.fromIdentifierString('2.5.4.3');
    expect(asn1Object.tag, 6);
    expect(asn1Object.encode(), bytes);
    expect(asn1Object.valueByteLength, 3);
    expect(asn1Object.valueStartPosition, 2);
    expect(asn1Object.valueBytes, valueBytes);
    expect(asn1Object.objectIdentifier!.length, 4);
    expect(asn1Object.objectIdentifier!.elementAt(0), 2);
    expect(asn1Object.objectIdentifier!.elementAt(1), 5);
    expect(asn1Object.objectIdentifier!.elementAt(2), 4);
    expect(asn1Object.objectIdentifier!.elementAt(3), 3);
    expect(asn1Object.objectIdentifierAsString, '2.5.4.3');
  });

  test('Test dump', () {
    var expected = '''OBJECT IDENTIFIER 2.5.4.3 commonName''';
    var bytes = Uint8List.fromList([0x06, 0x03, 0x55, 0x04, 0x03]);

    var asn1Object = ASN1ObjectIdentifier.fromBytes(bytes);
    expect(asn1Object.dump(), expected);
  });

  test('Test encode with multi-byte first sub-identifier (X.690 8.19.4)', () {
    final vectors = <String, List<int>>{
      // Boundary: 2 * 40 + 47 = 127 (single byte)
      '2.47': [0x06, 0x01, 0x7f],
      // Boundary: 2 * 40 + 48 = 128 (two bytes)
      '2.48': [0x06, 0x02, 0x81, 0x00],
      '2.49': [0x06, 0x02, 0x81, 0x01],
      // X.690 8.19.4 example: 2 * 40 + 999 = 1079 -> 0x88 0x37
      '2.999.3': [0x06, 0x03, 0x88, 0x37, 0x03],
      // Max 2-byte first sub-identifier: 2 * 40 + 16303 = 16383
      '2.16303': [0x06, 0x02, 0xff, 0x7f],
      // Min 3-byte first sub-identifier: 2 * 40 + 16304 = 16384
      '2.16304': [0x06, 0x03, 0x81, 0x80, 0x00],
      // Multi-byte first and subsequent sub-identifiers
      '2.1000000.113549.1': [
        0x06,
        0x07,
        0xbd,
        0x85,
        0x10,
        0x86,
        0xf7,
        0x0d,
        0x01,
      ],
      // Large 5-byte first sub-identifier (> 2^32)
      '2.4294967296': [0x06, 0x05, 0x90, 0x80, 0x80, 0x80, 0x50],
    };

    for (final entry in vectors.entries) {
      final oidString = entry.key;
      final expectedBytes = Uint8List.fromList(entry.value);
      final arcs = oidString.split('.').map(int.parse).toList();

      // Encode via fromIdentifierString
      final fromStr = ASN1ObjectIdentifier.fromIdentifierString(oidString);
      expect(fromStr.encode(), expectedBytes,
          reason: 'fromIdentifierString($oidString)');

      // Encode via default constructor
      final fromList = ASN1ObjectIdentifier(arcs);
      expect(fromList.encode(), expectedBytes,
          reason: 'ASN1ObjectIdentifier($arcs)');

      // Decode -> encode round-trip
      final decoded = ASN1ObjectIdentifier.fromBytes(expectedBytes);
      expect(decoded.objectIdentifierAsString, oidString,
          reason: 'fromBytes($oidString)');
      final reencoded = ASN1ObjectIdentifier.fromIdentifierString(
              decoded.objectIdentifierAsString!)
          .encode();
      expect(reencoded, expectedBytes, reason: 'round-trip($oidString)');
    }
  });
}
