// See file LICENSE for more information.

@OnPlatform({
  'chrome': Skip('Excessive time / resource consumption on this platform'),
  'node': Skip('Excessive time / resource consumption on this platform')
})
library test.ecc.ecc_fp_multiplication_vm_test;

import 'package:test/test.dart';

import 'ecc_fp_multiplication_tests.dart';

void main() {
  const curveNames = [
    'prime192v1',
    'secp224r1',
    'secp256r1',
    'secp384r1',
    'secp521r1',
    'secp256k1', // a = 0
    'brainpoolp256r1', // general a
    'brainpoolp384r1',
  ];

  multiplicationTests(curveNames, thorough: true);
  tinyCurveTests(thorough: true);
  ecdsaTests(curveNames, thorough: true);
}
