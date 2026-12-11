// See file LICENSE for more information.

import 'ecc_fp_multiplication_tests.dart';

// A quick subset of the tests of ecc_fp_multiplication_vm_test.dart, which
// take too long on the platforms where BigInt is slow.
void main() {
  const curveNames = [
    'secp256r1', // a = -3
    'secp256k1', // a = 0
    'brainpoolp256r1', // general a
  ];

  multiplicationTests(curveNames, thorough: false);
  tinyCurveTests(thorough: false);
  ecdsaTests(curveNames, thorough: false);
}
