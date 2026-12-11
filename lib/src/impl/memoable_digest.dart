// See file LICENSE for more information.

/// Implemented by digests that can take a snapshot of their internal state and
/// go back to it later.
///
/// This allows the work done for a common prefix to be reused: a digest that
/// has been updated with some data can be restored to that point any number
/// of times, instead of processing the same data again. For instance, HMAC
/// uses it to process its padded key only once per key instead of once per
/// message.
abstract class MemoableDigest {
  /// Returns a snapshot of the current state of this digest.
  ///
  /// The returned object is not affected by later use of the digest. It can
  /// only be given to [restoreState] of a digest of the same algorithm.
  Object saveState();

  /// Puts this digest back in the state it had when [state] was returned by
  /// [saveState]. A state can be restored any number of times.
  void restoreState(Object state);
}
