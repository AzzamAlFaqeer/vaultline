import 'package:flutter/services.dart';
import 'vault_crypto.dart';

class UnlockFailed implements Exception {
  final String reason;
  UnlockFailed(this.reason);
  @override
  String toString() => 'UnlockFailed: $reason';
}

/// Wraps the vault data key (DEK) with a key that never leaves secure hardware
/// (or, in tests/web demo, a simulation of one).
abstract class KeyBackend {
  Future<bool> hasKey();
  Future<Uint8List> wrap(Uint8List dek);
  /// Requires user authentication. Throws [UnlockFailed] otherwise.
  Future<Uint8List> unwrap(Uint8List wrapped);
}

/// Android Keystore via platform channel (see MainActivity.kt).
class AndroidKeystoreBackend implements KeyBackend {
  static const _ch = MethodChannel('vaultline/keystore');

  @override
  Future<bool> hasKey() async => (await _ch.invokeMethod<bool>('hasKey')) ?? false;

  @override
  Future<Uint8List> wrap(Uint8List dek) async {
    try {
      final r = await _ch.invokeMethod<Uint8List>('wrap', {'data': dek});
      return r!;
    } on PlatformException catch (e) {
      throw UnlockFailed(e.code);
    }
  }

  @override
  Future<Uint8List> unwrap(Uint8List wrapped) async {
    try {
      final r = await _ch.invokeMethod<Uint8List>('unwrap', {'data': wrapped});
      return r!;
    } on PlatformException catch (e) {
      throw UnlockFailed(e.code);
    }
  }
}

/// Software simulation for unit tests and the synthetic web demo.
/// NOT hardware backed. [authenticated] stands in for the biometric result.
class SimulatedKeyBackend implements KeyBackend {
  Uint8List? _master;
  bool authenticated;
  SimulatedKeyBackend({this.authenticated = true});

  @override
  Future<bool> hasKey() async => _master != null;

  @override
  Future<Uint8List> wrap(Uint8List dek) async {
    if (!authenticated) throw UnlockFailed('auth_error');
    _master ??= await VaultCrypto.generateKey();
    return VaultCrypto.encrypt(_master!, dek, 'wrap');
  }

  @override
  Future<Uint8List> unwrap(Uint8List wrapped) async {
    if (!authenticated || _master == null) throw UnlockFailed('auth_error');
    try {
      return await VaultCrypto.decrypt(_master!, wrapped, 'wrap');
    } on VaultCryptoException {
      throw UnlockFailed('crypto_failed');
    }
  }
}
