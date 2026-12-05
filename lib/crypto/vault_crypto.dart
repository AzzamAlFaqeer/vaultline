import 'dart:convert';
import 'dart:typed_data';
import 'package:cryptography/cryptography.dart';

class VaultCryptoException implements Exception {
  final String message;
  VaultCryptoException(this.message);
  @override
  String toString() => 'VaultCryptoException: $message';
}

/// AES-256-GCM record encryption.
/// Blob layout: [version(1)=1][nonce(12)][ciphertext][tag(16)].
/// The record id is bound as authenticated data, so a blob cannot be moved
/// to another record id without failing authentication.
class VaultCrypto {
  static final _algo = AesGcm.with256bits();
  static const version = 1;

  static Future<Uint8List> generateKey() async =>
      Uint8List.fromList(await (await _algo.newSecretKey()).extractBytes());

  static Future<Uint8List> encrypt(Uint8List key, Uint8List plain, String recordId) async {
    final nonce = _algo.newNonce();
    final box = await _algo.encrypt(plain,
        secretKey: SecretKey(key), nonce: nonce, aad: utf8.encode(recordId));
    return Uint8List.fromList([version, ...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  static Future<Uint8List> decrypt(Uint8List key, Uint8List blob, String recordId) async {
    if (blob.length < 1 + 12 + 16 || blob[0] != version) {
      throw VaultCryptoException('malformed record');
    }
    final nonce = blob.sublist(1, 13);
    final mac = Mac(blob.sublist(blob.length - 16));
    final ct = blob.sublist(13, blob.length - 16);
    try {
      final out = await _algo.decrypt(SecretBox(ct, nonce: nonce, mac: mac),
          secretKey: SecretKey(key), aad: utf8.encode(recordId));
      return Uint8List.fromList(out);
    } on SecretBoxAuthenticationError {
      throw VaultCryptoException('record failed authentication');
    }
  }
}
