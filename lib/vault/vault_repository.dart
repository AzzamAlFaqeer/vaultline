import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import '../crypto/key_backend.dart';
import '../crypto/vault_crypto.dart';

class Entry {
  final String id;
  final String title, username, password, notes;
  Entry({required this.id, required this.title, this.username = '', required this.password, this.notes = ''});
  Map<String, dynamic> toJson() =>
      {'title': title, 'username': username, 'password': password, 'notes': notes};
  factory Entry.fromJson(String id, Map<String, dynamic> j) => Entry(
      id: id, title: j['title'], username: j['username'] ?? '', password: j['password'], notes: j['notes'] ?? '');
}

/// A record that could not be decrypted (corrupted or tampered).
class UnreadableEntry {
  final String id;
  UnreadableEntry(this.id);
}

abstract class BlobStore {
  Future<String?> read();
  Future<void> write(String content);
}

class FileBlobStore implements BlobStore {
  final File file;
  FileBlobStore(this.file);
  @override
  Future<String?> read() async => await file.exists() ? file.readAsString() : null;
  @override
  Future<void> write(String content) async {
    final tmp = File('${file.path}.tmp');
    await tmp.writeAsString(content, flush: true);
    await tmp.rename(file.path);
  }
}

class MemoryBlobStore implements BlobStore {
  String? content;
  @override
  Future<String?> read() async => content;
  @override
  Future<void> write(String c) async => content = c;
}

/// Persisted format (JSON): {"v":1,"wrappedKey":b64,"records":{id:b64 blob}}.
/// Everything the user typed lives only inside the encrypted blobs.
/// The decrypted data key exists only in memory while unlocked.
class VaultRepository {
  final KeyBackend backend;
  final BlobStore store;
  Uint8List? _dek;
  Map<String, dynamic> _doc = {'v': 1, 'records': <String, dynamic>{}};

  VaultRepository(this.backend, this.store);

  bool get isUnlocked => _dek != null;

  Future<void> unlock() async {
    final raw = await store.read();
    if (raw == null) {
      final dek = await VaultCrypto.generateKey();
      _doc = {'v': 1, 'wrappedKey': base64.encode(await backend.wrap(dek)), 'records': <String, dynamic>{}};
      await store.write(jsonEncode(_doc));
      _dek = dek;
      return;
    }
    _doc = jsonDecode(raw) as Map<String, dynamic>;
    _dek = await backend.unwrap(base64.decode(_doc['wrappedKey'] as String));
  }

  void lock() {
    _dek?.fillRange(0, _dek!.length, 0);
    _dek = null;
  }

  Uint8List get _key {
    final k = _dek;
    if (k == null) throw StateError('vault locked');
    return k;
  }

  Future<void> put(Entry e) async {
    final blob = await VaultCrypto.encrypt(_key, Uint8List.fromList(utf8.encode(jsonEncode(e.toJson()))), e.id);
    (_doc['records'] as Map<String, dynamic>)[e.id] = base64.encode(blob);
    await store.write(jsonEncode(_doc));
  }

  /// Demo only: flips a byte in one stored record to show the corrupted state.
  Future<void> corruptForDemo(String id) async {
    final recs = _doc['records'] as Map<String, dynamic>;
    final b = base64.decode(recs[id] as String);
    b[b.length ~/ 2] ^= 0xff;
    recs[id] = base64.encode(b);
    await store.write(jsonEncode(_doc));
  }

  Future<void> delete(String id) async {
    _key;
    (_doc['records'] as Map<String, dynamic>).remove(id);
    await store.write(jsonEncode(_doc));
  }

  /// Returns entries; undecryptable ones come back as [UnreadableEntry] (no crash).
  Future<List<Object>> list() async {
    final out = <Object>[];
    for (final kv in (_doc['records'] as Map<String, dynamic>).entries) {
      try {
        final plain = await VaultCrypto.decrypt(_key, base64.decode(kv.value as String), kv.key);
        out.add(Entry.fromJson(kv.key, jsonDecode(utf8.decode(plain)) as Map<String, dynamic>));
      } on VaultCryptoException {
        out.add(UnreadableEntry(kv.key));
      } on FormatException {
        out.add(UnreadableEntry(kv.key));
      }
    }
    return out;
  }
}
