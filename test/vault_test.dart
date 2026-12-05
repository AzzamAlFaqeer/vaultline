import 'dart:convert';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vaultline/advisor/strength.dart';
import 'package:vaultline/breach/hibp.dart';
import 'package:vaultline/crypto/key_backend.dart';
import 'package:vaultline/crypto/vault_crypto.dart';
import 'package:vaultline/vault/vault_repository.dart';

const secret = 'S3cr3t-Test-Pw-ZZZ!';
Entry sample([String id = 'a1']) => Entry(id: id, title: 'Site', username: 'user@x.test', password: secret);

void main() {
  test('round trip and no plaintext in persisted data', () async {
    final store = MemoryBlobStore();
    final repo = VaultRepository(SimulatedKeyBackend(), store);
    await repo.unlock();
    await repo.put(sample());
    final raw = store.content!;
    expect(raw.contains(secret), isFalse);
    expect(raw.contains('user@x.test'), isFalse);
    expect(raw.contains('Site'), isFalse);
    final l = await repo.list();
    expect((l.single as Entry).password, secret);
  });

  test('failed unlock cannot decrypt', () async {
    final be = SimulatedKeyBackend();
    final store = MemoryBlobStore();
    final r1 = VaultRepository(be, store);
    await r1.unlock();
    await r1.put(sample());
    be.authenticated = false;
    final r2 = VaultRepository(be, store);
    await expectLater(r2.unlock(), throwsA(isA<UnlockFailed>()));
    expect(r2.isUnlocked, isFalse);
    expect(() => r2.list(), throwsA(isA<StateError>()));
  });

  test('reopening starts locked, and lock() clears the key', () async {
    final be = SimulatedKeyBackend();
    final store = MemoryBlobStore();
    final r1 = VaultRepository(be, store);
    await r1.unlock();
    expect(r1.isUnlocked, isTrue);
    r1.lock();
    expect(r1.isUnlocked, isFalse);
    expect(VaultRepository(be, store).isUnlocked, isFalse);
  });

  test('corrupted ciphertext fails cleanly', () async {
    final store = MemoryBlobStore();
    final repo = VaultRepository(SimulatedKeyBackend(), store);
    await repo.unlock();
    await repo.put(sample('a1'));
    await repo.put(sample('a2'));
    final doc = jsonDecode(store.content!) as Map<String, dynamic>;
    final recs = doc['records'] as Map<String, dynamic>;
    final b = base64.decode(recs['a1'] as String);
    b[20] ^= 0xff;
    recs['a1'] = base64.encode(b);
    store.content = jsonEncode(doc);
    final l = await repo.unlock().then((_) => repo.list());
    expect(l.whereType<UnreadableEntry>().length, 1);
    expect(l.whereType<Entry>().length, 1);
  });

  test('record moved to another id fails authentication (AAD)', () async {
    final k = await VaultCrypto.generateKey();
    final blob = await VaultCrypto.encrypt(k, Uint8List.fromList(utf8.encode('x')), 'id1');
    await expectLater(VaultCrypto.decrypt(k, blob, 'id2'), throwsA(isA<VaultCryptoException>()));
    final other = await VaultCrypto.generateKey();
    await expectLater(VaultCrypto.decrypt(other, blob, 'id1'), throwsA(isA<VaultCryptoException>()));
    await expectLater(VaultCrypto.decrypt(k, Uint8List(5), 'id1'), throwsA(isA<VaultCryptoException>()));
  });

  test('nonces are unique per encryption', () async {
    final k = await VaultCrypto.generateKey();
    final a = await VaultCrypto.encrypt(k, Uint8List(4), 'i');
    final b = await VaultCrypto.encrypt(k, Uint8List(4), 'i');
    expect(a.sublist(1, 13), isNot(equals(b.sublist(1, 13))));
  });

  test('breach check sends only a 5 char prefix, never the password or full hash', () async {
    final seen = <http.Request>[];
    final h = BreachChecker.sha1Hex('Password123!');
    final client = MockClient((req) async {
      seen.add(req);
      return http.Response('${h.substring(5)}:42\r\n0000000000000000000000000000000000A:0\r\n', 200);
    });
    final n = await BreachChecker(client).check('Password123!');
    expect(n, 42);
    expect(seen.single.url.path, '/range/${h.substring(0, 5)}');
    expect(seen.single.headers['Add-Padding'], 'true');
    expect(seen.single.url.toString().contains('Password123'), isFalse);
    expect(seen.single.url.toString().contains(h.substring(5)), isFalse);
    expect(seen.single.body, isEmpty);
  });

  test('padding rows (count 0) are not treated as breaches', () {
    expect(BreachChecker.parseRange('ABC:0\r\nDEF:3', 'ABC'), 0);
    expect(BreachChecker.parseRange('ABC:0\r\nDEF:3', 'DEF'), 3);
  });

  test('mock breach mode makes no network call', () async {
    final client = MockClient((_) async => fail('network used'));
    final c = BreachChecker(client, mock: true, mockBreached: {BreachChecker.sha1Hex('abc')});
    expect(await c.check('abc'), 1);
    expect(await c.check('zzz'), 0);
  });

  test('strength advisor', () {
    expect(adviseStrength('password1').label, 'Weak');
    expect(adviseStrength('correct-Horse-battery-9-staple!').label, anyOf('Good', 'Strong'));
  });
}
