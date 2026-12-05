import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path_provider/path_provider.dart';
import 'package:vaultline/crypto/key_backend.dart';
import 'package:vaultline/main.dart';
import 'package:vaultline/vault/vault_repository.dart';

// Runs on a CI emulator with --dart-define=VAULTLINE_SIM=true (software key).
// It does not exercise the real Keystore or biometric prompt.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('starts locked, unlocks, adds entry, locks again', (t) async {
    final repo = VaultRepository(SimulatedKeyBackend(), MemoryBlobStore());
    await t.pumpWidget(VaultlineApp(repo: repo));
    expect(find.byKey(const Key('unlockBtn')), findsOneWidget);
    await t.tap(find.byKey(const Key('unlockBtn')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('addBtn')), findsOneWidget);
    await t.tap(find.byKey(const Key('lockBtn')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('unlockBtn')), findsOneWidget);
    expect(repo.isUnlocked, isFalse);
  });

  testWidgets('persisted vault file exists, is non-empty and holds no plaintext', (t) async {
    final dir = await getApplicationSupportDirectory();
    final file = File('${dir.path}/vault-ci.json');
    if (await file.exists()) await file.delete();
    // One key backend for both instances: the simulated key lives in the backend object.
    final backend = SimulatedKeyBackend();
    final repo = VaultRepository(backend, FileBlobStore(file));
    await repo.unlock();
    await repo.put(Entry(
        id: 'ci-1',
        title: 'Synthetic-bank',
        username: 'Synthetic-user',
        password: 'Synthetic-123-Pw',
        notes: 'S3cr3t-Test note'));
    repo.lock();

    expect(await file.exists(), isTrue, reason: 'vault file missing');
    final raw = await file.readAsString();
    expect(raw.isNotEmpty, isTrue, reason: 'vault file empty');
    expect(raw.contains('wrappedKey'), isTrue);
    expect(raw.contains('ci-1'), isTrue);
    expect(RegExp('Synthetic-|S3cr3t').hasMatch(raw), isFalse,
        reason: 'plaintext marker found in vault file');

    // A fresh instance reading the same file can decrypt it.
    final again = VaultRepository(backend, FileBlobStore(file));
    await again.unlock();
    final items = await again.list();
    expect(items.length, 1);
    expect((items.first as Entry).password, 'Synthetic-123-Pw');
    again.lock();
    await file.delete();
  });
}
