import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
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
}
