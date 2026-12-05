import 'dart:async';
import 'dart:io' show File;
import 'dart:math';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';
import 'advisor/strength.dart';
import 'breach/hibp.dart';
import 'crypto/key_backend.dart';
import 'vault/lock_controller.dart';
import 'vault/vault_repository.dart';

/// Build with --dart-define=VAULTLINE_SIM=true to use the software key simulation
/// (CI emulator smoke tests). The web demo always uses it.
const bool kSim = bool.fromEnvironment('VAULTLINE_SIM');

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final demo = kIsWeb || kSim;
  final KeyBackend backend = demo ? SimulatedKeyBackend() : AndroidKeystoreBackend();
  final BlobStore store;
  if (kIsWeb) {
    store = MemoryBlobStore();
  } else {
    final dir = await getApplicationSupportDirectory();
    store = FileBlobStore(File('${dir.path}/vault.json'));
  }
  runApp(VaultlineApp(repo: VaultRepository(backend, store), webDemo: kIsWeb));
}

class VaultlineApp extends StatelessWidget {
  final VaultRepository repo;
  final bool webDemo;
  const VaultlineApp({super.key, required this.repo, this.webDemo = false});
  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Vaultline',
        theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
        home: Home(repo: repo, webDemo: webDemo),
      );
}

class Home extends StatefulWidget {
  final VaultRepository repo;
  final bool webDemo;
  const Home({super.key, required this.repo, required this.webDemo});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  late final LockController lock;
  List<Object> items = [];
  String? error;
  Timer? _clipTimer;
  final _breach = BreachChecker(http.Client(),
      mock: kIsWeb || kSim, mockBreached: {BreachChecker.sha1Hex('Password123!')});

  @override
  void initState() {
    super.initState();
    lock = LockController(widget.repo, () => setState(() => items = []))..attach();
  }

  @override
  void dispose() {
    lock.detach();
    super.dispose();
  }

  Future<void> _unlock() async {
    try {
      await widget.repo.unlock();
      items = await widget.repo.list();
      error = null;
      lock.touch();
    } on UnlockFailed catch (e) {
      error = 'Unlock failed (${e.reason}).';
    } catch (_) {
      error = 'Vault could not be opened.';
    }
    setState(() {});
  }

  Future<void> _refresh() async {
    items = await widget.repo.list();
    lock.touch();
    setState(() {});
  }

  Future<void> _add() async {
    if (widget.webDemo) {
      final r = Random();
      final n = r.nextInt(900) + 100;
      await widget.repo.put(Entry(
          id: 'e${DateTime.now().microsecondsSinceEpoch}',
          title: 'Sample site $n',
          username: 'demo$n@example.test',
          password: items.length == 2 ? 'Password123!' : 'Synthetic-$n-Pw!'));
      return _refresh();
    }
    final t = TextEditingController(), u = TextEditingController(), p = TextEditingController();
    final ok = await showDialog<bool>(
        context: context,
        builder: (c) => StatefulBuilder(builder: (c, set) {
              final adv = adviseStrength(p.text);
              return AlertDialog(
                title: const Text('New entry'),
                content: Column(mainAxisSize: MainAxisSize.min, children: [
                  TextField(controller: t, decoration: const InputDecoration(labelText: 'Title')),
                  TextField(controller: u, decoration: const InputDecoration(labelText: 'Username')),
                  TextField(
                      controller: p,
                      obscureText: true,
                      onChanged: (_) => set(() {}),
                      decoration: const InputDecoration(labelText: 'Password')),
                  const SizedBox(height: 8),
                  Text('${adv.label} (~${adv.bits.round()} bits, estimate)'),
                  for (final tip in adv.tips) Text('• $tip', style: const TextStyle(fontSize: 12)),
                ]),
                actions: [
                  TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
                  FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Save')),
                ],
              );
            }));
    if (ok == true && t.text.isNotEmpty && p.text.isNotEmpty) {
      await widget.repo.put(Entry(
          id: 'e${DateTime.now().microsecondsSinceEpoch}', title: t.text, username: u.text, password: p.text));
      await _refresh();
    }
  }

  void _strengthDemo() {
    const samples = ['password1', 'Tr0ub4dor&3', 'correct-Horse-battery-9-staple!'];
    showModalBottomSheet<void>(
        context: context,
        builder: (c) => StatefulBuilder(builder: (c, set) {
              return Column(mainAxisSize: MainAxisSize.min, children: [
                const Padding(
                    padding: EdgeInsets.all(12),
                    child: Text('On-device strength advisor (synthetic samples)')),
                for (final s in samples)
                  ListTile(
                    title: Text(s),
                    subtitle: Text(() {
                      final a = adviseStrength(s);
                      return '${a.label} (~${a.bits.round()} bits). ${a.tips.join(' ')}';
                    }()),
                  ),
              ]);
            }));
  }

  void _copy(Entry e) {
    Clipboard.setData(ClipboardData(text: e.password));
    _clipTimer?.cancel();
    _clipTimer = Timer(const Duration(seconds: 30), () => Clipboard.setData(const ClipboardData(text: '')));
    ScaffoldMessenger.of(context)
        .showSnackBar(const SnackBar(content: Text('Copied. Clipboard clears in 30 s.')));
    lock.touch();
  }

  Future<void> _check(Entry e) async {
    String msg;
    try {
      final n = await _breach.check(e.password);
      msg = n > 0 ? 'Found in a known breach list. Change it.' : 'Not found in the breach list.';
    } catch (_) {
      msg = 'Breach check unavailable.';
    }
    if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(msg)));
    lock.touch();
  }

  @override
  Widget build(BuildContext context) {
    final unlocked = widget.repo.isUnlocked;
    return Scaffold(
      appBar: AppBar(title: const Text('Vaultline'), actions: [
        if (unlocked && widget.webDemo) ...[
          IconButton(tooltip: 'Strength advisor demo', icon: const Icon(Icons.speed), onPressed: _strengthDemo),
          IconButton(
              tooltip: 'Corrupt one entry (demo)',
              icon: const Icon(Icons.bug_report_outlined),
              onPressed: () async {
                final first = items.whereType<Entry>().toList();
                if (first.isEmpty) return;
                await widget.repo.corruptForDemo(first.last.id);
                await _refresh();
              }),
          IconButton(
              tooltip: 'Simulate app going to background',
              icon: const Icon(Icons.phone_android),
              onPressed: () => lock.didChangeAppLifecycleState(AppLifecycleState.paused)),
        ],
        if (unlocked) IconButton(key: const Key('lockBtn'), icon: const Icon(Icons.lock), onPressed: lock.lockNow),
      ]),
      body: Column(children: [
        if (widget.webDemo)
          Container(
              width: double.infinity,
              color: Colors.amber.shade100,
              padding: const EdgeInsets.all(8),
              child: const Text(
                  'Synthetic demo. Real secret entry is disabled. Not independently audited. '
                  'Key simulation is software only.',
                  style: TextStyle(fontSize: 12))),
        Expanded(
            child: unlocked
                ? ListView(children: [
                    for (final i in items)
                      if (i is Entry)
                        ListTile(
                          title: Text(i.title),
                          subtitle: Text(i.username),
                          trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                            IconButton(tooltip: 'Check breach', icon: const Icon(Icons.shield_outlined), onPressed: () => _check(i)),
                            IconButton(tooltip: 'Copy', icon: const Icon(Icons.copy), onPressed: () => _copy(i)),
                          ]),
                        )
                      else
                        const ListTile(
                            leading: Icon(Icons.warning_amber), title: Text('Entry unreadable (corrupted)')),
                  ])
                : Center(
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
                    const Icon(Icons.lock_outline, size: 64),
                    const SizedBox(height: 12),
                    FilledButton(key: const Key('unlockBtn'), onPressed: _unlock, child: const Text('Unlock')),
                    if (error != null) Padding(padding: const EdgeInsets.all(8), child: Text(error!)),
                  ]))),
      ]),
      floatingActionButton: unlocked
          ? FloatingActionButton(key: const Key('addBtn'), onPressed: _add, child: const Icon(Icons.add))
          : null,
    );
  }
}
