import 'dart:async';
import 'package:flutter/widgets.dart';
import 'vault_repository.dart';

/// Locks the vault on background and after an idle timeout.
class LockController with WidgetsBindingObserver {
  final VaultRepository repo;
  final Duration idle;
  final VoidCallback onLocked;
  Timer? _timer;

  LockController(this.repo, this.onLocked, {this.idle = const Duration(seconds: 60)});

  void attach() => WidgetsBinding.instance.addObserver(this);
  void detach() {
    WidgetsBinding.instance.removeObserver(this);
    _timer?.cancel();
  }

  void touch() {
    _timer?.cancel();
    if (repo.isUnlocked) _timer = Timer(idle, lockNow);
  }

  void lockNow() {
    _timer?.cancel();
    repo.lock();
    onLocked();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused || state == AppLifecycleState.inactive || state == AppLifecycleState.hidden) {
      lockNow();
    }
  }
}
