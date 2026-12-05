import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;

/// Pwned Passwords k-anonymity range lookup.
/// Only the first 5 hex chars of the SHA-1 leave the device. Padding is
/// requested; padded rows (count 0) are ignored. Call only on an explicit user
/// action, never on keystrokes.
class BreachChecker {
  final http.Client client;
  final bool mock;
  final Set<String> mockBreached; // SHA-1 upper-hex hashes, for offline mock mode
  BreachChecker(this.client, {this.mock = false, this.mockBreached = const {}});

  static String sha1Hex(String s) => sha1.convert(utf8.encode(s)).toString().toUpperCase();

  /// Returns the breach count, 0 if not found.
  Future<int> check(String password) async {
    final h = sha1Hex(password);
    if (mock) return mockBreached.contains(h) ? 1 : 0;
    final prefix = h.substring(0, 5), suffix = h.substring(5);
    final r = await client.get(Uri.parse('https://api.pwnedpasswords.com/range/$prefix'),
        headers: {'Add-Padding': 'true'});
    if (r.statusCode != 200) throw Exception('breach service error ${r.statusCode}');
    return parseRange(r.body, suffix);
  }

  static int parseRange(String body, String suffix) {
    for (final line in const LineSplitter().convert(body)) {
      final p = line.trim().split(':');
      if (p.length == 2 && p[0].toUpperCase() == suffix) return int.tryParse(p[1]) ?? 0;
    }
    return 0;
  }
}
