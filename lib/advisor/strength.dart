import 'dart:math';

class StrengthAdvice {
  final double bits;
  final String label;
  final List<String> tips;
  StrengthAdvice(this.bits, this.label, this.tips);
}

/// On-device advisor. Heuristic estimate, not a guarantee. No network, no AI service.
StrengthAdvice adviseStrength(String pw) {
  final tips = <String>[];
  var pool = 0;
  if (RegExp('[a-z]').hasMatch(pw)) pool += 26;
  if (RegExp('[A-Z]').hasMatch(pw)) pool += 26;
  if (RegExp('[0-9]').hasMatch(pw)) pool += 10;
  if (RegExp(r'[^a-zA-Z0-9]').hasMatch(pw)) pool += 33;
  var bits = pw.isEmpty || pool == 0 ? 0.0 : pw.length * (log(pool) / ln2);
  final lower = pw.toLowerCase();
  const common = ['password', 'qwerty', '123456', 'letmein', 'admin', 'welcome', 'iloveyou'];
  if (common.any(lower.contains)) {
    bits = min(bits, 20);
    tips.add('Contains a very common word or sequence.');
  }
  if (RegExp(r'(.)\1{2,}').hasMatch(pw)) {
    bits *= 0.7;
    tips.add('Avoid repeated characters.');
  }
  if (pw.length < 12) tips.add('Use at least 12 characters.');
  if (!RegExp(r'[^a-zA-Z0-9]').hasMatch(pw) && pw.length < 16) tips.add('Add a symbol or make it longer.');
  final label = bits < 40 ? 'Weak' : bits < 60 ? 'Fair' : bits < 80 ? 'Good' : 'Strong';
  return StrengthAdvice(bits, label, tips);
}
