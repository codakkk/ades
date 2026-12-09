// Ticket 06: policy JSON, and the pin of the defaults to DSS's default policy.
import 'dart:convert';

import 'package:ades/ades.dart';
import 'package:test/test.dart';

import 'support/dss_default_levels.dart';

/// The time values of the policy: not levels, so not in the DSS level table.
const _timeValues = {'maxFreshness', 'clockSkew', 'maxTimestampDelay'};

void main() {
  group('defaults pinned to DSS', () {
    test('DSS release is 6.5.1', () {
      expect(ValidationPolicy.dssVersion, '6.5.1');
    });

    test('every constraint has the level of DSS 6.5.1 constraint.xml', () {
      final json = const ValidationPolicy().toJson();
      expect(json.keys.toSet(), {...dssDefaultLevels.keys, ..._timeValues});
      dssDefaultLevels.forEach((name, expected) {
        expect(json[name], expected.$2, reason: '$name = ${expected.$1}');
      });
    });

    test('revocation freshness: DSS RevocationFreshness Level="IGNORE"', () {
      const p = ValidationPolicy();
      expect(p.maxFreshness, isNull);
      expect(p.toJson()['maxFreshness'], isNull);
    });

    test('clock skew defaults to zero', () {
      expect(const ValidationPolicy().clockSkew, Duration.zero);
      expect(const ValidationPolicy().toJson()['clockSkew'], 0);
    });
  });

  group('JSON', () {
    test('round-trips', () {
      const p = ValidationPolicy(
        signatureIntact: ConstraintLevel.warn,
        revocationDataAvailable: ConstraintLevel.ignore,
        signingTime: ConstraintLevel.inform,
      );
      final back = ValidationPolicy.fromJsonString(p.toJsonString());
      expect(jsonEncode(back.toJson()), jsonEncode(p.toJson()));
      expect(back.signatureIntact, ConstraintLevel.warn);
      expect(back.revocationDataAvailable, ConstraintLevel.ignore);
    });

    test('maxFreshness and clockSkew round-trip as whole seconds', () {
      final p = ValidationPolicy.fromJsonString(
        '{"maxFreshness":86400,"clockSkew":30}',
      );
      expect(p.maxFreshness, const Duration(days: 1));
      expect(p.clockSkew, const Duration(seconds: 30));
      final back = ValidationPolicy.fromJsonString(p.toJsonString());
      expect(back.maxFreshness, const Duration(days: 1));
      expect(back.clockSkew, const Duration(seconds: 30));
    });

    test('missing keys keep the DSS default', () {
      final p = ValidationPolicy.fromJsonString('{"signatureIntact":"warn"}');
      expect(p.signatureIntact, ConstraintLevel.warn);
      expect(p.certDigestMatch, ConstraintLevel.fail);
      expect(p.issuerSerialMatch, ConstraintLevel.warn);
    });

    PolicyFormatException rejected(String text) {
      try {
        ValidationPolicy.fromJsonString(text);
      } on PolicyFormatException catch (e) {
        return e;
      }
      fail('accepted: $text');
    }

    test('a negative or non-integer duration is rejected', () {
      expect(rejected('{"clockSkew":-1}').key, 'clockSkew');
      expect(rejected('{"maxFreshness":"1d"}').key, 'maxFreshness');
      expect(rejected('{"maxFreshness":1.5}').key, 'maxFreshness');
    });

    test('timestamp delay round-trips; a typo is rejected precisely', () {
      final p = ValidationPolicy.fromJsonString(
        '{"timestampDelay":"fail","maxTimestampDelay":3600}',
      );
      expect(p.timestampDelay, ConstraintLevel.fail);
      expect(p.maxTimestampDelay, const Duration(hours: 1));
      expect(
        ValidationPolicy.fromJsonString(p.toJsonString()).maxTimestampDelay,
        const Duration(hours: 1),
      );
      expect(rejected('{"notRevoked":"nope"}').key, 'notRevoked');
      expect(rejected('{"notRevokd":"fail"}').message, contains('notRevokd'));
      expect(rejected('{"maxTimestampDelay":-5}').key, 'maxTimestampDelay');
    });

    test('unknown level names the key and the allowed values', () {
      final e = rejected('{"signatureIntact":"maybe"}');
      expect(e.key, 'signatureIntact');
      expect(e.message, contains('maybe'));
      expect(e.message, contains('fail, warn, inform, ignore'));
    });

    test('unknown constraint is rejected', () {
      final e = rejected('{"signatureIntakt":"fail"}');
      expect(e.message, contains('signatureIntakt'));
    });

    test('wrong value type is rejected', () {
      expect(rejected('{"signatureIntact":3}').key, 'signatureIntact');
    });

    test('not JSON and not an object are rejected', () {
      expect(rejected('{nope').message, contains('not valid JSON'));
      expect(rejected('[]').message, contains('JSON object'));
    });
  });
}
