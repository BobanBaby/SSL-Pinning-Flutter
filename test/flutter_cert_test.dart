import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_cert/flutter_cert.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

import '../bin/flutter_cert.dart' as cli;

void main() {
  group('sanitizeIdentifier', () {
    test('converts hyphenated and dotted names to lowerCamelCase', () {
      expect(sanitizeIdentifier('api-prod.example.com'), 'apiProdExampleCom');
      expect(sanitizeIdentifier('my_server_cert'), 'myServerCert');
    });

    test('prefixes leading digits with cert', () {
      expect(sanitizeIdentifier('2026-api-cert'), 'cert2026ApiCert');
    });

    test('appends Cert to Dart reserved words', () {
      expect(sanitizeIdentifier('default'), 'defaultCert');
      expect(sanitizeIdentifier('class'), 'classCert');
    });

    test('returns fallback for empty or symbol-only input', () {
      expect(sanitizeIdentifier('---'), 'certificateBytes');
      expect(sanitizeIdentifier('   '), 'certificateBytes');
    });
  });

  group('extractDerBytes and sha256Fingerprint', () {
    test('extracts DER bytes from PEM and computes SHA-256 fingerprint', () {
      // Sample 4-byte payload [1, 2, 3, 4] base64-encoded as AQIDBA==
      const pem = '-----BEGIN CERTIFICATE-----\n'
          'AQIDBA==\n'
          '-----END CERTIFICATE-----\n';
      final pemBytes = Uint8List.fromList(utf8.encode(pem));

      final der = extractDerBytes(pemBytes);
      expect(der, Uint8List.fromList(<int>[1, 2, 3, 4]));

      // SHA-256([1, 2, 3, 4]) = 9F:64:A7:47:E1:B9:7F:13:1F:AB:B6:B4:47:29:6C:9B:6F:02:01:E7:9F:B3:C5:35:6E:6C:77:E8:9B:6A:80:6A
      expect(
        sha256Fingerprint(pemBytes),
        '9F:64:A7:47:E1:B9:7F:13:1F:AB:B6:B4:47:29:6C:9B:'
        '6F:02:01:E7:9F:B3:C5:35:6E:6C:77:E8:9B:6A:80:6A',
      );
    });

    test('passes through raw DER bytes unchanged', () {
      final raw = Uint8List.fromList(<int>[0x30, 0x82, 0x01, 0x22]);
      expect(extractDerBytes(raw), raw);
    });
  });

  group('generateDartCode', () {
    test('generates valid const List<int> with metadata comments', () {
      final code = generateDartCode(
        variableName: 'api-prod',
        certBytes: Uint8List.fromList(<int>[10, 20, 30]),
        sourceLabel: 'certs/api-prod.pem',
      );

      expect(code, contains('// Source: certs/api-prod.pem'));
      expect(code, contains('// SHA-256:'));
      expect(code, contains('const List<int> apiProd = <int>['));
      expect(code, contains('  10, 20, 30,'));
    });
  });

  group('CLI runCli', () {
    late Directory tempDir;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('flutter_cert_test_');
    });

    tearDown(() {
      if (tempDir.existsSync()) {
        tempDir.deleteSync(recursive: true);
      }
    });

    test('returns 0 on --help', () async {
      expect(await cli.runCli(<String>['--help']), 0);
    });

    test('returns 64 when no input is provided', () async {
      expect(await cli.runCli(<String>[]), 64);
    });

    test('returns 1 when certificate file does not exist', () async {
      final missing = p.join(tempDir.path, 'missing.pem');
      expect(await cli.runCli(<String>['-i', missing]), 1);
    });

    test('generates Dart file from PEM input with --der and --name', () async {
      final inputFile = File(p.join(tempDir.path, 'my-api.pem'))
        ..writeAsStringSync(
          '-----BEGIN CERTIFICATE-----\n'
          'AQIDBA==\n'
          '-----END CERTIFICATE-----\n',
        );
      final outputFile = File(p.join(tempDir.path, 'out', 'my_api_cert.dart'));

      final code = await cli.runCli(<String>[
        '-i',
        inputFile.path,
        '-o',
        outputFile.path,
        '-n',
        'custom-api-cert',
        '--der',
      ]);

      expect(code, 0);
      expect(outputFile.existsSync(), isTrue);

      final generated = outputFile.readAsStringSync();
      expect(generated, contains('const List<int> customApiCert = <int>['));
      expect(generated, contains('  1, 2, 3, 4,'));
    });
  });
}
