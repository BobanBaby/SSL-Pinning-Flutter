import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:args/args.dart';
import 'package:flutter_cert/flutter_cert.dart';
import 'package:path/path.dart' as p;

Future<void> main(List<String> arguments) async {
  exitCode = await runCli(arguments);
}

/// Runs the `flutter_cert` CLI and returns the process exit code.
Future<int> runCli(List<String> arguments) async {
  final parser = _buildArgParser();

  late final ArgResults results;
  try {
    results = parser.parse(arguments);
  } on FormatException catch (e) {
    stderr.writeln('Error: ${e.message}');
    stderr.writeln();
    _printUsage(parser, sink: stderr);
    return 64;
  }

  if (results.flag('help')) {
    _printUsage(parser);
    return 0;
  }

  final inputOption = results.option('input');
  final hostOption = results.option('host');
  final restArgs = results.rest;

  if (hostOption != null && (inputOption != null || restArgs.isNotEmpty)) {
    stderr.writeln('Error: Specify either --host or an input file, not both.');
    return 64;
  }

  late final Uint8List rawBytes;
  late final String defaultBaseName;
  late final String sourceLabel;

  if (hostOption != null && hostOption.trim().isNotEmpty) {
    final portText = results.option('port') ?? '443';
    final port = int.tryParse(portText);
    if (port == null || port < 1 || port > 65535) {
      stderr.writeln('Error: Invalid port "$portText". Must be 1..65535.');
      return 64;
    }

    final host = hostOption.trim();
    try {
      final pem = await fetchCertificatePem(host, port: port);
      rawBytes = Uint8List.fromList(utf8.encode(pem));
      defaultBaseName = host;
      sourceLabel = '$host:$port';
    } catch (e) {
      stderr.writeln('Error fetching certificate from $host:$port: $e');
      return 1;
    }
  } else {
    final rawInput =
        inputOption ?? (restArgs.isNotEmpty ? restArgs.first : null);
    if (rawInput == null || rawInput.trim().isEmpty) {
      stderr.writeln('Error: Provide a certificate file path or --host.');
      stderr.writeln();
      _printUsage(parser, sink: stderr);
      return 64;
    }

    final resolvedFile = _resolveInputFile(rawInput.trim());
    if (resolvedFile == null) {
      stderr.writeln(
        'Error: Certificate file "$rawInput" not found '
        '(checked "$rawInput" and "${p.join('certs', rawInput)}").',
      );
      return 1;
    }

    rawBytes = resolvedFile.readAsBytesSync();
    if (rawBytes.isEmpty) {
      stderr
          .writeln('Error: Certificate file "${resolvedFile.path}" is empty.');
      return 1;
    }
    defaultBaseName = p.basenameWithoutExtension(resolvedFile.path);
    sourceLabel = resolvedFile.path;
  }

  final useDer = results.flag('der');
  final outputBytes = useDer ? extractDerBytes(rawBytes) : rawBytes;

  final customName = results.option('name');
  final variableName = sanitizeIdentifier(
    (customName != null && customName.trim().isNotEmpty)
        ? customName
        : defaultBaseName,
  );

  final fingerprint = sha256Fingerprint(outputBytes);

  if (results.flag('fingerprint')) {
    stdout.writeln('SHA-256 ($sourceLabel): $fingerprint');
  }

  final outputOption = results.option('output');
  final outputPath = (outputOption != null && outputOption.trim().isNotEmpty)
      ? outputOption.trim()
      : p.join('res', '$variableName.dart');

  final dartCode = generateDartCode(
    variableName: variableName,
    certBytes: outputBytes,
    sourceLabel: sourceLabel,
  );

  final outFile = File(outputPath);
  outFile.parent.createSync(recursive: true);
  outFile.writeAsStringSync(dartCode);

  stdout.writeln(
      'Generated ${outFile.path} ($variableName, ${outputBytes.length} bytes)');
  if (!results.flag('fingerprint')) {
    stdout.writeln('SHA-256: $fingerprint');
  }
  return 0;
}

File? _resolveInputFile(String rawPath) {
  final direct = File(rawPath);
  if (direct.existsSync()) {
    return direct;
  }
  final inCerts = File(p.join('certs', rawPath));
  if (inCerts.existsSync()) {
    return inCerts;
  }
  return null;
}

ArgParser _buildArgParser() {
  return ArgParser()
    ..addOption(
      'input',
      abbr: 'i',
      help: 'Path to certificate file (.pem, .crt, .cer, .der).',
      valueHelp: 'path',
    )
    ..addOption(
      'host',
      help: 'Fetch the leaf certificate directly from a remote TLS host.',
      valueHelp: 'hostname',
    )
    ..addOption(
      'port',
      defaultsTo: '443',
      help: 'TLS port to connect to when using --host.',
      valueHelp: 'port',
    )
    ..addOption(
      'output',
      abbr: 'o',
      help: 'Output Dart file path (defaults to res/<name>.dart).',
      valueHelp: 'path',
    )
    ..addOption(
      'name',
      abbr: 'n',
      help: 'Custom Dart constant name (defaults to sanitized filename/host).',
      valueHelp: 'identifier',
    )
    ..addFlag(
      'der',
      negatable: false,
      help: 'Emit raw DER bytes instead of preserving PEM bytes.',
    )
    ..addFlag(
      'fingerprint',
      abbr: 'f',
      negatable: false,
      help: 'Print the SHA-256 fingerprint of the certificate.',
    )
    ..addFlag(
      'help',
      abbr: 'h',
      negatable: false,
      help: 'Show this usage information.',
    );
}

void _printUsage(ArgParser parser, {IOSink? sink}) {
  final out = sink ?? stdout;
  out.writeln('Usage: dart run flutter_cert [options] [<cert-file>]');
  out.writeln();
  out.writeln('Examples:');
  out.writeln('  dart run flutter_cert certs/api.pem');
  out.writeln(
      '  dart run flutter_cert -i api.pem -o lib/certs/api_cert.dart -n apiCert');
  out.writeln(
      '  dart run flutter_cert --host api.example.com --output lib/certs/api.dart');
  out.writeln();
  out.writeln(parser.usage);
}
