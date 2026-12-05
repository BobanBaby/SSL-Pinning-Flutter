import 'bin/flutter_cert.dart' as cli;

/// Backwards-compatible entrypoint for `dart main.dart <cert-file>`.
Future<void> main(List<String> arguments) => cli.main(arguments);
