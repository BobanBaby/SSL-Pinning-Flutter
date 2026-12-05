import 'dart:io';

/// Connects to [host]:[port] over TLS and returns the leaf certificate in PEM format.
Future<String> fetchCertificatePem(
  String host, {
  int port = 443,
  Duration timeout = const Duration(seconds: 10),
}) async {
  final socket = await SecureSocket.connect(
    host,
    port,
    timeout: timeout,
    onBadCertificate: (_) => true,
  );

  try {
    final cert = socket.peerCertificate;
    if (cert == null) {
      throw StateError('No peer certificate presented by $host:$port.');
    }
    return cert.pem;
  } finally {
    await socket.close();
  }
}
