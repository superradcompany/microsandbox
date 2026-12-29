import 'dart:io';
import 'dart:typed_data';

Future<Uint8List> readHostFileBytes(String hostPath) async {
  return File(hostPath).readAsBytes();
}

Future<void> writeHostFileBytes(String hostPath, Uint8List data) async {
  final file = File(hostPath);
  final parent = file.parent;
  if (!await parent.exists()) {
    await parent.create(recursive: true);
  }
  await file.writeAsBytes(data, flush: true);
}
