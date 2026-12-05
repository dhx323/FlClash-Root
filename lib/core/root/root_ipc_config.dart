import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

const rootIpcFileName = '.flclash_root_ipc.json';
const defaultRootControlPort = 47891;
const defaultRootRpcPort = 47892;
const rootProtocolVersion = 1;

class RootIpcConfig {
  final int controlPort;
  final int rpcPort;
  final String token;
  final int protocolVersion;

  const RootIpcConfig({
    required this.controlPort,
    required this.rpcPort,
    required this.token,
    required this.protocolVersion,
  });

  factory RootIpcConfig.fromJson(Map<String, dynamic> json) {
    final token = json['token'];
    if (token is! String || token.isEmpty) {
      throw const FormatException('Missing root IPC token');
    }
    return RootIpcConfig(
      controlPort: (json['controlPort'] as num?)?.toInt() ?? defaultRootControlPort,
      rpcPort: (json['rpcPort'] as num?)?.toInt() ?? defaultRootRpcPort,
      token: token,
      protocolVersion: (json['protocolVersion'] as num?)?.toInt() ?? rootProtocolVersion,
    );
  }
}

class RootIpcConfigLoader {
  RootIpcConfigLoader._();

  @visibleForTesting
  static Future<List<String>> Function()? candidatePathsOverride;

  static Future<List<String>> candidatePaths() async {
    final override = candidatePathsOverride;
    if (override != null) {
      return override();
    }
    final paths = <String>[];
    try {
      final supportDir = await getApplicationSupportDirectory();
      paths.add(p.join(supportDir.path, rootIpcFileName));
      final appDataDir = supportDir.parent;
      paths.add(p.join(appDataDir.path, 'files', rootIpcFileName));
    } catch (_) {}
    paths.add('/data/user/0/com.follow.clash/files/$rootIpcFileName');
    paths.add('/data/user/0/com.follow.clash.dev/files/$rootIpcFileName');
    return paths;
  }

  static Future<RootIpcConfig?> load() async {
    for (final path in await candidatePaths()) {
      final file = File(path);
      if (!await file.exists()) {
        continue;
      }
      try {
        final raw = await file.readAsString();
        final decoded = jsonDecode(raw);
        if (decoded is Map) {
          return RootIpcConfig.fromJson(Map<String, dynamic>.from(decoded));
        }
      } catch (_) {
        continue;
      }
    }
    return null;
  }
}
