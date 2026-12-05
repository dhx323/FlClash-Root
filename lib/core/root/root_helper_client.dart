import 'dart:async';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:fl_clash/common/print.dart';
import 'package:fl_clash/enum/enum.dart';

import 'root_ipc_config.dart';
import 'root_state.dart';

class RootHelperClient {
  final Dio _dio;
  final Future<RootIpcConfig?> Function() _loadConfig;
  RootIpcConfig? _cachedConfig;

  RootHelperClient({
    Dio? dio,
    Future<RootIpcConfig?> Function()? loadConfig,
  }) : _dio = dio ?? _createDirectDio(),
       _loadConfig = loadConfig ?? RootIpcConfigLoader.load;

  static Dio _createDirectDio() {
    return Dio()
      ..httpClientAdapter = IOHttpClientAdapter(
        createHttpClient: () {
          final client = HttpClient();
          client.findProxy = (_) => 'DIRECT';
          return client;
        },
      );
  }

  void invalidateConfigCache() {
    _cachedConfig = null;
  }

  Future<RootIpcConfig> requireConfig() async {
    final cached = _cachedConfig;
    if (cached != null) {
      return cached;
    }
    final loaded = await _loadConfig();
    if (loaded == null) {
      throw StateError(
        'FlClash Root daemon IPC token not found. '
        'Ensure FlClash-Root-KernelSU module is installed and running.',
      );
    }
    _cachedConfig = loaded;
    return loaded;
  }

  Future<T> _withAuthRetry<T>(
    Future<T> Function(RootIpcConfig cfg) request,
  ) async {
    final cfg = await requireConfig();
    try {
      return await request(cfg);
    } on DioException catch (err) {
      final status = err.response?.statusCode;
      if (status == HttpStatus.unauthorized || status == HttpStatus.forbidden) {
        invalidateConfigCache();
        final fresh = await requireConfig();
        return request(fresh);
      }
      rethrow;
    }
  }

  Options _authOptions(
    RootIpcConfig cfg, {
    Duration timeout = const Duration(seconds: 5),
    ResponseType responseType = ResponseType.json,
  }) {
    return Options(
      responseType: responseType,
      headers: {'X-FlClash-Token': cfg.token},
      sendTimeout: timeout,
      receiveTimeout: timeout,
    );
  }

  Future<bool> ping({Duration timeout = const Duration(seconds: 2)}) async {
    try {
      return await _withAuthRetry((cfg) async {
        final resp = await _dio.get<Map<String, dynamic>>(
          'http://127.0.0.1:${cfg.controlPort}/ping',
          options: _authOptions(cfg, timeout: timeout),
        );
        return resp.statusCode == HttpStatus.ok && resp.data?['ok'] == true;
      });
    } catch (e) {
      commonPrint.log('Root daemon ping failed: $e', logLevel: LogLevel.warning);
      return false;
    }
  }

  Future<RootDaemonStatus?> getStatus({
    Duration timeout = const Duration(seconds: 3),
  }) async {
    try {
      return await _withAuthRetry((cfg) async {
        final resp = await _dio.get<Map<String, dynamic>>(
          'http://127.0.0.1:${cfg.controlPort}/status',
          options: _authOptions(cfg, timeout: timeout),
        );
        final data = resp.data;
        if (data == null) return null;
        return RootDaemonStatus.fromJson(data);
      });
    } catch (_) {
      return null;
    }
  }

  Future<int?> startCore({
    String? homeDir,
    String? configPath,
    int? sdkVersion,
    RootTunRouteSpec? tun,
    bool applyRoutes = false,
  }) async {
    return _withAuthRetry((cfg) async {
      final resp = await _dio.post<Map<String, dynamic>>(
        'http://127.0.0.1:${cfg.controlPort}/start',
        data: {
          'homeDir': ?homeDir,
          'configPath': ?configPath,
          'sdkVersion': ?sdkVersion,
          'tun': ?tun?.toJson(),
          'applyRoutes': applyRoutes,
        },
        options: _authOptions(cfg, timeout: const Duration(seconds: 15)),
      );
      return (resp.data?['corePid'] as num?)?.toInt();
    });
  }

  Future<void> stopCore({bool keepCore = false}) async {
    await _withAuthRetry((cfg) async {
      await _dio.post<Object?>(
        'http://127.0.0.1:${cfg.controlPort}/stop',
        data: {'keepCore': keepCore},
        options: _authOptions(cfg, timeout: const Duration(seconds: 10)),
      );
    });
  }

  Future<int> applyTunRoutes(RootTunRouteSpec spec) async {
    return _withAuthRetry((cfg) async {
      final resp = await _dio.post<Map<String, dynamic>>(
        'http://127.0.0.1:${cfg.controlPort}/tun/apply',
        data: spec.toJson(),
        options: _authOptions(cfg, timeout: const Duration(seconds: 8)),
      );
      return (resp.data?['rules'] as num?)?.toInt() ?? 0;
    });
  }

  Future<void> stopTun() async {
    await _withAuthRetry((cfg) async {
      await _dio.post<Object?>(
        'http://127.0.0.1:${cfg.controlPort}/tun/stop',
        options: _authOptions(cfg),
      );
    });
  }

  Future<int> recoverRoutes() async {
    return _withAuthRetry((cfg) async {
      final resp = await _dio.post<Map<String, dynamic>>(
        'http://127.0.0.1:${cfg.controlPort}/routes/recover',
        options: _authOptions(cfg),
      );
      return (resp.data?['removedRules'] as num?)?.toInt() ?? 0;
    });
  }

  Future<void> syncState({
    bool? autoStart,
    String? homeDir,
    String? configPath,
    int? sdkVersion,
    RootTunRouteSpec? tun,
    Map<String, String>? selectedMap,
    String? selectedGroup,
    String? selectedProxy,
  }) async {
    await _withAuthRetry((cfg) async {
      await _dio.post<Object?>(
        'http://127.0.0.1:${cfg.controlPort}/state/sync',
        data: {
          'autoStart': ?autoStart,
          'homeDir': ?homeDir,
          'configPath': ?configPath,
          'sdkVersion': ?sdkVersion,
          'tun': ?tun?.toJson(),
          'selectedMap': ?selectedMap,
          'selectedGroup': ?selectedGroup,
          'selectedProxy': ?selectedProxy,
        },
        options: _authOptions(cfg),
      );
    });
  }

  Future<String> fetchLogs() async {
    return _withAuthRetry((cfg) async {
      final resp = await _dio.get<String>(
        'http://127.0.0.1:${cfg.controlPort}/logs',
        options: _authOptions(cfg, responseType: ResponseType.plain),
      );
      return resp.data ?? '';
    });
  }
}

final rootHelperClient = RootHelperClient();
