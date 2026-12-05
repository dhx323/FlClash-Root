import 'dart:convert';
import 'dart:io';

import 'package:fl_clash/core/root/root_ipc_config.dart';
import 'package:fl_clash/core/root/root_state.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('RootIpcConfigLoader', () {
    test('loads valid token and ports from candidate path', () async {
      final tmpDir = await Directory.systemTemp.createTemp('flclash_root_ipc_');
      addTearDown(() async => tmpDir.delete(recursive: true));

      final file = File('${tmpDir.path}/.flclash_root_ipc.json');
      await file.writeAsString(
        jsonEncode({
          'controlPort': 47891,
          'rpcPort': 47892,
          'token': 'deadbeef' * 8,
          'protocolVersion': 1,
        }),
      );

      RootIpcConfigLoader.candidatePathsOverride = () async => [file.path];
      addTearDown(() => RootIpcConfigLoader.candidatePathsOverride = null);

      final cfg = await RootIpcConfigLoader.load();
      expect(cfg, isNotNull);
      expect(cfg!.controlPort, 47891);
      expect(cfg.rpcPort, 47892);
      expect(cfg.token, 'deadbeef' * 8);
      expect(cfg.protocolVersion, 1);
    });

    test('rejects missing token field', () {
      expect(
        () => RootIpcConfig.fromJson({'controlPort': 47891}),
        throwsFormatException,
      );
    });
  });

  group('RootDaemonStatus & RootTunRouteSpec', () {
    test('parses status JSON and serializes Netlink TUN spec', () {
      final status = RootDaemonStatus.fromJson({
        'daemonPid': 1234,
        'corePid': 5678,
        'coreRunning': true,
        'coreConnected': true,
        'tunActive': true,
        'tunDevice': 'flclash0',
        'ipv6': false,
        'autoStart': true,
        'enabled': true,
        'startedAtMs': 1700000000000,
        'routeRuleCount': 18,
        'activeUplink': 'wlan0',
        'activeDns': ['192.168.1.1:53'],
        'coreOpenFds': 42,
        'appFilterMode': 'bypass',
        'appFilterCount': 3,
        'restartCount': 0,
        'delayMetrics': {
          'currentConcurrency': 18,
          'dedupHits': 120,
          'cacheHits': 64,
          'lastP95Ms': 140,
        },
      });
      expect(status.daemonPid, 1234);
      expect(status.corePid, 5678);
      expect(status.tunActive, isTrue);
      expect(status.routeRuleCount, 18);
      expect(status.delayMetrics.dedupHits, 120);

      const spec = RootTunRouteSpec(
        device: 'flclash0',
        ipv6: true,
        bypassPrivateRoute: true,
        appFilterMode: 'include',
        appPackages: ['com.android.chrome'],
      );
      final encoded = spec.toJson();
      expect(encoded['device'], 'flclash0');
      expect(encoded['ipv6'], isTrue);
      expect(encoded['appFilterMode'], 'include');
      expect(encoded['appPackages'], ['com.android.chrome']);
    });
  });
}
