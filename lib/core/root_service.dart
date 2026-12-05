import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/desktop/model.dart';
import 'package:fl_clash/core/desktop/rpc_client.dart';
import 'package:fl_clash/core/desktop/transport.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/core/method.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

import 'root/root_helper_client.dart';
import 'root/root_rpc_transport.dart';
import 'root/root_state.dart';
import 'spill.dart';

class RootCoreService extends CoreHandlerInterface {
  static RootCoreService? _instance;

  final RootHelperClient _helper;
  final RootRpcTransport _transport;
  final CoreRpcChannel _rpcClient;
  Future<void>? _startFuture;
  Future<CoreLifecycleResult>? _closeOperation;
  int _revision = 0;

  factory RootCoreService() {
    return _instance ??= RootCoreService._create();
  }

  @visibleForTesting
  static void resetInstance() {
    _instance = null;
  }

  factory RootCoreService._create() {
    final transport = RootRpcTransport(client: rootHelperClient);
    return RootCoreService._(
      helper: rootHelperClient,
      transport: transport,
      rpcClient: CoreRpcClient(transport),
    );
  }

  RootCoreService._({
    required RootHelperClient helper,
    required RootRpcTransport transport,
    required CoreRpcChannel rpcClient,
  }) : _helper = helper,
       _transport = transport,
       _rpcClient = rpcClient;

  @override
  Future<CoreLifecycleResult> start() async {
    final revision = ++_revision;
    if (_transport.state == DesktopTransportState.connected) {
      return CoreLifecycleResult(
        revision: revision,
        outcome: CoreLifecycleOutcome.coalesced,
      );
    }
    if (_startFuture case final inflight?) {
      await inflight;
      return CoreLifecycleResult(
        revision: revision,
        outcome: CoreLifecycleOutcome.coalesced,
      );
    }
    final completer = Completer<void>();
    _startFuture = completer.future;
    try {
      final homeDir = await appPath.homeDirPath;
      final configPath = await appPath.configFilePath;
      await _helper.startCore(
        homeDir: homeDir,
        configPath: configPath,
        sdkVersion: globalState.container.read(versionProvider),
        applyRoutes: false,
      );
      await _transport.open();
      await _transport.waitUntilConnected(coreConnectionWaitDuration);
      completer.complete();
      return CoreLifecycleResult(
        revision: revision,
        outcome: CoreLifecycleOutcome.applied,
      );
    } catch (error, stackTrace) {
      completer.completeError(error, stackTrace);
      rethrow;
    } finally {
      _startFuture = null;
    }
  }

  @override
  Future<CoreLifecycleResult> restart() async {
    final revision = ++_revision;
    await _transport.reset();
    await _helper.stopCore(keepCore: false);
    await start();
    return CoreLifecycleResult(
      revision: revision,
      outcome: CoreLifecycleOutcome.applied,
    );
  }

  /// Detaches the UI RPC socket on stop/close while leaving the background
  /// kernel-level Root daemon + Core + TUN alive when proxy is active.
  @override
  Future<CoreLifecycleResult> stop() async {
    final revision = ++_revision;
    await _transport.reset();
    return CoreLifecycleResult(
      revision: revision,
      outcome: CoreLifecycleOutcome.applied,
    );
  }

  @override
  Future<CoreLifecycleResult> close() {
    return _closeOperation ??= _close();
  }

  Future<CoreLifecycleResult> _close() async {
    final revision = ++_revision;
    try {
      await _rpcClient.close();
      await _transport.close();
    } catch (_) {}
    return CoreLifecycleResult(
      revision: revision,
      outcome: CoreLifecycleOutcome.applied,
    );
  }

  RootTunRouteSpec buildTunRouteSpec() {
    final container = globalState.container;
    final patch = container.read(patchClashConfigProvider);
    final vpnProps = container.read(vpnSettingProvider);
    final networkProps = container.read(networkSettingProvider);
    final access = vpnProps.accessControlProps;

    final mode = switch (access.mode) {
      AccessControlMode.acceptSelected => 'include',
      AccessControlMode.rejectSelected => 'bypass',
    };
    final packages = access.enable
        ? access.currentList.toList()
        : const <String>[];

    final dns = patch.dns;
    final fakeIpCidr = dns.enhancedMode == DnsMode.fakeIp
        ? (dns.fakeIpRange.isEmpty ? '198.18.0.0/15' : dns.fakeIpRange)
        : null;

    return RootTunRouteSpec(
      device: 'flclash0',
      ipv6: vpnProps.ipv6 || patch.ipv6,
      bypassPrivateRoute: networkProps.bypassPrivateRoute,
      fakeIpCidr: fakeIpCidr,
      routeExcludeAddresses: patch.tun.routeExcludeAddress,
      appFilterMode: access.enable ? mode : 'bypass',
      appPackages: packages,
      appUids: const [],
    );
  }

  @override
  Future<void> startListener() async {
    await super.startListener();
    final spec = buildTunRouteSpec();
    final homeDir = await appPath.homeDirPath;
    final configPath = await appPath.configFilePath;
    await _helper.syncState(
      homeDir: homeDir,
      configPath: configPath,
      sdkVersion: globalState.container.read(versionProvider),
      tun: spec,
      selectedMap: globalState.container.read(selectedMapProvider),
    );
    await _helper.applyTunRoutes(spec);
  }

  @override
  Future<void> stopListener() async {
    try {
      await _helper.stopTun();
    } catch (e) {
      commonPrint.log(
        'Root stopTun failed: ${compactError(e)}',
        logLevel: LogLevel.warning,
      );
    }
    try {
      await super.stopListener();
    } catch (e) {
      if (!isUnansweredCoreError(e)) {
        rethrow;
      }
    }
  }

  @override
  Future<Object?> invokeMethod({
    required CoreMethod method,
    Object? arguments,
    Duration? timeout,
    CoreResultModel? model,
  }) async {
    if (_transport.state != DesktopTransportState.connected) {
      await start();
    }
    return _rpcClient.invoke(
      method: method,
      arguments: arguments,
      timeout: timeout,
      model: model,
    );
  }
}

final rootCoreService = system.isAndroid ? RootCoreService() : null;
