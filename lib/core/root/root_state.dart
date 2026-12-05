class RootDelayMetrics {
  final int currentConcurrency;
  final int inflightProbes;
  final int queuedRequests;
  final int totalRequests;
  final int executedProbes;
  final int dedupHits;
  final int cacheHits;
  final int circuitBreaks;
  final int timeoutCount;
  final int lastP95Ms;

  const RootDelayMetrics({
    this.currentConcurrency = 16,
    this.inflightProbes = 0,
    this.queuedRequests = 0,
    this.totalRequests = 0,
    this.executedProbes = 0,
    this.dedupHits = 0,
    this.cacheHits = 0,
    this.circuitBreaks = 0,
    this.timeoutCount = 0,
    this.lastP95Ms = 0,
  });

  factory RootDelayMetrics.fromJson(Map<String, dynamic> json) {
    return RootDelayMetrics(
      currentConcurrency: (json['currentConcurrency'] as num?)?.toInt() ?? 16,
      inflightProbes: (json['inflightProbes'] as num?)?.toInt() ?? 0,
      queuedRequests: (json['queuedRequests'] as num?)?.toInt() ?? 0,
      totalRequests: (json['totalRequests'] as num?)?.toInt() ?? 0,
      executedProbes: (json['executedProbes'] as num?)?.toInt() ?? 0,
      dedupHits: (json['dedupHits'] as num?)?.toInt() ?? 0,
      cacheHits: (json['cacheHits'] as num?)?.toInt() ?? 0,
      circuitBreaks: (json['circuitBreaks'] as num?)?.toInt() ?? 0,
      timeoutCount: (json['timeoutCount'] as num?)?.toInt() ?? 0,
      lastP95Ms: (json['lastP95Ms'] as num?)?.toInt() ?? 0,
    );
  }
}

class RootDaemonStatus {
  final int daemonPid;
  final int? corePid;
  final bool coreRunning;
  final bool coreConnected;
  final bool tunActive;
  final String tunDevice;
  final bool ipv6;
  final bool autoStart;
  final bool enabled;
  final int startedAtMs;
  final int routeRuleCount;
  final String? activeUplink;
  final List<String> activeDns;
  final int? coreOpenFds;
  final String appFilterMode;
  final int appFilterCount;
  final int restartCount;
  final String? lastError;
  final RootDelayMetrics delayMetrics;

  const RootDaemonStatus({
    required this.daemonPid,
    required this.corePid,
    required this.coreRunning,
    required this.coreConnected,
    required this.tunActive,
    required this.tunDevice,
    required this.ipv6,
    required this.autoStart,
    required this.enabled,
    required this.startedAtMs,
    required this.routeRuleCount,
    required this.activeUplink,
    required this.activeDns,
    required this.coreOpenFds,
    required this.appFilterMode,
    required this.appFilterCount,
    required this.restartCount,
    required this.lastError,
    required this.delayMetrics,
  });

  factory RootDaemonStatus.fromJson(Map<String, dynamic> json) {
    return RootDaemonStatus(
      daemonPid: (json['daemonPid'] as num?)?.toInt() ?? 0,
      corePid: (json['corePid'] as num?)?.toInt(),
      coreRunning: json['coreRunning'] as bool? ?? false,
      coreConnected: json['coreConnected'] as bool? ?? false,
      tunActive: json['tunActive'] as bool? ?? false,
      tunDevice: json['tunDevice'] as String? ?? 'flclash0',
      ipv6: json['ipv6'] as bool? ?? false,
      autoStart: json['autoStart'] as bool? ?? true,
      enabled: json['enabled'] as bool? ?? false,
      startedAtMs: (json['startedAtMs'] as num?)?.toInt() ?? 0,
      routeRuleCount: (json['routeRuleCount'] as num?)?.toInt() ?? 0,
      activeUplink: json['activeUplink'] as String?,
      activeDns: (json['activeDns'] as List?)
              ?.map((e) => e.toString())
              .toList() ??
          const [],
      coreOpenFds: (json['coreOpenFds'] as num?)?.toInt(),
      appFilterMode: json['appFilterMode'] as String? ?? 'bypass',
      appFilterCount: (json['appFilterCount'] as num?)?.toInt() ?? 0,
      restartCount: (json['restartCount'] as num?)?.toInt() ?? 0,
      lastError: json['lastError'] as String?,
      delayMetrics: json['delayMetrics'] is Map
          ? RootDelayMetrics.fromJson(
              Map<String, dynamic>.from(json['delayMetrics'] as Map),
            )
          : const RootDelayMetrics(),
    );
  }
}

class RootTunRouteSpec {
  final String device;
  final bool ipv6;
  final bool bypassPrivateRoute;
  final String? fakeIpCidr;
  final List<String> routeExcludeAddresses;
  final String appFilterMode;
  final List<String> appPackages;
  final List<int> appUids;

  const RootTunRouteSpec({
    this.device = 'flclash0',
    this.ipv6 = false,
    this.bypassPrivateRoute = true,
    this.fakeIpCidr = '198.18.0.0/15',
    this.routeExcludeAddresses = const [],
    this.appFilterMode = 'bypass',
    this.appPackages = const [],
    this.appUids = const [],
  });

  Map<String, dynamic> toJson() => {
        'device': device,
        'ipv6': ipv6,
        'bypassPrivateRoute': bypassPrivateRoute,
        'fakeIpCidr': fakeIpCidr,
        'routeExcludeAddresses': routeExcludeAddresses,
        'appFilterMode': appFilterMode,
        'appPackages': appPackages,
        'appUids': appUids,
      };
}
