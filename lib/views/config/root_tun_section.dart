import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/core.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';

class RootNativeTunSection extends StatefulWidget {
  const RootNativeTunSection({super.key});

  @override
  State<RootNativeTunSection> createState() => _RootNativeTunSectionState();
}

class _RootNativeTunSectionState extends State<RootNativeTunSection> {
  RootDaemonStatus? _status;
  bool _loading = false;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    unawaited(_refresh());
  }

  Future<void> _refresh() async {
    if (_loading) return;
    setState(() => _loading = true);
    try {
      final status = await rootHelperClient.getStatus();
      if (mounted) {
        setState(() => _status = status);
      }
    } finally {
      if (mounted) {
        setState(() => _loading = false);
      }
    }
  }

  Future<void> _toggleAutoStart(bool value) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await rootHelperClient.syncState(autoStart: value);
      await _refresh();
    } catch (e) {
      dialogs.showBanner(
        'Root daemon sync failed: $e',
        level: BannerLevel.error,
      );
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _recoverNetwork() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final removed = await rootHelperClient.recoverRoutes();
      dialogs.showBanner(
        'Flushed $removed Netlink rules and restored Android native network',
      );
      await _refresh();
    } catch (e) {
      dialogs.showBanner('Route recovery failed: $e', level: BannerLevel.error);
    } finally {
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  Future<void> _showLogs() async {
    try {
      final logs = await rootHelperClient.fetchLogs();
      if (!mounted) return;
      await dialogs.showCommonDialog<void>(
        child: Builder(
          builder: (ctx) => AlertDialog(
            title: 'flclash-rootd Logs',
            actions: [
              TextButton(
                onPressed: () => Navigator.of(ctx).pop(),
                child: Text(ctx.appLocalizations.close),
              ),
            ],
            child: SizedBox(
              width: double.maxFinite,
              height: 360,
              child: SingleChildScrollView(
                child: SelectableText(
                  logs.isEmpty ? '(No daemon logs yet)' : logs,
                  style: const TextStyle(
                    fontFamily: 'JetBrainsMono',
                    fontSize: 12,
                  ),
                ),
              ),
            ),
          ),
        ),
      );
    } catch (e) {
      dialogs.showBanner(
        'Failed to read daemon logs: $e',
        level: BannerLevel.error,
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final status = _status;
    final daemonText = status == null
        ? (_loading
              ? 'Checking…'
              : 'Offline (install FlClash-Root-KernelSU.zip)')
        : 'Running (PID ${status.daemonPid}) · Core ${status.coreRunning ? 'PID ${status.corePid}' : 'Idle'}';
    final tunText = status == null
        ? 'Unavailable'
        : '${status.tunDevice}: ${status.tunActive ? 'Active' : 'Stopped'} · Rules: ${status.routeRuleCount} · FDs: ${status.coreOpenFds ?? '-'}';
    final delayText = status == null
        ? '-'
        : 'Conc ${status.delayMetrics.currentConcurrency} · Dedup ${status.delayMetrics.dedupHits} · Cache ${status.delayMetrics.cacheHits} · P95 ${status.delayMetrics.lastP95Ms}ms';

    return generateSection(
      title: 'Root Native TUN (KernelSU)',
      items: [
        ListItem(
          title: const Text('Root Daemon & Core'),
          subtitle: Text(daemonText),
          trailing: IconButton(
            icon: const GlyphIcon(AppGlyphs.refresh),
            onPressed: _loading ? null : _refresh,
          ),
        ),
        ListItem(
          title: const Text('Native TUN & Netlink'),
          subtitle: Text(tunText),
          trailing: status?.activeUplink != null
              ? Chip(label: status!.activeUplink!)
              : null,
        ),
        ListItem(
          title: const Text('Delay Scheduler'),
          subtitle: Text(delayText),
        ),
        ListItem.toggle(
          title: const Text('Auto-Start on Boot'),
          subtitle: const Text('Restore Native TUN automatically after reboot'),
          value: status?.autoStart ?? true,
          onChanged: status == null || _busy ? null : _toggleAutoStart,
        ),
        ListItem(
          title: const Text('View Daemon Logs'),
          trailing: const GlyphIcon(AppGlyphs.logs),
          onTap: status == null ? null : _showLogs,
        ),
        ListItem(
          title: const Text('Restore Native Network (Flush Routes)'),
          subtitle: const Text('Clear Netlink rules 9000..9299 & table 2022'),
          trailing: const GlyphIcon(AppGlyphs.reset),
          onTap: status == null || _busy ? null : _recoverNetwork,
        ),
      ],
    );
  }
}
