import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/desktop/transport.dart';
import 'package:fl_clash/enum/enum.dart';

import 'root_helper_client.dart';
import 'root_ipc_config.dart';

const _maxIpcFrameBytes = 64 * 1024 * 1024;

class RootRpcTransport implements DesktopCoreTransport {
  final RootHelperClient _client;
  final StreamController<DesktopTransportEvent> _events =
      StreamController<DesktopTransportEvent>.broadcast();
  final StreamController<Uint8List> _frames =
      StreamController<Uint8List>.broadcast();

  DesktopTransportState _state = DesktopTransportState.idle;
  TransportConnected? _connection;
  TransportFailed? _failure;
  Socket? _socket;
  StreamSubscription<Uint8List>? _socketSub;
  Future<void>? _opening;
  Future<void>? _closing;
  int _generation = 0;

  final BytesBuilder _rxBuffer = BytesBuilder(copy: false);

  RootRpcTransport({RootHelperClient? client})
    : _client = client ?? rootHelperClient;

  @override
  String get address => '127.0.0.1:$defaultRootRpcPort';

  @override
  DesktopTransportState get state => _state;

  @override
  TransportConnected? get connection => _connection;

  @override
  Stream<DesktopTransportEvent> get events => _events.stream;

  @override
  Stream<Uint8List> get frames => _frames.stream;

  @override
  Future<void> open() {
    return switch (_state) {
      DesktopTransportState.closed => Future.error(
        StateError('Root RPC transport is closed'),
      ),
      DesktopTransportState.ready ||
      DesktopTransportState.connected => Future.value(),
      DesktopTransportState.starting => _opening!,
      DesktopTransportState.idle ||
      DesktopTransportState.failed => _opening = _open(),
    };
  }

  Future<void> _open() async {
    _state = DesktopTransportState.starting;
    _failure = null;
    try {
      final cfg = await _client.requireConfig();
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        cfg.rpcPort,
        timeout: const Duration(seconds: 5),
      );
      socket.setOption(SocketOption.tcpNoDelay, true);
      _socket = socket;
      _rxBuffer.clear();

      // Send authentication handshake frame before any RPC calls.
      final handshakeBytes = utf8.encode(
        jsonEncode({
          'token': cfg.token,
          'protocolVersion': cfg.protocolVersion,
        }),
      );
      _writeFrameToSocket(socket, handshakeBytes);

      final generation = ++_generation;
      _socketSub = socket.listen(
        _onData,
        onError: (Object err, StackTrace st) {
          _onDisconnect(generation, err);
        },
        onDone: () {
          _onDisconnect(generation, null);
        },
        cancelOnError: false,
      );

      _state = DesktopTransportState.ready;
      _events.add(const TransportReady());
      final conn = TransportConnected(pid: null, generation: generation);
      _connection = conn;
      _state = DesktopTransportState.connected;
      _events.add(conn);
    } catch (error, stackTrace) {
      await _dropSocket();
      _state = DesktopTransportState.failed;
      final failure = TransportFailed(error, stackTrace);
      _failure = failure;
      _events.add(failure);
      Error.throwWithStackTrace(error, stackTrace);
    } finally {
      _opening = null;
    }
  }

  void _onData(Uint8List chunk) {
    _rxBuffer.add(chunk);
    final bytes = _rxBuffer.toBytes();
    var offset = 0;

    while (offset + 4 <= bytes.length) {
      final header = ByteData.sublistView(bytes, offset, offset + 4);
      final frameLen = header.getUint32(0, Endian.little);
      if (frameLen > _maxIpcFrameBytes) {
        commonPrint.log(
          'Root RPC frame size exceeded limit: $frameLen',
          logLevel: LogLevel.error,
        );
        unawaited(reset());
        return;
      }
      if (offset + 4 + frameLen > bytes.length) {
        break;
      }
      final frame = Uint8List.fromList(
        bytes.sublist(offset + 4, offset + 4 + frameLen),
      );
      offset += 4 + frameLen;
      if (!_frames.isClosed) {
        _frames.add(frame);
      }
    }

    if (offset > 0) {
      _rxBuffer.clear();
      if (offset < bytes.length) {
        _rxBuffer.add(bytes.sublist(offset));
      }
    }
  }

  void _onDisconnect(int generation, Object? error) {
    if (_state == DesktopTransportState.closed ||
        _connection?.generation != generation) {
      return;
    }
    _connection = null;
    _state = DesktopTransportState.idle;
    unawaited(_dropSocket());
    if (!_events.isClosed) {
      _events.add(TransportDisconnected(generation, error: error));
    }
  }

  Future<void> _dropSocket() async {
    final sub = _socketSub;
    _socketSub = null;
    await sub?.cancel();
    final sock = _socket;
    _socket = null;
    try {
      await sock?.close();
    } catch (_) {}
    sock?.destroy();
    _rxBuffer.clear();
  }

  @override
  Future<void> reset() async {
    final gen = _connection?.generation;
    _connection = null;
    if (_state != DesktopTransportState.closed) {
      _state = DesktopTransportState.idle;
    }
    await _dropSocket();
    if (gen != null && !_events.isClosed) {
      _events.add(TransportDisconnected(gen));
    }
  }

  @override
  Future<TransportConnected> waitUntilConnected(Duration timeout) {
    if (_connection case final conn?) {
      return Future.value(conn);
    }
    if (_failure case TransportFailed(:final error, :final stackTrace)) {
      return Future.error(error, stackTrace);
    }
    if (_state == DesktopTransportState.closed) {
      return Future.error(StateError('Root RPC transport is closed'));
    }
    return events
        .firstWhere(
          (event) => event is TransportConnected || event is TransportFailed,
        )
        .then<TransportConnected>((event) {
          if (event case TransportConnected()) {
            return event;
          }
          final failure = event as TransportFailed;
          Error.throwWithStackTrace(failure.error, failure.stackTrace);
        })
        .timeout(timeout);
  }

  @override
  void send(List<int> frame) {
    final socket = _socket;
    if (socket == null || _state != DesktopTransportState.connected) {
      throw StateError('Root RPC transport is not connected');
    }
    _writeFrameToSocket(socket, frame);
  }

  void _writeFrameToSocket(Socket socket, List<int> payload) {
    final lenBytes = Uint8List(4);
    ByteData.sublistView(lenBytes).setUint32(0, payload.length, Endian.little);
    socket.add(lenBytes);
    socket.add(payload);
  }

  @override
  Future<void> close() {
    return _closing ??= _close();
  }

  Future<void> _close() async {
    _state = DesktopTransportState.closed;
    _connection = null;
    await _dropSocket();
    await _events.close();
    await _frames.close();
  }
}
