import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

import 'dashboard_webview.dart';
import 'vpn_bridge.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const VpnClientApp());
}

class VpnClientApp extends StatelessWidget {
  const VpnClientApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'p2p-vpn',
    debugShowCheckedModeBanner: false,
    theme: ThemeData.dark(useMaterial3: true).copyWith(
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xff56c6b5),
        brightness: Brightness.dark,
      ),
      scaffoldBackgroundColor: const Color(0xff101722),
    ),
    home: const VpnShell(),
  );
}

class VpnShell extends StatefulWidget {
  const VpnShell({super.key});

  @override
  State<VpnShell> createState() => _VpnShellState();
}

class _VpnShellState extends State<VpnShell> with TrayListener, WindowListener {
  final VpnBackendController _backend = VpnBackendController();
  Timer? _statusTimer;
  Map<String, dynamic>? _status;
  Object? _error;
  bool _starting = false;
  bool _ready = false;
  bool _trayInitialized = false;
  bool _trayReady = false;
  bool _windowReady = false;
  bool _polling = false;
  bool _acting = false;
  bool _quitting = false;
  int _dashboardGeneration = 0;

  @override
  void initState() {
    super.initState();
    if (isDesktop) {
      trayManager.addListener(this);
      windowManager.addListener(this);
    }
    unawaited(_start());
  }

  Future<void> _start() async {
    if (_starting || _quitting) return;
    setState(() {
      _starting = true;
      _error = null;
      _ready = false;
    });
    try {
      if (isDesktop) await _initializeDesktop();
      await _backend.start();
      final status = await _backend.status();
      if (!mounted) return;
      setState(() {
        _status = status;
        _ready = true;
        _dashboardGeneration++;
      });
      if (isDesktop) {
        await _updateTray();
        _statusTimer ??= Timer.periodic(
          const Duration(seconds: 2),
          (_) => unawaited(_refreshStatus()),
        );
      }
    } catch (error) {
      _showError(error);
    } finally {
      if (mounted) setState(() => _starting = false);
    }
  }

  Future<void> _initializeDesktop() async {
    if (!_windowReady) {
      await windowManager.ensureInitialized();
      await windowManager.waitUntilReadyToShow(
        const WindowOptions(
          title: 'p2p-vpn',
          size: Size(1280, 800),
          minimumSize: Size(390, 500),
          center: true,
        ),
      );
      await windowManager.show();
      await windowManager.focus();
      _windowReady = true;
    }
    if (!_trayInitialized) {
      await trayManager.setIcon(
        Platform.isWindows
            ? 'assets/tray-windows.ico'
            : Platform.isMacOS
            ? 'assets/tray-macos.png'
            : 'assets/tray-linux.png',
        isTemplate: Platform.isMacOS,
      );
      if (!Platform.isLinux) await trayManager.setToolTip('p2p-vpn');
      _trayInitialized = true;
    }
    if (!_trayReady) {
      await _updateTray();
      // Close is intercepted only once a functioning tray offers a way back.
      await windowManager.setPreventClose(true);
      _trayReady = true;
    }
  }

  Future<void> _updateTray() async {
    if (!isDesktop || !_trayInitialized || _quitting) return;
    final connected = _status?['connected'] == true;
    final selected = _status?['active_profile_id'] as String? ?? '';
    final name = _status?['active_profile'] as String? ?? 'None';
    await trayManager.setContextMenu(
      Menu(
        items: [
          MenuItem(
            key: 'status',
            label: _status == null
                ? 'Status: Service unavailable'
                : 'Status: ${connected ? 'Connected' : 'Disconnected'} — $name',
            disabled: true,
          ),
          MenuItem(
            key: 'toggle',
            label: connected ? 'Disconnect' : 'Connect',
            disabled:
                _status == null || _acting || (!connected && selected.isEmpty),
          ),
          MenuItem(key: 'open', label: 'Open Dashboard'),
          MenuItem.separator(),
          MenuItem(key: 'quit', label: 'Quit (leave VPN running)'),
        ],
      ),
    );
  }

  Future<void> _refreshStatus() async {
    if (_polling || _starting || _quitting) return;
    _polling = true;
    try {
      final status = await _backend.status();
      if (!mounted) return;
      setState(() => _status = status);
      await _updateTray();
    } catch (error) {
      _showError(error);
      await _updateTray();
    } finally {
      _polling = false;
    }
  }

  void _showError(Object error) {
    if (!mounted || _quitting) return;
    setState(() {
      _error = error;
      _ready = false;
      _status = null;
    });
  }

  Future<void> _toggleVpn() async {
    if (_acting || _quitting) return;
    _acting = true;
    try {
      await _updateTray();
      // Obtain current selection/state immediately before acting, not a stale menu snapshot.
      final status = await _backend.status();
      if (status['connected'] == true) {
        await _backend.disconnect();
      } else {
        await _backend.connect(status['active_profile_id'] as String);
      }
      await _refreshStatus();
    } catch (error) {
      _showError(error);
      await _openDashboard();
    } finally {
      _acting = false;
      await _updateTray();
    }
  }

  Future<void> _openDashboard() async {
    await windowManager.show();
    if (await windowManager.isMinimized()) await windowManager.restore();
    await windowManager.focus();
  }

  Future<void> _quit() async {
    if (_quitting) return;
    _quitting = true;
    _statusTimer?.cancel();
    // The shell deliberately has no service-stop or VPN-disconnect on exit.
    _backend.dispose();
    await trayManager.destroy();
    await windowManager.setPreventClose(false);
    await windowManager.destroy();
    exit(0);
  }

  @override
  void onWindowClose() {
    if (!_quitting && _trayReady) unawaited(windowManager.hide());
  }

  @override
  void onTrayIconMouseDown() => unawaited(_openDashboard());

  @override
  void onTrayIconRightMouseDown() => unawaited(trayManager.popUpContextMenu());

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    switch (menuItem.key) {
      case 'toggle':
        unawaited(_toggleVpn());
      case 'open':
        unawaited(_openDashboard());
      case 'quit':
        unawaited(_quit());
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(
      child: _ready
          ? DashboardWebView(
              key: ValueKey(_dashboardGeneration),
              backend: _backend,
              onFailure: (error) {
                // WebView initialization may fail during a platform-view build.
                WidgetsBinding.instance.addPostFrameCallback(
                  (_) => _showError(error),
                );
              },
            )
          : Center(
              child: SingleChildScrollView(
                padding: const EdgeInsets.all(28),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 560),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(Icons.shield_outlined, size: 64),
                      const SizedBox(height: 24),
                      Text(
                        _error == null
                            ? 'Starting p2p-vpn'
                            : 'VPN dashboard unavailable',
                        style: Theme.of(context).textTheme.headlineSmall,
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 16),
                      if (_error != null) ...[
                        SelectableText(
                          _error.toString(),
                          textAlign: TextAlign.center,
                        ),
                        const SizedBox(height: 20),
                        Text(
                          isDesktop
                              ? 'The shell runs without administrator privileges. Install the trusted system service package first; approve the system authorization prompt when retrying. Closing or quitting this shell never disconnects an existing VPN.'
                              : 'Allow native VPN permissions when prompted. Your profile is not connected until the operating system confirms startup.',
                          textAlign: TextAlign.center,
                        ),
                        const SizedBox(height: 24),
                        FilledButton.icon(
                          onPressed: _starting ? null : _start,
                          icon: const Icon(Icons.refresh),
                          label: const Text('Retry'),
                        ),
                      ] else ...[
                        const Text(
                          'Waiting for the local management service…',
                          textAlign: TextAlign.center,
                        ),
                        const SizedBox(height: 24),
                        const CircularProgressIndicator(),
                      ],
                    ],
                  ),
                ),
              ),
            ),
    ),
  );

  @override
  void dispose() {
    _statusTimer?.cancel();
    if (isDesktop) {
      trayManager.removeListener(this);
      windowManager.removeListener(this);
    }
    if (!_quitting) _backend.dispose();
    super.dispose();
  }
}
