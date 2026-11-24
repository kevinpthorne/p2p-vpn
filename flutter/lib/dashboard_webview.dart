import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_inappwebview/flutter_inappwebview.dart' as embedded;
import 'package:path_provider/path_provider.dart';
import 'package:webview_flutter/webview_flutter.dart' as linux;
import 'package:webview_flutter_linux/webview_flutter_linux.dart';

import 'vpn_bridge.dart';

/// One acknowledged action contract, with native adapters confined to loopback.
class DashboardWebView extends StatefulWidget {
  const DashboardWebView({
    super.key,
    required this.backend,
    required this.onFailure,
  });
  final VpnBackendController backend;
  final ValueChanged<Object> onFailure;

  @override
  State<DashboardWebView> createState() => _DashboardWebViewState();
}

class _DashboardWebViewState extends State<DashboardWebView> {
  linux.WebViewController? _linuxController;
  embedded.WebViewEnvironment? _windowsEnvironment;
  final Set<String> _requests = {};
  bool _initialized = false;
  bool _pageReady = false;
  bool _failed = false;
  Timer? _loadDeadline;

  @override
  void initState() {
    super.initState();
    unawaited(_initialize());
  }

  Future<void> _initialize() async {
    try {
      if (Platform.isLinux) {
        WebViewFlutterLinux.registerWith();
        final controller = linux.WebViewController();
        _linuxController = controller;
        await controller.setJavaScriptMode(linux.JavaScriptMode.unrestricted);
        // WPE installs named channels at document start, before dashboard JS.
        await controller.addJavaScriptChannel(
          'P2PVpnNative',
          onMessageReceived: (message) {
            unawaited(
              _receive(
                message.message,
                () async => Uri.tryParse(await controller.currentUrl() ?? ''),
                controller.runJavaScript,
              ),
            );
          },
        );
        final platform = controller.platform as LinuxWebViewController;
        await platform.setJavaScriptCanOpenWindowsAutomatically(false);
        await platform.setOnCreateWindow((_) => false);
        await controller.setOnJavaScriptConfirmDialog(
          (request) => _confirm(request.message),
        );
        await controller.setOnJavaScriptAlertDialog(
          (request) => _alert(request.message),
        );
        await controller.setNavigationDelegate(
          linux.NavigationDelegate(
            onNavigationRequest: (request) =>
                isDashboardUrl(Uri.tryParse(request.url))
                ? linux.NavigationDecision.navigate
                : linux.NavigationDecision.prevent,
            onPageStarted: (_) => _loading(),
            onPageFinished: (url) {
              if (isDashboardUrl(Uri.tryParse(url))) _ready();
            },
            onWebResourceError: (error) {
              if (error.isForMainFrame != false) {
                _fail(StateError(error.description));
              }
            },
            onHttpError: (error) => _fail(
              StateError('Dashboard HTTP ${error.response?.statusCode}'),
            ),
          ),
        );
        // This also forces native WPE initialization, so a missing WPE Platform
        // runtime surfaces in the retry screen rather than a blank texture.
        await controller.loadRequest(dashboardUri);
      } else if (Platform.isWindows) {
        final version = await embedded.WebViewEnvironment.getAvailableVersion();
        if (version == null || version.isEmpty) {
          throw StateError(
            'Microsoft Edge WebView2 Runtime is required. Install it and retry.',
          );
        }
        final support = await getApplicationSupportDirectory();
        _windowsEnvironment = await embedded.WebViewEnvironment.create(
          settings: embedded.WebViewEnvironmentSettings(
            userDataFolder: '${support.path}\\WebView2',
          ),
        );
      }
      if (!mounted || _failed) return;
      setState(() => _initialized = true);
      _loading();
    } catch (error) {
      _fail(
        StateError(
          Platform.isLinux
              ? 'The embedded dashboard requires WPE WebKit >= 2.52 with WPE Platform. $error'
              : 'Could not initialize the embedded dashboard. $error',
        ),
      );
    }
  }

  void _loading() {
    _loadDeadline?.cancel();
    if (mounted) setState(() => _pageReady = false);
    _loadDeadline = Timer(const Duration(seconds: 30), () {
      _fail(
        StateError(
          'The embedded dashboard did not load. '
          '${Platform.isWindows
              ? 'Check the WebView2 Runtime installation.'
              : Platform.isLinux
              ? 'Check WPE WebKit >= 2.52 and WPE Platform.'
              : 'Check the local service.'}',
        ),
      );
    });
  }

  void _ready() {
    _loadDeadline?.cancel();
    if (mounted && !_failed) setState(() => _pageReady = true);
  }

  void _fail(Object error) {
    if (!mounted || _failed) return;
    _failed = true;
    _loadDeadline?.cancel();
    widget.onFailure(error);
  }

  Future<bool> _confirm(String message) async {
    if (!mounted) return false;
    return await showDialog<bool>(
          context: context,
          builder: (context) => AlertDialog(
            title: const Text('Confirm VPN action'),
            content: Text(message),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(context, true),
                child: const Text('Continue'),
              ),
            ],
          ),
        ) ??
        false;
  }

  Future<void> _alert(String message) async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('VPN dashboard'),
        content: Text(message),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }

  Future<void> _receive(
    String message,
    Future<Uri?> Function() currentUrl,
    Future<dynamic> Function(String) evaluate,
  ) async {
    String? id;
    try {
      if (!isDashboardUrl(await currentUrl())) return;
      final value = jsonDecode(message);
      if (value is! Map<String, dynamic> || value['id'] is! String) {
        throw const FormatException('Invalid native request.');
      }
      id = value['id'] as String;
      if (id.isEmpty || !_requests.add(id)) return;
      final profileId = value['profile_id'];
      if (profileId is! String) {
        throw const FormatException('Invalid profile ID.');
      }
      switch (value['action']) {
        case 'connect':
          await widget.backend.connect(profileId);
        case 'disconnect':
          await widget.backend.disconnect();
        case 'import-profile':
          await widget.backend.importProfile();
        case 'export-profile':
          if (!mounted) throw StateError('Dashboard closed.');
          final box = context.findRenderObject() as RenderBox?;
          final origin = box == null
              ? const Rect.fromLTWH(0, 0, 1, 1)
              : box.localToGlobal(Offset.zero) & box.size;
          await widget.backend.exportProfile(profileId, origin);
        default:
          throw UnsupportedError('Unknown native action.');
      }
      await _reply({'id': id, 'success': true}, currentUrl, evaluate);
    } catch (error) {
      if (id != null) {
        await _reply(
          {'id': id, 'success': false, 'error': error.toString()},
          currentUrl,
          evaluate,
        );
      }
    } finally {
      if (id != null) _requests.remove(id);
    }
  }

  Future<void> _reply(
    Map<String, dynamic> value,
    Future<Uri?> Function() currentUrl,
    Future<dynamic> Function(String) evaluate,
  ) async {
    if (!mounted || !isDashboardUrl(await currentUrl())) return;
    // JSON is serialized twice, never interpolated as executable source.
    final payload = jsonEncode(jsonEncode(value));
    await evaluate(
      'if (location.origin === "$dashboardOrigin" && window === window.top) '
      '{ window.p2pVpnNativeResult?.(JSON.parse($payload)); }',
    );
  }

  static const _bridgeScript =
      '''
(() => {
  if (location.origin !== "$dashboardOrigin" || window !== window.top) return;
  Object.defineProperty(window, 'P2PVpnNative', { configurable: false, value: Object.freeze({
    postMessage(message) {
      if (location.origin !== "$dashboardOrigin") throw new Error('Untrusted dashboard origin');
      const send = () => window.flutter_inappwebview.callHandler('p2pVpnNative', String(message));
      if (window.flutter_inappwebview?.callHandler) send();
      else window.addEventListener('flutterInAppWebViewPlatformReady', send, { once: true });
    }
  }) });
})();
''';

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        if (_initialized && Platform.isLinux && _linuxController != null)
          linux.WebViewWidget(controller: _linuxController!)
        else if (_initialized)
          embedded.InAppWebView(
            webViewEnvironment: _windowsEnvironment,
            initialSettings: embedded.InAppWebViewSettings(
              javaScriptEnabled: true,
              useShouldOverrideUrlLoading: true,
              javaScriptCanOpenWindowsAutomatically: false,
              supportMultipleWindows: true,
              allowFileAccess: false,
              allowContentAccess: false,
              allowFileAccessFromFileURLs: false,
              allowUniversalAccessFromFileURLs: false,
              regexToCancelSubFramesLoading: '.*',
            ),
            initialUserScripts: UnmodifiableListView([
              embedded.UserScript(
                source: _bridgeScript,
                injectionTime:
                    embedded.UserScriptInjectionTime.AT_DOCUMENT_START,
                forMainFrameOnly: true,
              ),
            ]),
            onWebViewCreated: (controller) async {
              try {
                controller.addJavaScriptHandler(
                  handlerName: 'p2pVpnNative',
                  callback: (arguments) async {
                    if (arguments.length != 1 || arguments.first is! String) {
                      return;
                    }
                    await _receive(
                      arguments.first as String,
                      () async => Uri.tryParse(
                        (await controller.getUrl())?.toString() ?? '',
                      ),
                      (source) => controller.evaluateJavascript(source: source),
                    );
                  },
                );
                await controller.loadUrl(
                  urlRequest: embedded.URLRequest(
                    url: embedded.WebUri(dashboardUri.toString()),
                  ),
                );
              } catch (error) {
                _fail(error);
              }
            },
            shouldOverrideUrlLoading: (_, action) async =>
                action.isForMainFrame &&
                    isDashboardUrl(
                      Uri.tryParse(action.request.url?.toString() ?? ''),
                    )
                ? embedded.NavigationActionPolicy.ALLOW
                : embedded.NavigationActionPolicy.CANCEL,
            onCreateWindow: (_, _) async => false,
            onLoadStart: (_, _) => _loading(),
            onLoadStop: (_, url) {
              if (isDashboardUrl(Uri.tryParse(url?.toString() ?? ''))) _ready();
            },
            onReceivedError: (_, request, error) {
              if (request.isForMainFrame == true) {
                _fail(StateError(error.description));
              }
            },
            onReceivedHttpError: (_, request, response) {
              if (request.isForMainFrame == true) {
                _fail(StateError('Dashboard HTTP ${response.statusCode}'));
              }
            },
            onWebContentProcessDidTerminate: (_) =>
                _fail(StateError('The embedded browser process terminated.')),
            onJsConfirm: (_, request) async => embedded.JsConfirmResponse(
              handledByClient: true,
              action: await _confirm(request.message ?? '')
                  ? embedded.JsConfirmResponseAction.CONFIRM
                  : embedded.JsConfirmResponseAction.CANCEL,
            ),
            onJsAlert: (_, request) async {
              await _alert(request.message ?? '');
              return embedded.JsAlertResponse(
                handledByClient: true,
                action: embedded.JsAlertResponseAction.CONFIRM,
              );
            },
          ),
        if (!_pageReady)
          const Positioned.fill(
            child: ColoredBox(
              color: Color(0xff101722),
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    CircularProgressIndicator(),
                    SizedBox(height: 20),
                    Text('Loading local VPN dashboard…'),
                  ],
                ),
              ),
            ),
          ),
      ],
    );
  }

  @override
  void dispose() {
    _loadDeadline?.cancel();
    final platform = _linuxController?.platform;
    // WPE requires the texture widget to detach before disposing its controller.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (platform is LinuxWebViewController) platform.dispose();
      unawaited(_windowsEnvironment?.dispose());
    });
    super.dispose();
  }
}
