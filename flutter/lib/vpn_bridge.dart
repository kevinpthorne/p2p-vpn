import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:share_plus/share_plus.dart';

const dashboardOrigin = 'http://127.0.0.1:4040';
final dashboardUri = Uri.parse('$dashboardOrigin/');
bool get isDesktop =>
    Platform.isMacOS || Platform.isLinux || Platform.isWindows;

bool isDashboardUrl(Uri? uri) =>
    uri != null &&
    uri.scheme == 'http' &&
    uri.host == '127.0.0.1' &&
    uri.port == 4040 &&
    uri.userInfo.isEmpty;

/// Owns management calls, never the desktop daemon's process lifetime.
class VpnBackendController {
  static const _native = MethodChannel('com.p2pvpn.app/vpn');
  final http.Client _client = http.Client();
  bool _transitioning = false;

  Future<Map<String, dynamic>> status() async {
    final response = await _client
        .get(Uri.parse('$dashboardOrigin/api/status'))
        .timeout(const Duration(seconds: 5));
    _requireSuccess(response);
    final value = jsonDecode(response.body);
    if (value is! Map<String, dynamic> ||
        value['connected'] is! bool ||
        value['active_profile_id'] is! String) {
      throw const FormatException(
        'The local service returned an invalid VPN status.',
      );
    }
    return value;
  }

  Future<void> start() async {
    if (isDesktop) {
      try {
        await status();
        return;
      } on SocketException {
        // An installed service may be stopped. Only fixed trusted controls start it.
      } on http.ClientException {
        // Connection refused is recoverable through service activation.
      }
      await _startDesktopService();
    } else {
      await _nativeSuccess('startEngine');
    }
    Object? lastError;
    final deadline = DateTime.now().add(const Duration(seconds: 20));
    do {
      try {
        await status();
        return;
      } catch (error) {
        lastError = error;
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
    } while (DateTime.now().isBefore(deadline));
    throw StateError(
      'The VPN management service did not become ready: $lastError',
    );
  }

  Future<void> connect(String profileId) => _transition(() async {
    if (profileId.isEmpty) {
      throw StateError('Select a saved profile before connecting.');
    }
    if (isDesktop) {
      await _post('/api/connect', {'profile_id': profileId});
    } else {
      await _nativeSuccess('prepareVpnPermission');
      await _nativeSuccess('startNativeVpn', {'profile_id': profileId});
    }
    final current = await status();
    if (current['connected'] != true ||
        current['active_profile_id'] != profileId) {
      throw StateError(
        'The native VPN did not report the requested profile connected.',
      );
    }
  });

  Future<void> disconnect() => _transition(() async {
    if (isDesktop) {
      await _post('/api/disconnect', <String, dynamic>{});
    } else {
      await _nativeSuccess('stopNativeVpn');
    }
    if ((await status())['connected'] != false) {
      throw StateError('The VPN still reports connected after disconnect.');
    }
  });

  Future<void> _transition(Future<void> Function() action) async {
    if (_transitioning) {
      throw StateError('A VPN operation is already in progress.');
    }
    _transitioning = true;
    try {
      await action();
    } finally {
      _transitioning = false;
    }
  }

  Future<void> _nativeSuccess(
    String method, [
    Map<String, dynamic>? arguments,
  ]) async {
    if (await _native.invokeMethod<bool>(method, arguments) != true) {
      throw StateError(
        method == 'prepareVpnPermission'
            ? 'VPN permission was cancelled or denied. You can try again.'
            : 'The native VPN operation $method did not complete.',
      );
    }
  }

  Future<void> _post(String path, Map<String, dynamic> value) async {
    final response = await _client
        .post(
          Uri.parse('$dashboardOrigin$path'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode(value),
        )
        .timeout(const Duration(seconds: 90));
    _requireSuccess(response);
    final result = jsonDecode(response.body);
    if (result is! Map || result['success'] != true) {
      throw StateError('The service did not acknowledge the VPN operation.');
    }
  }

  Future<void> importProfile() async {
    final picked = await FilePicker.platform.pickFiles(
      // Android has no MIME mapping for .p2pvpn; the API validates its contents.
      type: Platform.isAndroid ? FileType.any : FileType.custom,
      allowedExtensions: Platform.isAndroid ? null : ['p2pvpn', 'json'],
      allowMultiple: false,
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) {
      throw StateError('Profile import cancelled.');
    }
    final file = picked.files.single;
    final bytes =
        file.bytes ??
        (file.path == null ? null : await File(file.path!).readAsBytes());
    if (bytes == null) {
      throw StateError('The selected profile could not be read.');
    }
    final value = jsonDecode(utf8.decode(bytes));
    if (value is! Map<String, dynamic>) {
      throw const FormatException('A profile must be a JSON object.');
    }
    final response = await _client
        .post(
          Uri.parse('$dashboardOrigin/api/profiles/import'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode(value),
        )
        .timeout(const Duration(seconds: 30));
    _requireSuccess(response);
    final result = jsonDecode(response.body);
    if (result is! Map ||
        result['id'] is! String ||
        (result['id'] as String).isEmpty) {
      throw StateError('The service did not acknowledge the imported profile.');
    }
  }

  /// The dashboard obtains the user's private-credential confirmation first.
  Future<void> exportProfile(String profileId, Rect shareOrigin) async {
    if (profileId.isEmpty) {
      throw StateError('Save the profile before exporting.');
    }
    final uri = Uri.parse(
      '$dashboardOrigin/api/profiles/export',
    ).replace(queryParameters: {'id': profileId});
    final response = await _client
        .get(uri)
        .timeout(const Duration(seconds: 30));
    _requireSuccess(response);
    final profile = jsonDecode(response.body);
    if (profile is! Map) {
      throw const FormatException('The exported profile is invalid.');
    }
    final rawName = profile['name'] is String
        ? profile['name'] as String
        : 'profile';
    var name = rawName.replaceAll(RegExp(r'[^a-zA-Z0-9._-]'), '_');
    if (name.isEmpty || name == '.' || name == '..') name = 'profile';
    if (name.length > 80) name = name.substring(0, 80);
    name = '$name.p2pvpn';
    if (isDesktop) {
      final path = await FilePicker.platform.saveFile(
        dialogTitle: 'Export private VPN credentials',
        fileName: name,
        type: FileType.custom,
        allowedExtensions: ['p2pvpn'],
      );
      if (path == null) throw StateError('Profile export cancelled.');
      // A secret file is created privately before its bytes are written.
      final target = File(path);
      if (!Platform.isWindows) {
        final created = await Process.run('/usr/bin/touch', [path]);
        if (created.exitCode != 0) {
          throw StateError('Could not create the exported profile.');
        }
        final permissions = await Process.run('/bin/chmod', ['600', path]);
        if (permissions.exitCode != 0) {
          throw StateError('Could not secure the exported profile.');
        }
      }
      await target.writeAsBytes(response.bodyBytes, flush: true);
    } else {
      final result = await Share.shareXFiles(
        [
          XFile.fromData(
            response.bodyBytes,
            mimeType: 'application/json',
            name: name,
          ),
        ],
        fileNameOverrides: [name],
        subject: 'Private VPN profile',
        sharePositionOrigin: shareOrigin,
      );
      if (result.status != ShareResultStatus.success) {
        throw StateError(
          'Profile export cancelled or not acknowledged by the share sheet.',
        );
      }
    }
  }

  void _requireSuccess(http.Response response) {
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw HttpException(
        response.body.trim().isEmpty
            ? 'Local service HTTP ${response.statusCode}'
            : response.body.trim(),
      );
    }
  }

  Future<void> _trustedUnixPath(String path) async {
    var current = path;
    while (current != '/') {
      final type = await FileSystemEntity.type(current, followLinks: false);
      if (type != FileSystemEntityType.file &&
          type != FileSystemEntityType.directory) {
        throw StateError(
          'Administrator installation required: $current is missing or is a symbolic link.',
        );
      }
      final stat = await FileStat.stat(current);
      final owner = await Process.run(
        '/usr/bin/stat',
        Platform.isMacOS ? ['-f', '%u', current] : ['-c', '%u', current],
      );
      if (owner.exitCode != 0 ||
          owner.stdout.toString().trim() != '0' ||
          stat.mode & 0x12 != 0) {
        throw StateError(
          'Administrator installation required: $current must be root-owned and not group/world writable.',
        );
      }
      current = File(current).parent.path;
    }
  }

  Future<void> _startDesktopService() async {
    late ProcessResult result;
    if (Platform.isMacOS) {
      await _trustedUnixPath('/usr/local/bin/p2p-vpn');
      await _trustedUnixPath('/Library/LaunchDaemons/com.p2pvpn.daemon.plist');
      // No user-controlled executable or shell input enters the authorization request.
      result = await Process.run('/usr/bin/osascript', [
        '-e',
        'do shell script "/bin/launchctl print system/com.p2pvpn.daemon >/dev/null 2>&1 || /bin/launchctl bootstrap system /Library/LaunchDaemons/com.p2pvpn.daemon.plist; /bin/launchctl kickstart system/com.p2pvpn.daemon" with administrator privileges',
      ]);
    } else if (Platform.isLinux) {
      await _trustedUnixPath('/usr/local/libexec/p2p-vpn');
      await _trustedUnixPath('/usr/local/libexec/p2p-vpn-client-control');
      await _trustedUnixPath('/etc/systemd/system/p2p-vpn-client.service');
      await _trustedUnixPath('/usr/bin/pkexec');
      result = await Process.run('/usr/bin/pkexec', [
        '/usr/local/libexec/p2p-vpn-client-control',
        'start',
      ]);
    } else if (Platform.isWindows) {
      // Resolve the OS-known Program Files directory inside the fixed system host,
      // not from a shell-supplied ProgramFiles environment variable.
      result = await Process.run(
        r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', _windowsStart],
      );
    } else {
      throw UnsupportedError(
        'This platform does not support the native VPN shell.',
      );
    }
    if (result.exitCode != 0) {
      throw StateError(
        'Service activation was cancelled or failed. Install the administrator service package and retry. ${result.stderr}'
            .trim(),
      );
    }
  }

  static const _windowsStart = r'''
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'p2p-vpn'
$script = Join-Path $root 'install-service.ps1'
$daemon = Join-Path $root 'p2p-vpn.exe'
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Aggregate Modify/FullControl masks also contain read rights.
$write = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
foreach ($path in @($script, $daemon, $root, (Split-Path $root -Parent))) {
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Administrator installation required: reparse points are not trusted.' }
  $acl = Get-Acl -LiteralPath $path
  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($trusted -notcontains $owner) { throw 'Administrator installation required: untrusted service owner.' }
  foreach ($rule in $acl.Access) {
    if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
    $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $write) -and $trusted -notcontains $sid) { throw 'Administrator installation required: service path is writable by a non-administrator.' }
  }
}
$arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $script + '" -StartOnly'
$process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -Wait -PassThru
exit $process.ExitCode
''';

  /// Disposing the shell closes HTTP only; it must not stop a native session.
  void dispose() => _client.close();
}
