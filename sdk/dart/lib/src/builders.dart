import 'dart:convert';
import 'dart:typed_data';

import 'errors.dart';
import 'sandbox.dart';

/// Memory / disk size helper converting `KiB`, `MiB`, `GiB`, `TiB` to MiB.
class Size {
  final int mib;
  const Size._(this.mib);

  factory Size.kib(int n) => Size._(n ~/ 1024);
  factory Size.mib(int n) => Size._(n);
  factory Size.gib(int n) => Size._(n * 1024);
  factory Size.tib(int n) => Size._(n * 1024 * 1024);
}

/// Convenience `int` extensions (`256.mib`, `2.gib`) matching the Swift and Kotlin SDKs.
extension IntSizeExtension on int {
  Size get kib => Size.kib(this);
  Size get mib => Size.mib(this);
  Size get gib => Size.gib(this);
  Size get tib => Size.tib(this);
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

enum EventCategory {
  network('network');

  final String wireValue;
  const EventCategory(this.wireValue);

  static EventCategory fromWire(String? raw) => EventCategory.network;
}

enum NetworkEventKind {
  dns('dns'),
  connection('connection'),
  secret('secret');

  final String wireValue;
  const NetworkEventKind(this.wireValue);

  static NetworkEventKind fromWire(String? raw) {
    for (final v in values) {
      if (v.wireValue == raw?.toLowerCase()) return v;
    }
    return NetworkEventKind.connection;
  }
}

enum NetworkEventOutcome {
  allowed('allowed'),
  denied('denied'),
  substituted('substituted'),
  blockedAndTerminated('blocked_and_terminated'),
  blockedAndLogged('blocked_and_logged'),
  passthrough('passthrough');

  final String wireValue;
  const NetworkEventOutcome(this.wireValue);

  static NetworkEventOutcome fromWire(String? raw) {
    for (final v in values) {
      if (v.wireValue == raw?.toLowerCase()) return v;
    }
    return NetworkEventOutcome.denied;
  }
}

enum NetworkEventDirection {
  ingress('ingress'),
  egress('egress'),
  any('any');

  final String wireValue;
  const NetworkEventDirection(this.wireValue);

  static NetworkEventDirection fromWire(String? raw) {
    for (final v in values) {
      if (v.wireValue == raw?.toLowerCase()) return v;
    }
    return NetworkEventDirection.egress;
  }
}

class NetworkEventFilter {
  final NetworkEventKind? kind;
  final List<NetworkEventOutcome>? outcomes;
  final List<NetworkEventDirection>? directions;

  const NetworkEventFilter({this.kind, this.outcomes, this.directions});

  Map<String, dynamic> toJson() => {
        'category': EventCategory.network.wireValue,
        if (kind != null) 'kind': kind!.wireValue,
        if (outcomes != null) 'outcomes': outcomes!.map((o) => o.wireValue).toList(),
        if (directions != null) 'directions': directions!.map((d) => d.wireValue).toList(),
      };
}

class EventRecordingSelector {
  final EventCategory? category;
  final NetworkEventFilter? filter;

  const EventRecordingSelector.category(EventCategory this.category) : filter = null;
  const EventRecordingSelector.filter(NetworkEventFilter this.filter) : category = null;

  Object toJson() => filter != null ? filter!.toJson() : category!.wireValue;
}

class EventStreamOptions {
  final List<EventCategory>? categories;
  final int? since;
  final String? fromCursor;
  final int? until;
  final bool follow;

  const EventStreamOptions({
    this.categories,
    this.since,
    this.fromCursor,
    this.until,
    this.follow = false,
  });

  Map<String, dynamic> toJson() => {
        if (categories != null) 'categories': categories!.map((c) => c.wireValue).toList(),
        if (since != null) 'since': since,
        if (fromCursor != null) 'fromCursor': fromCursor,
        if (until != null) 'until': until,
        'follow': follow,
      };
}

class SandboxEvent {
  final int timestampMs;
  final String sandbox;
  final EventCategory category;
  final NetworkEventKind kind;
  final NetworkEventOutcome outcome;
  final NetworkEventDirection direction;
  final String cursor;
  final Map<String, dynamic> details;

  const SandboxEvent({
    required this.timestampMs,
    required this.sandbox,
    required this.category,
    required this.kind,
    required this.outcome,
    required this.direction,
    required this.cursor,
    this.details = const {},
  });

  factory SandboxEvent.fromJson(Map<String, dynamic> json) => SandboxEvent(
        timestampMs: (json['timestampMs'] as num?)?.toInt() ?? 0,
        sandbox: (json['sandbox'] as String?) ?? '',
        category: EventCategory.fromWire(json['category'] as String?),
        kind: NetworkEventKind.fromWire(json['kind'] as String?),
        outcome: NetworkEventOutcome.fromWire(json['outcome'] as String?),
        direction: NetworkEventDirection.fromWire(json['direction'] as String?),
        cursor: (json['cursor'] as String?) ?? '',
        details: (json['details'] as Map<String, dynamic>?) ?? const {},
      );
}

// ---------------------------------------------------------------------------
// Image, RootDisk, Init & Patch Builders
// ---------------------------------------------------------------------------

class RootDiskBuilder {
  String _kind = 'disk';
  int? _sizeMib;
  String? _path;
  String? _format;
  String? _fstype;
  String? _cloneStrategy;

  RootDiskBuilder size(Size size) {
    _sizeMib = size.mib;
    return this;
  }

  RootDiskBuilder sizeMib(int mib) {
    _sizeMib = mib;
    return this;
  }

  RootDiskBuilder tmpfs([Size? size]) {
    _kind = 'tmpfs';
    if (size != null) _sizeMib = size.mib;
    return this;
  }

  RootDiskBuilder flat([Size? size]) {
    _kind = 'flat';
    if (size != null) _sizeMib = size.mib;
    return this;
  }

  RootDiskBuilder disk(String path) {
    _kind = 'disk';
    _path = path;
    return this;
  }

  RootDiskBuilder format(String fmt) {
    _format = fmt;
    return this;
  }

  RootDiskBuilder fstype(String fs) {
    _fstype = fs;
    return this;
  }

  RootDiskBuilder cloneStrategy(String strategy) {
    _cloneStrategy = strategy;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'kind': _kind,
        if (_sizeMib != null) 'sizeMib': _sizeMib,
        if (_path != null) 'path': _path,
        if (_format != null) 'format': _format,
        if (_fstype != null) 'fstype': _fstype,
        if (_cloneStrategy != null) 'cloneStrategy': _cloneStrategy,
      };
}

class ImageBuilder {
  String? _kind;
  String? _reference;
  String? _path;
  String? _format;
  String? _fstype;
  Map<String, dynamic>? _rootDisk;

  ImageBuilder oci(String reference) {
    _kind = 'oci';
    _reference = reference;
    return this;
  }

  ImageBuilder disk(String path, {String? format, String? fstype}) {
    _kind = 'disk';
    _path = path;
    if (format != null) _format = format;
    if (fstype != null) _fstype = fstype;
    return this;
  }

  ImageBuilder bind(String hostDir) {
    _kind = 'bind';
    _path = hostDir;
    return this;
  }

  ImageBuilder fstype(String fs) {
    _fstype = fs;
    return this;
  }

  ImageBuilder rootDisk(RootDiskBuilder Function(RootDiskBuilder) configure) {
    _rootDisk = configure(RootDiskBuilder()).toJson();
    return this;
  }

  String? get reference => _reference;
  Map<String, dynamic>? get builtRootDisk => _rootDisk;

  Map<String, dynamic> toJson() => {
        if (_kind != null) 'kind': _kind,
        if (_reference != null) 'reference': _reference,
        if (_path != null) 'path': _path,
        if (_format != null) 'format': _format,
        if (_fstype != null) 'fstype': _fstype,
        if (_rootDisk != null) 'rootDisk': _rootDisk,
      };
}

class InitOptionsBuilder {
  final List<String> _args = [];
  final Map<String, String> _env = {};

  InitOptionsBuilder arg(String value) {
    _args.add(value);
    return this;
  }

  InitOptionsBuilder args(List<String> values) {
    _args.addAll(values);
    return this;
  }

  InitOptionsBuilder env(String key, String value) {
    _env[key] = value;
    return this;
  }

  InitOptionsBuilder envs(Map<String, String> values) {
    _env.addAll(values);
    return this;
  }

  Map<String, dynamic> toJson(String cmd) => {
        'cmd': cmd,
        'args': List.unmodifiable(_args),
        'env': Map.unmodifiable(_env),
      };
}

class PatchBuilder {
  final List<Map<String, dynamic>> _patches = [];

  PatchBuilder text(String path, String content, {int? mode, bool replace = false}) {
    _patches.add({
      'kind': 'text',
      'path': path,
      'content': content,
      if (mode != null) 'mode': mode,
      'replace': replace,
    });
    return this;
  }

  PatchBuilder file(String path, Uint8List bytes, {int? mode, bool replace = false}) {
    _patches.add({
      'kind': 'file',
      'path': path,
      'contentBase64': base64Encode(bytes),
      if (mode != null) 'mode': mode,
      'replace': replace,
    });
    return this;
  }

  PatchBuilder copyFile(String src, String dst, {int? mode, bool replace = false}) {
    _patches.add({
      'kind': 'copyFile',
      'src': src,
      'dst': dst,
      if (mode != null) 'mode': mode,
      'replace': replace,
    });
    return this;
  }

  PatchBuilder copyDir(String src, String dst, {bool replace = false}) {
    _patches.add({
      'kind': 'copyDir',
      'src': src,
      'dst': dst,
      'replace': replace,
    });
    return this;
  }

  PatchBuilder symlink(String target, String link, {bool replace = false}) {
    _patches.add({
      'kind': 'symlink',
      'target': target,
      'link': link,
      'replace': replace,
    });
    return this;
  }

  PatchBuilder mkdir(String path, {int? mode}) {
    _patches.add({
      'kind': 'mkdir',
      'path': path,
      if (mode != null) 'mode': mode,
    });
    return this;
  }

  PatchBuilder remove(String path) {
    _patches.add({'kind': 'remove', 'path': path});
    return this;
  }

  PatchBuilder append(String path, String content) {
    _patches.add({'kind': 'append', 'path': path, 'content': content});
    return this;
  }

  List<Map<String, dynamic>> build() => List.unmodifiable(_patches);
}

// ---------------------------------------------------------------------------
// Network Policy, DNS, TLS, HTTP, Rate Limiter, Secrets, Proxy & Registry
// ---------------------------------------------------------------------------

class BuiltNetworkPolicyDestination {
  final String kind;
  final String? ip;
  final String? cidr;
  final String? domain;
  final String? suffix;
  final String? group;

  const BuiltNetworkPolicyDestination({
    required this.kind,
    this.ip,
    this.cidr,
    this.domain,
    this.suffix,
    this.group,
  });

  Map<String, dynamic> toJson() => {
        'kind': kind,
        if (ip != null) 'ip': ip,
        if (cidr != null) 'cidr': cidr,
        if (domain != null) 'domain': domain,
        if (suffix != null) 'suffix': suffix,
        if (group != null) 'group': group,
      };
}

class BuiltNetworkPolicyRule {
  final String direction;
  final BuiltNetworkPolicyDestination destination;
  final List<String> protocols;
  final List<Map<String, int>> ports;
  final String action;

  const BuiltNetworkPolicyRule({
    required this.direction,
    required this.destination,
    required this.protocols,
    required this.ports,
    required this.action,
  });

  Map<String, dynamic> toJson() => {
        'direction': direction,
        'destination': destination.toJson(),
        'protocols': protocols,
        'ports': ports,
        'action': action,
      };
}

class BuiltNetworkPolicy {
  final String defaultEgress;
  final String defaultIngress;
  final List<BuiltNetworkPolicyRule> rules;

  const BuiltNetworkPolicy({
    required this.defaultEgress,
    required this.defaultIngress,
    required this.rules,
  });

  Map<String, dynamic> toJson() => {
        'defaultEgress': defaultEgress,
        'defaultIngress': defaultIngress,
        'rules': rules.map((r) => r.toJson()).toList(),
      };
}

class RuleBuilder {
  String _direction;
  final List<String> _protocols = [];
  final List<Map<String, int>> _ports = [];
  final List<BuiltNetworkPolicyRule> _rules = [];

  RuleBuilder([this._direction = 'egress']);

  RuleBuilder egress() {
    _direction = 'egress';
    return this;
  }

  RuleBuilder ingress() {
    _direction = 'ingress';
    return this;
  }

  RuleBuilder any() {
    _direction = 'any';
    return this;
  }

  RuleBuilder tcp() {
    _protocols.add('tcp');
    return this;
  }

  RuleBuilder udp() {
    _protocols.add('udp');
    return this;
  }

  RuleBuilder port(int p) {
    _ports.add({'start': p, 'end': p});
    return this;
  }

  RuleBuilder portRange(int lo, int hi) {
    _ports.add({'start': lo, 'end': hi});
    return this;
  }

  RuleBuilder allowDomain(String domain) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'domain', domain: domain));

  RuleBuilder denyDomain(String domain) =>
      _push('deny', BuiltNetworkPolicyDestination(kind: 'domain', domain: domain));

  RuleBuilder allowDomainSuffix(String suffix) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'domainSuffix', suffix: suffix));

  RuleBuilder denyDomainSuffix(String suffix) =>
      _push('deny', BuiltNetworkPolicyDestination(kind: 'domainSuffix', suffix: suffix));

  RuleBuilder allowIp(String ip) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'ip', ip: ip));

  RuleBuilder denyIp(String ip) =>
      _push('deny', BuiltNetworkPolicyDestination(kind: 'ip', ip: ip));

  RuleBuilder allowCidr(String cidr) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'cidr', cidr: cidr));

  RuleBuilder denyCidr(String cidr) =>
      _push('deny', BuiltNetworkPolicyDestination(kind: 'cidr', cidr: cidr));

  RuleBuilder allowPublic() =>
      _push('allow', const BuiltNetworkPolicyDestination(kind: 'group', group: 'public'));

  RuleBuilder allowLocal() =>
      _push('allow', const BuiltNetworkPolicyDestination(kind: 'group', group: 'private'))
          ._push('allow', const BuiltNetworkPolicyDestination(kind: 'group', group: 'loopback'))
          ._push('allow', const BuiltNetworkPolicyDestination(kind: 'group', group: 'link-local'));

  RuleBuilder denyPrivate() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'private'));

  RuleBuilder denyLoopback() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'loopback'));

  RuleBuilder denyLinkLocal() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'link-local'));

  RuleBuilder denyMeta() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'metadata'));

  RuleBuilder _push(String action, BuiltNetworkPolicyDestination dest) {
    _rules.add(BuiltNetworkPolicyRule(
      direction: _direction,
      destination: dest,
      protocols: List.unmodifiable(_protocols),
      ports: List.unmodifiable(_ports),
      action: action,
    ));
    return this;
  }

  List<BuiltNetworkPolicyRule> buildRules() => List.unmodifiable(_rules);
}

class NetworkPolicyBuilder {
  String _defaultEgress = 'deny';
  String _defaultIngress = 'allow';
  final List<BuiltNetworkPolicyRule> _rules = [];

  NetworkPolicyBuilder defaultAllow() {
    _defaultEgress = 'allow';
    _defaultIngress = 'allow';
    return this;
  }

  NetworkPolicyBuilder defaultDeny() {
    _defaultEgress = 'deny';
    _defaultIngress = 'deny';
    return this;
  }

  NetworkPolicyBuilder egress(RuleBuilder Function(RuleBuilder) configure) {
    _rules.addAll(configure(RuleBuilder('egress')).buildRules());
    return this;
  }

  NetworkPolicyBuilder ingress(RuleBuilder Function(RuleBuilder) configure) {
    _rules.addAll(configure(RuleBuilder('ingress')).buildRules());
    return this;
  }

  BuiltNetworkPolicy build() => BuiltNetworkPolicy(
        defaultEgress: _defaultEgress,
        defaultIngress: _defaultIngress,
        rules: List.unmodifiable(_rules),
      );
}

class NetworkPolicy {
  final BuiltNetworkPolicy spec;
  const NetworkPolicy(this.spec);

  static NetworkPolicyBuilder builder() => NetworkPolicyBuilder();
  static NetworkPolicy publicOnly() => NetworkPolicy(
        NetworkPolicyBuilder()
            .defaultDeny()
            .egress((r) => r.denyPrivate().denyLoopback().denyLinkLocal().denyMeta().allowPublic())
            .build(),
      );
  static NetworkPolicy none() => NetworkPolicy(NetworkPolicyBuilder().defaultDeny().build());
  static NetworkPolicy allowAll() => NetworkPolicy(NetworkPolicyBuilder().defaultAllow().build());
}

class DnsBuilder {
  final List<String> _blockedDomains = [];
  final List<String> _blockedDomainSuffixes = [];
  bool _rebindProtection = true;
  final List<String> _nameservers = [];
  int? _queryTimeoutMs;
  int? _minTtlSecs;

  DnsBuilder blockDomain(String domain) {
    _blockedDomains.add(domain);
    return this;
  }

  DnsBuilder blockDomainSuffix(String suffix) {
    _blockedDomainSuffixes.add(suffix);
    return this;
  }

  DnsBuilder rebindProtection(bool enabled) {
    _rebindProtection = enabled;
    return this;
  }

  DnsBuilder nameserver(String addr) {
    _nameservers.add(addr);
    return this;
  }

  DnsBuilder nameservers(List<String> addrs) {
    _nameservers.addAll(addrs);
    return this;
  }

  DnsBuilder queryTimeoutMs(int ms) {
    _queryTimeoutMs = ms;
    return this;
  }

  DnsBuilder minTtlSecs(int secs) {
    _minTtlSecs = secs;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'blockDomains': List.unmodifiable(_blockedDomains),
        'blockDomainSuffixes': List.unmodifiable(_blockedDomainSuffixes),
        'rebindProtection': _rebindProtection,
        if (_nameservers.isNotEmpty) 'nameservers': List.unmodifiable(_nameservers),
        if (_queryTimeoutMs != null) 'queryTimeoutMs': _queryTimeoutMs,
        if (_minTtlSecs != null) 'minTtlSecs': _minTtlSecs,
      };
}

class TlsBuilder {
  final List<String> _bypass = [];
  bool _verifyUpstream = true;
  final List<int> _interceptedPorts = [];
  bool _blockQuic = true;
  String? _caCertsPath;
  String? _caKeyPath;
  final List<String> _additionalCaCerts = [];

  TlsBuilder bypass(String host) {
    _bypass.add(host);
    return this;
  }

  TlsBuilder verifyUpstream(bool enabled) {
    _verifyUpstream = enabled;
    return this;
  }

  TlsBuilder interceptedPorts(List<int> ports) {
    _interceptedPorts
      ..clear()
      ..addAll(ports);
    return this;
  }

  TlsBuilder blockQuic(bool enabled) {
    _blockQuic = enabled;
    return this;
  }

  TlsBuilder caCerts(List<String> pems) {
    _additionalCaCerts.addAll(pems);
    return this;
  }

  TlsBuilder caCertsPath(String path) {
    _caCertsPath = path;
    return this;
  }

  TlsBuilder caKeyPath(String path) {
    _caKeyPath = path;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'enabled': true,
        'bypass': List.unmodifiable(_bypass),
        'verifyUpstream': _verifyUpstream,
        if (_interceptedPorts.isNotEmpty) 'interceptedPorts': List.unmodifiable(_interceptedPorts),
        'blockQuic': _blockQuic,
        if (_caCertsPath != null) 'caCertsPath': _caCertsPath,
        if (_caKeyPath != null) 'caKeyPath': _caKeyPath,
        if (_additionalCaCerts.isNotEmpty) 'additionalCaCerts': List.unmodifiable(_additionalCaCerts),
      };
}

class HttpBuilder {
  String _denyResponse = 'json';

  HttpBuilder denyResponse(String format) {
    _denyResponse = format;
    return this;
  }

  Map<String, dynamic> toJson() => {'denyResponse': _denyResponse};
}

class InterfaceOverridesBuilder {
  String? _mac;
  int? _mtu;
  String? _ipv4;
  String? _ipv6;
  String? _gatewayIpv4;
  String? _gatewayIpv6;

  InterfaceOverridesBuilder mac(String value) {
    _mac = value;
    return this;
  }

  InterfaceOverridesBuilder mtu(int value) {
    _mtu = value;
    return this;
  }

  InterfaceOverridesBuilder ipv4(String value) {
    _ipv4 = value;
    return this;
  }

  InterfaceOverridesBuilder ipv6(String value) {
    _ipv6 = value;
    return this;
  }

  InterfaceOverridesBuilder gatewayIpv4(String value) {
    _gatewayIpv4 = value;
    return this;
  }

  InterfaceOverridesBuilder gatewayIpv6(String value) {
    _gatewayIpv6 = value;
    return this;
  }

  Map<String, dynamic> toJson() => {
        if (_mac != null) 'mac': _mac,
        if (_mtu != null) 'mtu': _mtu,
        if (_ipv4 != null) 'ipv4': _ipv4,
        if (_ipv6 != null) 'ipv6': _ipv6,
        if (_gatewayIpv4 != null) 'gatewayIpv4': _gatewayIpv4,
        if (_gatewayIpv6 != null) 'gatewayIpv6': _gatewayIpv6,
      };
}

class RateLimiterBuilder {
  int? _bytesPerSec;
  int? _burstBytes;

  RateLimiterBuilder bytesPerSec(int bytes) {
    _bytesPerSec = bytes;
    return this;
  }

  RateLimiterBuilder burstBytes(int bytes) {
    _burstBytes = bytes;
    return this;
  }

  Map<String, dynamic> toJson() => {
        if (_bytesPerSec != null) 'bytesPerSec': _bytesPerSec,
        if (_burstBytes != null) 'burstBytes': _burstBytes,
      };
}

class NetworkRateLimiterBuilder {
  Map<String, dynamic>? _rx;
  Map<String, dynamic>? _tx;

  NetworkRateLimiterBuilder rx(RateLimiterBuilder Function(RateLimiterBuilder) configure) {
    _rx = configure(RateLimiterBuilder()).toJson();
    return this;
  }

  NetworkRateLimiterBuilder tx(RateLimiterBuilder Function(RateLimiterBuilder) configure) {
    _tx = configure(RateLimiterBuilder()).toJson();
    return this;
  }

  Map<String, dynamic> toJson() => {
        if (_rx != null) 'rx': _rx,
        if (_tx != null) 'tx': _tx,
      };
}

class SecretBuilder {
  String _envVar = '';
  String _value = '';
  String? _placeholder;
  final List<String> _allowedHosts = [];
  bool _allowAnyHost = false;
  bool _requireTls = true;
  String? _violationAction;

  SecretBuilder env(String envVar) {
    _envVar = envVar;
    return this;
  }

  SecretBuilder value(String secretValue) {
    _value = secretValue;
    return this;
  }

  SecretBuilder placeholder(String placeholderValue) {
    _placeholder = placeholderValue;
    return this;
  }

  SecretBuilder allowHost(String host) {
    _allowedHosts.add(host);
    return this;
  }

  SecretBuilder allowHosts(List<String> hosts) {
    _allowedHosts.addAll(hosts);
    return this;
  }

  SecretBuilder allowAnyHost([bool allow = true]) {
    _allowAnyHost = allow;
    return this;
  }

  SecretBuilder requireTls(bool require) {
    _requireTls = require;
    return this;
  }

  SecretBuilder violationAction(String action) {
    _violationAction = action;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'envVar': _envVar,
        'value': _value,
        'placeholder': _placeholder ?? '\$MSB_$_envVar',
        'allowedHosts': List.unmodifiable(_allowedHosts),
        if (_allowAnyHost) 'allowAnyHost': true,
        'requireTls': _requireTls,
        if (_violationAction != null) 'violationAction': _violationAction,
      };
}

class HttpConnectProxyBuilder {
  final String _address;
  String? _username;
  String? _password;

  HttpConnectProxyBuilder(this._address);

  HttpConnectProxyBuilder credentials(String username, String password) {
    _username = username;
    _password = password;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'protocol': 'http-connect',
        'address': _address,
        if (_username != null) 'username': _username,
        if (_password != null) 'password': _password,
      };
}

class Socks4ProxyBuilder {
  final String _address;
  String? _userId;

  Socks4ProxyBuilder(this._address);

  Socks4ProxyBuilder userId(String id) {
    _userId = id;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'protocol': 'socks4',
        'address': _address,
        if (_userId != null) 'userId': _userId,
      };
}

class Socks5ProxyBuilder {
  final String _address;
  String? _username;
  String? _password;

  Socks5ProxyBuilder(this._address);

  Socks5ProxyBuilder credentials(String username, String password) {
    _username = username;
    _password = password;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'protocol': 'socks5',
        'address': _address,
        if (_username != null) 'username': _username,
        if (_password != null) 'password': _password,
      };
}

class OutboundProxyBuilder {
  Map<String, dynamic>? _built;

  OutboundProxyBuilder httpConnect(
    String address, [
    HttpConnectProxyBuilder Function(HttpConnectProxyBuilder)? configure,
  ]) {
    final b = HttpConnectProxyBuilder(address);
    _built = (configure != null ? configure(b) : b).toJson();
    return this;
  }

  OutboundProxyBuilder socks4(
    String address, [
    Socks4ProxyBuilder Function(Socks4ProxyBuilder)? configure,
  ]) {
    final b = Socks4ProxyBuilder(address);
    _built = (configure != null ? configure(b) : b).toJson();
    return this;
  }

  OutboundProxyBuilder socks5(
    String address, [
    Socks5ProxyBuilder Function(Socks5ProxyBuilder)? configure,
  ]) {
    final b = Socks5ProxyBuilder(address);
    _built = (configure != null ? configure(b) : b).toJson();
    return this;
  }

  Map<String, dynamic>? toJson() => _built;
}

class RegistryConfigBuilder {
  String? _username;
  String? _password;
  bool _insecure = false;
  final List<String> _caCerts = [];
  String? _caCertsPath;

  RegistryConfigBuilder auth(String username, String password) {
    _username = username;
    _password = password;
    return this;
  }

  RegistryConfigBuilder insecure([bool enabled = true]) {
    _insecure = enabled;
    return this;
  }

  RegistryConfigBuilder caCerts(List<String> pems) {
    _caCerts.addAll(pems);
    return this;
  }

  RegistryConfigBuilder caCertsPath(String path) {
    _caCertsPath = path;
    return this;
  }

  Map<String, dynamic> toJson() => {
        if (_username != null || _password != null)
          'auth': {
            if (_username != null) 'username': _username,
            if (_password != null) 'password': _password,
          },
        'insecure': _insecure,
        if (_caCerts.isNotEmpty) 'caCerts': List.unmodifiable(_caCerts),
        if (_caCertsPath != null) 'caCertsPath': _caCertsPath,
      };
}

class NetworkBuilder {
  bool _enabled = true;
  BuiltNetworkPolicy? _policy;
  final List<Map<String, dynamic>> _ports = [];
  final List<Map<String, dynamic>> _secrets = [];
  Map<String, dynamic>? _dns;
  Map<String, dynamic>? _tls;
  Map<String, dynamic>? _http;
  Map<String, dynamic>? _interface;
  Map<String, dynamic>? _proxy;
  Map<String, dynamic>? _rateLimiter;
  String? _secretViolationAction;
  int? _maxConnections;
  int? _maxTcpConnections;
  int? _maxUdpConnections;
  int? _tcpAcceptQueueSize;
  int? _maxInboundTcpConnections;
  bool _strict = false;
  String? _ipv4Pool;
  String? _ipv6Pool;
  String? _nat64Prefix;
  bool _trustHostCAs = false;

  NetworkBuilder enabled(bool value) {
    _enabled = value;
    return this;
  }

  NetworkBuilder policy(Object value) {
    if (value is NetworkPolicy) {
      _policy = value.spec;
    } else if (value is NetworkPolicyBuilder) {
      _policy = value.build();
    } else if (value is BuiltNetworkPolicy) {
      _policy = value;
    } else {
      throw MicrosandboxException(
        MicrosandboxErrorCode.invalidConfig,
        'unsupported network policy type: ${value.runtimeType}; '
        'expected NetworkPolicy, NetworkPolicyBuilder, or BuiltNetworkPolicy',
      );
    }
    return this;
  }

  NetworkBuilder port(int host, int guest) {
    _ports.add({'protocol': 'tcp', 'host': host, 'guest': guest});
    return this;
  }

  NetworkBuilder portBind(String bind, int host, int guest) {
    _ports.add({'protocol': 'tcp', 'bind': bind, 'host': host, 'guest': guest});
    return this;
  }

  NetworkBuilder portUdp(int host, int guest) {
    _ports.add({'protocol': 'udp', 'host': host, 'guest': guest});
    return this;
  }

  NetworkBuilder portUdpBind(String bind, int host, int guest) {
    _ports.add({'protocol': 'udp', 'bind': bind, 'host': host, 'guest': guest});
    return this;
  }

  NetworkBuilder dns(DnsBuilder Function(DnsBuilder) configure) {
    _dns = configure(DnsBuilder()).toJson();
    return this;
  }

  NetworkBuilder tls([TlsBuilder Function(TlsBuilder)? configure]) {
    final b = TlsBuilder();
    _tls = (configure != null ? configure(b) : b).toJson();
    return this;
  }

  NetworkBuilder http(HttpBuilder Function(HttpBuilder) configure) {
    _http = configure(HttpBuilder()).toJson();
    return this;
  }

  NetworkBuilder interface(
    InterfaceOverridesBuilder Function(InterfaceOverridesBuilder) configure,
  ) {
    _interface = configure(InterfaceOverridesBuilder()).toJson();
    return this;
  }

  NetworkBuilder proxy(OutboundProxyBuilder Function(OutboundProxyBuilder) configure) {
    _proxy = configure(OutboundProxyBuilder()).toJson();
    return this;
  }

  NetworkBuilder rateLimiter(
    NetworkRateLimiterBuilder Function(NetworkRateLimiterBuilder) configure,
  ) {
    _rateLimiter = configure(NetworkRateLimiterBuilder()).toJson();
    return this;
  }

  NetworkBuilder secret(SecretBuilder Function(SecretBuilder) configure) {
    _secrets.add(configure(SecretBuilder()).toJson());
    return this;
  }

  NetworkBuilder secretEnv(String envVar, String value, String allowedHost) {
    _secrets.add({
      'envVar': envVar,
      'value': value,
      'placeholder': '\$MSB_$envVar',
      'allowedHosts': [allowedHost],
      'requireTls': true,
    });
    return this;
  }

  NetworkBuilder secretViolationAction(String action) {
    _secretViolationAction = action;
    return this;
  }

  NetworkBuilder maxConnections(int max) {
    _maxConnections = max;
    return this;
  }

  NetworkBuilder maxTcpConnections(int max) {
    _maxTcpConnections = max;
    return this;
  }

  NetworkBuilder maxUdpConnections(int max) {
    _maxUdpConnections = max;
    return this;
  }

  NetworkBuilder tcpAcceptQueueSize(int size) {
    _tcpAcceptQueueSize = size;
    return this;
  }

  NetworkBuilder maxInboundTcpConnections(int max) {
    _maxInboundTcpConnections = max;
    return this;
  }

  NetworkBuilder strict(bool value) {
    _strict = value;
    return this;
  }

  NetworkBuilder ipv4Pool(String cidr) {
    _ipv4Pool = cidr;
    return this;
  }

  NetworkBuilder ipv6Pool(String cidr) {
    _ipv6Pool = cidr;
    return this;
  }

  NetworkBuilder nat64Prefix(String prefix) {
    _nat64Prefix = prefix;
    return this;
  }

  NetworkBuilder trustHostCAs(bool value) {
    _trustHostCAs = value;
    return this;
  }

  List<Map<String, dynamic>> get secrets => List.unmodifiable(_secrets);

  Map<String, dynamic> toJson() => {
        'enabled': _enabled,
        'ports': _ports,
        if (_policy != null) 'policy': _policy!.toJson(),
        if (_dns != null) 'dns': _dns,
        if (_tls != null) 'tls': _tls,
        if (_http != null) 'http': _http,
        if (_interface != null) 'interface': _interface,
        if (_proxy != null) 'proxy': _proxy,
        if (_rateLimiter != null) 'rateLimiter': _rateLimiter,
        'secrets': _secrets,
        if (_secretViolationAction != null) 'secretViolationAction': _secretViolationAction,
        if (_maxConnections != null) 'maxConnections': _maxConnections,
        if (_maxTcpConnections != null) 'maxTcpConnections': _maxTcpConnections,
        if (_maxUdpConnections != null) 'maxUdpConnections': _maxUdpConnections,
        if (_tcpAcceptQueueSize != null) 'tcpAcceptQueueSize': _tcpAcceptQueueSize,
        if (_maxInboundTcpConnections != null) 'maxInboundTcpConnections': _maxInboundTcpConnections,
        'strict': _strict,
        if (_ipv4Pool != null) 'ipv4Pool': _ipv4Pool,
        if (_ipv6Pool != null) 'ipv6Pool': _ipv6Pool,
        if (_nat64Prefix != null) 'nat64Prefix': _nat64Prefix,
        'trustHostCAs': _trustHostCAs,
      };
}

class MountBuilder {
  String _kind = 'tmpfs';
  String? _name;
  String? _namedMode;
  String? _namedKind;
  String? _ownedKind;
  String? _host;
  String? _format;
  String? _fstype;
  bool _readonly = false;
  bool _noexec = false;
  bool _nosuid = false;
  bool _nodev = false;
  int? _sizeMib;
  int? _quotaMib;
  int? _overrideUid;
  int? _overrideGid;
  bool? _statVirtualization;
  bool? _hostPermissions;

  MountBuilder named(String name) {
    _kind = 'named';
    _name = name;
    _namedMode = 'existing';
    return this;
  }

  MountBuilder namedWith(
    String name, {
    String mode = 'createOrExisting',
    String kind = 'dir',
    Size? size,
    Size? quota,
  }) {
    _kind = 'named';
    _name = name;
    _namedMode = mode;
    _namedKind = kind;
    if (size != null) _sizeMib = size.mib;
    if (quota != null) _quotaMib = quota.mib;
    return this;
  }

  MountBuilder bind(String hostPath) {
    _kind = 'bind';
    _host = hostPath;
    return this;
  }

  MountBuilder owned({String kind = 'dir', Size? size, Size? quota}) {
    _kind = 'owned';
    _ownedKind = kind;
    if (size != null) _sizeMib = size.mib;
    if (quota != null) _quotaMib = quota.mib;
    return this;
  }

  MountBuilder disk(String hostPath, {String? format, String? fstype}) {
    _kind = 'disk';
    _host = hostPath;
    if (format != null) _format = format;
    if (fstype != null) _fstype = fstype;
    return this;
  }

  MountBuilder tmpfs([Size? size]) {
    _kind = 'tmpfs';
    if (size != null) _sizeMib = size.mib;
    return this;
  }

  MountBuilder format(String value) {
    _format = value;
    return this;
  }

  MountBuilder fstype(String value) {
    _fstype = value;
    return this;
  }

  MountBuilder readonly([bool enabled = true]) {
    _readonly = enabled;
    return this;
  }

  MountBuilder noexec([bool enabled = true]) {
    _noexec = enabled;
    return this;
  }

  MountBuilder nosuid([bool enabled = true]) {
    _nosuid = enabled;
    return this;
  }

  MountBuilder nodev([bool enabled = true]) {
    _nodev = enabled;
    return this;
  }

  MountBuilder size(Size size) {
    _sizeMib = size.mib;
    return this;
  }

  MountBuilder quota(Size size) {
    _quotaMib = size.mib;
    return this;
  }

  MountBuilder owner(int uid, int gid) {
    _overrideUid = uid;
    _overrideGid = gid;
    return this;
  }

  MountBuilder statVirtualization([bool enabled = true]) {
    _statVirtualization = enabled;
    return this;
  }

  MountBuilder hostPermissions([bool enabled = true]) {
    _hostPermissions = enabled;
    return this;
  }

  Map<String, dynamic> toJson(String guestPath) => {
        'guest': guestPath,
        'kind': _kind,
        if (_name != null) 'name': _name,
        if (_namedMode != null) 'namedMode': _namedMode,
        if (_namedKind != null) 'namedKind': _namedKind,
        if (_ownedKind != null) 'ownedKind': _ownedKind,
        if (_host != null) 'host': _host,
        if (_format != null) 'format': _format,
        if (_fstype != null) 'fstype': _fstype,
        'readonly': _readonly,
        if (_noexec) 'noexec': true,
        if (_nosuid) 'nosuid': true,
        if (_nodev) 'nodev': true,
        if (_sizeMib != null) 'sizeMib': _sizeMib,
        if (_quotaMib != null) 'quotaMib': _quotaMib,
        if (_overrideUid != null) 'overrideUid': _overrideUid,
        if (_overrideGid != null) 'overrideGid': _overrideGid,
        if (_statVirtualization != null) 'statVirtualization': _statVirtualization,
        if (_hostPermissions != null) 'hostPermissions': _hostPermissions,
      };
}

// ---------------------------------------------------------------------------
// SandboxConfig & SandboxBuilder
// ---------------------------------------------------------------------------

class SandboxConfig {
  final String name;
  final String? image;
  final Map<String, dynamic>? imageConfig;
  final Map<String, dynamic>? rootDisk;
  final String? runtime;
  final int cpus;
  final int? maxCpus;
  final int memoryMib;
  final int? maxMemoryMib;
  final String hostname;
  final String? workdir;
  final String shell;
  final String? user;
  final Map<String, String> env;
  final Map<String, String> labels;
  final List<Map<String, dynamic>> rlimits;
  final List<String>? entrypoint;
  final List<String>? cmd;
  final Map<String, dynamic>? init;
  final Map<String, String> scripts;
  final List<Map<String, dynamic>> patches;
  final List<Map<String, dynamic>> volumes;
  final Map<String, dynamic> network;
  final Map<String, dynamic>? registry;
  final String? pullPolicy;
  final String security;
  final String? logLevel;
  final bool quietLogs;
  final bool ephemeral;
  final int? metricsSampleIntervalMs;
  final bool metricsSampleDisabled;
  final bool replace;
  final int? replaceTimeoutMs;
  final int? maxDurationSeconds;
  final int? idleTimeoutSeconds;
  final List<EventRecordingSelector>? recordEvents;

  const SandboxConfig({
    required this.name,
    this.image,
    this.imageConfig,
    this.rootDisk,
    this.runtime,
    required this.cpus,
    this.maxCpus,
    required this.memoryMib,
    this.maxMemoryMib,
    required this.hostname,
    this.workdir,
    required this.shell,
    this.user,
    required this.env,
    required this.labels,
    this.rlimits = const [],
    this.entrypoint,
    this.cmd,
    this.init,
    required this.scripts,
    this.patches = const [],
    required this.volumes,
    required this.network,
    this.registry,
    this.pullPolicy,
    required this.security,
    this.logLevel,
    this.quietLogs = false,
    required this.ephemeral,
    this.metricsSampleIntervalMs,
    this.metricsSampleDisabled = false,
    required this.replace,
    this.replaceTimeoutMs,
    this.maxDurationSeconds,
    this.idleTimeoutSeconds,
    this.recordEvents,
  });

  Map<String, dynamic> toJson() => {
        'name': name,
        if (image != null) 'image': image,
        if (imageConfig != null) 'imageConfig': imageConfig,
        if (rootDisk != null) 'rootDisk': rootDisk,
        if (runtime != null) 'runtime': runtime,
        'cpus': cpus,
        if (maxCpus != null) 'maxCpus': maxCpus,
        'memoryMib': memoryMib,
        if (maxMemoryMib != null) 'maxMemoryMib': maxMemoryMib,
        'hostname': hostname,
        if (workdir != null) 'workdir': workdir,
        'shell': shell,
        if (user != null) 'user': user,
        'env': env,
        'labels': labels,
        'rlimits': rlimits,
        if (entrypoint != null) 'entrypoint': entrypoint,
        if (cmd != null) 'cmd': cmd,
        if (init != null) 'init': init,
        'scripts': scripts,
        'patches': patches,
        'volumes': volumes,
        'network': network,
        if (registry != null) 'registry': registry,
        if (pullPolicy != null) 'pullPolicy': pullPolicy,
        'security': security,
        if (logLevel != null) 'logLevel': logLevel,
        'quietLogs': quietLogs,
        'ephemeral': ephemeral,
        if (metricsSampleDisabled)
          'metricsSampleIntervalMs': null
        else if (metricsSampleIntervalMs != null)
          'metricsSampleIntervalMs': metricsSampleIntervalMs,
        'replace': replace,
        if (replaceTimeoutMs != null) 'replaceTimeoutMs': replaceTimeoutMs,
        if (maxDurationSeconds != null) 'maxDurationSeconds': maxDurationSeconds,
        if (idleTimeoutSeconds != null) 'idleTimeoutSeconds': idleTimeoutSeconds,
        if (recordEvents != null && recordEvents!.isNotEmpty)
          'recordEvents': recordEvents!.map((e) => e.toJson()).toList(),
      };
}

class SandboxBuilder {
  final String _name;
  String? _image;
  Map<String, dynamic>? _imageConfig;
  Map<String, dynamic>? _rootDisk;
  String? _runtime;
  int _cpus = 1;
  int? _maxCpus;
  int _memoryMib = 256;
  int? _maxMemoryMib;
  String? _hostname;
  String? _workdir;
  String _shell = '/bin/sh';
  String? _user;
  final Map<String, String> _env = {};
  final Map<String, String> _labels = {};
  final List<Map<String, dynamic>> _rlimits = [];
  List<String>? _entrypoint;
  List<String>? _cmd;
  Map<String, dynamic>? _init;
  final Map<String, String> _scripts = {};
  final List<Map<String, dynamic>> _patches = [];
  final List<Map<String, dynamic>> _volumes = [];
  final NetworkBuilder _network = NetworkBuilder();
  Map<String, dynamic>? _registry;
  String? _pullPolicy;
  String _security = 'default';
  String? _logLevel;
  bool _quietLogs = false;
  bool _ephemeral = false;
  int? _metricsSampleIntervalMs;
  bool _metricsSampleDisabled = false;
  bool _replace = false;
  int? _replaceTimeoutMs;
  int? _maxDurationSeconds;
  int? _idleTimeoutSeconds;
  List<EventRecordingSelector>? _recordEvents;

  SandboxBuilder(this._name);

  SandboxBuilder image(String ref) {
    _image = ref;
    return this;
  }

  SandboxBuilder imageWith(ImageBuilder Function(ImageBuilder) configure) {
    final built = configure(ImageBuilder());
    _imageConfig = built.toJson();
    if (built.reference != null) _image = built.reference;
    if (built.builtRootDisk != null) _rootDisk = built.builtRootDisk;
    return this;
  }

  SandboxBuilder rootDisk(RootDiskBuilder Function(RootDiskBuilder) configure) {
    _rootDisk = configure(RootDiskBuilder()).toJson();
    return this;
  }

  SandboxBuilder rootDiskSize(Size size) {
    _rootDisk = RootDiskBuilder().tmpfs(size).toJson();
    return this;
  }

  SandboxBuilder runtime(String rt) {
    _runtime = rt;
    return this;
  }

  SandboxBuilder cpus(int n) {
    _cpus = n;
    return this;
  }

  SandboxBuilder maxCpus(int n) {
    _maxCpus = n;
    return this;
  }

  SandboxBuilder memory(Size size) {
    _memoryMib = size.mib;
    return this;
  }

  SandboxBuilder maxMemory(Size size) {
    _maxMemoryMib = size.mib;
    return this;
  }

  SandboxBuilder hostname(String value) {
    _hostname = value;
    return this;
  }

  SandboxBuilder workdir(String path) {
    _workdir = path;
    return this;
  }

  SandboxBuilder shell(String path) {
    _shell = path;
    return this;
  }

  SandboxBuilder user(String value) {
    _user = value;
    return this;
  }

  SandboxBuilder env(String key, String value) {
    _env[key] = value;
    return this;
  }

  SandboxBuilder envs(Map<String, String> vars) {
    _env.addAll(vars);
    return this;
  }

  SandboxBuilder label(String key, String value) {
    _labels[key] = value;
    return this;
  }

  SandboxBuilder labels(Map<String, String> entries) {
    _labels.addAll(entries);
    return this;
  }

  SandboxBuilder rlimit(String resource, int limit) {
    _rlimits.add({'resource': resource.toLowerCase(), 'soft': limit, 'hard': limit});
    return this;
  }

  SandboxBuilder rlimitRange(String resource, int soft, int hard) {
    _rlimits.add({'resource': resource.toLowerCase(), 'soft': soft, 'hard': hard});
    return this;
  }

  SandboxBuilder entrypoint(List<String> argv) {
    _entrypoint = List.unmodifiable(argv);
    return this;
  }

  SandboxBuilder cmd(List<String> argv) {
    _cmd = List.unmodifiable(argv);
    return this;
  }

  SandboxBuilder init(String cmd, [List<String> args = const []]) {
    _init = {'cmd': cmd, 'args': List.unmodifiable(args), 'env': const <String, String>{}};
    return this;
  }

  SandboxBuilder initWith(String cmd, InitOptionsBuilder Function(InitOptionsBuilder) configure) {
    _init = configure(InitOptionsBuilder()).toJson(cmd);
    return this;
  }

  SandboxBuilder script(String name, String content) {
    _scripts[name] = content;
    return this;
  }

  SandboxBuilder scripts(Map<String, String> entries) {
    _scripts.addAll(entries);
    return this;
  }

  SandboxBuilder patch(PatchBuilder Function(PatchBuilder) configure) {
    _patches.addAll(configure(PatchBuilder()).build());
    return this;
  }

  SandboxBuilder volume(String guestPath, MountBuilder Function(MountBuilder) configure) {
    _volumes.add(configure(MountBuilder()).toJson(guestPath));
    return this;
  }

  SandboxBuilder disableNetwork() {
    _network.enabled(false);
    return this;
  }

  SandboxBuilder interceptTls() {
    _network.tls();
    return this;
  }

  SandboxBuilder network(NetworkBuilder Function(NetworkBuilder) configure) {
    configure(_network);
    return this;
  }

  SandboxBuilder proxy(OutboundProxyBuilder Function(OutboundProxyBuilder) configure) {
    _network.proxy(configure);
    return this;
  }

  SandboxBuilder port(int host, int guest) {
    _network.port(host, guest);
    return this;
  }

  SandboxBuilder portBind(String bind, int host, int guest) {
    _network.portBind(bind, host, guest);
    return this;
  }

  SandboxBuilder portUdp(int host, int guest) {
    _network.portUdp(host, guest);
    return this;
  }

  SandboxBuilder portUdpBind(String bind, int host, int guest) {
    _network.portUdpBind(bind, host, guest);
    return this;
  }

  SandboxBuilder secret(SecretBuilder Function(SecretBuilder) configure) {
    _network.secret(configure);
    return this;
  }

  SandboxBuilder secretEnv(String envVar, String value, String allowedHost) {
    _network.secretEnv(envVar, value, allowedHost);
    return this;
  }

  SandboxBuilder registry(RegistryConfigBuilder Function(RegistryConfigBuilder) configure) {
    _registry = configure(RegistryConfigBuilder()).toJson();
    return this;
  }

  SandboxBuilder pullPolicy(String policy) {
    _pullPolicy = policy;
    return this;
  }

  SandboxBuilder security(String profile) {
    _security = profile;
    return this;
  }

  SandboxBuilder logLevel(String level) {
    _logLevel = level;
    return this;
  }

  SandboxBuilder quietLogs() {
    _quietLogs = true;
    return this;
  }

  SandboxBuilder ephemeral([bool value = true]) {
    _ephemeral = value;
    return this;
  }

  SandboxBuilder metricsSampleIntervalMs(int ms) {
    _metricsSampleIntervalMs = ms;
    _metricsSampleDisabled = false;
    return this;
  }

  SandboxBuilder disableMetricsSample() {
    _metricsSampleIntervalMs = null;
    _metricsSampleDisabled = true;
    return this;
  }

  SandboxBuilder replace() {
    _replace = true;
    return this;
  }

  SandboxBuilder replaceWithTimeout(int timeoutMs) {
    _replace = true;
    _replaceTimeoutMs = timeoutMs;
    return this;
  }

  SandboxBuilder maxDurationSeconds(int seconds) {
    _maxDurationSeconds = seconds;
    return this;
  }

  SandboxBuilder idleTimeoutSeconds(int seconds) {
    _idleTimeoutSeconds = seconds;
    return this;
  }

  SandboxBuilder recordEvents(List<EventCategory> categories) {
    _recordEvents = categories.map((c) => EventRecordingSelector.category(c)).toList();
    return this;
  }

  SandboxBuilder recordEventFilters(List<EventRecordingSelector> filters) {
    _recordEvents = List.unmodifiable(filters);
    return this;
  }

  SandboxConfig build() {
    final mergedEnv = Map<String, String>.from(_env);
    for (final sec in _network.secrets) {
      final envVar = sec['envVar'] as String?;
      final placeholder = sec['placeholder'] as String?;
      if (envVar != null && envVar.isNotEmpty && placeholder != null && !mergedEnv.containsKey(envVar)) {
        mergedEnv[envVar] = placeholder;
      }
    }
    return SandboxConfig(
      name: _name,
      image: _image,
      imageConfig: _imageConfig,
      rootDisk: _rootDisk,
      runtime: _runtime,
      cpus: _cpus,
      maxCpus: _maxCpus,
      memoryMib: _memoryMib,
      maxMemoryMib: _maxMemoryMib,
      hostname: _hostname ?? _name,
      workdir: _workdir,
      shell: _shell,
      user: _user,
      env: Map.unmodifiable(mergedEnv),
      labels: Map.unmodifiable(_labels),
      rlimits: List.unmodifiable(_rlimits),
      entrypoint: _entrypoint,
      cmd: _cmd,
      init: _init,
      scripts: Map.unmodifiable(_scripts),
      patches: List.unmodifiable(_patches),
      volumes: List.unmodifiable(_volumes),
      network: _network.toJson(),
      registry: _registry,
      pullPolicy: _pullPolicy,
      security: _security,
      logLevel: _logLevel,
      quietLogs: _quietLogs,
      ephemeral: _ephemeral,
      metricsSampleIntervalMs: _metricsSampleIntervalMs,
      metricsSampleDisabled: _metricsSampleDisabled,
      replace: _replace,
      replaceTimeoutMs: _replaceTimeoutMs,
      maxDurationSeconds: _maxDurationSeconds,
      idleTimeoutSeconds: _idleTimeoutSeconds,
      recordEvents: _recordEvents,
    );
  }

  /// Create and boot the sandbox using [engine] (or [Microsandbox.defaultEngine]).
  Future<Sandbox> create([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).create(build());

  /// Connect to an existing running sandbox or create a new one if absent.
  Future<Sandbox> connectOrCreate([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).connectOrCreate(build());
}
