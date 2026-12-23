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

  RuleBuilder allowIp(String ip) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'ip', ip: ip));

  RuleBuilder allowCidr(String cidr) =>
      _push('allow', BuiltNetworkPolicyDestination(kind: 'cidr', cidr: cidr));

  RuleBuilder allowPublic() =>
      _push('allow', const BuiltNetworkPolicyDestination(kind: 'group', group: 'public'));

  RuleBuilder denyPrivate() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'private'));

  RuleBuilder denyLoopback() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'loopback'));

  RuleBuilder denyLinkLocal() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'linkLocal'));

  RuleBuilder denyMeta() =>
      _push('deny', const BuiltNetworkPolicyDestination(kind: 'group', group: 'meta'));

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

class NetworkBuilder {
  bool _enabled = true;
  BuiltNetworkPolicy? _policy;
  final List<Map<String, dynamic>> _ports = [];
  final List<Map<String, dynamic>> _secrets = [];
  bool _strict = false;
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

  NetworkBuilder secretEnv(String envVar, String value, String allowedHost) {
    _secrets.add({
      'envVar': envVar,
      'value': value,
      'placeholder': '__MSB_SECRET_${envVar}__',
      'allowedHosts': [allowedHost],
    });
    return this;
  }

  NetworkBuilder strict(bool value) {
    _strict = value;
    return this;
  }

  NetworkBuilder trustHostCAs(bool value) {
    _trustHostCAs = value;
    return this;
  }

  Map<String, dynamic> toJson() => {
        'enabled': _enabled,
        'ports': _ports,
        if (_policy != null) 'policy': _policy!.toJson(),
        'secrets': _secrets,
        'strict': _strict,
        'trustHostCAs': _trustHostCAs,
      };
}

class MountBuilder {
  String _kind = 'tmpfs';
  String? _name;
  String? _host;
  bool _readonly = false;
  int? _sizeMib;

  MountBuilder named(String name) {
    _kind = 'named';
    _name = name;
    return this;
  }

  MountBuilder bind(String hostPath) {
    _kind = 'bind';
    _host = hostPath;
    return this;
  }

  MountBuilder tmpfs() {
    _kind = 'tmpfs';
    return this;
  }

  MountBuilder readonly() {
    _readonly = true;
    return this;
  }

  MountBuilder size(Size size) {
    _sizeMib = size.mib;
    return this;
  }

  Map<String, dynamic> toJson(String guestPath) => {
        'guest': guestPath,
        'kind': _kind,
        if (_name != null) 'name': _name,
        if (_host != null) 'host': _host,
        'readonly': _readonly,
        if (_sizeMib != null) 'sizeMib': _sizeMib,
      };
}

class SandboxConfig {
  final String name;
  final String? image;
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
  final List<String>? entrypoint;
  final List<String>? cmd;
  final Map<String, String> scripts;
  final List<Map<String, dynamic>> volumes;
  final Map<String, dynamic> network;
  final String security;
  final bool ephemeral;
  final bool replace;

  const SandboxConfig({
    required this.name,
    this.image,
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
    this.entrypoint,
    this.cmd,
    required this.scripts,
    required this.volumes,
    required this.network,
    required this.security,
    required this.ephemeral,
    required this.replace,
  });

  Map<String, dynamic> toJson() => {
        'name': name,
        if (image != null) 'image': image,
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
        'rlimits': const <Object>[],
        if (entrypoint != null) 'entrypoint': entrypoint,
        if (cmd != null) 'cmd': cmd,
        'scripts': scripts,
        'patches': const <Object>[],
        'volumes': volumes,
        'network': network,
        'security': security,
        'quietLogs': false,
        'ephemeral': ephemeral,
        'replace': replace,
      };
}

class SandboxBuilder {
  final String _name;
  String? _image;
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
  List<String>? _entrypoint;
  List<String>? _cmd;
  final Map<String, String> _scripts = {};
  final List<Map<String, dynamic>> _volumes = [];
  final NetworkBuilder _network = NetworkBuilder();
  String _security = 'default';
  bool _ephemeral = false;
  bool _replace = false;

  SandboxBuilder(this._name);

  SandboxBuilder image(String ref) {
    _image = ref;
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

  SandboxBuilder label(String key, String value) {
    _labels[key] = value;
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

  SandboxBuilder script(String name, String content) {
    _scripts[name] = content;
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

  SandboxBuilder network(NetworkBuilder Function(NetworkBuilder) configure) {
    configure(_network);
    return this;
  }

  SandboxBuilder security(String profile) {
    _security = profile;
    return this;
  }

  SandboxBuilder ephemeral(bool value) {
    _ephemeral = value;
    return this;
  }

  SandboxBuilder replace() {
    _replace = true;
    return this;
  }

  SandboxConfig build() => SandboxConfig(
        name: _name,
        image: _image,
        runtime: _runtime,
        cpus: _cpus,
        maxCpus: _maxCpus,
        memoryMib: _memoryMib,
        maxMemoryMib: _maxMemoryMib,
        hostname: _hostname ?? _name,
        workdir: _workdir,
        shell: _shell,
        user: _user,
        env: Map.unmodifiable(_env),
        labels: Map.unmodifiable(_labels),
        entrypoint: _entrypoint,
        cmd: _cmd,
        scripts: Map.unmodifiable(_scripts),
        volumes: List.unmodifiable(_volumes),
        network: _network.toJson(),
        security: _security,
        ephemeral: _ephemeral,
        replace: _replace,
      );

  /// Create and boot the sandbox using [engine] (or [Microsandbox.defaultEngine]).
  Future<Sandbox> create([WebViewBridgeEngine? engine]) =>
      (engine ?? Microsandbox.requireDefaultEngine()).create(build());

  /// Resume a previously suspended sandbox snapshot using [engine] (or
  /// [Microsandbox.defaultEngine]). Defaults [snapshotId] to the sandbox name.
  Future<Sandbox> resume({String? snapshotId, WebViewBridgeEngine? engine}) {
    final config = build();
    return (engine ?? Microsandbox.requireDefaultEngine())
        .resume(config, snapshotId: snapshotId ?? config.name);
  }
}
