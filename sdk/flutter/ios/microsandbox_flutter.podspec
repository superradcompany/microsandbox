Pod::Spec.new do |s|
  s.name             = 'microsandbox_flutter'
  s.version          = '0.8.5'
  s.summary          = 'Flutter iOS plugin for Microsandbox on-device Wasm sandboxes.'
  s.description      = <<-DESC
    Hosts Microsandbox's headless WKWebViewEngine with native L2 networking,
    9P host shares, and disk snapshot persistence for Flutter iOS apps.
  DESC
  s.homepage         = 'https://microsandbox.dev'
  s.license          = { :type => 'Apache-2.0' }
  s.author           = { 'Microsandbox' => 'hello@microsandbox.dev' }
  s.source           = { :path => '.' }
  s.source_files     = 'microsandbox_flutter/Sources/microsandbox_flutter/**/*.swift'
  s.dependency 'Flutter'
  s.dependency 'Microsandbox', '0.8.5'
  s.platform         = :ios, '16.0'
  s.swift_version    = '5.9'

  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386'
  }
end
