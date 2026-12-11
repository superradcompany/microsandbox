import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

struct ContentView: View {
    @StateObject private var vm = SandboxViewModel()

    private let quickCommands: [(title: String, cmd: String)] = [
        ("setup-docker", "setup-docker"),
        ("docker run alpine", "docker run --rm --network=host alpine:3.20 sh -c 'echo \"Hello from Docker on iPhone! pid=$$ $(uname -m)\"'"),
        ("docker images", "docker images"),
        ("uname -a", "uname -a"),
        ("hello (script)", "hello"),
        ("patch check", "cat /app/patched.txt"),
        ("cpu & ram", "nproc && free -m"),
        ("/workspace", "ls -la /workspace && cat /workspace/README.txt"),
    ]

    var body: some View {
        ZStack {
            Color(red: 0.043, green: 0.051, blue: 0.071)
                .ignoresSafeArea()

            VStack(spacing: 10) {
                headerBar
                controlButtons
                quickCommandChips
                terminalOutput
                commandBar
            }
            .padding(14)
        }
        .preferredColorScheme(.dark)
    }

    private var headerBar: some View {
        HStack {
            Text("Microsandbox")
                .font(.headline.bold())
                .foregroundStyle(.white)
            Spacer()
            HStack(spacing: 6) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 9, height: 9)
                Text(vm.state.label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var statusColor: Color {
        switch vm.state {
        case .idle: return .gray
        case .booting: return .yellow
        case .running: return .green
        case .suspended: return .cyan
        case .error: return .red
        }
    }

    private var controlButtons: some View {
        HStack(spacing: 8) {
            Button {
                Task { await vm.bootOrResume() }
            } label: {
                Text("Boot / Resume")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
            .disabled(vm.isBusy)

            Button("Suspend") {
                Task { await vm.suspend() }
            }
            .buttonStyle(.bordered)
            .disabled(vm.isBusy)

            Button("Metrics") {
                Task { await vm.showMetrics() }
            }
            .buttonStyle(.bordered)

            Button("Reset") {
                Task { await vm.reset() }
            }
            .buttonStyle(.bordered)
            .disabled(vm.isBusy)
        }
    }

    private var quickCommandChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(quickCommands, id: \.title) { item in
                    Button(item.title) {
                        Task { await vm.runCommand(item.cmd) }
                    }
                    .font(.system(.caption, design: .monospaced))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.white.opacity(0.08))
                    .clipShape(Capsule())
                    .buttonStyle(.plain)
                    .disabled(vm.isBusy || vm.isRunningCommand)
                }
            }
        }
    }

    private var terminalOutput: some View {
        ScrollViewReader { proxy in
            ScrollView([.vertical, .horizontal]) {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(vm.lines) { line in
                        Text(line.text)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(colorFor(line.kind))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: true, vertical: false)
                            .id(line.id)
                    }
                }
                .padding(12)
            }
            .background(Color(red: 0.027, green: 0.035, blue: 0.051))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(Color.white.opacity(0.1), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 12))
            #if os(iOS)
            .scrollDismissesKeyboard(.interactively)
            #endif
            .onChange(of: vm.lines.count) { _ in
                if let last = vm.lines.last {
                    proxy.scrollTo(last.id, anchor: .bottom)
                }
            }
        }
    }

    private func colorFor(_ kind: SandboxViewModel.TerminalLine.Kind) -> Color {
        switch kind {
        case .command: return .cyan
        case .stdout: return .white
        case .stderr: return .red
        case .system: return .gray
        case .ok: return .green
        }
    }

    private var commandBar: some View {
        HStack(spacing: 8) {
            #if canImport(UIKit)
            CommandTextField(
                text: $vm.commandInput,
                placeholder: "Run Linux command...",
                onSubmit: {
                    Task { await vm.runCommand() }
                }
            )
            .frame(height: 42)
            .padding(.horizontal, 10)
            .background(Color.white.opacity(0.10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color.white.opacity(0.22), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 10))
            #else
            TextField("Run Linux command...", text: $vm.commandInput)
                .font(.system(.body, design: .monospaced))
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    Task { await vm.runCommand() }
                }
            #endif

            Button("Run") {
                Task { await vm.runCommand() }
            }
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
            .disabled(vm.isBusy || vm.isRunningCommand)
        }
    }
}

#if canImport(UIKit)
/// Direct `UITextField` wrapper for iOS so tapping reliably brings up the software
/// keyboard and disables smart quotes / smart dashes for Linux & Docker commands.
private struct CommandTextField: UIViewRepresentable {
    @Binding var text: String
    let placeholder: String
    let onSubmit: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text, onSubmit: onSubmit)
    }

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField(frame: .zero)
        field.delegate = context.coordinator
        field.font = .monospacedSystemFont(ofSize: 15, weight: .regular)
        field.textColor = .white
        field.tintColor = .systemCyan
        field.keyboardAppearance = .dark
        field.returnKeyType = .send
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.smartQuotesType = .no
        field.smartDashesType = .no
        field.smartInsertDeleteType = .no
        field.clearButtonMode = .whileEditing
        field.attributedPlaceholder = NSAttributedString(
            string: placeholder,
            attributes: [.foregroundColor: UIColor.lightGray]
        )
        field.addTarget(
            context.coordinator,
            action: #selector(Coordinator.textDidChange(_:)),
            for: .editingChanged
        )
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateUIView(_ uiView: UITextField, context: Context) {
        if uiView.text != text {
            uiView.text = text
        }
        context.coordinator.onSubmit = onSubmit
    }

    final class Coordinator: NSObject, UITextFieldDelegate {
        @Binding var text: String
        var onSubmit: () -> Void

        init(text: Binding<String>, onSubmit: @escaping () -> Void) {
            self._text = text
            self.onSubmit = onSubmit
        }

        @objc func textDidChange(_ sender: UITextField) {
            text = sender.text ?? ""
        }

        func textFieldShouldReturn(_ textField: UITextField) -> Bool {
            onSubmit()
            return false
        }
    }
}
#endif
